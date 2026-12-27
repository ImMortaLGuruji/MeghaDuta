//! `SqliteQueueStorage` implementing atomic ACID job claiming and lease recovery.

use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::MailId;
use meghaduta_queue::{JobId, JobStatus, ProcessingJob, QueueError, QueueStorage};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use time::OffsetDateTime;

use crate::db::{format_rfc3339, parse_rfc3339, to_unix_ms, SqliteDatabase, SqliteStorageError};

const STATUS_PENDING: &str = "pending";
const STATUS_LEASED: &str = "leased";
const STATUS_COMPLETED: &str = "completed";
const STATUS_DEFERRED: &str = "deferred";
const STATUS_DEAD_LETTER: &str = "dead_letter";

/// SQLite WAL-backed [`QueueStorage`] supporting multi-process atomic job claims.
#[derive(Clone, Debug)]
pub struct SqliteQueueStorage {
    db: SqliteDatabase,
}

impl SqliteQueueStorage {
    /// Creates a new [`SqliteQueueStorage`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

struct StatusColumns {
    kind: &'static str,
    worker_id: Option<String>,
    lease_expires_ms: Option<i64>,
    next_attempt_ms: Option<i64>,
    last_error: Option<String>,
}

fn decompose_status(status: &JobStatus) -> StatusColumns {
    match status {
        JobStatus::Pending => StatusColumns {
            kind: STATUS_PENDING,
            worker_id: None,
            lease_expires_ms: None,
            next_attempt_ms: None,
            last_error: None,
        },
        JobStatus::Leased {
            worker_id,
            lease_expires_at,
        } => StatusColumns {
            kind: STATUS_LEASED,
            worker_id: Some(worker_id.clone()),
            lease_expires_ms: Some(to_unix_ms(*lease_expires_at)),
            next_attempt_ms: None,
            last_error: None,
        },
        JobStatus::Completed => StatusColumns {
            kind: STATUS_COMPLETED,
            worker_id: None,
            lease_expires_ms: None,
            next_attempt_ms: None,
            last_error: None,
        },
        JobStatus::Deferred {
            next_attempt_at,
            last_error,
        } => StatusColumns {
            kind: STATUS_DEFERRED,
            worker_id: None,
            lease_expires_ms: None,
            next_attempt_ms: Some(to_unix_ms(*next_attempt_at)),
            last_error: Some(last_error.clone()),
        },
        JobStatus::DeadLetter { reason } => StatusColumns {
            kind: STATUS_DEAD_LETTER,
            worker_id: None,
            lease_expires_ms: None,
            next_attempt_ms: None,
            last_error: Some(reason.clone()),
        },
    }
}

fn reconstruct_status(
    kind: &str,
    worker_id: Option<String>,
    lease_expires_ms: Option<i64>,
    next_attempt_ms: Option<i64>,
    last_error: Option<String>,
) -> Result<JobStatus, SqliteStorageError> {
    match kind {
        STATUS_PENDING => Ok(JobStatus::Pending),
        STATUS_LEASED => {
            let worker_id = worker_id.ok_or_else(|| {
                SqliteStorageError::CorruptData("leased job missing worker_id".to_string())
            })?;
            let ms = lease_expires_ms.ok_or_else(|| {
                SqliteStorageError::CorruptData("leased job missing lease_expires_ms".to_string())
            })?;
            let ts = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
                .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
            Ok(JobStatus::Leased {
                worker_id,
                lease_expires_at: ts,
            })
        }
        STATUS_COMPLETED => Ok(JobStatus::Completed),
        STATUS_DEFERRED => {
            let ms = next_attempt_ms.ok_or_else(|| {
                SqliteStorageError::CorruptData("deferred job missing next_attempt_ms".to_string())
            })?;
            let ts = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
                .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
            Ok(JobStatus::Deferred {
                next_attempt_at: ts,
                last_error: last_error.unwrap_or_default(),
            })
        }
        STATUS_DEAD_LETTER => Ok(JobStatus::DeadLetter {
            reason: last_error.unwrap_or_default(),
        }),
        other => Err(SqliteStorageError::CorruptData(format!(
            "unknown queue job status '{other}'"
        ))),
    }
}

struct JobRow {
    job_id: String,
    mail_id: String,
    priority: u8,
    attempts: u32,
    max_attempts: u32,
    status_kind: String,
    worker_id: Option<String>,
    lease_expires_ms: Option<i64>,
    next_attempt_ms: Option<i64>,
    last_error: Option<String>,
    created_at: String,
    updated_at: String,
}

fn load_job_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<JobRow> {
    Ok(JobRow {
        job_id: row.get(0)?,
        mail_id: row.get(1)?,
        priority: row.get(2)?,
        attempts: row.get(3)?,
        max_attempts: row.get(4)?,
        status_kind: row.get(5)?,
        worker_id: row.get(6)?,
        lease_expires_ms: row.get(7)?,
        next_attempt_ms: row.get(8)?,
        last_error: row.get(9)?,
        created_at: row.get(10)?,
        updated_at: row.get(11)?,
    })
}

fn map_job(row: JobRow) -> Result<ProcessingJob, SqliteStorageError> {
    let job_id = JobId::parse(&row.job_id)
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let mail_id = MailId::parse(&row.mail_id)
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let status = reconstruct_status(
        &row.status_kind,
        row.worker_id,
        row.lease_expires_ms,
        row.next_attempt_ms,
        row.last_error,
    )?;
    Ok(ProcessingJob {
        job_id,
        mail_id,
        priority: row.priority,
        attempts: row.attempts,
        max_attempts: row.max_attempts,
        status,
        created_at: parse_rfc3339(&row.created_at)?,
        updated_at: parse_rfc3339(&row.updated_at)?,
    })
}

fn load_job_tx(
    conn: &rusqlite::Connection,
    job_id: &JobId,
) -> Result<ProcessingJob, SqliteStorageError> {
    let row = conn
        .query_row(
            "SELECT job_id, mail_id, priority, attempts, max_attempts, status_kind,
                    worker_id, lease_expires_ms, next_attempt_ms, last_error,
                    created_at, updated_at
             FROM queue_jobs
             WHERE job_id = ?1",
            params![job_id.to_string()],
            load_job_row,
        )
        .optional()?
        .ok_or_else(|| SqliteStorageError::NotFound(job_id.to_string()))?;
    map_job(row)
}

fn verify_active_lease(
    job: &ProcessingJob,
    worker_id: &str,
    now_ms: i64,
) -> Result<(), SqliteStorageError> {
    match &job.status {
        JobStatus::Leased {
            worker_id: holder,
            lease_expires_at,
        } if holder == worker_id && to_unix_ms(*lease_expires_at) > now_ms => Ok(()),
        _ => Err(SqliteStorageError::LeaseConflict {
            job_id: job.job_id,
            worker_id: worker_id.to_string(),
        }),
    }
}

#[async_trait]
impl QueueStorage for SqliteQueueStorage {
    async fn enqueue(&self, job: &ProcessingJob) -> Result<(), QueueError> {
        let j = job.clone();
        self.db
            .write(move |conn| {
                let cols = decompose_status(&j.status);
                let created_at = format_rfc3339(j.created_at)?;
                let updated_at = format_rfc3339(j.updated_at)?;
                conn.execute(
                    "INSERT INTO queue_jobs
                        (job_id, mail_id, priority, attempts, max_attempts, status_kind,
                         worker_id, lease_expires_ms, next_attempt_ms, last_error,
                         created_at_ms, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
                    params![
                        j.job_id.to_string(),
                        j.mail_id.to_string(),
                        j.priority,
                        j.attempts,
                        j.max_attempts,
                        cols.kind,
                        cols.worker_id,
                        cols.lease_expires_ms,
                        cols.next_attempt_ms,
                        cols.last_error,
                        to_unix_ms(j.created_at),
                        created_at,
                        updated_at,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn claim_next(
        &self,
        worker_id: &str,
        lease_duration: Duration,
    ) -> Result<Option<ProcessingJob>, QueueError> {
        let worker = worker_id.to_string();
        let claimed = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let now = OffsetDateTime::now_utc();
                let now_ms = to_unix_ms(now);
                let row = tx
                    .query_row(
                        "SELECT job_id, mail_id, priority, attempts, max_attempts, status_kind,
                                worker_id, lease_expires_ms, next_attempt_ms, last_error,
                                created_at, updated_at
                         FROM queue_jobs
                         WHERE status_kind = ?1
                            OR (status_kind = ?2 AND next_attempt_ms <= ?4)
                            OR (status_kind = ?3 AND lease_expires_ms <= ?4)
                         ORDER BY priority ASC, created_at_ms ASC
                         LIMIT 1",
                        params![STATUS_PENDING, STATUS_DEFERRED, STATUS_LEASED, now_ms],
                        load_job_row,
                    )
                    .optional()?;
                let Some(row) = row else {
                    tx.commit()?;
                    return Ok(None);
                };

                let mut job = map_job(row)?;
                let delta = time::Duration::try_from(lease_duration)
                    .unwrap_or_else(|_| time::Duration::seconds(30));
                let lease_expires_at = now + delta;
                job.attempts = job.attempts.saturating_add(1);
                job.updated_at = now;
                job.status = JobStatus::Leased {
                    worker_id: worker.clone(),
                    lease_expires_at,
                };

                tx.execute(
                    "UPDATE queue_jobs
                     SET attempts = ?1,
                         status_kind = ?2,
                         worker_id = ?3,
                         lease_expires_ms = ?4,
                         next_attempt_ms = NULL,
                         updated_at = ?5
                     WHERE job_id = ?6",
                    params![
                        job.attempts,
                        STATUS_LEASED,
                        worker,
                        to_unix_ms(lease_expires_at),
                        format_rfc3339(now)?,
                        job.job_id.to_string(),
                    ],
                )?;
                tx.commit()?;
                Ok(Some(job))
            })
            .await?;
        Ok(claimed)
    }

    async fn complete(&self, job_id: &JobId, worker_id: &str) -> Result<(), QueueError> {
        let id = *job_id;
        let worker = worker_id.to_string();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let job = load_job_tx(&tx, &id)?;
                let now = OffsetDateTime::now_utc();
                verify_active_lease(&job, &worker, to_unix_ms(now))?;
                tx.execute(
                    "UPDATE queue_jobs
                     SET status_kind = ?1, worker_id = NULL, lease_expires_ms = NULL,
                         next_attempt_ms = NULL, updated_at = ?2
                     WHERE job_id = ?3",
                    params![STATUS_COMPLETED, format_rfc3339(now)?, id.to_string()],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn defer(
        &self,
        job_id: &JobId,
        worker_id: &str,
        backoff: Duration,
        reason: String,
    ) -> Result<(), QueueError> {
        let id = *job_id;
        let worker = worker_id.to_string();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let job = load_job_tx(&tx, &id)?;
                let now = OffsetDateTime::now_utc();
                verify_active_lease(&job, &worker, to_unix_ms(now))?;
                let updated_at = format_rfc3339(now)?;
                if job.attempts >= job.max_attempts {
                    tx.execute(
                        "UPDATE queue_jobs
                         SET status_kind = ?1, worker_id = NULL, lease_expires_ms = NULL,
                             next_attempt_ms = NULL, last_error = ?2, updated_at = ?3
                         WHERE job_id = ?4",
                        params![STATUS_DEAD_LETTER, reason, updated_at, id.to_string()],
                    )?;
                } else {
                    let delta = time::Duration::try_from(backoff)
                        .unwrap_or_else(|_| time::Duration::seconds(60));
                    let next_ms = to_unix_ms(now + delta);
                    tx.execute(
                        "UPDATE queue_jobs
                         SET status_kind = ?1, worker_id = NULL, lease_expires_ms = NULL,
                             next_attempt_ms = ?2, last_error = ?3, updated_at = ?4
                         WHERE job_id = ?5",
                        params![STATUS_DEFERRED, next_ms, reason, updated_at, id.to_string()],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn fail(
        &self,
        job_id: &JobId,
        worker_id: &str,
        reason: String,
    ) -> Result<(), QueueError> {
        let id = *job_id;
        let worker = worker_id.to_string();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let job = load_job_tx(&tx, &id)?;
                let now = OffsetDateTime::now_utc();
                verify_active_lease(&job, &worker, to_unix_ms(now))?;
                tx.execute(
                    "UPDATE queue_jobs
                     SET status_kind = ?1, worker_id = NULL, lease_expires_ms = NULL,
                         next_attempt_ms = NULL, last_error = ?2, updated_at = ?3
                     WHERE job_id = ?4",
                    params![
                        STATUS_DEAD_LETTER,
                        reason,
                        format_rfc3339(now)?,
                        id.to_string()
                    ],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn load(&self, job_id: &JobId) -> Result<ProcessingJob, QueueError> {
        let id = *job_id;
        let job = self.db.read(move |conn| load_job_tx(conn, &id)).await?;
        Ok(job)
    }
}
