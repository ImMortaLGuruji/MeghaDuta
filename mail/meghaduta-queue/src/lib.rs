//! Durable work scheduling, `ProcessingJob` lifecycle, and `QueueStorage` port trait.
//!
//! Tracks work items across process restarts, enforces atomic job claim/lease
//! semantics with stale-lease recovery, and schedules retry backoffs.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::{DomainError, MailId};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

/// Errors returned by queue scheduling and storage operations.
#[derive(Debug, thiserror::Error)]
pub enum QueueError {
    /// Requested job was not found in queue storage.
    #[error("processing job not found: {0}")]
    NotFound(JobId),

    /// Job lease is held by another active worker or has already expired.
    #[error("lease conflict on job {job_id} for worker '{worker_id}'")]
    LeaseConflict {
        /// Target job identifier.
        job_id: JobId,
        /// Worker attempting the state transition.
        worker_id: String,
    },

    /// Underlying storage failure.
    #[error("queue storage error ({retryable}): {message}")]
    Storage {
        /// Whether the operation can be retried.
        retryable: bool,
        /// Underlying failure context.
        message: String,
    },
}

impl From<QueueError> for DomainError {
    fn from(err: QueueError) -> Self {
        match err {
            QueueError::NotFound(id) => Self::NotFound(format!("job {id}")),
            QueueError::Storage { retryable, message } => Self::Storage { retryable, message },
            other => Self::Storage {
                retryable: true,
                message: other.to_string(),
            },
        }
    }
}

/// Unique identifier for a [`ProcessingJob`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct JobId(Uuid);

impl JobId {
    /// Generates a new time-ordered UUIDv7 [`JobId`].
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Parses a [`JobId`] from a UUID string.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError::Storage`] if the string is not a valid UUID.
    pub fn parse(raw: &str) -> Result<Self, QueueError> {
        let uuid = Uuid::parse_str(raw).map_err(|_| QueueError::Storage {
            retryable: false,
            message: format!("invalid job id '{raw}'"),
        })?;
        Ok(Self(uuid))
    }

    /// Returns the inner [`Uuid`].
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for JobId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for JobId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Lifecycle state of a [`ProcessingJob`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    /// Ready to be claimed by a worker.
    Pending,
    /// Currently claimed by `worker_id` until `lease_expires_at`.
    Leased {
        /// Identifier of the worker holding the lease.
        worker_id: String,
        /// UTC timestamp when the lease expires and becomes reclaimable.
        #[serde(with = "time::serde::rfc3339")]
        lease_expires_at: OffsetDateTime,
    },
    /// Completed successfully.
    Completed,
    /// Deferred after a transient failure; eligible again at `next_attempt_at`.
    Deferred {
        /// Earliest UTC timestamp for retry.
        #[serde(with = "time::serde::rfc3339")]
        next_attempt_at: OffsetDateTime,
        /// Last recorded failure reason.
        last_error: String,
    },
    /// Exhausted retries or permanently failed.
    DeadLetter {
        /// Terminal failure reason.
        reason: String,
    },
}

/// Durable work unit scheduled for pipeline processing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessingJob {
    /// Unique job identifier.
    pub job_id: JobId,
    /// Canonical [`MailId`] to process.
    pub mail_id: MailId,
    /// Scheduling priority (`0` = highest).
    pub priority: u8,
    /// Number of attempts executed so far.
    pub attempts: u32,
    /// Maximum attempts before transitioning to [`JobStatus::DeadLetter`].
    pub max_attempts: u32,
    /// Current lifecycle state.
    pub status: JobStatus,
    /// UTC creation timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// UTC last-updated timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl ProcessingJob {
    /// Creates a new [`ProcessingJob`] in [`JobStatus::Pending`] state.
    #[must_use]
    pub fn new(mail_id: MailId, priority: u8, max_attempts: u32) -> Self {
        let now = OffsetDateTime::now_utc();
        Self {
            job_id: JobId::new(),
            mail_id,
            priority,
            attempts: 0,
            max_attempts: max_attempts.max(1),
            status: JobStatus::Pending,
            created_at: now,
            updated_at: now,
        }
    }

    /// Returns `true` if the job is eligible to be claimed at `now`
    /// (pending, due deferred, or expired lease).
    #[must_use]
    pub fn is_claimable_at(&self, now: OffsetDateTime) -> bool {
        match &self.status {
            JobStatus::Pending => true,
            JobStatus::Deferred {
                next_attempt_at, ..
            } => *next_attempt_at <= now,
            JobStatus::Leased {
                lease_expires_at, ..
            } => *lease_expires_at <= now,
            JobStatus::Completed | JobStatus::DeadLetter { .. } => false,
        }
    }
}

/// Persistence port for durable [`ProcessingJob`] scheduling and lease management.
#[async_trait]
pub trait QueueStorage: Send + Sync {
    /// Persists a newly enqueued [`ProcessingJob`].
    async fn enqueue(&self, job: &ProcessingJob) -> Result<(), QueueError>;

    /// Atomically claims the highest-priority claimable job (including stale leases)
    /// for `worker_id` with `lease_duration`.
    async fn claim_next(
        &self,
        worker_id: &str,
        lease_duration: Duration,
    ) -> Result<Option<ProcessingJob>, QueueError>;

    /// Marks `job_id` as [`JobStatus::Completed`] if currently leased by `worker_id`.
    async fn complete(&self, job_id: &JobId, worker_id: &str) -> Result<(), QueueError>;

    /// Reschedules `job_id` with `backoff` (or moves to `DeadLetter` if `attempts >= max_attempts`).
    async fn defer(
        &self,
        job_id: &JobId,
        worker_id: &str,
        backoff: Duration,
        reason: String,
    ) -> Result<(), QueueError>;

    /// Moves `job_id` directly to [`JobStatus::DeadLetter`].
    async fn fail(&self, job_id: &JobId, worker_id: &str, reason: String)
        -> Result<(), QueueError>;

    /// Loads a [`ProcessingJob`] by [`JobId`].
    async fn load(&self, job_id: &JobId) -> Result<ProcessingJob, QueueError>;
}

/// High-level queue service coordinating [`ProcessingJob`] lifecycles over [`QueueStorage`].
pub struct QueueService {
    storage: Arc<dyn QueueStorage>,
}

impl QueueService {
    /// Creates a new [`QueueService`] backed by `storage`.
    #[must_use]
    pub fn new(storage: Arc<dyn QueueStorage>) -> Self {
        Self { storage }
    }

    /// Enqueues a [`MailId`] for durable background processing.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] if persistence fails.
    pub async fn enqueue_mail(
        &self,
        mail_id: MailId,
        priority: u8,
        max_attempts: u32,
    ) -> Result<ProcessingJob, QueueError> {
        let job = ProcessingJob::new(mail_id, priority, max_attempts);
        self.storage.enqueue(&job).await?;
        Ok(job)
    }

    /// Claims the next eligible job for `worker_id`.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] if storage access fails.
    pub async fn claim(
        &self,
        worker_id: &str,
        lease_duration: Duration,
    ) -> Result<Option<ProcessingJob>, QueueError> {
        self.storage.claim_next(worker_id, lease_duration).await
    }

    /// Acknowledges successful job completion.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] if the job is missing or lease is not held by `worker_id`.
    pub async fn ack_complete(&self, job_id: &JobId, worker_id: &str) -> Result<(), QueueError> {
        self.storage.complete(job_id, worker_id).await
    }

    /// Defers a job for retry after `backoff`.
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] if the job is missing or lease is not held by `worker_id`.
    pub async fn reschedule(
        &self,
        job_id: &JobId,
        worker_id: &str,
        backoff: Duration,
        reason: String,
    ) -> Result<(), QueueError> {
        self.storage.defer(job_id, worker_id, backoff, reason).await
    }

    /// Marks a job as permanently failed (`DeadLetter`).
    ///
    /// # Errors
    ///
    /// Returns [`QueueError`] if the job is missing or lease is not held by `worker_id`.
    pub async fn dead_letter(
        &self,
        job_id: &JobId,
        worker_id: &str,
        reason: String,
    ) -> Result<(), QueueError> {
        self.storage.fail(job_id, worker_id, reason).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processing_job_claimability_respects_status_and_leases() {
        let now = OffsetDateTime::now_utc();
        let mut job = ProcessingJob::new(MailId::new(), 1, 3);
        assert!(job.is_claimable_at(now));

        job.status = JobStatus::Leased {
            worker_id: "w1".to_string(),
            lease_expires_at: now + time::Duration::seconds(30),
        };
        assert!(!job.is_claimable_at(now));
        assert!(job.is_claimable_at(now + time::Duration::seconds(31)));

        job.status = JobStatus::Completed;
        assert!(!job.is_claimable_at(now + time::Duration::seconds(100)));
    }
}
