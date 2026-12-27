//! `SqliteDeliveryRepository` persisting outbound delivery state machines in SQLite WAL.

use async_trait::async_trait;
use meghaduta_domain::{
    Delivery, DeliveryId, DeliveryRepository, DeliveryStatus, DomainError, EmailAddress, Hostname,
    MailId, RetryPolicy,
};
use rusqlite::{params, OptionalExtension};
use time::OffsetDateTime;

use crate::db::{format_rfc3339, parse_rfc3339, to_unix_ms, SqliteDatabase, SqliteStorageError};

/// SQLite WAL-backed [`DeliveryRepository`].
#[derive(Clone, Debug)]
pub struct SqliteDeliveryRepository {
    db: SqliteDatabase,
}

impl SqliteDeliveryRepository {
    /// Creates a new [`SqliteDeliveryRepository`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }
}

fn status_to_str(status: DeliveryStatus) -> &'static str {
    match status {
        DeliveryStatus::Queued => "queued",
        DeliveryStatus::Attempting => "attempting",
        DeliveryStatus::Delivered => "delivered",
        DeliveryStatus::TransientFailure => "transient_failure",
        DeliveryStatus::PermanentFailure => "permanent_failure",
    }
}

fn status_from_str(s: &str) -> Result<DeliveryStatus, SqliteStorageError> {
    match s {
        "queued" => Ok(DeliveryStatus::Queued),
        "attempting" => Ok(DeliveryStatus::Attempting),
        "delivered" => Ok(DeliveryStatus::Delivered),
        "transient_failure" => Ok(DeliveryStatus::TransientFailure),
        "permanent_failure" => Ok(DeliveryStatus::PermanentFailure),
        other => Err(SqliteStorageError::CorruptData(format!(
            "unknown DeliveryStatus '{other}'"
        ))),
    }
}

#[allow(clippy::type_complexity)]
fn row_to_tuple(
    r: &rusqlite::Row<'_>,
) -> rusqlite::Result<(
    String,
    String,
    String,
    Option<String>,
    String,
    u32,
    String,
    u32,
    i64,
    i64,
    Option<String>,
)> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
        r.get(8)?,
        r.get(9)?,
        r.get(10)?,
    ))
}

#[allow(clippy::type_complexity)]
fn map_delivery(
    tuple: (
        String,
        String,
        String,
        Option<String>,
        String,
        u32,
        String,
        u32,
        i64,
        i64,
        Option<String>,
    ),
) -> Result<Delivery, SqliteStorageError> {
    let (
        delivery_id_s,
        mail_id_s,
        recipient_s,
        dest_mx_s,
        status_s,
        attempts,
        next_attempt_s,
        retry_max_attempts,
        retry_initial_backoff_secs,
        retry_max_backoff_secs,
        last_smtp_response,
    ) = tuple;

    let delivery_id = DeliveryId::parse(&delivery_id_s)
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let mail_id = MailId::parse(&mail_id_s)
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let recipient = EmailAddress::parse(&recipient_s)
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let destination_mx = dest_mx_s
        .as_deref()
        .map(Hostname::parse)
        .transpose()
        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
    let status = status_from_str(&status_s)?;
    let next_attempt_at = parse_rfc3339(&next_attempt_s)?;

    Ok(Delivery {
        delivery_id,
        mail_id,
        recipient,
        destination_mx,
        status,
        attempts,
        next_attempt_at,
        retry_schedule: RetryPolicy {
            max_attempts: retry_max_attempts,
            initial_backoff_secs: u64::try_from(retry_initial_backoff_secs).unwrap_or(0),
            max_backoff_secs: u64::try_from(retry_max_backoff_secs).unwrap_or(0),
        },
        last_smtp_response,
    })
}

#[async_trait]
impl DeliveryRepository for SqliteDeliveryRepository {
    async fn save(&self, delivery: &Delivery) -> Result<(), DomainError> {
        let dlv = delivery.clone();
        self.db
            .write(move |conn| {
                let next_ms = to_unix_ms(dlv.next_attempt_at);
                let next_s = format_rfc3339(dlv.next_attempt_at)?;
                conn.execute(
                    "INSERT INTO deliveries
                        (delivery_id, mail_id, recipient, destination_mx, status, attempts,
                         next_attempt_ms, next_attempt_at, retry_max_attempts,
                         retry_initial_backoff_secs, retry_max_backoff_secs, last_smtp_response)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                     ON CONFLICT(delivery_id) DO UPDATE SET
                         mail_id                    = excluded.mail_id,
                         recipient                  = excluded.recipient,
                         destination_mx             = excluded.destination_mx,
                         status                     = excluded.status,
                         attempts                   = excluded.attempts,
                         next_attempt_ms            = excluded.next_attempt_ms,
                         next_attempt_at            = excluded.next_attempt_at,
                         retry_max_attempts         = excluded.retry_max_attempts,
                         retry_initial_backoff_secs = excluded.retry_initial_backoff_secs,
                         retry_max_backoff_secs     = excluded.retry_max_backoff_secs,
                         last_smtp_response         = excluded.last_smtp_response",
                    params![
                        dlv.delivery_id.to_string(),
                        dlv.mail_id.to_string(),
                        dlv.recipient.to_string(),
                        dlv.destination_mx.as_ref().map(Hostname::as_str),
                        status_to_str(dlv.status),
                        dlv.attempts,
                        next_ms,
                        next_s,
                        dlv.retry_schedule.max_attempts,
                        i64::try_from(dlv.retry_schedule.initial_backoff_secs).unwrap_or(i64::MAX),
                        i64::try_from(dlv.retry_schedule.max_backoff_secs).unwrap_or(i64::MAX),
                        dlv.last_smtp_response,
                    ],
                )?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn load(&self, delivery_id: &DeliveryId) -> Result<Delivery, DomainError> {
        let id = *delivery_id;
        let dlv = self
            .db
            .read(move |conn| {
                let row = conn
                    .query_row(
                        "SELECT delivery_id, mail_id, recipient, destination_mx, status, attempts,
                                next_attempt_at, retry_max_attempts, retry_initial_backoff_secs,
                                retry_max_backoff_secs, last_smtp_response
                         FROM deliveries
                         WHERE delivery_id = ?1",
                        params![id.to_string()],
                        row_to_tuple,
                    )
                    .optional()?
                    .ok_or_else(|| SqliteStorageError::NotFound(format!("delivery {id}")))?;
                map_delivery(row)
            })
            .await?;
        Ok(dlv)
    }

    async fn list_due(&self, limit: usize) -> Result<Vec<Delivery>, DomainError> {
        let now_ms = to_unix_ms(OffsetDateTime::now_utc());
        let lim = i64::try_from(limit).unwrap_or(i64::MAX);
        let list = self
            .db
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT delivery_id, mail_id, recipient, destination_mx, status, attempts,
                            next_attempt_at, retry_max_attempts, retry_initial_backoff_secs,
                            retry_max_backoff_secs, last_smtp_response
                     FROM deliveries
                     WHERE status IN ('queued', 'transient_failure')
                       AND next_attempt_ms <= ?1
                     ORDER BY next_attempt_ms ASC
                     LIMIT ?2",
                )?;
                let rows = stmt.query_map(params![now_ms, lim], row_to_tuple)?;
                let mut out = Vec::new();
                for row in rows {
                    out.push(map_delivery(row?)?);
                }
                Ok(out)
            })
            .await?;
        Ok(list)
    }
}
