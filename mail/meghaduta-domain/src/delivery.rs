//! Outbound transmission lifecycle types (`Delivery`, `DeliveryStatus`, `RetryPolicy`).

use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{DeliveryId, EmailAddress, Hostname, MailId};

/// Outbound delivery state machine for a single recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// Waiting in spool for initial or next retry attempt.
    Queued,
    /// Currently being transmitted to a remote MTA.
    Attempting,
    /// Successfully accepted (`250 OK`) by remote MTA.
    Delivered,
    /// Deferred with a `4xx` transient response; eligible for retry.
    TransientFailure,
    /// Permanently rejected (`5xx`) or retries exhausted; triggers DSN.
    PermanentFailure,
}

/// Exponential backoff retry policy for transient outbound delivery failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryPolicy {
    /// Maximum delivery attempts before converting to [`DeliveryStatus::PermanentFailure`].
    pub max_attempts: u32,
    /// Initial backoff delay in seconds.
    pub initial_backoff_secs: u64,
    /// Maximum backoff cap in seconds.
    pub max_backoff_secs: u64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 10,
            initial_backoff_secs: 60,
            max_backoff_secs: 14_400, // 4 hours
        }
    }
}

impl RetryPolicy {
    /// Computes the exponential backoff delay for `attempt` (1-indexed), capped at `max_backoff_secs`.
    #[must_use]
    pub fn backoff_for_attempt(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(20);
        let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
        let secs = self
            .initial_backoff_secs
            .saturating_mul(factor)
            .min(self.max_backoff_secs);
        Duration::from_secs(secs)
    }
}

/// Per-recipient outbound delivery record persisted via [`crate::ports::DeliveryRepository`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delivery {
    /// Unique delivery record identifier.
    pub delivery_id: DeliveryId,
    /// Reference to the canonical [`crate::Mail`] payload.
    pub mail_id: MailId,
    /// Target recipient address.
    pub recipient: EmailAddress,
    /// Selected destination MX host, once resolved.
    pub destination_mx: Option<Hostname>,
    /// Current delivery lifecycle status.
    pub status: DeliveryStatus,
    /// Number of transmission attempts executed so far.
    pub attempts: u32,
    /// Earliest UTC timestamp for the next attempt.
    #[serde(with = "time::serde::rfc3339")]
    pub next_attempt_at: OffsetDateTime,
    /// Retry backoff configuration.
    pub retry_schedule: RetryPolicy,
    /// Last SMTP reply line received from the remote MTA.
    pub last_smtp_response: Option<String>,
}

impl Delivery {
    /// Creates a new [`Delivery`] record in [`DeliveryStatus::Queued`] state.
    #[must_use]
    pub fn new(mail_id: MailId, recipient: EmailAddress, retry_schedule: RetryPolicy) -> Self {
        Self {
            delivery_id: DeliveryId::new(),
            mail_id,
            recipient,
            destination_mx: None,
            status: DeliveryStatus::Queued,
            attempts: 0,
            next_attempt_at: OffsetDateTime::now_utc(),
            retry_schedule,
            last_smtp_response: None,
        }
    }
}
