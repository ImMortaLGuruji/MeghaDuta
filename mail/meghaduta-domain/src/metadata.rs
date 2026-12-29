//! Derived analytical metadata lifecycle types (SPF, DKIM, DMARC, spam scores).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::MailId;

/// Email-domain authentication evaluation outcome (SPF / DKIM / DMARC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuthVerdict {
    /// Authentication check passed.
    Pass,
    /// Explicit authentication failure.
    Fail,
    /// Soft failure (SPF `~all`).
    SoftFail,
    /// Neutral policy (`?all`).
    Neutral,
    /// No policy or signature published.
    None,
    /// Transient DNS or evaluation error (`4xx`).
    TempError,
    /// Permanent syntax or lookup-limit error (`5xx`).
    PermError,
}

/// Derived analytical observations persisted separately from immutable [`crate::Mail`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MailMetadata {
    /// Associated canonical message identifier.
    pub mail_id: MailId,
    /// SPF evaluation outcome.
    pub spf: Option<AuthVerdict>,
    /// DKIM signature verification outcome.
    pub dkim: Option<AuthVerdict>,
    /// DMARC alignment and policy outcome.
    pub dmarc: Option<AuthVerdict>,
    /// Optional spam score assigned by content filters.
    pub spam_score: Option<f32>,
    /// Optional detected language tag (BCP 47).
    pub language: Option<String>,
    /// Last metadata update timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl MailMetadata {
    /// Creates an empty [`MailMetadata`] record for `mail_id`.
    #[must_use]
    pub fn new(mail_id: MailId) -> Self {
        Self {
            mail_id,
            spf: None,
            dkim: None,
            dmarc: None,
            spam_score: None,
            language: None,
            updated_at: OffsetDateTime::now_utc(),
        }
    }
}
