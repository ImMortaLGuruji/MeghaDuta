//! Canonical immutable `Mail`, `Envelope`, and `Message` domain entities.

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{DomainError, ForwardPath, Hostname, MailId, ReversePath};

/// Default maximum recipients allowed per SMTP transaction.
pub const DEFAULT_MAX_RECIPIENTS: usize = 100;

/// SMTP transport envelope accompanying a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// `MAIL FROM` reverse-path.
    pub reverse_path: ReversePath,
    /// One or more `RCPT TO` forward-paths.
    pub forward_paths: Vec<ForwardPath>,
    /// Client domain announced in `EHLO`/`HELO`.
    pub ehlo_domain: Hostname,
    /// UTC timestamp when the transaction was accepted.
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
}

impl Envelope {
    /// Constructs a validated [`Envelope`], requiring at least one recipient and
    /// enforcing the `max_recipients` ceiling.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidEnvelope`] if `forward_paths` is empty or exceeds `max_recipients`.
    pub fn new(
        reverse_path: ReversePath,
        forward_paths: Vec<ForwardPath>,
        ehlo_domain: Hostname,
        max_recipients: usize,
    ) -> Result<Self, DomainError> {
        if forward_paths.is_empty() {
            return Err(DomainError::InvalidEnvelope(
                "envelope must contain at least one recipient".to_string(),
            ));
        }
        if forward_paths.len() > max_recipients {
            return Err(DomainError::InvalidEnvelope(format!(
                "recipient count {} exceeds limit {}",
                forward_paths.len(),
                max_recipients
            )));
        }
        Ok(Self {
            reverse_path,
            forward_paths,
            ehlo_domain,
            received_at: OffsetDateTime::now_utc(),
        })
    }
}

/// Strictly immutable RFC 5322 raw message payload wrapped in reference-counted [`Bytes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    raw_bytes: Bytes,
}

impl Message {
    /// Wraps immutable raw RFC 5322 octets.
    #[must_use]
    pub const fn from_bytes(raw_bytes: Bytes) -> Self {
        Self { raw_bytes }
    }

    /// Returns a cheap reference-counted clone of the raw payload [`Bytes`].
    #[must_use]
    pub fn as_bytes(&self) -> Bytes {
        self.raw_bytes.clone()
    }

    /// Returns the raw payload as a byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.raw_bytes
    }

    /// Returns the payload size in octets.
    #[must_use]
    pub fn size_bytes(&self) -> usize {
        self.raw_bytes.len()
    }
}

/// Canonical immutable `Mail` entity accepted from the transport wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mail {
    /// Unique canonical message identifier.
    pub id: MailId,
    /// SMTP transport envelope.
    pub envelope: Envelope,
    /// Immutable RFC 5322 message payload.
    pub message: Message,
}

impl Mail {
    /// Creates a new [`Mail`] entity with a fresh [`MailId`].
    #[must_use]
    pub fn new(envelope: Envelope, message: Message) -> Self {
        Self {
            id: MailId::new(),
            envelope,
            message,
        }
    }

    /// Reconstructs a [`Mail`] entity with an existing [`MailId`] (e.g., from storage).
    #[must_use]
    pub const fn with_id(id: MailId, envelope: Envelope, message: Message) -> Self {
        Self {
            id,
            envelope,
            message,
        }
    }
}
