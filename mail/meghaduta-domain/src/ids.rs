//! Strongly typed, path-traversal-safe domain identifiers.

use std::fmt;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::DomainError;

/// Rejects `/`, `\`, `..`, `\0`, and ASCII control characters in any identifier
/// used to construct filesystem paths.
pub(crate) fn validate_safe_path_segment(raw: &str) -> Result<(), DomainError> {
    if raw.is_empty() {
        return Err(DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "identifier must not be empty",
        });
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains("..") || raw.contains('\0') {
        return Err(DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "path traversal or separator characters are prohibited",
        });
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "control characters are prohibited",
        });
    }
    Ok(())
}

/// Canonical identifier for an immutable [`crate::Mail`] entity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct MailId(Uuid);

impl MailId {
    /// Generates a new time-ordered UUIDv7 [`MailId`].
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Parses a [`MailId`] from a string, enforcing path-traversal safety.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnsafeIdentifier`] if the string is unsafe or not a valid UUID.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        validate_safe_path_segment(raw)?;
        let uuid = Uuid::parse_str(raw).map_err(|_| DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "expected valid UUID format",
        })?;
        Ok(Self(uuid))
    }

    /// Returns the inner [`Uuid`].
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for MailId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for MailId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Canonical identifier for an outbound [`crate::Delivery`] record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DeliveryId(Uuid);

impl DeliveryId {
    /// Generates a new time-ordered UUIDv7 [`DeliveryId`].
    #[must_use]
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }

    /// Wraps an existing [`Uuid`].
    #[must_use]
    pub const fn from_uuid(uuid: Uuid) -> Self {
        Self(uuid)
    }

    /// Parses a [`DeliveryId`] from a string, enforcing path-traversal safety.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnsafeIdentifier`] if the string is unsafe or not a valid UUID.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        validate_safe_path_segment(raw)?;
        let uuid = Uuid::parse_str(raw).map_err(|_| DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "expected valid UUID format",
        })?;
        Ok(Self(uuid))
    }

    /// Returns the inner [`Uuid`].
    #[must_use]
    pub const fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for DeliveryId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for DeliveryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Validated mailbox folder identifier (e.g., `INBOX`, `Sent`, `Trash`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FolderId(String);

impl FolderId {
    /// Canonical `INBOX` folder name (case-normalized to `INBOX`).
    pub const INBOX: &'static str = "INBOX";

    /// Parses and validates a folder identifier, rejecting path-traversal sequences.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::UnsafeIdentifier`] if the folder name is empty,
    /// starts with `.`, or contains `/`, `\`, `..`, `\0`, or control characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        validate_safe_path_segment(raw)?;
        if raw.starts_with('.') {
            return Err(DomainError::UnsafeIdentifier {
                input: raw.to_string(),
                reason: "folder name must not start with '.'",
            });
        }
        if raw.eq_ignore_ascii_case(Self::INBOX) {
            return Ok(Self(Self::INBOX.to_string()));
        }
        Ok(Self(raw.to_string()))
    }

    /// Returns the canonical `INBOX` [`FolderId`].
    #[must_use]
    pub fn inbox() -> Self {
        Self(Self::INBOX.to_string())
    }

    /// Returns `true` if this folder is the mandatory `INBOX`.
    #[must_use]
    pub fn is_inbox(&self) -> bool {
        self.0 == Self::INBOX
    }

    /// Returns the folder name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FolderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Strictly monotonic 32-bit unsigned IMAP UID (non-zero per RFC 9051).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Uid(u32);

impl Uid {
    /// Creates a [`Uid`] from a non-zero `u32`.
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value))
        }
    }

    /// Returns the initial UID (`1`).
    #[must_use]
    pub const fn first() -> Self {
        Self(1)
    }

    /// Returns the next strictly greater UID, or `None` on `u32::MAX` overflow.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Returns the underlying `u32` value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

/// IMAP `UIDVALIDITY` 32-bit unsigned non-zero value (RFC 9051 §2.3.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct UidValidity(u32);

impl UidValidity {
    /// Creates a [`UidValidity`] from a non-zero `u32`.
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        if value == 0 {
            None
        } else {
            Some(Self(value))
        }
    }

    /// Increments `UIDVALIDITY` when UIDs are reset or rebuilt.
    #[must_use]
    pub const fn increment(self) -> Self {
        match self.0.checked_add(1) {
            Some(v) => Self(v),
            None => Self(1),
        }
    }

    /// Returns the underlying `u32` value.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}
