//! Mailbox lifecycle types: flags, folder metadata, and lightweight `MessageReference`s.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{FolderId, MailId, Uid, UidValidity};

/// Standard IMAP message flags (RFC 9051 §2.3.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Flag {
    /// `\Seen`
    Seen,
    /// `\Answered`
    Answered,
    /// `\Flagged`
    Flagged,
    /// `\Deleted`
    Deleted,
    /// `\Draft`
    Draft,
    /// Custom keyword flag.
    Custom(String),
}

/// Ordered, deduplicated set of [`Flag`] values for a [`MessageReference`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlagSet(BTreeSet<Flag>);

impl FlagSet {
    /// Creates an empty [`FlagSet`].
    #[must_use]
    pub const fn new() -> Self {
        Self(BTreeSet::new())
    }

    /// Inserts a flag, returning `true` if it was not already present.
    pub fn insert(&mut self, flag: Flag) -> bool {
        self.0.insert(flag)
    }

    /// Removes a flag, returning `true` if it was present.
    pub fn remove(&mut self, flag: &Flag) -> bool {
        self.0.remove(flag)
    }

    /// Returns `true` if `flag` is set.
    #[must_use]
    pub fn contains(&self, flag: &Flag) -> bool {
        self.0.contains(flag)
    }

    /// Iterates over all active flags.
    pub fn iter(&self) -> impl Iterator<Item = &Flag> {
        self.0.iter()
    }
}

/// Lightweight pointer from a user folder to an immutable [`MailId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageReference {
    /// Canonical immutable mail payload identifier.
    pub mail_id: MailId,
    /// Folder-scoped strictly monotonic IMAP UID.
    pub uid: Uid,
    /// Owning folder identifier.
    pub folder: FolderId,
    /// Mutable per-reference flag set.
    pub flags: FlagSet,
    /// Optional user labels.
    pub labels: Vec<String>,
    /// Timestamp when the reference was placed in the folder.
    #[serde(with = "time::serde::rfc3339")]
    pub received_at: OffsetDateTime,
}

/// Summary metadata for a mailbox folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderInfo {
    /// Folder identifier.
    pub id: FolderId,
    /// Folder `UIDVALIDITY` epoch.
    pub uid_validity: UidValidity,
    /// Next UID to be assigned on append.
    pub next_uid: Uid,
    /// Number of active messages in the folder.
    pub message_count: usize,
}
