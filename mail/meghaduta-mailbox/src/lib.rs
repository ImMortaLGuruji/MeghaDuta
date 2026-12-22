//! Mailbox folder hierarchies, IMAP namespaces, and per-user storage quota enforcement.
//!
//! Manages `MessageReference` links to canonical `MailId` entities without owning
//! raw RFC 5322 message content.

use std::collections::BTreeSet;
use std::sync::Arc;

use meghaduta_domain::{
    DomainError, FlagSet, FolderId, FolderInfo, MailId, MailboxRepository, MessageReference, Uid,
};

/// Errors returned by mailbox folder and quota operations.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// Attempted to delete or rename a mandatory system folder (such as `INBOX`).
    #[error("mandatory system folder '{folder}' cannot be deleted")]
    SystemFolderProtected {
        /// Protected folder name.
        folder: String,
    },

    /// User storage quota would be exceeded by appending the message.
    #[error("mailbox quota exceeded: used {used_bytes} + {incoming_bytes} > limit {limit_bytes}")]
    QuotaExceeded {
        /// Currently used bytes.
        used_bytes: u64,
        /// Incoming message size in bytes.
        incoming_bytes: u64,
        /// Configured quota ceiling in bytes.
        limit_bytes: u64,
    },

    /// Underlying domain or repository error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),
}

impl From<MailboxError> for DomainError {
    fn from(err: MailboxError) -> Self {
        match err {
            MailboxError::Domain(d) => d,
            other => Self::Storage {
                retryable: false,
                message: other.to_string(),
            },
        }
    }
}

/// Per-user storage quota limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuotaPolicy {
    /// Maximum total bytes across a user's mailbox (`0` = unlimited).
    pub max_bytes: u64,
    /// Maximum total message count (`0` = unlimited).
    pub max_messages: usize,
}

impl Default for QuotaPolicy {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024 * 1024, // 1 GiB
            max_messages: 100_000,
        }
    }
}

/// Evaluates per-user storage quotas prior to message reference insertion.
#[derive(Debug, Clone)]
pub struct QuotaEnforcer {
    policy: QuotaPolicy,
}

impl QuotaEnforcer {
    /// Creates a new [`QuotaEnforcer`] with the given [`QuotaPolicy`].
    #[must_use]
    pub const fn new(policy: QuotaPolicy) -> Self {
        Self { policy }
    }

    /// Checks whether adding `incoming_bytes` (1 message) fits within `policy`.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::QuotaExceeded`] if the byte or message limit is exceeded.
    pub const fn check(
        &self,
        current_bytes: u64,
        current_messages: usize,
        incoming_bytes: u64,
    ) -> Result<(), MailboxError> {
        if self.policy.max_bytes > 0 {
            let projected = current_bytes.saturating_add(incoming_bytes);
            if projected > self.policy.max_bytes {
                return Err(MailboxError::QuotaExceeded {
                    used_bytes: current_bytes,
                    incoming_bytes,
                    limit_bytes: self.policy.max_bytes,
                });
            }
        }
        if self.policy.max_messages > 0 && current_messages >= self.policy.max_messages {
            return Err(MailboxError::QuotaExceeded {
                used_bytes: current_bytes,
                incoming_bytes,
                limit_bytes: self.policy.max_bytes,
            });
        }
        Ok(())
    }
}

/// Logical IMAP folder tree for a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderHierarchy {
    folders: BTreeSet<FolderId>,
}

impl FolderHierarchy {
    /// Creates a [`FolderHierarchy`] initialized with the mandatory `INBOX`.
    #[must_use]
    pub fn new() -> Self {
        let mut folders = BTreeSet::new();
        folders.insert(FolderId::inbox());
        Self { folders }
    }

    /// Adds a folder to the hierarchy.
    pub fn add_folder(&mut self, folder: FolderId) -> bool {
        self.folders.insert(folder)
    }

    /// Removes a non-system folder from the hierarchy.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::SystemFolderProtected`] if `folder` is `INBOX`.
    pub fn remove_folder(&mut self, folder: &FolderId) -> Result<bool, MailboxError> {
        if folder.is_inbox() {
            return Err(MailboxError::SystemFolderProtected {
                folder: folder.as_str().to_string(),
            });
        }
        Ok(self.folders.remove(folder))
    }

    /// Lists all folders in deterministic sorted order.
    #[must_use]
    pub fn list(&self) -> Vec<FolderId> {
        self.folders.iter().cloned().collect()
    }
}

impl Default for FolderHierarchy {
    fn default() -> Self {
        Self::new()
    }
}

/// Domain service coordinating mailbox folder operations and quota checks.
pub struct Mailbox {
    repo: Arc<dyn MailboxRepository>,
    quota: QuotaEnforcer,
}

impl Mailbox {
    /// Creates a new [`Mailbox`] service backed by `repo` and `quota`.
    #[must_use]
    pub fn new(repo: Arc<dyn MailboxRepository>, quota: QuotaEnforcer) -> Self {
        Self { repo, quota }
    }

    /// Ensures the standard system folders (`INBOX`, `Sent`, `Drafts`, `Trash`) exist for `user`.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError`] if folder creation fails.
    pub async fn provision_defaults(&self, user: &str) -> Result<Vec<FolderInfo>, MailboxError> {
        let mut infos = Vec::with_capacity(4);
        for name in ["INBOX", "Sent", "Drafts", "Trash"] {
            let folder = FolderId::parse(name)?;
            infos.push(self.repo.ensure_folder(user, &folder).await?);
        }
        Ok(infos)
    }

    /// Evaluates quota and appends a [`MessageReference`] to `folder`.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError::QuotaExceeded`] or [`MailboxError::Domain`].
    pub async fn deliver_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        incoming_bytes: u64,
        current_bytes: u64,
    ) -> Result<MessageReference, MailboxError> {
        let info = self.repo.ensure_folder(user, folder).await?;
        self.quota
            .check(current_bytes, info.message_count, incoming_bytes)?;
        let reference = self
            .repo
            .append_reference(user, folder, mail_id, FlagSet::new())
            .await?;
        Ok(reference)
    }

    /// Lists all [`MessageReference`] entries in `folder`.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError`] if listing fails.
    pub async fn list(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<Vec<MessageReference>, MailboxError> {
        Ok(self.repo.list_references(user, folder).await?)
    }

    /// Updates flags on message `uid` in `folder`.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError`] if the UID is not found or update fails.
    pub async fn set_flags(
        &self,
        user: &str,
        folder: &FolderId,
        uid: Uid,
        flags: FlagSet,
    ) -> Result<(), MailboxError> {
        Ok(self.repo.update_flags(user, folder, uid, flags).await?)
    }

    /// Expunges `\Deleted` messages from `folder`, returning their [`MailId`]s.
    ///
    /// # Errors
    ///
    /// Returns [`MailboxError`] if expunge fails.
    pub async fn expunge(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<Vec<MailId>, MailboxError> {
        Ok(self.repo.expunge(user, folder).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inbox_cannot_be_deleted_from_hierarchy() -> Result<(), MailboxError> {
        let mut tree = FolderHierarchy::new();
        let sent = FolderId::parse("Sent")?;
        assert!(tree.add_folder(sent.clone()));
        assert!(matches!(
            tree.remove_folder(&FolderId::inbox()),
            Err(MailboxError::SystemFolderProtected { .. })
        ));
        assert!(tree.remove_folder(&sent)?);
        Ok(())
    }

    #[test]
    fn quota_enforcer_rejects_over_limit() {
        let enforcer = QuotaEnforcer::new(QuotaPolicy {
            max_bytes: 1000,
            max_messages: 5,
        });
        assert!(enforcer.check(500, 2, 400).is_ok());
        assert!(matches!(
            enforcer.check(700, 2, 400),
            Err(MailboxError::QuotaExceeded { .. })
        ));
        assert!(matches!(
            enforcer.check(100, 5, 10),
            Err(MailboxError::QuotaExceeded { .. })
        ));
    }
}
