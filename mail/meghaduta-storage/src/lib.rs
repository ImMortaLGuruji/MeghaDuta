//! Storage coordinator binding domain lifecycles across persistence ports.
//!
//! Coordinates `MailRepository`, `MailboxRepository`, and `MetadataRepository`
//! while enforcing lifecycle separation: immutable `Mail` payloads are stored
//! once and never mutated when mailbox flags or analytical metadata change.

use std::sync::Arc;

use meghaduta_domain::{
    DomainError, FlagSet, FolderId, Mail, MailId, MailMetadata, MailRepository, MailboxRepository,
    MessageReference, MetadataRepository,
};

/// Errors returned by [`StorageCoordinator`] operations.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// Underlying domain or repository port failure.
    #[error("storage repository error: {0}")]
    Repository(#[from] DomainError),
}

/// Coordinates persistence across `Mail`, `Mailbox`, and `Metadata` lifecycles.
pub struct StorageCoordinator {
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    metadata_repo: Arc<dyn MetadataRepository>,
}

impl StorageCoordinator {
    /// Creates a new [`StorageCoordinator`] from the three storage port implementations.
    #[must_use]
    pub fn new(
        mail_repo: Arc<dyn MailRepository>,
        mailbox_repo: Arc<dyn MailboxRepository>,
        metadata_repo: Arc<dyn MetadataRepository>,
    ) -> Self {
        Self {
            mail_repo,
            mailbox_repo,
            metadata_repo,
        }
    }

    /// Persists an immutable [`Mail`], appends a [`MessageReference`] to `folder`
    /// for `user`, and saves initial [`MailMetadata`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if any repository port fails.
    pub async fn commit_delivery(
        &self,
        user: &str,
        folder: &FolderId,
        mail: &Mail,
        metadata: &MailMetadata,
    ) -> Result<MessageReference, StorageError> {
        self.mail_repo.store(mail).await?;
        let reference = self
            .mailbox_repo
            .append_reference(user, folder, mail.id, FlagSet::new())
            .await?;
        self.metadata_repo.save(metadata).await?;
        Ok(reference)
    }

    /// Loads an immutable [`Mail`] and its derived [`MailMetadata`] by [`MailId`].
    ///
    /// # Errors
    ///
    /// Returns [`StorageError`] if loading fails.
    pub async fn load_with_metadata(
        &self,
        mail_id: &MailId,
    ) -> Result<(Mail, Option<MailMetadata>), StorageError> {
        let mail = self.mail_repo.load(mail_id).await?;
        let meta = self.metadata_repo.load(mail_id).await?;
        Ok((mail, meta))
    }

    /// Returns a reference to the underlying [`MailRepository`].
    #[must_use]
    pub fn mail(&self) -> &Arc<dyn MailRepository> {
        &self.mail_repo
    }

    /// Returns a reference to the underlying [`MailboxRepository`].
    #[must_use]
    pub fn mailbox(&self) -> &Arc<dyn MailboxRepository> {
        &self.mailbox_repo
    }

    /// Returns a reference to the underlying [`MetadataRepository`].
    #[must_use]
    pub fn metadata(&self) -> &Arc<dyn MetadataRepository> {
        &self.metadata_repo
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_error_wraps_domain_error() {
        let dom = DomainError::NotFound("missing mail".to_string());
        let err = StorageError::from(dom);
        assert!(err.to_string().contains("missing mail"));
    }
}
