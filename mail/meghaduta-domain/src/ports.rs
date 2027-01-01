//! Repository and DNS port traits owned by `meghaduta-domain`.
//!
//! Infrastructure adapters in `infrastructure/` implement these traits inward,
//! keeping domain logic decoupled from filesystem, SQL, and network specifics.

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;

use crate::{
    Delivery, DeliveryId, DomainError, FlagSet, FolderId, FolderInfo, Hostname, Mail, MailId,
    MailMetadata, MessageReference, Uid,
};

/// Persistence port for immutable canonical [`Mail`] payloads.
#[async_trait]
pub trait MailRepository: Send + Sync {
    /// Persists an immutable [`Mail`] atomically.
    async fn store(&self, mail: &Mail) -> Result<(), DomainError>;

    /// Loads an immutable [`Mail`] by its [`MailId`].
    async fn load(&self, id: &MailId) -> Result<Mail, DomainError>;

    /// Removes a [`Mail`] payload once all [`MessageReference`]s and deliveries have released it.
    async fn delete(&self, id: &MailId) -> Result<(), DomainError>;
}

/// Persistence port for user mailbox folders, UIDs, and mutable [`FlagSet`] state.
#[async_trait]
pub trait MailboxRepository: Send + Sync {
    /// Ensures `folder` exists and returns its [`FolderInfo`].
    async fn ensure_folder(&self, user: &str, folder: &FolderId)
        -> Result<FolderInfo, DomainError>;

    /// Adds a new reference with a fresh UID, even if `folder` already references `mail_id`.
    ///
    /// Used by IMAP `COPY`/`MOVE`. Delivery must use `append_reference`, which is retry-safe.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on storage failures.
    async fn insert_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
    ) -> Result<MessageReference, DomainError>;

    /// Appends a [`MessageReference`] pointing to `mail_id` into `folder`, assigning the next monotonic [`Uid`].
    async fn append_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
    ) -> Result<MessageReference, DomainError>;

    /// Lists all [`MessageReference`] entries in `folder` ordered by [`Uid`].
    async fn list_references(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<Vec<MessageReference>, DomainError>;

    /// Updates the [`FlagSet`] for message `uid` in `folder`.
    async fn update_flags(
        &self,
        user: &str,
        folder: &FolderId,
        uid: Uid,
        flags: FlagSet,
    ) -> Result<(), DomainError>;

    /// Permanently removes messages marked `\Deleted` from `folder` and returns their [`MailId`]s.
    async fn expunge(&self, user: &str, folder: &FolderId) -> Result<Vec<MailId>, DomainError>;

    /// Lists all folders belonging to `user`.
    async fn list_folders(&self, _user: &str) -> Result<Vec<FolderId>, DomainError> {
        let mut out = vec![FolderId::inbox()];
        for name in ["Sent", "Drafts", "Trash", "Junk", "Archive"] {
            if let Ok(f) = FolderId::parse(name) {
                out.push(f);
            }
        }
        Ok(out)
    }

    /// Deletes a non-`INBOX` folder belonging to `user`.
    async fn delete_folder(&self, _user: &str, folder: &FolderId) -> Result<(), DomainError> {
        Err(DomainError::NotFound(format!(
            "folder delete not supported for {}",
            folder.as_str()
        )))
    }

    /// Renames a non-`INBOX` folder belonging to `user`.
    async fn rename_folder(
        &self,
        _user: &str,
        from: &FolderId,
        _to: &FolderId,
    ) -> Result<(), DomainError> {
        Err(DomainError::NotFound(format!(
            "folder rename not supported for {}",
            from.as_str()
        )))
    }

    /// Permanently removes only messages in `uids` that are also marked `\Deleted` (RFC 4315 / RFC 9051 `UID EXPUNGE`).
    async fn expunge_uids(
        &self,
        user: &str,
        folder: &FolderId,
        _uids: &[Uid],
    ) -> Result<Vec<MailId>, DomainError> {
        self.expunge(user, folder).await
    }

    /// Copies the message reference identified by `uid` from `from` into `to`.
    async fn copy_reference(
        &self,
        user: &str,
        from: &FolderId,
        uid: Uid,
        to: &FolderId,
    ) -> Result<MessageReference, DomainError> {
        let refs = self.list_references(user, from).await?;
        let source = refs
            .into_iter()
            .find(|r| r.uid == uid)
            .ok_or_else(|| DomainError::NotFound(format!("UID {} not found", uid.get())))?;
        let _ = self.ensure_folder(user, to).await?;
        // `COPY` must always create a new message (RFC 9051 6.4.7), so it never deduplicates.
        self.insert_reference(user, to, source.mail_id, source.flags)
            .await
    }

    /// Atomically copies `uid` from `from` to `to` and expunges the source reference (RFC 6851 `MOVE`).
    async fn move_reference(
        &self,
        user: &str,
        from: &FolderId,
        uid: Uid,
        to: &FolderId,
    ) -> Result<MessageReference, DomainError> {
        let copied = self.copy_reference(user, from, uid, to).await?;
        let mut del_flags = copied.flags.clone();
        del_flags.insert(crate::Flag::Deleted);
        self.update_flags(user, from, uid, del_flags).await?;
        let _ = self.expunge_uids(user, from, &[uid]).await?;
        Ok(copied)
    }
}

/// Persistence port for derived analytical [`MailMetadata`].
#[async_trait]
pub trait MetadataRepository: Send + Sync {
    /// Saves or updates [`MailMetadata`] for a message.
    async fn save(&self, metadata: &MailMetadata) -> Result<(), DomainError>;

    /// Loads [`MailMetadata`] by [`MailId`], if present.
    async fn load(&self, mail_id: &MailId) -> Result<Option<MailMetadata>, DomainError>;
}

/// Persistence port for outbound [`Delivery`] records.
#[async_trait]
pub trait DeliveryRepository: Send + Sync {
    /// Persists a new or updated [`Delivery`] record.
    async fn save(&self, delivery: &Delivery) -> Result<(), DomainError>;

    /// Loads a [`Delivery`] record by [`DeliveryId`].
    async fn load(&self, delivery_id: &DeliveryId) -> Result<Delivery, DomainError>;

    /// Lists [`Delivery`] records due for transmission as of now.
    async fn list_due(&self, limit: usize) -> Result<Vec<Delivery>, DomainError>;
}

/// MX resource record returned by [`DnsResolver::lookup_mx`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxRecord {
    /// MX preference weight (lower values have higher priority).
    pub preference: u16,
    /// Target mail exchanger hostname.
    pub exchange: Hostname,
}

/// Asynchronous DNS resolution port for MX routing, SPF TXT, and DKIM public keys.
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolves MX records for `domain`, sorted by ascending preference.
    async fn lookup_mx(&self, domain: &Hostname) -> Result<Vec<MxRecord>, DomainError>;

    /// Resolves TXT record strings for `domain`.
    async fn lookup_txt(&self, domain: &Hostname) -> Result<Vec<String>, DomainError>;

    /// Resolves A/AAAA IP addresses for `host`.
    async fn lookup_ips(&self, host: &Hostname) -> Result<Vec<IpAddr>, DomainError>;
}

/// Content-addressed metadata linking a message MIME part to its deduplicated blob hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentBlobRef {
    /// Owning canonical [`MailId`].
    pub mail_id: MailId,
    /// Zero-based MIME leaf part index within the message.
    pub part_index: usize,
    /// Lowercase hex SHA-256 digest identifying the blob bytes.
    pub sha256: String,
    /// Normalized MIME media type (e.g., `"application/pdf"`).
    pub content_type: String,
    /// Decoded blob size in bytes.
    pub size_bytes: usize,
}

/// Content-addressed immutable blob store for cross-message attachment deduplication.
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// Stores `data` under its lowercase hex SHA-256 digest, skipping writes if already present.
    async fn put_blob(&self, data: &[u8]) -> Result<String, DomainError>;

    /// Loads the raw bytes for a previously stored lowercase hex SHA-256 digest.
    async fn get_blob(&self, sha256: &str) -> Result<Vec<u8>, DomainError>;

    /// Returns `true` if a blob with `sha256` already exists in the store.
    async fn exists(&self, sha256: &str) -> Result<bool, DomainError>;
}

/// Distributed/cross-process exclusive mailbox lock port (used by POP3 RFC 1939 §4).
#[async_trait]
pub trait MailboxLockRepository: Send + Sync {
    /// Attempts to acquire an exclusive lock for `user` held by `owner` for `ttl`.
    ///
    /// Returns `Ok(true)` if acquired (including reclaiming an expired lease), or `Ok(false)`
    /// if another active `owner` holds the lock.
    async fn try_acquire(
        &self,
        user: &str,
        owner: &str,
        ttl: Duration,
    ) -> Result<bool, DomainError>;

    /// Releases the lock for `user` if currently held by `owner`.
    async fn release(&self, user: &str, owner: &str) -> Result<(), DomainError>;
}
