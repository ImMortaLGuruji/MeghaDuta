//! Repository and DNS port traits owned by `meghaduta-domain`.
//!
//! Infrastructure adapters in `infrastructure/` implement these traits inward,
//! keeping domain logic decoupled from filesystem, SQL, and network specifics.

use std::net::IpAddr;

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
