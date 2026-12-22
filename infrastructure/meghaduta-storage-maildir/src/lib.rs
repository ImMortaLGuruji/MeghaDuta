//! POSIX atomic Maildir++ storage adapters (`MailRepository`, `MailboxRepository`, `MetadataRepository`).
//!
//! Enforces crash-consistent `tmp/ -> fsync -> rename -> new/` delivery,
//! Maildir++ `.Folder/` subdirectories, monotonic `.uidlist` tracking,
//! `:2,S` flag renames in `cur/`, and path-traversal validation.

mod atomic;
pub mod mail_repo;
pub mod mailbox_repo;
pub mod metadata_repo;

use std::path::PathBuf;

pub use mail_repo::MaildirMailRepository;
pub use mailbox_repo::MaildirMailboxRepository;
pub use metadata_repo::MaildirMetadataRepository;

/// Errors returned by Maildir++ storage configuration and operations.
#[derive(Debug, thiserror::Error)]
pub enum MaildirError {
    /// Underlying domain or storage error.
    #[error("maildir storage error: {0}")]
    Domain(#[from] meghaduta_domain::DomainError),
}

/// Configuration for the Maildir++ filesystem storage adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaildirConfig {
    /// Root directory for Maildir storage (`mail/`, `users/`, `metadata/`).
    pub root: PathBuf,
    /// Local server hostname embedded in unique Maildir filenames.
    pub hostname: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use meghaduta_domain::{
        AuthVerdict, DomainError, EmailAddress, Envelope, Flag, FlagSet, FolderId, ForwardPath,
        Hostname, Mail, MailMetadata, MailRepository, MailboxRepository, MetadataRepository,
        ReversePath,
    };

    #[tokio::test]
    async fn maildir_end_to_end_store_flags_and_expunge() -> Result<(), DomainError> {
        let base = std::env::temp_dir().join(format!(
            "meghaduta_test_{}",
            meghaduta_domain::MailId::new()
        ));
        let mail_repo = MaildirMailRepository::new(base.clone(), "mx1.test");
        let mailbox_repo = MaildirMailboxRepository::new(base.clone());
        let meta_repo = MaildirMetadataRepository::new(base.clone());

        let ehlo = Hostname::parse("sender.example.com")?;
        let rcpt = ForwardPath::new(EmailAddress::parse("alice@example.org")?);
        let env = Envelope::new(ReversePath::Null, vec![rcpt], ehlo, 100)?;
        let raw = Bytes::from_static(b"Subject: Test\r\n\r\nHello Maildir");
        let mail = Mail::new(env, meghaduta_domain::Message::from_bytes(raw.clone()));

        mail_repo.store(&mail).await?;
        let loaded = mail_repo.load(&mail.id).await?;
        assert_eq!(loaded.message.as_bytes(), raw);

        let mut meta = MailMetadata::new(mail.id);
        meta.spf = Some(AuthVerdict::Pass);
        meta_repo.save(&meta).await?;
        let loaded_meta = meta_repo.load(&mail.id).await?;
        assert_eq!(loaded_meta.and_then(|m| m.spf), Some(AuthVerdict::Pass));

        let inbox = FolderId::inbox();
        let ref1 = mailbox_repo
            .append_reference("alice", &inbox, mail.id, FlagSet::new())
            .await?;
        assert_eq!(ref1.uid.get(), 1);

        let mut seen_flags = FlagSet::new();
        seen_flags.insert(Flag::Seen);
        seen_flags.insert(Flag::Deleted);
        mailbox_repo
            .update_flags("alice", &inbox, ref1.uid, seen_flags)
            .await?;

        let cur_marker = base
            .join("users")
            .join("alice")
            .join("cur")
            .join(format!("{}:2,ST", mail.id));
        assert!(cur_marker.exists());

        let expunged = mailbox_repo.expunge("alice", &inbox).await?;
        assert_eq!(expunged, vec![mail.id]);
        assert!(mailbox_repo
            .list_references("alice", &inbox)
            .await?
            .is_empty());

        let _ = tokio::fs::remove_dir_all(&base).await;
        Ok(())
    }

    #[tokio::test]
    async fn maildir_rejects_unsafe_user_segment() {
        let base = std::env::temp_dir().join("meghaduta_unsafe_test");
        let mailbox_repo = MaildirMailboxRepository::new(base);
        let res = mailbox_repo
            .ensure_folder("../root", &FolderId::inbox())
            .await;
        assert!(matches!(res, Err(DomainError::UnsafeIdentifier { .. })));
    }
}
