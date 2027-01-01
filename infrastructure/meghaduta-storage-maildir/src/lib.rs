//! POSIX atomic Maildir++ storage adapters and spool repositories.
//!
//! Enforces crash-consistent `tmp/ -> fsync -> rename -> new/` delivery,
//! Maildir++ `.Folder/` subdirectories, monotonic `.uidlist` tracking,
//! `:2,S` flag renames in `cur/`, path-traversal validation, and durable
//! `$SPOOL_DIR/queue/` + `$SPOOL_DIR/delivery/` repositories.

mod atomic;
pub mod blob_store;
pub mod delivery_repo;
pub mod mail_repo;
pub mod mailbox_repo;
pub mod metadata_repo;
pub mod queue_repo;

use std::path::PathBuf;

pub use blob_store::{sha256_hex, FilesystemBlobStore};
pub use delivery_repo::FilesystemDeliveryRepository;
pub use mail_repo::MaildirMailRepository;
pub use mailbox_repo::MaildirMailboxRepository;
pub use metadata_repo::MaildirMetadataRepository;
pub use queue_repo::FilesystemQueueStorage;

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
        AuthVerdict, Delivery, DeliveryRepository, DeliveryStatus, DomainError, EmailAddress,
        Envelope, Flag, FlagSet, FolderId, ForwardPath, Hostname, Mail, MailId, MailMetadata,
        MailRepository, MailboxRepository, MetadataRepository, RetryPolicy, ReversePath,
    };
    use meghaduta_queue::{JobStatus, QueueService, QueueStorage};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn maildir_end_to_end_store_flags_and_expunge() -> Result<(), DomainError> {
        let base = std::env::temp_dir().join(format!("meghaduta_test_{}", MailId::new()));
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

    #[tokio::test]
    async fn filesystem_queue_claims_reclaims_stale_lease_and_completes() -> Result<(), DomainError>
    {
        let spool = std::env::temp_dir().join(format!("meghaduta_spool_{}", MailId::new()));
        let storage = Arc::new(FilesystemQueueStorage::new(spool.clone()));
        let svc = QueueService::new(storage.clone());

        let job = svc.enqueue_mail(MailId::new(), 1, 3).await?;
        // Claim with 0ms lease so it expires immediately for stale-lease reclamation test.
        let claimed = svc
            .claim("worker-a", Duration::from_millis(0))
            .await?
            .ok_or_else(|| DomainError::NotFound("expected job".to_string()))?;
        assert_eq!(claimed.job_id, job.job_id);
        assert_eq!(claimed.attempts, 1);

        tokio::time::sleep(Duration::from_millis(10)).await;
        let reclaimed = svc
            .claim("worker-b", Duration::from_secs(30))
            .await?
            .ok_or_else(|| DomainError::NotFound("expected reclaimed job".to_string()))?;
        assert_eq!(reclaimed.job_id, job.job_id);
        assert_eq!(reclaimed.attempts, 2);

        // Wrong worker cannot complete.
        assert!(svc.ack_complete(&job.job_id, "worker-a").await.is_err());
        svc.ack_complete(&job.job_id, "worker-b").await?;
        let final_job = storage.load(&job.job_id).await?;
        assert!(matches!(final_job.status, JobStatus::Completed));

        let _ = tokio::fs::remove_dir_all(&spool).await;
        Ok(())
    }

    #[tokio::test]
    async fn filesystem_delivery_repo_saves_loads_and_lists_due() -> Result<(), DomainError> {
        let spool = std::env::temp_dir().join(format!("meghaduta_dlv_{}", MailId::new()));
        let repo = FilesystemDeliveryRepository::new(spool.clone());
        let rcpt = EmailAddress::parse("bob@example.org")?;
        let mut dlv = Delivery::new(MailId::new(), rcpt, RetryPolicy::default());
        repo.save(&dlv).await?;

        let due = repo.list_due(10).await?;
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].delivery_id, dlv.delivery_id);

        dlv.status = DeliveryStatus::Delivered;
        repo.save(&dlv).await?;
        assert!(repo.list_due(10).await?.is_empty());

        let _ = tokio::fs::remove_dir_all(&spool).await;
        Ok(())
    }

    #[tokio::test]
    async fn filesystem_blob_store_deduplicates_identical_payloads() -> Result<(), DomainError> {
        use meghaduta_domain::BlobStore;
        let dir = std::env::temp_dir().join(format!("meghaduta_blobs_{}", MailId::new()));
        let store = FilesystemBlobStore::new(dir.clone());
        let data = b"identical pdf attachment bytes";

        let h1 = store.put_blob(data).await?;
        let h2 = store.put_blob(data).await?;
        assert_eq!(h1, h2);
        assert!(store.exists(&h1).await?);
        assert_eq!(store.get_blob(&h1).await?, data);
        assert!(matches!(
            store.get_blob("../bad").await,
            Err(DomainError::UnsafeIdentifier { .. })
        ));

        let _ = tokio::fs::remove_dir_all(&dir).await;
        Ok(())
    }

    #[tokio::test]
    async fn maildir_canonicalizes_users_migrates_and_deduplicates() -> Result<(), DomainError> {
        let base = std::env::temp_dir().join(format!("meghaduta_canon_{}", MailId::new()));
        let repo = MaildirMailboxRepository::new(base.clone());
        let inbox = FolderId::inbox();
        let m1 = MailId::new();
        let m2 = MailId::new();

        let r1 = repo
            .append_reference("Alice", &inbox, m1, FlagSet::new())
            .await?;
        let r1_dup = repo
            .append_reference("alice", &inbox, m1, FlagSet::new())
            .await?;
        assert_eq!(r1.uid, r1_dup.uid);
        assert_eq!(repo.list_references("ALICE", &inbox).await?.len(), 1);
        assert!(!base.join("users").join("Alice").exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let user_dir = base.join("users").join("alice");
            let dir_mode = std::fs::metadata(&user_dir)
                .map_err(crate::atomic::io_err)?
                .permissions()
                .mode()
                & 0o777;
            let uid_mode = std::fs::metadata(user_dir.join(".uidlist"))
                .map_err(crate::atomic::io_err)?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "user dir must be 0700");
            assert_eq!(uid_mode, 0o600, ".uidlist must be 0600");
        }

        // Simulate legacy mixed-case directory with a distinct message and migrate it.
        let legacy_dir = base.join("users").join("Alice");
        tokio::fs::create_dir_all(legacy_dir.join("new"))
            .await
            .map_err(crate::atomic::io_err)?;
        let legacy_ref = meghaduta_domain::MessageReference {
            mail_id: m2,
            uid: meghaduta_domain::Uid::first(),
            folder: inbox.clone(),
            flags: FlagSet::new(),
            labels: Vec::new(),
            received_at: time::OffsetDateTime::now_utc(),
        };
        let legacy_json = serde_json::json!({
            "uid_validity": 1,
            "next_uid": 2,
            "entries": [legacy_ref],
        });
        tokio::fs::write(
            legacy_dir.join(".uidlist"),
            serde_json::to_vec(&legacy_json).map_err(|e| DomainError::Storage {
                retryable: false,
                message: e.to_string(),
            })?,
        )
        .await
        .map_err(crate::atomic::io_err)?;

        let moved = repo.migrate_uppercase_users().await?;
        assert_eq!(moved, 1);
        assert!(!legacy_dir.exists());
        let all = repo.list_references("alice", &inbox).await?;
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|r| r.mail_id == m1));
        assert!(all.iter().any(|r| r.mail_id == m2));

        let _ = tokio::fs::remove_dir_all(&base).await;
        Ok(())
    }

    #[tokio::test]
    async fn maildir_two_process_uidlist_locking_preserves_all_entries() -> Result<(), DomainError>
    {
        if let Ok(child_dir) = std::env::var("MEGHADUTA_UIDLIST_CHILD_DIR") {
            let repo = MaildirMailboxRepository::new(PathBuf::from(child_dir));
            let inbox = FolderId::inbox();
            for _ in 0..25 {
                repo.append_reference("bob", &inbox, MailId::new(), FlagSet::new())
                    .await?;
            }
            return Ok(());
        }

        let base = std::env::temp_dir().join(format!("meghaduta_flock_{}", MailId::new()));
        let exe = std::env::current_exe().map_err(crate::atomic::io_err)?;
        let mut child = std::process::Command::new(exe)
            .arg("--exact")
            .arg("tests::maildir_two_process_uidlist_locking_preserves_all_entries")
            .env("MEGHADUTA_UIDLIST_CHILD_DIR", &base)
            .spawn()
            .map_err(crate::atomic::io_err)?;

        let repo = MaildirMailboxRepository::new(base.clone());
        let inbox = FolderId::inbox();
        for _ in 0..25 {
            repo.append_reference("bob", &inbox, MailId::new(), FlagSet::new())
                .await?;
        }
        let status = child.wait().map_err(crate::atomic::io_err)?;
        assert!(status.success(), "child process failed: {status}");

        let entries = repo.list_references("bob", &inbox).await?;
        assert_eq!(entries.len(), 50, "concurrent writes lost .uidlist entries");
        let mut uids: Vec<u32> = entries.iter().map(|e| e.uid.get()).collect();
        uids.sort_unstable();
        uids.dedup();
        assert_eq!(uids.len(), 50, "duplicate UIDs assigned across processes");
        assert_eq!(uids.first().copied(), Some(1));
        assert_eq!(uids.last().copied(), Some(50));

        let _ = tokio::fs::remove_dir_all(&base).await;
        Ok(())
    }
}
