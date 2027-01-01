//! Embedded SQLite WAL-mode relational adapter for MeghaDūta.
//!
//! Implements the canonical domain persistence ports with ACID transactions,
//! foreign keys, schema migrations, and a bounded reader connection pool:
//! - [`SqliteMailboxRepository`] (`MailboxRepository` + folder listing & watermarks)
//! - [`SqliteMetadataRepository`] (`MetadataRepository`)
//! - [`SqliteQueueStorage`] (`QueueStorage` with atomic lease claiming)
//! - [`SqliteDeliveryRepository`] (`DeliveryRepository`)
//!
//! Raw immutable RFC 5322 message payloads (`MailRepository`) remain on POSIX Maildir
//! via `meghaduta-storage-maildir`.

pub mod attachment_repo;
pub mod db;
pub mod delivery_repo;
pub mod mailbox_repo;
pub mod metadata_repo;
pub mod pop3_lock;
pub mod queue_repo;

pub use attachment_repo::SqliteAttachmentStore;
pub use db::{
    SqliteDatabase, SqliteStorageError, CURRENT_SCHEMA_VERSION, DEFAULT_READER_POOL_SIZE,
};
pub use delivery_repo::SqliteDeliveryRepository;
pub use mailbox_repo::{FolderWatermark, SqliteMailboxRepository};
pub use metadata_repo::SqliteMetadataRepository;
pub use pop3_lock::SqliteMailboxLockRepository;
pub use queue_repo::SqliteQueueStorage;

/// Returns the crate identifier for smoke testing.
#[must_use]
pub fn crate_name() -> &'static str {
    "meghaduta-storage-sqlite"
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use meghaduta_domain::{
        AuthVerdict, Delivery, DeliveryRepository, DeliveryStatus, DomainError, EmailAddress, Flag,
        FlagSet, FolderId, MailId, MailMetadata, MailboxRepository, MetadataRepository,
        RetryPolicy,
    };
    use meghaduta_queue::{JobStatus, QueueService, QueueStorage};
    use time::OffsetDateTime;

    use super::*;

    fn test_db() -> Result<SqliteDatabase, SqliteStorageError> {
        SqliteDatabase::open_in_memory()
    }

    #[tokio::test]
    async fn sqlite_mailbox_append_flags_watermark_and_expunge(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let db = test_db()?;
        assert_eq!(db.schema_version().await?, CURRENT_SCHEMA_VERSION);
        let repo = SqliteMailboxRepository::new(db);
        let inbox = FolderId::inbox();
        let sent = FolderId::parse("Sent")?;

        let info = repo.ensure_folder("alice", &inbox).await?;
        assert_eq!(info.uid_validity.get(), 1);
        assert_eq!(info.next_uid.get(), 1);
        assert_eq!(info.message_count, 0);

        repo.ensure_folder("alice", &sent).await?;
        let folders = repo.list_folders("alice").await?;
        assert_eq!(folders, vec![inbox.clone(), sent]);

        let m1 = MailId::new();
        let m2 = MailId::new();
        let r1 = repo
            .append_reference("alice", &inbox, m1, FlagSet::new())
            .await?;
        let r2 = repo
            .append_reference("alice", &inbox, m2, FlagSet::new())
            .await?;
        assert_eq!(r1.uid.get(), 1);
        assert_eq!(r2.uid.get(), 2);

        let wm = repo.folder_watermark("alice", &inbox).await?;
        assert_eq!(wm.message_count, 2);
        assert_eq!(wm.next_uid.get(), 3);
        assert_eq!(wm.max_uid, 2);

        let mut flags = FlagSet::new();
        flags.insert(Flag::Seen);
        flags.insert(Flag::Deleted);
        repo.update_flags("alice", &inbox, r1.uid, flags).await?;

        let expunged = repo.expunge("alice", &inbox).await?;
        assert_eq!(expunged, vec![m1]);

        let remaining = repo.list_references("alice", &inbox).await?;
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].mail_id, m2);
        assert_eq!(remaining[0].uid.get(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_mailbox_rejects_unsafe_user_segment() -> Result<(), SqliteStorageError> {
        let repo = SqliteMailboxRepository::new(test_db()?);
        let res = repo.ensure_folder("../root", &FolderId::inbox()).await;
        assert!(matches!(res, Err(DomainError::UnsafeIdentifier { .. })));
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_metadata_upsert_and_load() -> Result<(), Box<dyn std::error::Error>> {
        let repo = SqliteMetadataRepository::new(test_db()?);
        let mail_id = MailId::new();
        assert!(repo.load(&mail_id).await?.is_none());

        let mut meta = MailMetadata::new(mail_id);
        meta.spf = Some(AuthVerdict::Pass);
        meta.dkim = Some(AuthVerdict::None);
        meta.spam_score = Some(1.5);
        meta.language = Some("en".to_string());
        repo.save(&meta).await?;

        meta.dmarc = Some(AuthVerdict::Pass);
        meta.updated_at = OffsetDateTime::now_utc();
        repo.save(&meta).await?;

        let loaded = repo
            .load(&mail_id)
            .await?
            .ok_or_else(|| DomainError::NotFound("expected metadata".to_string()))?;
        assert_eq!(loaded.spf, Some(AuthVerdict::Pass));
        assert_eq!(loaded.dkim, Some(AuthVerdict::None));
        assert_eq!(loaded.dmarc, Some(AuthVerdict::Pass));
        assert_eq!(loaded.language.as_deref(), Some("en"));
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_queue_claim_stale_lease_defer_and_complete(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let storage = Arc::new(SqliteQueueStorage::new(test_db()?));
        let svc = QueueService::new(storage.clone());

        let low = svc.enqueue_mail(MailId::new(), 5, 3).await?;
        let high = svc.enqueue_mail(MailId::new(), 1, 2).await?;

        // Highest priority (lowest integer) claimed first with immediate-expiry lease.
        let claimed = svc
            .claim("worker-a", Duration::from_millis(0))
            .await?
            .ok_or_else(|| DomainError::NotFound("expected job".to_string()))?;
        assert_eq!(claimed.job_id, high.job_id);
        assert_eq!(claimed.attempts, 1);

        tokio::time::sleep(Duration::from_millis(10)).await;
        // Reclaimed by worker-b after stale lease expires.
        let reclaimed = svc
            .claim("worker-b", Duration::from_secs(30))
            .await?
            .ok_or_else(|| DomainError::NotFound("expected reclaimed job".to_string()))?;
        assert_eq!(reclaimed.job_id, high.job_id);
        assert_eq!(reclaimed.attempts, 2);

        // Wrong worker rejected.
        assert!(svc.ack_complete(&high.job_id, "worker-a").await.is_err());

        // Reaching max_attempts on defer transitions to DeadLetter.
        svc.reschedule(
            &high.job_id,
            "worker-b",
            Duration::from_secs(10),
            "boom".to_string(),
        )
        .await?;
        let dead = storage.load(&high.job_id).await?;
        assert!(matches!(dead.status, JobStatus::DeadLetter { .. }));

        // Low-priority job completes normally.
        let next = svc
            .claim("worker-b", Duration::from_secs(30))
            .await?
            .ok_or_else(|| DomainError::NotFound("expected low priority job".to_string()))?;
        assert_eq!(next.job_id, low.job_id);
        svc.ack_complete(&low.job_id, "worker-b").await?;
        assert!(matches!(
            storage.load(&low.job_id).await?.status,
            JobStatus::Completed
        ));
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_delivery_save_load_list_due_and_wal_reopen(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("meghaduta_sqlite_test_{}", MailId::new()));
        let db_path = dir.join("state.db");
        let db = SqliteDatabase::open(&db_path)?;
        let repo = SqliteDeliveryRepository::new(db);

        let rcpt = EmailAddress::parse("bob@example.org")?;
        let mut dlv = Delivery::new(MailId::new(), rcpt, RetryPolicy::default());
        repo.save(&dlv).await?;

        let due = repo.list_due(10).await?;
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].delivery_id, dlv.delivery_id);

        dlv.status = DeliveryStatus::Delivered;
        dlv.last_smtp_response = Some("250 OK".to_string());
        repo.save(&dlv).await?;
        assert!(repo.list_due(10).await?.is_empty());

        // Reopen database from disk to verify WAL persistence.
        let reopened = SqliteDatabase::open(&db_path)?;
        let reopened_repo = SqliteDeliveryRepository::new(reopened);
        let loaded = reopened_repo.load(&dlv.delivery_id).await?;
        assert_eq!(loaded.status, DeliveryStatus::Delivered);
        assert_eq!(loaded.last_smtp_response.as_deref(), Some("250 OK"));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_attachment_dedup_and_pop3_locks() -> Result<(), Box<dyn std::error::Error>> {
        use meghaduta_domain::{AttachmentBlobRef, MailboxLockRepository};

        let db = test_db()?;
        let attachments = SqliteAttachmentStore::new(db.clone());
        let shared_sha = "a".repeat(64);
        let m1 = MailId::new();
        let m2 = MailId::new();

        attachments
            .record_attachments(
                m1,
                &[AttachmentBlobRef {
                    mail_id: m1,
                    part_index: 0,
                    sha256: shared_sha.clone(),
                    content_type: "application/pdf".to_string(),
                    size_bytes: 1234,
                }],
            )
            .await?;
        attachments
            .record_attachments(
                m2,
                &[AttachmentBlobRef {
                    mail_id: m2,
                    part_index: 0,
                    sha256: shared_sha,
                    content_type: "application/pdf".to_string(),
                    size_bytes: 1234,
                }],
            )
            .await?;
        assert_eq!(attachments.distinct_blob_count().await?, 1);
        assert_eq!(attachments.list_attachments(&m1).await?.len(), 1);

        let locks = SqliteMailboxLockRepository::new(db);
        assert!(
            locks
                .try_acquire("alice", "pop3d-1", Duration::from_secs(60))
                .await?
        );
        assert!(
            !locks
                .try_acquire("Alice", "pop3d-2", Duration::from_secs(60))
                .await?
        );
        locks.release("alice", "pop3d-1").await?;
        assert!(
            locks
                .try_acquire("alice", "pop3d-2", Duration::from_secs(60))
                .await?
        );
        // Expired lease can be reclaimed.
        assert!(
            locks
                .try_acquire("alice", "pop3d-2", Duration::from_millis(0))
                .await?
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            locks
                .try_acquire("alice", "pop3d-3", Duration::from_secs(60))
                .await?
        );
        Ok(())
    }

    #[tokio::test]
    async fn sqlite_canonicalizes_users_deduplicates_and_migrates(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("meghaduta_sqlite_mig_{}", MailId::new()));
        let db_path = dir.join("state.db");
        let db = SqliteDatabase::open(&db_path)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "sqlite DB file must be 0600");
        }

        let repo = SqliteMailboxRepository::new(db.clone());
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

        // Insert a legacy mixed-case row directly and verify migrate_uppercase_users merges it.
        db.write(move |conn| {
            conn.execute(
                "INSERT INTO folders (user, folder, uid_validity, next_uid) VALUES ('Alice', 'INBOX', 1, 2)",
                [],
            )?;
            conn.execute(
                "INSERT INTO message_references (user, folder, uid, mail_id, flags_json, labels_json, received_at)
                 VALUES ('Alice', 'INBOX', 1, ?1, '[]', '[]', '2026-12-30T00:00:00Z')",
                rusqlite::params![m2.to_string()],
            )?;
            Ok(())
        })
        .await?;

        let moved = repo.migrate_uppercase_users().await?;
        assert_eq!(moved, 1);
        let all = repo.list_references("alice", &inbox).await?;
        assert_eq!(all.len(), 2);
        assert!(all.iter().any(|r| r.mail_id == m1));
        assert!(all.iter().any(|r| r.mail_id == m2));

        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
