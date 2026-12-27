//! `SqliteAttachmentStore` tracking content-addressed attachment blob references.

use meghaduta_domain::{AttachmentBlobRef, DomainError, MailId};
use rusqlite::{params, TransactionBehavior};

use crate::db::{SqliteDatabase, SqliteStorageError};

/// SQLite WAL-backed index of content-addressed attachment blob references.
#[derive(Clone, Debug)]
pub struct SqliteAttachmentStore {
    db: SqliteDatabase,
}

impl SqliteAttachmentStore {
    /// Creates a new [`SqliteAttachmentStore`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }

    /// Atomically replaces all recorded attachment blob references for `mail_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if database persistence fails.
    pub async fn record_attachments(
        &self,
        mail_id: MailId,
        refs: &[AttachmentBlobRef],
    ) -> Result<(), DomainError> {
        let items = refs.to_vec();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mail_id_s = mail_id.to_string();
                tx.execute(
                    "DELETE FROM attachment_blobs WHERE mail_id = ?1",
                    params![mail_id_s],
                )?;
                for item in items {
                    tx.execute(
                        "INSERT INTO attachment_blobs
                            (mail_id, part_index, sha256, content_type, size_bytes)
                         VALUES (?1, ?2, ?3, ?4, ?5)",
                        params![
                            mail_id_s,
                            i64::try_from(item.part_index).unwrap_or(i64::MAX),
                            item.sha256,
                            item.content_type,
                            i64::try_from(item.size_bytes).unwrap_or(i64::MAX),
                        ],
                    )?;
                }
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    /// Lists all recorded [`AttachmentBlobRef`] rows for `mail_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if querying or decoding fails.
    pub async fn list_attachments(
        &self,
        mail_id: &MailId,
    ) -> Result<Vec<AttachmentBlobRef>, DomainError> {
        let id = *mail_id;
        let out = self
            .db
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT part_index, sha256, content_type, size_bytes
                     FROM attachment_blobs
                     WHERE mail_id = ?1
                     ORDER BY part_index ASC",
                )?;
                let rows = stmt.query_map(params![id.to_string()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })?;
                let mut list = Vec::new();
                for row in rows {
                    let (part_idx, sha256, content_type, size_bytes) = row?;
                    list.push(AttachmentBlobRef {
                        mail_id: id,
                        part_index: usize::try_from(part_idx).map_err(|_| {
                            SqliteStorageError::CorruptData("negative part_index".to_string())
                        })?,
                        sha256,
                        content_type,
                        size_bytes: usize::try_from(size_bytes).map_err(|_| {
                            SqliteStorageError::CorruptData("negative size_bytes".to_string())
                        })?,
                    });
                }
                Ok(list)
            })
            .await?;
        Ok(out)
    }

    /// Returns the number of distinct SHA-256 blobs referenced across all messages.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if querying fails.
    pub async fn distinct_blob_count(&self) -> Result<usize, DomainError> {
        let count = self
            .db
            .read(|conn| {
                let c: i64 = conn.query_row(
                    "SELECT COUNT(DISTINCT sha256) FROM attachment_blobs",
                    [],
                    |r| r.get(0),
                )?;
                Ok(usize::try_from(c).unwrap_or(0))
            })
            .await?;
        Ok(count)
    }
}
