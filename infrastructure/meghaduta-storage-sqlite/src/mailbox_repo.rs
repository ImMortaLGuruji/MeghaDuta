//! `SqliteMailboxRepository` implementing WAL-backed ACID folder, UID, and flag storage.

use async_trait::async_trait;
use meghaduta_domain::{
    DomainError, Flag, FlagSet, FolderId, FolderInfo, MailId, MailboxRepository, MessageReference,
    Uid, UidValidity,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use time::OffsetDateTime;

use crate::db::{
    canonicalize_user, format_rfc3339, parse_rfc3339, SqliteDatabase, SqliteStorageError,
};

/// Lightweight snapshot of a folder's state for cross-process `IDLE` change detection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderWatermark {
    /// Total active message count in the folder.
    pub message_count: usize,
    /// Next UID to be assigned.
    pub next_uid: Uid,
    /// Highest UID currently present (0 when empty).
    pub max_uid: u32,
}

/// SQLite WAL-backed [`MailboxRepository`].
#[derive(Clone, Debug)]
pub struct SqliteMailboxRepository {
    db: SqliteDatabase,
}

impl SqliteMailboxRepository {
    /// Creates a new [`SqliteMailboxRepository`] backed by `db`.
    #[must_use]
    pub fn new(db: SqliteDatabase) -> Self {
        Self { db }
    }

    /// Lists all known folders belonging to `user`, ordered alphabetically.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if validation or querying fails.
    pub async fn list_folders(&self, user: &str) -> Result<Vec<FolderId>, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folders = self
            .db
            .read(move |conn| {
                let mut stmt =
                    conn.prepare("SELECT folder FROM folders WHERE user = ?1 ORDER BY folder ASC")?;
                let rows = stmt.query_map(params![user_owned], |row| row.get::<_, String>(0))?;
                let mut out = Vec::new();
                for row in rows {
                    let name = row?;
                    let folder = FolderId::parse(&name)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    out.push(folder);
                }
                Ok(out)
            })
            .await?;
        Ok(folders)
    }

    /// Returns a lightweight [`FolderWatermark`] for fast cross-process `IDLE` polling.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if validation or querying fails.
    pub async fn folder_watermark(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<FolderWatermark, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.as_str().to_string();
        let watermark = self
            .db
            .read(move |conn| {
                let next_uid_raw: Option<u32> = conn
                    .query_row(
                        "SELECT next_uid FROM folders WHERE user = ?1 AND folder = ?2",
                        params![user_owned, folder_owned],
                        |row| row.get(0),
                    )
                    .optional()?;
                let (count, max_uid): (i64, u32) = conn.query_row(
                    "SELECT COUNT(*), COALESCE(MAX(uid), 0)
                     FROM message_references
                     WHERE user = ?1 AND folder = ?2",
                    params![user_owned, folder_owned],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )?;
                Ok(FolderWatermark {
                    message_count: usize::try_from(count).unwrap_or(0),
                    next_uid: next_uid_raw.and_then(Uid::new).unwrap_or_else(Uid::first),
                    max_uid,
                })
            })
            .await?;
        Ok(watermark)
    }

    /// Migrates any mixed-case `user` rows in `folders`, `message_references`, and `pop3_locks`
    /// to lowercase canonical usernames without losing messages or colliding on UIDs.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if database querying or updating fails.
    pub async fn migrate_uppercase_users(&self) -> Result<usize, DomainError> {
        let migrated = self
            .db
            .write(|conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut rows: Vec<(String, String, u32)> = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT user, folder, uid_validity FROM folders WHERE user != LOWER(user)",
                    )?;
                    let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
                    for r in mapped {
                        rows.push(r?);
                    }
                }
                let mut count = 0usize;
                for (old_user, folder, _uv) in rows {
                    let new_user = old_user.to_ascii_lowercase();
                    let folder_id = FolderId::parse(&folder)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let (_, mut next_uid) = ensure_folder_tx(&tx, &new_user, &folder_id)?;
                    let mut refs: Vec<(u32, String, String, String, String)> = Vec::new();
                    {
                        let mut stmt = tx.prepare(
                            "SELECT uid, mail_id, flags_json, labels_json, received_at
                             FROM message_references
                             WHERE user = ?1 AND folder = ?2 ORDER BY uid ASC",
                        )?;
                        let mapped = stmt.query_map(params![old_user, folder], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                        })?;
                        for r in mapped {
                            refs.push(r?);
                        }
                    }
                    for (_old_uid, mail_id, flags_json, labels_json, received_at) in refs {
                        let exists: i64 = tx.query_row(
                            "SELECT COUNT(*) FROM message_references
                             WHERE user = ?1 AND folder = ?2 AND mail_id = ?3",
                            params![new_user, folder, mail_id],
                            |r| r.get(0),
                        )?;
                        if exists == 0 {
                            tx.execute(
                                "INSERT INTO message_references
                                    (user, folder, uid, mail_id, flags_json, labels_json, received_at)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                                params![
                                    new_user,
                                    folder,
                                    next_uid.get(),
                                    mail_id,
                                    flags_json,
                                    labels_json,
                                    received_at
                                ],
                            )?;
                            next_uid = next_uid.next().ok_or_else(|| {
                                SqliteStorageError::CorruptData(
                                    "IMAP UID space exhausted (u32::MAX)".to_string(),
                                )
                            })?;
                            count += 1;
                        }
                    }
                    tx.execute(
                        "UPDATE folders SET next_uid = ?1 WHERE user = ?2 AND folder = ?3",
                        params![next_uid.get(), new_user, folder],
                    )?;
                    tx.execute(
                        "DELETE FROM message_references WHERE user = ?1 AND folder = ?2",
                        params![old_user, folder],
                    )?;
                    tx.execute(
                        "DELETE FROM folders WHERE user = ?1 AND folder = ?2",
                        params![old_user, folder],
                    )?;
                }
                tx.execute("DELETE FROM pop3_locks WHERE user != LOWER(user)", [])?;
                tx.commit()?;
                Ok(count)
            })
            .await?;
        Ok(migrated)
    }
}

fn ensure_folder_tx(
    tx: &rusqlite::Transaction<'_>,
    user: &str,
    folder: &FolderId,
) -> Result<(UidValidity, Uid), SqliteStorageError> {
    tx.execute(
        "INSERT OR IGNORE INTO folders (user, folder, uid_validity, next_uid)
         VALUES (?1, ?2, 1, 1)",
        params![user, folder.as_str()],
    )?;
    let (uv_raw, next_raw): (u32, u32) = tx.query_row(
        "SELECT uid_validity, next_uid FROM folders WHERE user = ?1 AND folder = ?2",
        params![user, folder.as_str()],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    let uid_validity = UidValidity::new(uv_raw)
        .ok_or_else(|| SqliteStorageError::CorruptData("invalid UIDVALIDITY 0".to_string()))?;
    let next_uid = Uid::new(next_raw)
        .ok_or_else(|| SqliteStorageError::CorruptData("invalid next_uid 0".to_string()))?;
    Ok((uid_validity, next_uid))
}

impl SqliteMailboxRepository {
    async fn add_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
        dedupe: bool,
    ) -> Result<MessageReference, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.clone();
        let reference = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let (_, assigned_uid) = ensure_folder_tx(&tx, &user_owned, &folder_owned)?;

                // Idempotent retry protection: return existing reference for duplicate (user, folder, mail_id).
                let existing: Option<(u32, String, String, String)> = tx
                    .query_row(
                        "SELECT uid, flags_json, labels_json, received_at
                         FROM message_references
                         WHERE user = ?1 AND folder = ?2 AND mail_id = ?3
                         ORDER BY uid ASC LIMIT 1",
                        params![user_owned, folder_owned.as_str(), mail_id.to_string()],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .optional()?;
                if let Some((uid_raw, flags_json, labels_json, received_raw)) =
                    existing.filter(|_| dedupe)
                {
                    let uid = Uid::new(uid_raw).ok_or_else(|| {
                        SqliteStorageError::CorruptData(format!("invalid uid {uid_raw}"))
                    })?;
                    let existing_flags: FlagSet = serde_json::from_str(&flags_json)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let labels: Vec<String> = serde_json::from_str(&labels_json)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let received_at = parse_rfc3339(&received_raw)?;
                    tx.commit()?;
                    return Ok(MessageReference {
                        mail_id,
                        uid,
                        folder: folder_owned,
                        flags: existing_flags,
                        labels,
                        received_at,
                    });
                }

                let next_uid = assigned_uid.next().ok_or_else(|| {
                    SqliteStorageError::CorruptData(
                        "IMAP UID space exhausted (u32::MAX)".to_string(),
                    )
                })?;

                let received_at = OffsetDateTime::now_utc();
                let received_str = format_rfc3339(received_at)?;
                let flags_json = serde_json::to_string(&flags)
                    .map_err(|err| SqliteStorageError::Serialization(err.to_string()))?;
                let labels: Vec<String> = Vec::new();
                let labels_json = serde_json::to_string(&labels)
                    .map_err(|err| SqliteStorageError::Serialization(err.to_string()))?;

                tx.execute(
                    "UPDATE folders SET next_uid = ?1 WHERE user = ?2 AND folder = ?3",
                    params![next_uid.get(), user_owned, folder_owned.as_str()],
                )?;
                tx.execute(
                    "INSERT INTO message_references
                        (user, folder, uid, mail_id, flags_json, labels_json, received_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        user_owned,
                        folder_owned.as_str(),
                        assigned_uid.get(),
                        mail_id.to_string(),
                        flags_json,
                        labels_json,
                        received_str,
                    ],
                )?;
                tx.commit()?;

                Ok(MessageReference {
                    mail_id,
                    uid: assigned_uid,
                    folder: folder_owned,
                    flags,
                    labels,
                    received_at,
                })
            })
            .await?;
        Ok(reference)
    }
}

#[async_trait]
impl MailboxRepository for SqliteMailboxRepository {
    async fn ensure_folder(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<FolderInfo, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.clone();
        let info = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let (uid_validity, next_uid) = ensure_folder_tx(&tx, &user_owned, &folder_owned)?;
                let count: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM message_references WHERE user = ?1 AND folder = ?2",
                    params![user_owned, folder_owned.as_str()],
                    |row| row.get(0),
                )?;
                tx.commit()?;
                Ok(FolderInfo {
                    id: folder_owned,
                    uid_validity,
                    next_uid,
                    message_count: usize::try_from(count).unwrap_or(0),
                })
            })
            .await?;
        Ok(info)
    }

    async fn append_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
    ) -> Result<MessageReference, DomainError> {
        self.add_reference(user, folder, mail_id, flags, true).await
    }

    async fn insert_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
    ) -> Result<MessageReference, DomainError> {
        self.add_reference(user, folder, mail_id, flags, false)
            .await
    }

    async fn list_references(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<Vec<MessageReference>, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.clone();
        let refs = self
            .db
            .read(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT uid, mail_id, flags_json, labels_json, received_at
                     FROM message_references
                     WHERE user = ?1 AND folder = ?2
                     ORDER BY uid ASC",
                )?;
                let rows = stmt.query_map(params![user_owned, folder_owned.as_str()], |row| {
                    Ok((
                        row.get::<_, u32>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                })?;

                let mut out = Vec::new();
                for row in rows {
                    let (uid_raw, mail_id_raw, flags_json, labels_json, received_raw) = row?;
                    let uid = Uid::new(uid_raw).ok_or_else(|| {
                        SqliteStorageError::CorruptData(format!("invalid uid {uid_raw}"))
                    })?;
                    let mail_id = MailId::parse(&mail_id_raw)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let flags: FlagSet = serde_json::from_str(&flags_json)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let labels: Vec<String> = serde_json::from_str(&labels_json)
                        .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                    let received_at = parse_rfc3339(&received_raw)?;
                    out.push(MessageReference {
                        mail_id,
                        uid,
                        folder: folder_owned.clone(),
                        flags,
                        labels,
                        received_at,
                    });
                }
                Ok(out)
            })
            .await?;
        Ok(refs)
    }

    async fn update_flags(
        &self,
        user: &str,
        folder: &FolderId,
        uid: Uid,
        flags: FlagSet,
    ) -> Result<(), DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.as_str().to_string();
        self.db
            .write(move |conn| {
                let flags_json = serde_json::to_string(&flags)
                    .map_err(|err| SqliteStorageError::Serialization(err.to_string()))?;
                let changed = conn.execute(
                    "UPDATE message_references
                     SET flags_json = ?1
                     WHERE user = ?2 AND folder = ?3 AND uid = ?4",
                    params![flags_json, user_owned, folder_owned, uid.get()],
                )?;
                if changed == 0 {
                    return Err(SqliteStorageError::NotFound(format!(
                        "UID {} in folder {}",
                        uid.get(),
                        folder_owned
                    )));
                }
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn expunge(&self, user: &str, folder: &FolderId) -> Result<Vec<MailId>, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.as_str().to_string();
        let expunged = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut to_delete: Vec<(u32, MailId)> = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT uid, mail_id, flags_json
                         FROM message_references
                         WHERE user = ?1 AND folder = ?2
                         ORDER BY uid ASC",
                    )?;
                    let rows = stmt.query_map(params![user_owned, folder_owned], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (uid_raw, mail_id_raw, flags_json) = row?;
                        let flags: FlagSet = serde_json::from_str(&flags_json)
                            .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                        if flags.contains(&Flag::Deleted) {
                            let mail_id = MailId::parse(&mail_id_raw)
                                .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                            to_delete.push((uid_raw, mail_id));
                        }
                    }
                }

                let mut expunged_ids = Vec::with_capacity(to_delete.len());
                for (uid_raw, mail_id) in to_delete {
                    tx.execute(
                        "DELETE FROM message_references
                         WHERE user = ?1 AND folder = ?2 AND uid = ?3",
                        params![user_owned, folder_owned, uid_raw],
                    )?;
                    expunged_ids.push(mail_id);
                }
                tx.commit()?;
                Ok(expunged_ids)
            })
            .await?;
        Ok(expunged)
    }

    async fn list_folders(&self, user: &str) -> Result<Vec<FolderId>, DomainError> {
        SqliteMailboxRepository::list_folders(self, user).await
    }

    async fn delete_folder(&self, user: &str, folder: &FolderId) -> Result<(), DomainError> {
        if folder.is_inbox() {
            return Err(DomainError::Storage {
                retryable: false,
                message: "INBOX cannot be deleted".to_string(),
            });
        }
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.as_str().to_string();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let changed = tx.execute(
                    "DELETE FROM folders WHERE user = ?1 AND folder = ?2",
                    params![user_owned, folder_owned],
                )?;
                if changed == 0 {
                    return Err(SqliteStorageError::NotFound(format!(
                        "folder {folder_owned} does not exist"
                    )));
                }
                tx.execute(
                    "DELETE FROM message_references WHERE user = ?1 AND folder = ?2",
                    params![user_owned, folder_owned],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn rename_folder(
        &self,
        user: &str,
        from: &FolderId,
        to: &FolderId,
    ) -> Result<(), DomainError> {
        if from.is_inbox() || to.is_inbox() {
            return Err(DomainError::Storage {
                retryable: false,
                message: "INBOX cannot be renamed or overwritten".to_string(),
            });
        }
        let user_owned = canonicalize_user(user)?;
        let from_owned = from.as_str().to_string();
        let to_owned = to.as_str().to_string();
        self.db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let exists: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM folders WHERE user = ?1 AND folder = ?2",
                    params![user_owned, from_owned],
                    |r| r.get(0),
                )?;
                if exists == 0 {
                    return Err(SqliteStorageError::NotFound(format!(
                        "folder {from_owned} does not exist"
                    )));
                }
                let target_exists: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM folders WHERE user = ?1 AND folder = ?2",
                    params![user_owned, to_owned],
                    |r| r.get(0),
                )?;
                if target_exists > 0 {
                    return Err(SqliteStorageError::CorruptData(format!(
                        "target folder {to_owned} already exists"
                    )));
                }
                tx.execute(
                    "UPDATE folders SET folder = ?1 WHERE user = ?2 AND folder = ?3",
                    params![to_owned, user_owned, from_owned],
                )?;
                tx.execute(
                    "UPDATE message_references SET folder = ?1 WHERE user = ?2 AND folder = ?3",
                    params![to_owned, user_owned, from_owned],
                )?;
                tx.commit()?;
                Ok(())
            })
            .await?;
        Ok(())
    }

    async fn expunge_uids(
        &self,
        user: &str,
        folder: &FolderId,
        uids: &[Uid],
    ) -> Result<Vec<MailId>, DomainError> {
        let user_owned = canonicalize_user(user)?;
        let folder_owned = folder.as_str().to_string();
        let uid_set: std::collections::HashSet<u32> = uids.iter().map(|u| u.get()).collect();
        let expunged = self
            .db
            .write(move |conn| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let mut to_delete = Vec::new();
                {
                    let mut stmt = tx.prepare(
                        "SELECT uid, mail_id, flags_json
                         FROM message_references
                         WHERE user = ?1 AND folder = ?2
                         ORDER BY uid ASC",
                    )?;
                    let rows = stmt.query_map(params![user_owned, folder_owned], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?;
                    for row in rows {
                        let (uid_raw, mail_id_raw, flags_json) = row?;
                        if !uid_set.contains(&uid_raw) {
                            continue;
                        }
                        let flags: FlagSet = serde_json::from_str(&flags_json)
                            .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                        if flags.contains(&Flag::Deleted) {
                            let mail_id = MailId::parse(&mail_id_raw)
                                .map_err(|err| SqliteStorageError::CorruptData(err.to_string()))?;
                            to_delete.push((uid_raw, mail_id));
                        }
                    }
                }
                let mut ids = Vec::with_capacity(to_delete.len());
                for (uid_raw, mail_id) in to_delete {
                    tx.execute(
                        "DELETE FROM message_references
                         WHERE user = ?1 AND folder = ?2 AND uid = ?3",
                        params![user_owned, folder_owned, uid_raw],
                    )?;
                    ids.push(mail_id);
                }
                tx.commit()?;
                Ok(ids)
            })
            .await?;
        Ok(expunged)
    }
}
