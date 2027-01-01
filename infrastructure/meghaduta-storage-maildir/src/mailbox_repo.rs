//! `MaildirMailboxRepository` implementing Maildir++ folders, `.uidlist`, and `:2,<flags>` renames.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use meghaduta_domain::{
    DomainError, Flag, FlagSet, FolderId, FolderInfo, MailId, MailboxRepository, MessageReference,
    Uid, UidValidity,
};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::fs;
use tokio::sync::Mutex;

use crate::atomic::{
    acquire_folder_lock, atomic_write_file, canonicalize_user, ensure_dir_private, io_err,
    temp_sibling,
};

#[cfg(unix)]
async fn same_directory(a: &Path, b: &Path) -> Result<bool, DomainError> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (
        fs::metadata(a).await.map_err(io_err)?,
        fs::metadata(b).await.map_err(io_err)?,
    );
    Ok(a.dev() == b.dev() && a.ino() == b.ino())
}

#[cfg(not(unix))]
async fn same_directory(a: &Path, b: &Path) -> Result<bool, DomainError> {
    let (a, b) = (
        fs::canonicalize(a).await.map_err(io_err)?,
        fs::canonicalize(b).await.map_err(io_err)?,
    );
    Ok(a == b)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UidListFile {
    uid_validity: u32,
    next_uid: u32,
    entries: Vec<MessageReference>,
}

impl Default for UidListFile {
    fn default() -> Self {
        Self {
            uid_validity: 1,
            next_uid: 1,
            entries: Vec::new(),
        }
    }
}

/// Maildir++ `MailboxRepository` managing `INBOX` and `.Folder/` directories,
/// monotonic `.uidlist` indexes, and flag-suffix markers (`:2,S`, `:2,F`, etc.).
pub struct MaildirMailboxRepository {
    root: PathBuf,
    lock: Mutex<()>,
}

impl MaildirMailboxRepository {
    /// Creates a new [`MaildirMailboxRepository`] rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            root,
            lock: Mutex::new(()),
        }
    }

    fn folder_dir(&self, user: &str, folder: &FolderId) -> Result<PathBuf, DomainError> {
        let user_canon = canonicalize_user(user)?;
        let user_root = self.root.join("users").join(user_canon);
        if folder.is_inbox() {
            Ok(user_root)
        } else {
            Ok(user_root.join(format!(".{}", folder.as_str())))
        }
    }

    async fn ensure_maildir_dirs(dir: &Path, is_subfolder: bool) -> Result<(), DomainError> {
        ensure_dir_private(dir).await?;
        ensure_dir_private(&dir.join("tmp")).await?;
        ensure_dir_private(&dir.join("new")).await?;
        ensure_dir_private(&dir.join("cur")).await?;
        if is_subfolder {
            let marker = dir.join("maildirfolder");
            if !marker.exists() {
                let tmp = temp_sibling(&marker, "mdf");
                atomic_write_file(&tmp, &marker, b"").await?;
            }
        }
        Ok(())
    }

    /// Migrates any mixed-case user directories under `<root>/users/` into their lowercase
    /// canonical directory, merging `.uidlist` entries without losing mail.
    ///
    /// Returns the number of entries migrated across merged directories.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] on filesystem or `.uidlist` read/write failures.
    pub async fn migrate_uppercase_users(&self) -> Result<usize, DomainError> {
        let _guard = self.lock.lock().await;
        let users_root = self.root.join("users");
        if !users_root.exists() {
            return Ok(0);
        }
        let mut migrated = 0usize;
        let mut rd = fs::read_dir(&users_root).await.map_err(io_err)?;
        while let Ok(Some(entry)) = rd.next_entry().await {
            let ft = match entry.file_type().await {
                Ok(t) => t,
                Err(_) => continue,
            };
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let lower = name_str.to_ascii_lowercase();
            if lower == name_str {
                continue;
            }
            let src_dir = entry.path();
            let dst_dir = users_root.join(&lower);
            if !dst_dir.exists() {
                fs::rename(&src_dir, &dst_dir).await.map_err(io_err)?;
                ensure_dir_private(&dst_dir).await?;
                migrated += 1;
                continue;
            }
            // Case-insensitive filesystems report both spellings as the same directory.
            if same_directory(&src_dir, &dst_dir).await? {
                let tmp = users_root.join(format!("{lower}.migrating"));
                fs::rename(&src_dir, &tmp).await.map_err(io_err)?;
                fs::rename(&tmp, &dst_dir).await.map_err(io_err)?;
                migrated += 1;
                continue;
            }
            migrated += Self::merge_folder(&src_dir, &dst_dir, false).await?;
            let mut sub_rd = fs::read_dir(&src_dir).await.map_err(io_err)?;
            while let Some(sub) = sub_rd.next_entry().await.map_err(io_err)? {
                let sub_name = sub.file_name();
                let Some(s) = sub_name.to_str() else {
                    continue;
                };
                if s.starts_with('.') && sub.file_type().await.is_ok_and(|t| t.is_dir()) {
                    migrated += Self::merge_folder(&sub.path(), &dst_dir.join(s), true).await?;
                }
            }
            let script = src_dir.join("default.sieve");
            let kept = dst_dir.join("default.sieve");
            if fs::try_exists(&script).await.map_err(io_err)?
                && !fs::try_exists(&kept).await.map_err(io_err)?
            {
                fs::copy(&script, &kept).await.map_err(io_err)?;
            }
            // Keep the legacy directory as a backup, outside `users/`.
            let backups = self.root.join("migrated-users");
            fs::create_dir_all(&backups).await.map_err(io_err)?;
            ensure_dir_private(&backups).await?;
            let mut backup = backups.join(name_str);
            let mut n = 1;
            while fs::try_exists(&backup).await.map_err(io_err)? {
                backup = backups.join(format!("{name_str}.{n}"));
                n += 1;
            }
            fs::rename(&src_dir, &backup).await.map_err(io_err)?;
        }
        Ok(migrated)
    }

    /// Appends the references of `src` to `dst` under both folder locks.
    async fn merge_folder(src: &Path, dst: &Path, is_sub: bool) -> Result<usize, DomainError> {
        Self::ensure_maildir_dirs(dst, is_sub).await?;
        let _dst_lock = acquire_folder_lock(dst).await?;
        let _src_lock = acquire_folder_lock(src).await?;
        let src_list = Self::read_uidlist(src).await?;
        let mut dst_list = Self::read_uidlist(dst).await?;
        let known: std::collections::HashSet<MailId> =
            dst_list.entries.iter().map(|e| e.mail_id).collect();
        let mut merged = 0usize;
        for mut item in src_list.entries {
            if known.contains(&item.mail_id) {
                continue;
            }
            let uid = Uid::new(dst_list.next_uid).unwrap_or_else(Uid::first);
            let next = uid.next().ok_or_else(|| DomainError::Storage {
                retryable: false,
                message: "IMAP UID space exhausted (u32::MAX)".to_string(),
            })?;
            dst_list.next_uid = next.get();
            item.uid = uid;
            Self::sync_cur_marker(dst, item.mail_id, &item.flags).await?;
            dst_list.entries.push(item);
            merged += 1;
        }
        Self::write_uidlist(dst, &dst_list).await?;
        Ok(merged)
    }

    async fn read_uidlist(dir: &Path) -> Result<UidListFile, DomainError> {
        let path = dir.join(".uidlist");
        match fs::read(&path).await {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|err| DomainError::Storage {
                retryable: false,
                message: format!("corrupt .uidlist: {err}"),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(UidListFile::default()),
            Err(err) => Err(io_err(err)),
        }
    }

    async fn write_uidlist(dir: &Path, list: &UidListFile) -> Result<(), DomainError> {
        let path = dir.join(".uidlist");
        let tmp = temp_sibling(&path, "uidlist");
        let bytes = serde_json::to_vec_pretty(list).map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!("failed to serialize .uidlist: {err}"),
        })?;
        atomic_write_file(&tmp, &path, &bytes).await
    }

    /// Formats standard Maildir++ flag suffix characters in sorted order (`DFRST`).
    pub(crate) fn maildir_flag_suffix(flags: &FlagSet) -> String {
        let mut chars = Vec::new();
        if flags.contains(&Flag::Draft) {
            chars.push('D');
        }
        if flags.contains(&Flag::Flagged) {
            chars.push('F');
        }
        if flags.contains(&Flag::Answered) {
            chars.push('R');
        }
        if flags.contains(&Flag::Seen) {
            chars.push('S');
        }
        if flags.contains(&Flag::Deleted) {
            chars.push('T');
        }
        let s: String = chars.into_iter().collect();
        format!(":2,{s}")
    }

    async fn sync_cur_marker(
        dir: &Path,
        mail_id: MailId,
        flags: &FlagSet,
    ) -> Result<(), DomainError> {
        let cur_dir = dir.join("cur");
        let new_dir = dir.join("new");
        let prefix = mail_id.to_string();

        // Remove any prior marker in new/ or cur/ for this mail_id.
        for subdir in [&new_dir, &cur_dir] {
            if let Ok(mut rd) = fs::read_dir(subdir).await {
                while let Ok(Some(entry)) = rd.next_entry().await {
                    if let Some(name) = entry.file_name().to_str() {
                        if name == prefix || name.starts_with(&format!("{prefix}:")) {
                            let _ = fs::remove_file(entry.path()).await;
                        }
                    }
                }
            }
        }

        let suffix = Self::maildir_flag_suffix(flags);
        let marker = if flags.iter().next().is_none() {
            new_dir.join(&prefix)
        } else {
            cur_dir.join(format!("{prefix}{suffix}"))
        };
        let tmp = dir.join("tmp").join(format!("{prefix}.ref"));
        atomic_write_file(&tmp, &marker, prefix.as_bytes()).await
    }
}

impl MaildirMailboxRepository {
    async fn add_reference(
        &self,
        user: &str,
        folder: &FolderId,
        mail_id: MailId,
        flags: FlagSet,
        dedupe: bool,
    ) -> Result<MessageReference, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        let _os_lock = acquire_folder_lock(&dir).await?;
        Self::ensure_maildir_dirs(&dir, !folder.is_inbox()).await?;

        let mut list = Self::read_uidlist(&dir).await?;
        // Idempotent retry protection: never insert duplicate references for the same mail_id.
        if dedupe {
            if let Some(existing) = list.entries.iter().find(|e| e.mail_id == mail_id) {
                return Ok(existing.clone());
            }
        }
        let assigned_uid = Uid::new(list.next_uid).unwrap_or_else(Uid::first);
        let next = assigned_uid.next().ok_or_else(|| DomainError::Storage {
            retryable: false,
            message: "IMAP UID space exhausted (u32::MAX)".to_string(),
        })?;
        list.next_uid = next.get();

        let reference = MessageReference {
            mail_id,
            uid: assigned_uid,
            folder: folder.clone(),
            flags: flags.clone(),
            labels: Vec::new(),
            received_at: OffsetDateTime::now_utc(),
        };
        list.entries.push(reference.clone());
        Self::write_uidlist(&dir, &list).await?;
        Self::sync_cur_marker(&dir, mail_id, &flags).await?;

        Ok(reference)
    }
}

#[async_trait]
impl MailboxRepository for MaildirMailboxRepository {
    async fn ensure_folder(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<FolderInfo, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        let _os_lock = acquire_folder_lock(&dir).await?;
        Self::ensure_maildir_dirs(&dir, !folder.is_inbox()).await?;
        let list = Self::read_uidlist(&dir).await?;
        if !dir.join(".uidlist").exists() {
            Self::write_uidlist(&dir, &list).await?;
        }
        let uid_validity = UidValidity::new(list.uid_validity)
            .or_else(|| UidValidity::new(1))
            .ok_or_else(|| DomainError::Storage {
                retryable: false,
                message: "invalid UIDVALIDITY value".to_string(),
            })?;
        Ok(FolderInfo {
            id: folder.clone(),
            uid_validity,
            next_uid: Uid::new(list.next_uid).unwrap_or_else(Uid::first),
            message_count: list.entries.len(),
        })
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
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let _os_lock = acquire_folder_lock(&dir).await?;
        let list = Self::read_uidlist(&dir).await?;
        Ok(list.entries)
    }

    async fn update_flags(
        &self,
        user: &str,
        folder: &FolderId,
        uid: Uid,
        flags: FlagSet,
    ) -> Result<(), DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        let _os_lock = acquire_folder_lock(&dir).await?;
        let mut list = Self::read_uidlist(&dir).await?;

        let Some(entry) = list.entries.iter_mut().find(|e| e.uid == uid) else {
            return Err(DomainError::NotFound(format!(
                "UID {} in folder {}",
                uid.get(),
                folder.as_str()
            )));
        };
        entry.flags = flags.clone();
        let mail_id = entry.mail_id;

        Self::write_uidlist(&dir, &list).await?;
        Self::sync_cur_marker(&dir, mail_id, &flags).await?;
        Ok(())
    }

    async fn expunge(&self, user: &str, folder: &FolderId) -> Result<Vec<MailId>, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let _os_lock = acquire_folder_lock(&dir).await?;
        let mut list = Self::read_uidlist(&dir).await?;

        let mut expunged = Vec::new();
        list.entries.retain(|entry| {
            if entry.flags.contains(&Flag::Deleted) {
                expunged.push(entry.mail_id);
                false
            } else {
                true
            }
        });

        Self::write_uidlist(&dir, &list).await?;
        for mail_id in &expunged {
            if let Some(survivor) = list.entries.iter().find(|e| e.mail_id == *mail_id) {
                Self::sync_cur_marker(&dir, *mail_id, &survivor.flags).await?;
                continue;
            }
            let prefix = mail_id.to_string();
            for subdir in [dir.join("new"), dir.join("cur")] {
                if let Ok(mut rd) = fs::read_dir(&subdir).await {
                    while let Ok(Some(entry)) = rd.next_entry().await {
                        if let Some(name) = entry.file_name().to_str() {
                            if name == prefix || name.starts_with(&format!("{prefix}:")) {
                                let _ = fs::remove_file(entry.path()).await;
                            }
                        }
                    }
                }
            }
        }

        Ok(expunged)
    }

    async fn list_folders(&self, user: &str) -> Result<Vec<FolderId>, DomainError> {
        let _guard = self.lock.lock().await;
        let user_canon = canonicalize_user(user)?;
        let user_root = self.root.join("users").join(user_canon);
        let mut folders = vec![FolderId::inbox()];
        if let Ok(mut rd) = fs::read_dir(&user_root).await {
            while let Ok(Some(entry)) = rd.next_entry().await {
                let ft = match entry.file_type().await {
                    Ok(t) => t,
                    Err(_) => continue,
                };
                if !ft.is_dir() {
                    continue;
                }
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if let Some(sub) = name_str.strip_prefix('.') {
                    if let Ok(fid) = FolderId::parse(sub) {
                        if !fid.is_inbox() && !folders.contains(&fid) {
                            folders.push(fid);
                        }
                    }
                }
            }
        }
        folders.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        Ok(folders)
    }

    async fn delete_folder(&self, user: &str, folder: &FolderId) -> Result<(), DomainError> {
        if folder.is_inbox() {
            return Err(DomainError::Storage {
                retryable: false,
                message: "INBOX cannot be deleted".to_string(),
            });
        }
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        if !dir.exists() {
            return Err(DomainError::NotFound(format!(
                "folder {} does not exist",
                folder.as_str()
            )));
        }
        fs::remove_dir_all(&dir).await.map_err(io_err)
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
        let _guard = self.lock.lock().await;
        let src = self.folder_dir(user, from)?;
        let dst = self.folder_dir(user, to)?;
        if !src.exists() {
            return Err(DomainError::NotFound(format!(
                "folder {} does not exist",
                from.as_str()
            )));
        }
        if dst.exists() {
            return Err(DomainError::Storage {
                retryable: false,
                message: format!("target folder {} already exists", to.as_str()),
            });
        }
        fs::rename(&src, &dst).await.map_err(io_err)
    }

    async fn expunge_uids(
        &self,
        user: &str,
        folder: &FolderId,
        uids: &[Uid],
    ) -> Result<Vec<MailId>, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let _os_lock = acquire_folder_lock(&dir).await?;
        let mut list = Self::read_uidlist(&dir).await?;
        let mut expunged = Vec::new();
        list.entries.retain(|entry| {
            if entry.flags.contains(&Flag::Deleted) && uids.contains(&entry.uid) {
                expunged.push(entry.mail_id);
                false
            } else {
                true
            }
        });
        Self::write_uidlist(&dir, &list).await?;
        for mail_id in &expunged {
            if let Some(survivor) = list.entries.iter().find(|e| e.mail_id == *mail_id) {
                Self::sync_cur_marker(&dir, *mail_id, &survivor.flags).await?;
                continue;
            }
            let prefix = mail_id.to_string();
            for subdir in [dir.join("new"), dir.join("cur")] {
                if let Ok(mut rd) = fs::read_dir(&subdir).await {
                    while let Ok(Some(entry)) = rd.next_entry().await {
                        if let Some(name) = entry.file_name().to_str() {
                            if name == prefix || name.starts_with(&format!("{prefix}:")) {
                                let _ = fs::remove_file(entry.path()).await;
                            }
                        }
                    }
                }
            }
        }
        Ok(expunged)
    }
}

#[cfg(test)]
mod copy_move_tests {
    use super::*;

    #[tokio::test]
    async fn move_into_same_folder_keeps_the_message() -> Result<(), DomainError> {
        let root = std::env::temp_dir().join(format!("md-move-{}", MailId::new()));
        let repo = MaildirMailboxRepository::new(root.clone());
        let inbox = FolderId::inbox();
        repo.ensure_folder("alice", &inbox).await?;
        let first = repo
            .append_reference("alice", &inbox, MailId::new(), FlagSet::new())
            .await?;
        repo.move_reference("alice", &inbox, first.uid, &inbox)
            .await?;
        repo.copy_reference(
            "alice",
            &inbox,
            Uid::new(2).unwrap_or_else(Uid::first),
            &inbox,
        )
        .await?;
        assert_eq!(repo.list_references("alice", &inbox).await?.len(), 2);
        let _ = std::fs::remove_dir_all(root);
        Ok(())
    }
}
