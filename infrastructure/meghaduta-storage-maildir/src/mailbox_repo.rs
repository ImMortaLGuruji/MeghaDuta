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

use crate::atomic::{atomic_write_file, io_err, temp_sibling, validate_user_segment};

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
        validate_user_segment(user)?;
        let user_root = self.root.join("users").join(user);
        if folder.is_inbox() {
            Ok(user_root)
        } else {
            Ok(user_root.join(format!(".{}", folder.as_str())))
        }
    }

    async fn ensure_maildir_dirs(dir: &Path, is_subfolder: bool) -> Result<(), DomainError> {
        fs::create_dir_all(dir.join("tmp")).await.map_err(io_err)?;
        fs::create_dir_all(dir.join("new")).await.map_err(io_err)?;
        fs::create_dir_all(dir.join("cur")).await.map_err(io_err)?;
        if is_subfolder {
            let marker = dir.join("maildirfolder");
            if !marker.exists() {
                let tmp = temp_sibling(&marker, "mdf");
                atomic_write_file(&tmp, &marker, b"").await?;
            }
        }
        Ok(())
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

#[async_trait]
impl MailboxRepository for MaildirMailboxRepository {
    async fn ensure_folder(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<FolderInfo, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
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
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
        Self::ensure_maildir_dirs(&dir, !folder.is_inbox()).await?;

        let mut list = Self::read_uidlist(&dir).await?;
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

    async fn list_references(
        &self,
        user: &str,
        folder: &FolderId,
    ) -> Result<Vec<MessageReference>, DomainError> {
        let _guard = self.lock.lock().await;
        let dir = self.folder_dir(user, folder)?;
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
