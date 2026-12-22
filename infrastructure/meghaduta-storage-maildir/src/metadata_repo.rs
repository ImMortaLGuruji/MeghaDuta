//! `MaildirMetadataRepository` persisting analytical observations in `$MAILDIR/metadata/<mail_id>.json`.

use std::path::PathBuf;

use async_trait::async_trait;
use meghaduta_domain::{DomainError, MailId, MailMetadata, MetadataRepository};
use tokio::fs;

use crate::atomic::{atomic_write_file, io_err, temp_sibling};

/// Filesystem sidecar `MetadataRepository` storing JSON files under `$MAILDIR/metadata/`.
#[derive(Debug, Clone)]
pub struct MaildirMetadataRepository {
    root: PathBuf,
}

impl MaildirMetadataRepository {
    /// Creates a new [`MaildirMetadataRepository`] rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn metadata_path(&self, mail_id: &MailId) -> PathBuf {
        self.root.join("metadata").join(format!("{mail_id}.json"))
    }
}

#[async_trait]
impl MetadataRepository for MaildirMetadataRepository {
    async fn save(&self, metadata: &MailMetadata) -> Result<(), DomainError> {
        let final_path = self.metadata_path(&metadata.mail_id);
        let tmp_path = temp_sibling(&final_path, "meta");
        let bytes = serde_json::to_vec_pretty(metadata).map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!("failed to serialize metadata: {err}"),
        })?;
        atomic_write_file(&tmp_path, &final_path, &bytes).await
    }

    async fn load(&self, mail_id: &MailId) -> Result<Option<MailMetadata>, DomainError> {
        let path = self.metadata_path(mail_id);
        match fs::read(&path).await {
            Ok(bytes) => {
                let meta: MailMetadata =
                    serde_json::from_slice(&bytes).map_err(|err| DomainError::Storage {
                        retryable: false,
                        message: format!("corrupt metadata json for {mail_id}: {err}"),
                    })?;
                Ok(Some(meta))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(io_err(err)),
        }
    }
}
