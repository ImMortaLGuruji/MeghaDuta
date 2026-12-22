//! `MaildirMailRepository` implementing `meghaduta_domain::MailRepository`.

use std::path::PathBuf;

use async_trait::async_trait;
use bytes::Bytes;
use meghaduta_domain::{DomainError, Envelope, Mail, MailId, MailRepository, Message};
use tokio::fs;

use crate::atomic::{atomic_write_file, io_err, temp_sibling, unique_maildir_filename};

/// Filesystem-backed `MailRepository` storing immutable RFC 5322 payloads in `new/`
/// via `tmp/ -> fsync -> rename -> new/` and envelope sidecars in `envelopes/`.
#[derive(Debug, Clone)]
pub struct MaildirMailRepository {
    root: PathBuf,
    hostname: String,
}

impl MaildirMailRepository {
    /// Creates a new [`MaildirMailRepository`] rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf, hostname: impl Into<String>) -> Self {
        Self {
            root,
            hostname: hostname.into(),
        }
    }

    fn tmp_dir(&self) -> PathBuf {
        self.root.join("mail").join("tmp")
    }

    fn new_dir(&self) -> PathBuf {
        self.root.join("mail").join("new")
    }

    fn envelopes_dir(&self) -> PathBuf {
        self.root.join("mail").join("envelopes")
    }

    fn payload_path(&self, id: &MailId) -> PathBuf {
        self.new_dir().join(format!("{id}.eml"))
    }

    fn envelope_path(&self, id: &MailId) -> PathBuf {
        self.envelopes_dir().join(format!("{id}.json"))
    }
}

#[async_trait]
impl MailRepository for MaildirMailRepository {
    async fn store(&self, mail: &Mail) -> Result<(), DomainError> {
        let unique = unique_maildir_filename(&self.hostname);
        let tmp_payload = self.tmp_dir().join(format!("{unique}.tmp"));
        let final_payload = self.payload_path(&mail.id);

        atomic_write_file(&tmp_payload, &final_payload, mail.message.as_slice()).await?;

        let env_json = serde_json::to_vec(&mail.envelope).map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!("failed to serialize envelope: {err}"),
        })?;
        let final_env = self.envelope_path(&mail.id);
        let tmp_env = temp_sibling(&final_env, "env");
        atomic_write_file(&tmp_env, &final_env, &env_json).await?;

        Ok(())
    }

    async fn load(&self, id: &MailId) -> Result<Mail, DomainError> {
        let payload_path = self.payload_path(id);
        let env_path = self.envelope_path(id);

        let raw = fs::read(&payload_path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                DomainError::NotFound(format!("mail payload {id}"))
            } else {
                io_err(err)
            }
        })?;

        let env_bytes = fs::read(&env_path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                DomainError::NotFound(format!("mail envelope {id}"))
            } else {
                io_err(err)
            }
        })?;

        let envelope: Envelope =
            serde_json::from_slice(&env_bytes).map_err(|err| DomainError::Storage {
                retryable: false,
                message: format!("corrupt envelope json for {id}: {err}"),
            })?;

        Ok(Mail::with_id(
            *id,
            envelope,
            Message::from_bytes(Bytes::from(raw)),
        ))
    }

    async fn delete(&self, id: &MailId) -> Result<(), DomainError> {
        let payload_path = self.payload_path(id);
        let env_path = self.envelope_path(id);

        match fs::remove_file(&payload_path).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(DomainError::NotFound(format!("mail {id}")));
            }
            Err(err) => return Err(io_err(err)),
        }
        let _ = fs::remove_file(&env_path).await;
        Ok(())
    }
}
