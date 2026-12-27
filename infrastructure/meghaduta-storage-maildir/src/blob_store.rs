//! Content-addressed SHA-256 attachment blob store (`FilesystemBlobStore`).
//!
//! Stores deduplicated binary payloads under `<root>/blobs/<2-hex-prefix>/<sha256>.bin`
//! using atomic `tmp -> sync_all -> rename` writes.

use std::path::PathBuf;

use async_trait::async_trait;
use meghaduta_domain::{BlobStore, DomainError};
use ring::digest::{digest, SHA256};
use tokio::fs;

use crate::atomic::{atomic_write_file, io_err, temp_sibling};

/// POSIX filesystem content-addressed [`BlobStore`] backed by SHA-256 digests.
pub struct FilesystemBlobStore {
    blobs_dir: PathBuf,
}

impl FilesystemBlobStore {
    /// Creates a new [`FilesystemBlobStore`] rooted at `root` (stores under `<root>/blobs/`).
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self {
            blobs_dir: root.join("blobs"),
        }
    }

    fn blob_path(&self, sha256: &str) -> Result<PathBuf, DomainError> {
        validate_sha256_hex(sha256)?;
        Ok(self
            .blobs_dir
            .join(&sha256[..2])
            .join(format!("{sha256}.bin")))
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `data`.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    let hash = digest(&SHA256, data);
    let mut out = String::with_capacity(64);
    for b in hash.as_ref() {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn validate_sha256_hex(raw: &str) -> Result<(), DomainError> {
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(DomainError::UnsafeIdentifier {
            input: raw.to_string(),
            reason: "expected 64-character lowercase hex SHA-256 digest",
        });
    }
    Ok(())
}

#[async_trait]
impl BlobStore for FilesystemBlobStore {
    async fn put_blob(&self, data: &[u8]) -> Result<String, DomainError> {
        let hash = sha256_hex(data);
        let path = self.blob_path(&hash)?;
        if path.exists() {
            return Ok(hash);
        }
        let tmp = temp_sibling(&path, "blob");
        atomic_write_file(&tmp, &path, data).await?;
        Ok(hash)
    }

    async fn get_blob(&self, sha256: &str) -> Result<Vec<u8>, DomainError> {
        let path = self.blob_path(sha256)?;
        fs::read(&path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                DomainError::NotFound(format!("blob {sha256}"))
            } else {
                io_err(err)
            }
        })
    }

    async fn exists(&self, sha256: &str) -> Result<bool, DomainError> {
        let path = self.blob_path(sha256)?;
        Ok(path.exists())
    }
}
