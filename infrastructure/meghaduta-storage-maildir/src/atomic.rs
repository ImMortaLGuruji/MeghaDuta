//! Atomic filesystem helpers enforcing the POSIX `tmp/ -> fsync -> rename -> new/` sequence.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use meghaduta_domain::DomainError;
use time::OffsetDateTime;
use tokio::fs;
use tokio::io::AsyncWriteExt;

static SEQ_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validates a user identifier against path traversal before building filesystem paths.
pub(crate) fn validate_user_segment(user: &str) -> Result<(), DomainError> {
    if user.is_empty()
        || user.contains('/')
        || user.contains('\\')
        || user.contains("..")
        || user.contains('\0')
        || user.starts_with('.')
        || user.chars().any(char::is_control)
    {
        return Err(DomainError::UnsafeIdentifier {
            input: user.to_string(),
            reason: "invalid or unsafe user identifier",
        });
    }
    Ok(())
}

/// Generates a unique Maildir-style filename:
/// `<timestamp>.M<us>P<pid>_<seq>.<hostname>`.
pub(crate) fn unique_maildir_filename(hostname: &str) -> String {
    let now = OffsetDateTime::now_utc();
    let secs = now.unix_timestamp();
    let micros = now.microsecond();
    let pid = std::process::id();
    let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{secs}.M{micros:06}P{pid}_{seq}.{hostname}")
}

/// Atomically writes `bytes` to `tmp_path`, issues `sync_all()`, renames to `final_path`,
/// and issues `sync_all()` on the parent directory (on Unix).
pub(crate) async fn atomic_write_file(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), DomainError> {
    if let Some(parent) = tmp_path.parent() {
        fs::create_dir_all(parent).await.map_err(io_err)?;
    }
    if let Some(parent) = final_path.parent() {
        fs::create_dir_all(parent).await.map_err(io_err)?;
    }

    let mut file = fs::File::create(tmp_path).await.map_err(io_err)?;
    file.write_all(bytes).await.map_err(io_err)?;
    file.sync_all().await.map_err(io_err)?;
    drop(file);

    fs::rename(tmp_path, final_path).await.map_err(io_err)?;
    sync_parent_dir(final_path).await?;
    Ok(())
}

pub(crate) async fn sync_parent_dir(path: &Path) -> Result<(), DomainError> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let dir = fs::File::open(parent).await.map_err(io_err)?;
        dir.sync_all().await.map_err(io_err)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub(crate) fn io_err(err: std::io::Error) -> DomainError {
    DomainError::Storage {
        retryable: matches!(
            err.kind(),
            std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
        ),
        message: err.to_string(),
    }
}

pub(crate) fn temp_sibling(target: &Path, tag: &str) -> PathBuf {
    let name = target.file_name().and_then(|n| n.to_str()).unwrap_or("tmp");
    let seq = SEQ_COUNTER.fetch_add(1, Ordering::Relaxed);
    target.with_file_name(format!(".{name}.{tag}.{seq}.tmp"))
}
