//! Atomic filesystem helpers enforcing the POSIX `tmp/ -> fsync -> rename -> new/` sequence,
//! private `0700`/`0600` permissions, and cross-process OS advisory file locks.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use meghaduta_domain::DomainError;
use time::OffsetDateTime;
use tokio::fs;

static SEQ_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Validates and canonicalizes a user identifier to lowercase ASCII before building filesystem paths.
pub(crate) fn canonicalize_user(user: &str) -> Result<String, DomainError> {
    validate_user_segment(user)?;
    Ok(user.to_ascii_lowercase())
}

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

/// Ensures `dir` exists, setting mode `0700` on newly created directories (and on `dir` itself
/// on Unix) without altering pre-existing parent directories such as `/tmp` or `/var`.
pub(crate) fn ensure_dir_private_sync(dir: &Path) -> Result<(), DomainError> {
    let mut to_create = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        to_create.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() => cur = p,
            _ => break,
        }
    }
    for p in to_create.into_iter().rev() {
        match std::fs::create_dir(&p) {
            Ok(()) => set_dir_mode_private(&p)?,
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(io_err(err)),
        }
    }
    set_dir_mode_private(dir)?;
    Ok(())
}

/// Async wrapper around [`ensure_dir_private_sync`].
pub(crate) async fn ensure_dir_private(dir: &Path) -> Result<(), DomainError> {
    let owned = dir.to_path_buf();
    tokio::task::spawn_blocking(move || ensure_dir_private_sync(&owned))
        .await
        .map_err(|err| DomainError::Storage {
            retryable: true,
            message: err.to_string(),
        })?
}

#[cfg(unix)]
fn set_dir_mode_private(dir: &Path) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(dir, perms).map_err(io_err)
}

#[cfg(not(unix))]
fn set_dir_mode_private(_dir: &Path) -> Result<(), DomainError> {
    Ok(())
}

#[cfg(unix)]
fn set_file_mode_private(file: &std::fs::File) -> Result<(), DomainError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    file.set_permissions(perms).map_err(io_err)
}

#[cfg(not(unix))]
fn set_file_mode_private(_file: &std::fs::File) -> Result<(), DomainError> {
    Ok(())
}

/// Acquires an exclusive cross-process OS advisory lock on `<dir>/.uidlist.lock`.
///
/// Released automatically when the returned [`std::fs::File`] handle is dropped
/// (or if the owning process terminates unexpectedly).
pub(crate) async fn acquire_folder_lock(dir: &Path) -> Result<std::fs::File, DomainError> {
    let dir_owned = dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        ensure_dir_private_sync(&dir_owned)?;
        let lock_path = dir_owned.join(".uidlist.lock");
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&lock_path).map_err(io_err)?;
        set_file_mode_private(&file)?;
        file.lock().map_err(io_err)?;
        Ok::<std::fs::File, DomainError>(file)
    })
    .await
    .map_err(|err| DomainError::Storage {
        retryable: true,
        message: err.to_string(),
    })?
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

/// Atomically writes `bytes` to `tmp_path` (mode `0600`), issues `sync_all()`,
/// renames to `final_path`, and issues `sync_all()` on the parent directory (on Unix).
pub(crate) async fn atomic_write_file(
    tmp_path: &Path,
    final_path: &Path,
    bytes: &[u8],
) -> Result<(), DomainError> {
    if let Some(parent) = tmp_path.parent() {
        ensure_dir_private(parent).await?;
    }
    if let Some(parent) = final_path.parent() {
        ensure_dir_private(parent).await?;
    }

    let tmp_owned = tmp_path.to_path_buf();
    let payload = bytes.to_vec();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_owned).map_err(io_err)?;
        set_file_mode_private(&file)?;
        file.write_all(&payload).map_err(io_err)?;
        file.sync_all().map_err(io_err)?;
        Ok::<(), DomainError>(())
    })
    .await
    .map_err(|err| DomainError::Storage {
        retryable: true,
        message: err.to_string(),
    })??;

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
