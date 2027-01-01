//! SQLite WAL connection management, schema migrations, and error mapping.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use meghaduta_domain::DomainError;
use meghaduta_queue::QueueError;
use rusqlite::{Connection, OpenFlags};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Default number of read-only connections in the WAL reader pool.
pub const DEFAULT_READER_POOL_SIZE: usize = 4;

/// Current SQLite schema migration version.
pub const CURRENT_SCHEMA_VERSION: i64 = 2;

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version    INTEGER PRIMARY KEY,
    applied_at TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS folders (
    user         TEXT    NOT NULL,
    folder       TEXT    NOT NULL,
    uid_validity INTEGER NOT NULL,
    next_uid     INTEGER NOT NULL,
    PRIMARY KEY (user, folder)
);

CREATE TABLE IF NOT EXISTS message_references (
    user        TEXT    NOT NULL,
    folder      TEXT    NOT NULL,
    uid         INTEGER NOT NULL,
    mail_id     TEXT    NOT NULL,
    flags_json  TEXT    NOT NULL,
    labels_json TEXT    NOT NULL,
    received_at TEXT    NOT NULL,
    PRIMARY KEY (user, folder, uid),
    FOREIGN KEY (user, folder) REFERENCES folders(user, folder) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_message_references_mail_id
    ON message_references(mail_id);

CREATE TABLE IF NOT EXISTS mail_metadata (
    mail_id    TEXT PRIMARY KEY,
    spf        TEXT,
    dkim       TEXT,
    dmarc      TEXT,
    spam_score REAL,
    language   TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS queue_jobs (
    job_id           TEXT    PRIMARY KEY,
    mail_id          TEXT    NOT NULL,
    priority         INTEGER NOT NULL,
    attempts         INTEGER NOT NULL,
    max_attempts     INTEGER NOT NULL,
    status_kind      TEXT    NOT NULL,
    worker_id        TEXT,
    lease_expires_ms INTEGER,
    next_attempt_ms  INTEGER,
    last_error       TEXT,
    created_at_ms    INTEGER NOT NULL,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_queue_jobs_claimable
    ON queue_jobs(status_kind, priority, created_at_ms);

CREATE TABLE IF NOT EXISTS deliveries (
    delivery_id                TEXT    PRIMARY KEY,
    mail_id                    TEXT    NOT NULL,
    recipient                  TEXT    NOT NULL,
    destination_mx             TEXT,
    status                     TEXT    NOT NULL,
    attempts                   INTEGER NOT NULL,
    next_attempt_ms            INTEGER NOT NULL,
    next_attempt_at            TEXT    NOT NULL,
    retry_max_attempts         INTEGER NOT NULL,
    retry_initial_backoff_secs INTEGER NOT NULL,
    retry_max_backoff_secs     INTEGER NOT NULL,
    last_smtp_response         TEXT
);

CREATE INDEX IF NOT EXISTS idx_deliveries_due
    ON deliveries(status, next_attempt_ms);
"#;

const SCHEMA_V2: &str = r#"
CREATE TABLE IF NOT EXISTS attachment_blobs (
    mail_id      TEXT    NOT NULL,
    part_index   INTEGER NOT NULL,
    sha256       TEXT    NOT NULL,
    content_type TEXT    NOT NULL,
    size_bytes   INTEGER NOT NULL,
    PRIMARY KEY (mail_id, part_index)
);

CREATE INDEX IF NOT EXISTS idx_attachment_blobs_sha256
    ON attachment_blobs(sha256);

CREATE TABLE IF NOT EXISTS pop3_locks (
    user       TEXT    PRIMARY KEY,
    owner      TEXT    NOT NULL,
    expires_ms INTEGER NOT NULL
);
"#;

/// Errors returned by SQLite storage operations.
#[derive(Debug, thiserror::Error)]
pub enum SqliteStorageError {
    /// SQLite driver or query error.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// Filesystem error creating parent directory.
    #[error("sqlite io error: {0}")]
    Io(#[from] std::io::Error),

    /// Serialization or deserialization error for stored fields.
    #[error("sqlite serialization error: {0}")]
    Serialization(String),

    /// Blocking worker task panicked or was cancelled.
    #[error("sqlite blocking task join error: {0}")]
    Join(String),

    /// Internal mutex poisoned.
    #[error("sqlite connection lock poisoned")]
    LockPoisoned,

    /// Requested record was not found.
    #[error("record not found: {0}")]
    NotFound(String),

    /// Unsafe identifier rejected before storage access.
    #[error("unsafe identifier '{input}': {reason}")]
    UnsafeIdentifier {
        /// Rejected input string.
        input: String,
        /// Explanation of violation.
        reason: &'static str,
    },

    /// Stored value failed domain validation.
    #[error("corrupt stored data: {0}")]
    CorruptData(String),

    /// Job lease conflict during queue transition.
    #[error("lease conflict on job {job_id} for worker '{worker_id}'")]
    LeaseConflict {
        /// Target job ID.
        job_id: meghaduta_queue::JobId,
        /// Worker attempting transition.
        worker_id: String,
    },
}

impl From<SqliteStorageError> for DomainError {
    fn from(err: SqliteStorageError) -> Self {
        match err {
            SqliteStorageError::NotFound(msg) => Self::NotFound(msg),
            SqliteStorageError::UnsafeIdentifier { input, reason } => {
                Self::UnsafeIdentifier { input, reason }
            }
            SqliteStorageError::Sqlite(e) => {
                let retryable = is_retryable_sqlite_error(&e);
                Self::Storage {
                    retryable,
                    message: e.to_string(),
                }
            }
            other => Self::Storage {
                retryable: false,
                message: other.to_string(),
            },
        }
    }
}

impl From<SqliteStorageError> for QueueError {
    fn from(err: SqliteStorageError) -> Self {
        match err {
            SqliteStorageError::LeaseConflict { job_id, worker_id } => {
                Self::LeaseConflict { job_id, worker_id }
            }
            SqliteStorageError::NotFound(raw) => match meghaduta_queue::JobId::parse(&raw) {
                Ok(id) => Self::NotFound(id),
                Err(_) => Self::Storage {
                    retryable: false,
                    message: format!("job not found: {raw}"),
                },
            },
            SqliteStorageError::Sqlite(e) => Self::Storage {
                retryable: is_retryable_sqlite_error(&e),
                message: e.to_string(),
            },
            other => Self::Storage {
                retryable: false,
                message: other.to_string(),
            },
        }
    }
}

fn is_retryable_sqlite_error(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::DatabaseBusy
                || code.code == rusqlite::ErrorCode::DatabaseLocked
    )
}

/// Shared WAL-mode SQLite database handle with a serialized writer connection
/// and a bounded round-robin pool of reader connections.
#[derive(Clone)]
pub struct SqliteDatabase {
    path: Option<PathBuf>,
    writer: Arc<Mutex<Connection>>,
    readers: Arc<Vec<Mutex<Connection>>>,
    reader_cursor: Arc<AtomicUsize>,
}

impl std::fmt::Debug for SqliteDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteDatabase")
            .field("path", &self.path)
            .field("reader_pool_size", &self.readers.len())
            .finish()
    }
}

impl SqliteDatabase {
    /// Opens (or creates) a WAL-mode SQLite database at `path` and runs pending migrations.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if directories cannot be created, SQLite fails to open,
    /// pragmas fail, or schema migrations fail.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SqliteStorageError> {
        Self::open_with_pool_size(path, DEFAULT_READER_POOL_SIZE)
    }

    /// Opens a WAL-mode SQLite database with a custom read-only connection pool size.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if initialization or migration fails.
    pub fn open_with_pool_size(
        path: impl AsRef<Path>,
        reader_pool_size: usize,
    ) -> Result<Self, SqliteStorageError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                ensure_dir_private_sync(parent)?;
            }
        }

        let mut writer = Connection::open(&path)?;
        set_sqlite_files_private(&path)?;
        configure_writer_connection(&writer)?;
        run_migrations(&mut writer)?;
        set_sqlite_files_private(&path)?;

        let pool_size = reader_pool_size.max(1);
        let mut readers = Vec::with_capacity(pool_size);
        let read_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        for _ in 0..pool_size {
            let conn = Connection::open_with_flags(&path, read_flags)?;
            configure_reader_connection(&conn)?;
            readers.push(Mutex::new(conn));
        }

        Ok(Self {
            path: Some(path),
            writer: Arc::new(Mutex::new(writer)),
            readers: Arc::new(readers),
            reader_cursor: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Opens an isolated in-memory SQLite database for deterministic tests.
    ///
    /// Uses a single shared connection because each `:memory:` connection is distinct.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if initialization or migration fails.
    pub fn open_in_memory() -> Result<Self, SqliteStorageError> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA busy_timeout = 5000;",
        )?;
        run_migrations(&mut conn)?;
        Ok(Self {
            path: None,
            writer: Arc::new(Mutex::new(conn)),
            readers: Arc::new(Vec::new()),
            reader_cursor: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Returns the database file path, or `None` for in-memory databases.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Executes a write closure on the serialized writer connection via `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if locking, task joining, or the closure fails.
    pub async fn write<T, F>(&self, f: F) -> Result<T, SqliteStorageError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> Result<T, SqliteStorageError> + Send + 'static,
    {
        let writer = Arc::clone(&self.writer);
        tokio::task::spawn_blocking(move || {
            let mut conn = writer
                .lock()
                .map_err(|_| SqliteStorageError::LockPoisoned)?;
            f(&mut conn)
        })
        .await
        .map_err(|err| SqliteStorageError::Join(err.to_string()))?
    }

    /// Executes a read closure on a pooled reader connection (or the writer for `:memory:`)
    /// via `spawn_blocking`.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if locking, task joining, or the closure fails.
    pub async fn read<T, F>(&self, f: F) -> Result<T, SqliteStorageError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, SqliteStorageError> + Send + 'static,
    {
        if self.readers.is_empty() {
            let writer = Arc::clone(&self.writer);
            return tokio::task::spawn_blocking(move || {
                let conn = writer
                    .lock()
                    .map_err(|_| SqliteStorageError::LockPoisoned)?;
                f(&conn)
            })
            .await
            .map_err(|err| SqliteStorageError::Join(err.to_string()))?;
        }

        let readers = Arc::clone(&self.readers);
        let idx = self.reader_cursor.fetch_add(1, Ordering::Relaxed) % readers.len();
        tokio::task::spawn_blocking(move || {
            let conn = readers[idx]
                .lock()
                .map_err(|_| SqliteStorageError::LockPoisoned)?;
            f(&conn)
        })
        .await
        .map_err(|err| SqliteStorageError::Join(err.to_string()))?
    }

    /// Returns the currently applied schema version.
    ///
    /// # Errors
    ///
    /// Returns [`SqliteStorageError`] if querying `schema_migrations` fails.
    pub async fn schema_version(&self) -> Result<i64, SqliteStorageError> {
        self.read(|conn| {
            let ver: i64 = conn.query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
                [],
                |row| row.get(0),
            )?;
            Ok(ver)
        })
        .await
    }
}

fn configure_writer_connection(conn: &Connection) -> Result<(), SqliteStorageError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;",
    )?;
    Ok(())
}

fn configure_reader_connection(conn: &Connection) -> Result<(), SqliteStorageError> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA query_only = ON;",
    )?;
    Ok(())
}

fn run_migrations(conn: &mut Connection) -> Result<(), SqliteStorageError> {
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA_V1)?;
    let now = format_rfc3339(OffsetDateTime::now_utc())?;
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        rusqlite::params![1i64, &now],
    )?;
    tx.execute_batch(SCHEMA_V2)?;
    tx.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
        rusqlite::params![CURRENT_SCHEMA_VERSION, now],
    )?;
    tx.commit()?;
    Ok(())
}

/// Validates and canonicalizes a user identifier segment to lowercase ASCII.
pub(crate) fn canonicalize_user(user: &str) -> Result<String, SqliteStorageError> {
    validate_user_segment(user)?;
    Ok(user.to_ascii_lowercase())
}

/// Ensures `dir` exists, setting mode `0700` on newly created directories and on `dir` itself
/// without altering pre-existing system parent directories.
fn ensure_dir_private_sync(dir: &Path) -> Result<(), SqliteStorageError> {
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
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(SqliteStorageError::Io(err)),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn set_sqlite_files_private(db_path: &Path) -> Result<(), SqliteStorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for candidate in [
            db_path.to_path_buf(),
            PathBuf::from(format!("{}-wal", db_path.display())),
            PathBuf::from(format!("{}-shm", db_path.display())),
        ] {
            if candidate.exists() {
                std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = db_path;
    Ok(())
}

/// Validates user identifier segments against path traversal or control characters.
pub(crate) fn validate_user_segment(user: &str) -> Result<(), SqliteStorageError> {
    if user.is_empty() {
        return Err(SqliteStorageError::UnsafeIdentifier {
            input: user.to_string(),
            reason: "user identifier must not be empty",
        });
    }
    if user.contains('/') || user.contains('\\') || user.contains("..") || user.contains('\0') {
        return Err(SqliteStorageError::UnsafeIdentifier {
            input: user.to_string(),
            reason: "path traversal or separator characters are prohibited",
        });
    }
    if user.chars().any(|c| c.is_control()) {
        return Err(SqliteStorageError::UnsafeIdentifier {
            input: user.to_string(),
            reason: "control characters are prohibited",
        });
    }
    Ok(())
}

/// Formats an [`OffsetDateTime`] as UTC RFC 3339 text.
pub(crate) fn format_rfc3339(ts: OffsetDateTime) -> Result<String, SqliteStorageError> {
    ts.format(&Rfc3339)
        .map_err(|err| SqliteStorageError::Serialization(err.to_string()))
}

/// Parses an RFC 3339 timestamp string into [`OffsetDateTime`].
pub(crate) fn parse_rfc3339(raw: &str) -> Result<OffsetDateTime, SqliteStorageError> {
    OffsetDateTime::parse(raw, &Rfc3339)
        .map_err(|err| SqliteStorageError::CorruptData(format!("invalid rfc3339 '{raw}': {err}")))
}

/// Converts an [`OffsetDateTime`] to Unix epoch milliseconds, clamped to `i64` range.
#[must_use]
pub(crate) fn to_unix_ms(ts: OffsetDateTime) -> i64 {
    let nanos = ts.unix_timestamp_nanos();
    let ms = nanos / 1_000_000;
    i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX })
}
