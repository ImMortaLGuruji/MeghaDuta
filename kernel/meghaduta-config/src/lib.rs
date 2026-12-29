//! Layered TOML configuration loading, strict schema validation, and reload notifications.
//!
//! Enforces the configuration precedence:
//! `CLI overrides -> Environment variables (MEGHADUTA__*) -> config.toml -> Defaults`.
//! All configuration files MUST declare a top-level `version = 1` integer field and
//! MUST NOT contain unknown or misspelled keys.

use std::path::{Path, PathBuf};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Expected configuration schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default maximum message size in bytes (35 MB / 36,700,160 bytes).
pub const DEFAULT_MAX_MESSAGE_SIZE_BYTES: usize = 36_700_160;

/// Default connection inactivity timeout in seconds.
pub const DEFAULT_INACTIVITY_TIMEOUT_SECS: u64 = 30;

/// Errors returned by configuration loading, parsing, and validation.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Failed to read a configuration file from disk.
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// TOML syntax or schema deserialization error (including unknown fields).
    #[error("configuration TOML parse error: {0}")]
    Parse(#[from] toml::de::Error),

    /// Configuration schema version is unsupported.
    #[error("unsupported configuration version {found}; expected {CONFIG_SCHEMA_VERSION}")]
    UnsupportedVersion {
        /// Version integer found in the configuration file.
        found: u32,
    },

    /// Semantic validation failure for one or more configuration values.
    #[error("configuration validation failed for '{field}': {reason}")]
    Validation {
        /// Dotted configuration field path.
        field: &'static str,
        /// Explanation of the constraint violation.
        reason: String,
    },
}

/// Top-level MeghaDūta server configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Schema version (MUST be `1`).
    pub version: u32,
    /// Core server settings.
    #[serde(default)]
    pub server: ServerSection,
    /// SMTP daemon settings.
    #[serde(default)]
    pub smtp: SmtpSection,
    /// IMAP daemon settings.
    #[serde(default)]
    pub imap: ImapSection,
    /// POP3 daemon settings.
    #[serde(default)]
    pub pop3: Pop3Section,
    /// Storage backend settings.
    #[serde(default)]
    pub storage: StorageSection,
    /// TLS certificate and key settings.
    #[serde(default)]
    pub tls: TlsSection,
    /// Telemetry and logging settings.
    #[serde(default)]
    pub telemetry: TelemetrySection,
    /// Security policy settings.
    #[serde(default)]
    pub security: SecuritySection,
    /// Outbound SMTP relay TLS settings.
    #[serde(default)]
    pub outbound: OutboundSection,
    /// Outbound DKIM signing keys and selector rotation settings.
    #[serde(default)]
    pub dkim: DkimSection,
    /// DMARC aggregate/forensic reporting settings.
    #[serde(default)]
    pub dmarc: DmarcSection,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            server: ServerSection::default(),
            smtp: SmtpSection::default(),
            imap: ImapSection::default(),
            pop3: Pop3Section::default(),
            storage: StorageSection::default(),
            tls: TlsSection::default(),
            telemetry: TelemetrySection::default(),
            security: SecuritySection::default(),
            outbound: OutboundSection::default(),
            dkim: DkimSection::default(),
            dmarc: DmarcSection::default(),
        }
    }
}

/// Core server identity and transport limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ServerSection {
    /// Fully qualified domain name announced in SMTP banners.
    pub hostname: String,
    /// Domains served locally for inbound delivery (prevents Port 25 open relay).
    pub local_domains: Vec<String>,
    /// Maximum accepted message size in octets.
    pub max_message_size_bytes: usize,
    /// Inactivity timeout in seconds before aborting idle connections.
    pub inactivity_timeout_secs: u64,
    /// Maximum global concurrent connections.
    pub max_connections: usize,
    /// Maximum concurrent connections from a single IP address.
    pub max_connections_per_ip: usize,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            hostname: "localhost".to_string(),
            local_domains: vec!["localhost".to_string()],
            max_message_size_bytes: DEFAULT_MAX_MESSAGE_SIZE_BYTES,
            inactivity_timeout_secs: DEFAULT_INACTIVITY_TIMEOUT_SECS,
            max_connections: 1024,
            max_connections_per_ip: 32,
        }
    }
}

/// SMTP listener addresses and transaction limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SmtpSection {
    /// Port 25 relay listener address.
    pub relay_listen: String,
    /// Port 587 STARTTLS submission listener address.
    pub submission_listen: String,
    /// Port 465 implicit TLS submission listener address.
    pub submissions_listen: String,
    /// Maximum recipients (`RCPT TO`) per transaction.
    pub max_recipients: usize,
}

impl Default for SmtpSection {
    fn default() -> Self {
        Self {
            relay_listen: "0.0.0.0:25".to_string(),
            submission_listen: "0.0.0.0:587".to_string(),
            submissions_listen: "0.0.0.0:465".to_string(),
            max_recipients: 100,
        }
    }
}

/// IMAP4rev2 listener addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ImapSection {
    /// Port 993 implicit TLS IMAP listener address.
    pub listen: String,
}

impl Default for ImapSection {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:993".to_string(),
        }
    }
}

/// POP3 listener addresses.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Pop3Section {
    /// Port 995 implicit TLS POP3 listener address.
    pub listen: String,
}

impl Default for Pop3Section {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:995".to_string(),
        }
    }
}

/// Storage backend selection and filesystem paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct StorageSection {
    /// Storage backend identifier (`maildir` or `sqlite`).
    pub backend: String,
    /// Root Maildir++ directory path (always stores immutable raw RFC 5322 mail payloads).
    pub maildir_root: PathBuf,
    /// Queue and delivery spool directory path.
    pub spool_dir: PathBuf,
    /// Optional path to the SQLite WAL metadata/mailbox/queue database file.
    pub sqlite_path: Option<PathBuf>,
    /// Enable the rebuildable Tantivy full-text search index projection.
    pub search_enabled: bool,
    /// Optional path to the Tantivy search index directory.
    pub search_index_path: Option<PathBuf>,
    /// Maximum pending documents before a batched Tantivy commit (`0` = immediate).
    pub search_commit_max_docs: usize,
    /// Maximum interval in seconds between batched Tantivy commits (`0` = immediate).
    pub search_commit_interval_secs: u64,
}

impl Default for StorageSection {
    fn default() -> Self {
        Self {
            backend: "maildir".to_string(),
            maildir_root: PathBuf::from("/var/mail/meghaduta"),
            spool_dir: PathBuf::from("/var/spool/meghaduta"),
            sqlite_path: None,
            search_enabled: false,
            search_index_path: None,
            search_commit_max_docs: 100,
            search_commit_interval_secs: 5,
        }
    }
}

impl StorageSection {
    /// Resolves the effective SQLite database file path.
    #[must_use]
    pub fn effective_sqlite_path(&self) -> PathBuf {
        self.sqlite_path
            .clone()
            .unwrap_or_else(|| self.spool_dir.join("meghaduta.db"))
    }

    /// Resolves the effective Tantivy search index directory path.
    #[must_use]
    pub fn effective_search_index_path(&self) -> PathBuf {
        self.search_index_path
            .clone()
            .unwrap_or_else(|| self.spool_dir.join("search_index"))
    }
}

/// TLS certificate and private key paths.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TlsSection {
    /// Path to PEM-encoded certificate chain.
    pub cert_path: PathBuf,
    /// Path to PEM-encoded private key.
    pub key_path: PathBuf,
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            cert_path: PathBuf::from("/etc/meghaduta/tls/fullchain.pem"),
            key_path: PathBuf::from("/etc/meghaduta/tls/privkey.pem"),
        }
    }
}

/// Telemetry and structured logging configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TelemetrySection {
    /// Log level filter (`trace`, `debug`, `info`, `warn`, `error`).
    pub level: String,
    /// Emit structured JSON logs instead of human-readable lines.
    pub json: bool,
}

impl Default for TelemetrySection {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            json: true,
        }
    }
}

/// Platform security configuration (secrets wrapped in [`SecretString`]).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecuritySection {
    /// Optional operator admin secret token (never logged).
    pub admin_token: Option<SecretString>,
    /// Require TLS before permitting SASL authentication (RFC 8314).
    pub require_tls_for_auth: Option<bool>,
    /// Optional path to Argon2id user credentials file (`username:phc_hash` per line).
    pub users_path: Option<PathBuf>,
}

/// Outbound SMTP relay TLS settings (RFC 3207).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct OutboundSection {
    /// Attempt opportunistic `STARTTLS` when offered by the remote MX.
    pub starttls_enabled: bool,
    /// Reject plaintext outbound delivery if `STARTTLS` is unavailable or fails.
    pub require_tls: bool,
    /// Specific recipient/MX domains where TLS is strictly required even in opportunistic mode.
    pub require_tls_domains: Vec<String>,
}

impl Default for OutboundSection {
    fn default() -> Self {
        Self {
            starttls_enabled: true,
            require_tls: false,
            require_tls_domains: Vec::new(),
        }
    }
}

/// Single DKIM signing key entry supporting dual RSA-SHA256 / Ed25519 rotation.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DkimKeyEntry {
    /// Signing domain (`d=` tag).
    pub domain: String,
    /// Selector name (`s=` tag).
    pub selector: String,
    /// Algorithm (`rsa-sha256` or `ed25519-sha256`).
    pub algorithm: String,
    /// Path to PKCS#8 PEM private key file.
    pub key_path: PathBuf,
}

/// Outbound DKIM signing configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DkimSection {
    /// Configured signing keys (multiple entries enable dual-algorithm rotation).
    pub keys: Vec<DkimKeyEntry>,
}

/// DMARC aggregate (`rua`) and forensic (`ruf`) reporting settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct DmarcSection {
    /// Enable collecting DMARC observations for aggregate reports.
    pub reporting_enabled: bool,
    /// Reporting organization name included in `<report_metadata>`.
    pub org_name: String,
    /// Contact email address included in `<report_metadata>`.
    pub contact_email: String,
    /// Maximum distinct observation buckets kept in memory.
    pub max_buckets: usize,
}

impl Default for DmarcSection {
    fn default() -> Self {
        Self {
            reporting_enabled: false,
            org_name: "MeghaDuta".to_string(),
            contact_email: "dmarc-reports@localhost".to_string(),
            max_buckets: 10_000,
        }
    }
}

/// Trait implemented by subsystems supporting safe runtime configuration hot-reload.
pub trait Configurable {
    /// Applies updated safe runtime properties from `next` without dropping active connections.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if the new configuration cannot be applied safely.
    fn reconfigure(&mut self, next: &ServerConfig) -> Result<(), ConfigError>;
}

/// Broadcasts hot-reloaded [`ServerConfig`] snapshots to subscribers.
#[derive(Debug, Clone)]
pub struct ConfigReloader {
    sender: watch::Sender<ServerConfig>,
}

impl ConfigReloader {
    /// Creates a new reloader initialized with `initial`.
    #[must_use]
    pub fn new(initial: ServerConfig) -> Self {
        let (sender, _) = watch::channel(initial);
        Self { sender }
    }

    /// Subscribes to configuration updates.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<ServerConfig> {
        self.sender.subscribe()
    }

    /// Publishes a validated configuration snapshot to all subscribers.
    pub fn publish(&self, next: ServerConfig) {
        let _ = self.sender.send(next);
    }
}

/// Loads, parses, applies `MEGHADUTA__*` environment overrides, and validates a TOML config file.
///
/// # Errors
///
/// Returns [`ConfigError`] if the file cannot be read, contains invalid TOML or unknown keys,
/// specifies an unsupported `version`, or violates semantic constraints.
pub fn load_config(path: &Path) -> Result<ServerConfig, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut cfg = parse_config_str(&raw)?;
    apply_env_overrides(&mut cfg)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Parses and validates a [`ServerConfig`] from a TOML string without reading the filesystem.
///
/// # Errors
///
/// Returns [`ConfigError`] if parsing or validation fails.
pub fn parse_config_str(toml_str: &str) -> Result<ServerConfig, ConfigError> {
    let cfg: ServerConfig = toml::from_str(toml_str)?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Validates schema version and semantic invariants on a [`ServerConfig`].
///
/// # Errors
///
/// Returns [`ConfigError::UnsupportedVersion`] or [`ConfigError::Validation`] on failure.
pub fn validate_config(cfg: &ServerConfig) -> Result<(), ConfigError> {
    if cfg.version != CONFIG_SCHEMA_VERSION {
        return Err(ConfigError::UnsupportedVersion { found: cfg.version });
    }
    if cfg.server.hostname.trim().is_empty() {
        return Err(ConfigError::Validation {
            field: "server.hostname",
            reason: "hostname must not be empty".to_string(),
        });
    }
    if cfg.server.max_message_size_bytes == 0 {
        return Err(ConfigError::Validation {
            field: "server.max_message_size_bytes",
            reason: "max_message_size_bytes must be greater than zero".to_string(),
        });
    }
    if cfg.server.inactivity_timeout_secs == 0 {
        return Err(ConfigError::Validation {
            field: "server.inactivity_timeout_secs",
            reason: "inactivity_timeout_secs must be greater than zero".to_string(),
        });
    }
    if cfg.smtp.max_recipients == 0 {
        return Err(ConfigError::Validation {
            field: "smtp.max_recipients",
            reason: "max_recipients must be greater than zero".to_string(),
        });
    }
    match cfg.storage.backend.as_str() {
        "maildir" | "sqlite" => {}
        other => {
            return Err(ConfigError::Validation {
                field: "storage.backend",
                reason: format!("unsupported backend '{other}'; expected 'maildir' or 'sqlite'"),
            });
        }
    }
    Ok(())
}

fn apply_env_overrides(cfg: &mut ServerConfig) -> Result<(), ConfigError> {
    if let Ok(hostname) = std::env::var("MEGHADUTA__SERVER__HOSTNAME") {
        cfg.server.hostname = hostname;
    }
    if let Ok(domains) = std::env::var("MEGHADUTA__SERVER__LOCAL_DOMAINS") {
        cfg.server.local_domains = domains
            .split(',')
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
    }
    if let Ok(level) = std::env::var("MEGHADUTA__TELEMETRY__LEVEL") {
        cfg.telemetry.level = level;
    }
    if let Ok(json_flag) = std::env::var("MEGHADUTA__TELEMETRY__JSON") {
        cfg.telemetry.json = json_flag
            .parse::<bool>()
            .map_err(|err| ConfigError::Validation {
                field: "telemetry.json",
                reason: format!("invalid boolean in MEGHADUTA__TELEMETRY__JSON: {err}"),
            })?;
    }
    if let Ok(max_size) = std::env::var("MEGHADUTA__SERVER__MAX_MESSAGE_SIZE_BYTES") {
        cfg.server.max_message_size_bytes =
            max_size
                .parse::<usize>()
                .map_err(|err| ConfigError::Validation {
                    field: "server.max_message_size_bytes",
                    reason: format!(
                        "invalid integer in MEGHADUTA__SERVER__MAX_MESSAGE_SIZE_BYTES: {err}"
                    ),
                })?;
    }
    if let Ok(relay) = std::env::var("MEGHADUTA__SMTP__RELAY_LISTEN") {
        cfg.smtp.relay_listen = relay;
    }
    if let Ok(sub) = std::env::var("MEGHADUTA__SMTP__SUBMISSION_LISTEN") {
        cfg.smtp.submission_listen = sub;
    }
    if let Ok(subs) = std::env::var("MEGHADUTA__SMTP__SUBMISSIONS_LISTEN") {
        cfg.smtp.submissions_listen = subs;
    }
    if let Ok(imap) = std::env::var("MEGHADUTA__IMAP__LISTEN") {
        cfg.imap.listen = imap;
    }
    if let Ok(pop3) = std::env::var("MEGHADUTA__POP3__LISTEN") {
        cfg.pop3.listen = pop3;
    }
    if let Ok(backend) = std::env::var("MEGHADUTA__STORAGE__BACKEND") {
        cfg.storage.backend = backend.trim().to_ascii_lowercase();
    }
    if let Ok(root) = std::env::var("MEGHADUTA__STORAGE__MAILDIR_ROOT") {
        cfg.storage.maildir_root = PathBuf::from(root);
    }
    if let Ok(spool) = std::env::var("MEGHADUTA__STORAGE__SPOOL_DIR") {
        cfg.storage.spool_dir = PathBuf::from(spool);
    }
    if let Ok(sqlite_path) = std::env::var("MEGHADUTA__STORAGE__SQLITE_PATH") {
        cfg.storage.sqlite_path = Some(PathBuf::from(sqlite_path));
    }
    if let Ok(search_enabled) = std::env::var("MEGHADUTA__STORAGE__SEARCH_ENABLED") {
        cfg.storage.search_enabled =
            search_enabled
                .parse::<bool>()
                .map_err(|err| ConfigError::Validation {
                    field: "storage.search_enabled",
                    reason: format!("invalid boolean in MEGHADUTA__STORAGE__SEARCH_ENABLED: {err}"),
                })?;
    }
    if let Ok(search_index_path) = std::env::var("MEGHADUTA__STORAGE__SEARCH_INDEX_PATH") {
        cfg.storage.search_index_path = Some(PathBuf::from(search_index_path));
    }
    if let Ok(cert) = std::env::var("MEGHADUTA__TLS__CERT_PATH") {
        cfg.tls.cert_path = PathBuf::from(cert);
    }
    if let Ok(key) = std::env::var("MEGHADUTA__TLS__KEY_PATH") {
        cfg.tls.key_path = PathBuf::from(key);
    }
    if let Ok(users) = std::env::var("MEGHADUTA__SECURITY__USERS_PATH") {
        cfg.security.users_path = Some(PathBuf::from(users));
    }
    if let Ok(req_tls) = std::env::var("MEGHADUTA__SECURITY__REQUIRE_TLS_FOR_AUTH") {
        let val = req_tls
            .parse::<bool>()
            .map_err(|err| ConfigError::Validation {
                field: "security.require_tls_for_auth",
                reason: format!(
                    "invalid boolean in MEGHADUTA__SECURITY__REQUIRE_TLS_FOR_AUTH: {err}"
                ),
            })?;
        cfg.security.require_tls_for_auth = Some(val);
    }
    if let Ok(v) = std::env::var("MEGHADUTA__OUTBOUND__STARTTLS_ENABLED") {
        cfg.outbound.starttls_enabled =
            v.parse::<bool>().map_err(|err| ConfigError::Validation {
                field: "outbound.starttls_enabled",
                reason: format!("invalid boolean in MEGHADUTA__OUTBOUND__STARTTLS_ENABLED: {err}"),
            })?;
    }
    if let Ok(v) = std::env::var("MEGHADUTA__OUTBOUND__REQUIRE_TLS") {
        cfg.outbound.require_tls = v.parse::<bool>().map_err(|err| ConfigError::Validation {
            field: "outbound.require_tls",
            reason: format!("invalid boolean in MEGHADUTA__OUTBOUND__REQUIRE_TLS: {err}"),
        })?;
    }
    if let Ok(v) = std::env::var("MEGHADUTA__STORAGE__SEARCH_COMMIT_MAX_DOCS") {
        cfg.storage.search_commit_max_docs =
            v.parse::<usize>().map_err(|err| ConfigError::Validation {
                field: "storage.search_commit_max_docs",
                reason: format!(
                    "invalid integer in MEGHADUTA__STORAGE__SEARCH_COMMIT_MAX_DOCS: {err}"
                ),
            })?;
    }
    if let Ok(v) = std::env::var("MEGHADUTA__STORAGE__SEARCH_COMMIT_INTERVAL_SECS") {
        cfg.storage.search_commit_interval_secs =
            v.parse::<u64>().map_err(|err| ConfigError::Validation {
                field: "storage.search_commit_interval_secs",
                reason: format!(
                    "invalid integer in MEGHADUTA__STORAGE__SEARCH_COMMIT_INTERVAL_SECS: {err}"
                ),
            })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_v1_config() -> Result<(), ConfigError> {
        let toml = r#"
version = 1

[server]
hostname = "mx1.meghaduta.dev"
max_message_size_bytes = 36700160
inactivity_timeout_secs = 30

[smtp]
relay_listen = "0.0.0.0:25"
"#;
        let cfg = parse_config_str(toml)?;
        assert_eq!(cfg.version, 1);
        assert_eq!(cfg.server.hostname, "mx1.meghaduta.dev");
        assert_eq!(cfg.smtp.max_recipients, 100);
        Ok(())
    }

    #[test]
    fn rejects_unknown_keys() {
        let toml = r#"
version = 1

[server]
unknown_typo_key = true
"#;
        assert!(matches!(parse_config_str(toml), Err(ConfigError::Parse(_))));
    }

    #[test]
    fn rejects_unsupported_version() {
        let toml = "version = 2\n";
        assert!(matches!(
            parse_config_str(toml),
            Err(ConfigError::UnsupportedVersion { found: 2 })
        ));
    }

    #[test]
    fn accepts_sqlite_backend_and_rejects_unknown_backend() -> Result<(), ConfigError> {
        let ok = parse_config_str(
            r#"
version = 1

[storage]
backend = "sqlite"
search_enabled = true
"#,
        )?;
        assert_eq!(ok.storage.backend, "sqlite");
        assert!(ok.storage.search_enabled);
        assert!(ok.storage.effective_sqlite_path().ends_with("meghaduta.db"));

        let bad = parse_config_str(
            r#"
version = 1

[storage]
backend = "unknown_db"
"#,
        );
        assert!(matches!(
            bad,
            Err(ConfigError::Validation {
                field: "storage.backend",
                ..
            })
        ));
        Ok(())
    }
}
