//! Platform cryptographic policies, Argon2id password hashing, and secret zeroization.
//!
//! Strictly enforces platform security invariants:
//! - Passwords and cryptographic secrets are wrapped in [`secrecy::SecretString`] /
//!   [`secrecy::SecretBox`] and zeroed on drop via [`zeroize::Zeroize`].
//! - Weak cryptographic ciphers (RC4, 3DES, MD5) are rejected by [`CryptoPolicy`].
//! - Cleartext passwords MUST NOT be accepted over unencrypted connections (RFC 8314).

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher as _, PasswordVerifier as _, SaltString};
use argon2::Argon2;
use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use zeroize::Zeroize;

/// Errors returned by platform security policy checks and credential verification.
#[derive(Debug, thiserror::Error)]
pub enum SecurityError {
    /// Cleartext authentication attempted without an active TLS transport (RFC 8314).
    #[error("TLS encryption is required before authentication")]
    TlsRequired,

    /// A weak or prohibited cipher or protocol version was requested.
    #[error("prohibited cryptographic algorithm or protocol: {0}")]
    ProhibitedAlgorithm(String),

    /// Password hashing failed.
    #[error("password hashing failed: {0}")]
    HashingFailed(String),

    /// Credentials did not match or hash format was invalid.
    #[error("authentication failed")]
    AuthenticationFailed,
}

/// Platform cryptographic policy enforcing TLS 1.2+ and prohibiting weak ciphers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoPolicy {
    /// Require TLS 1.2 or TLS 1.3 minimum transport security.
    pub min_tls_version: TlsProtocolVersion,
    /// Require TLS before permitting SASL PLAIN/LOGIN authentication (RFC 8314).
    pub require_tls_for_auth: bool,
}

/// Supported minimum TLS protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsProtocolVersion {
    /// TLS 1.2 (minimum permitted).
    Tls12,
    /// TLS 1.3.
    Tls13,
}

impl Default for CryptoPolicy {
    fn default() -> Self {
        Self {
            min_tls_version: TlsProtocolVersion::Tls12,
            require_tls_for_auth: true,
        }
    }
}

impl CryptoPolicy {
    /// Validates whether a cipher suite name is permitted by platform security policy.
    ///
    /// Rejects legacy weak ciphers (`RC4`, `3DES`, `DES`, `MD5`, `NULL`, `EXPORT`).
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::ProhibitedAlgorithm`] if the cipher is weak.
    pub fn validate_cipher_name(&self, cipher: &str) -> Result<(), SecurityError> {
        let upper = cipher.to_ascii_uppercase();
        for forbidden in ["RC4", "3DES", "DES", "MD5", "NULL", "EXPORT"] {
            if upper.contains(forbidden) {
                return Err(SecurityError::ProhibitedAlgorithm(cipher.to_string()));
            }
        }
        Ok(())
    }

    /// Checks whether authentication may proceed given the current TLS state.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::TlsRequired`] if `require_tls_for_auth` is enabled
    /// and `is_tls_active` is `false`.
    pub const fn check_auth_transport(&self, is_tls_active: bool) -> Result<(), SecurityError> {
        if self.require_tls_for_auth && !is_tls_active {
            Err(SecurityError::TlsRequired)
        } else {
            Ok(())
        }
    }
}

/// Zeroizable secret wrapper re-exported from [`secrecy`].
pub type Secret<T> = SecretBox<T>;

/// Re-exported [`SecretString`] for passwords and API tokens.
pub type ProtectedString = SecretString;

/// Constant-time byte-slice comparison to prevent timing side-channels.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Zeroizes a mutable byte buffer in place.
pub fn wipe_bytes(buf: &mut [u8]) {
    buf.zeroize();
}

/// Argon2id password hasher and verifier.
#[derive(Debug, Default, Clone)]
pub struct PasswordManager;

impl PasswordManager {
    /// Creates a new [`PasswordManager`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Hashes a [`SecretString`] password using Argon2id and a CSPRNG salt.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::HashingFailed`] if Argon2id hashing fails.
    pub fn hash_password(&self, password: &SecretString) -> Result<String, SecurityError> {
        let salt = SaltString::generate(&mut OsRng);
        let argon2 = Argon2::default();
        argon2
            .hash_password(password.expose_secret().as_bytes(), &salt)
            .map(|h| h.to_string())
            .map_err(|err| SecurityError::HashingFailed(err.to_string()))
    }

    /// Verifies a [`SecretString`] candidate against a PHC-formatted Argon2id hash.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::AuthenticationFailed`] if verification fails.
    pub fn verify_password(
        &self,
        password: &SecretString,
        phc_hash: &str,
    ) -> Result<(), SecurityError> {
        let parsed =
            PasswordHash::new(phc_hash).map_err(|_| SecurityError::AuthenticationFailed)?;
        Argon2::default()
            .verify_password(password.expose_secret().as_bytes(), &parsed)
            .map_err(|_| SecurityError::AuthenticationFailed)
    }
}

/// Asynchronous authentication verifier contract implemented by credential stores.
#[async_trait]
pub trait AuthVerifier: Send + Sync {
    /// Verifies `username` and `password` over a transport whose TLS status is `is_tls_active`.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::TlsRequired`] if TLS is missing, or
    /// [`SecurityError::AuthenticationFailed`] if credentials are invalid.
    async fn verify(
        &self,
        username: &str,
        password: &SecretString,
        is_tls_active: bool,
    ) -> Result<(), SecurityError>;

    /// Returns `true` if `username` exists in this credential store.
    ///
    /// Used on SMTP ingress to reject unknown local recipients with `550 5.1.1`.
    /// Minimal test stubs default to `true`.
    fn user_exists(&self, _username: &str) -> bool {
        true
    }
}

/// Shared failed-login throttle preventing credential stuffing and password guessing
/// across concurrent IMAP/POP3 sessions.
#[derive(Debug, Clone)]
pub struct LoginThrottle {
    max_failures: u32,
    lockout_duration: std::time::Duration,
    max_entries: usize,
    entries: std::sync::Arc<
        std::sync::Mutex<std::collections::HashMap<String, (u32, std::time::Instant)>>,
    >,
}

impl Default for LoginThrottle {
    fn default() -> Self {
        Self::new(5, std::time::Duration::from_secs(60))
    }
}

impl LoginThrottle {
    /// Creates a new [`LoginThrottle`] locking keys for `lockout_duration` after `max_failures`.
    #[must_use]
    pub fn new(max_failures: u32, lockout_duration: std::time::Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            lockout_duration,
            max_entries: 16_384,
            entries: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
        }
    }

    /// Builds a throttle key from the client network and username, so that one client cannot
    /// lock a user out for everyone else. IPv6 clients are grouped by `/64`.
    #[must_use]
    pub fn key(peer: Option<std::net::IpAddr>, username: &str) -> String {
        use std::net::{IpAddr, Ipv6Addr};
        let user = username.to_ascii_lowercase();
        let peer = peer.map(|ip| match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or_else(
                || {
                    let s = v6.segments();
                    IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                },
                IpAddr::V4,
            ),
            v4 @ IpAddr::V4(_) => v4,
        });
        match peer {
            Some(ip) => format!("{ip} {user}"),
            None => user,
        }
    }

    /// Returns `true` if `key` is currently locked out due to excessive failures.
    #[must_use]
    pub fn is_locked(&self, key: &str) -> bool {
        let now = std::time::Instant::now();
        let norm = key.to_ascii_lowercase();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&(count, last)) = guard.get(&norm) {
            if now.saturating_duration_since(last) >= self.lockout_duration {
                guard.remove(&norm);
                return false;
            }
            return count >= self.max_failures;
        }
        false
    }

    /// Records a failed login attempt for `key` and returns `true` if the key is now locked.
    pub fn record_failure(&self, key: &str) -> bool {
        let now = std::time::Instant::now();
        let norm = key.to_ascii_lowercase();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= self.max_entries && !guard.contains_key(&norm) {
            let cutoff = self.lockout_duration;
            guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) < cutoff);
            if guard.len() >= self.max_entries {
                guard.clear();
            }
        }
        let entry = guard.entry(norm).or_insert((0, now));
        if now.saturating_duration_since(entry.1) >= self.lockout_duration {
            entry.0 = 1;
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
        entry.1 = now;
        entry.0 >= self.max_failures
    }

    /// Clears recorded failures for `key` after a successful login.
    pub fn record_success(&self, key: &str) {
        let norm = key.to_ascii_lowercase();
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(&norm);
    }
}

/// File-backed Argon2id [`AuthVerifier`] reading `username:phc_hash` lines.
#[derive(Debug, Clone)]
pub struct FileAuthVerifier {
    users: std::collections::HashMap<String, String>,
    policy: CryptoPolicy,
    hasher: PasswordManager,
    /// Precomputed dummy Argon2id hash verified for unknown usernames to equalize timing.
    dummy_hash: String,
}

impl FileAuthVerifier {
    /// Loads user credentials from `path` (one `username:phc_hash` per line; `#` comments ignored).
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::AuthenticationFailed`] if the file cannot be read.
    pub fn load(path: &std::path::Path, policy: CryptoPolicy) -> Result<Self, SecurityError> {
        let raw = std::fs::read_to_string(path).map_err(|_| SecurityError::AuthenticationFailed)?;
        Ok(Self::from_str_with_policy(&raw, policy))
    }

    /// Parses `username:phc_hash` entries from an in-memory string.
    #[must_use]
    pub fn from_str_with_policy(raw: &str, policy: CryptoPolicy) -> Self {
        let mut users = std::collections::HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((user, hash)) = trimmed.split_once(':') {
                let u = user.trim().to_ascii_lowercase();
                let h = hash.trim();
                if !u.is_empty() && !h.is_empty() {
                    users.insert(u, h.to_string());
                }
            }
        }
        let hasher = PasswordManager::new();
        let dummy_hash = hasher
            .hash_password(&SecretString::from("dummy-timing-equalizer".to_string()))
            .unwrap_or_default();
        Self {
            users,
            policy,
            hasher,
            dummy_hash,
        }
    }

    /// Appends or updates a user's Argon2id hash in `path` using atomic temp-file + rename.
    ///
    /// # Errors
    ///
    /// Returns [`SecurityError::HashingFailed`] if hashing or writing fails.
    pub fn upsert_user_file(
        path: &std::path::Path,
        username: &str,
        password: &SecretString,
    ) -> Result<(), SecurityError> {
        let mgr = PasswordManager::new();
        let hash = mgr.hash_password(password)?;
        let mut lines: Vec<String> = if path.exists() {
            std::fs::read_to_string(path)
                .map_err(|e| SecurityError::HashingFailed(e.to_string()))?
                .lines()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty()
                        && !t
                            .split_once(':')
                            .is_some_and(|(u, _)| u.trim().eq_ignore_ascii_case(username))
                })
                .map(str::to_string)
                .collect()
        } else {
            Vec::new()
        };
        lines.push(format!("{}:{hash}", username.to_ascii_lowercase()));
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                let mut to_create = Vec::new();
                let mut cur = parent;
                while !cur.exists() {
                    to_create.push(cur.to_path_buf());
                    match cur.parent() {
                        Some(p) if !p.as_os_str().is_empty() => cur = p,
                        _ => break,
                    }
                }
                for p in to_create.into_iter().rev() {
                    std::fs::create_dir(&p)
                        .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
                    }
                }
            }
        }
        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("users");
        let tmp_path = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts
                .open(&tmp_path)
                .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
            }
            file.write_all((lines.join("\n") + "\n").as_bytes())
                .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
            file.sync_all()
                .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| SecurityError::HashingFailed(e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl AuthVerifier for FileAuthVerifier {
    async fn verify(
        &self,
        username: &str,
        password: &SecretString,
        is_tls_active: bool,
    ) -> Result<(), SecurityError> {
        self.policy.check_auth_transport(is_tls_active)?;
        let key = username.to_ascii_lowercase();
        if let Some(phc_hash) = self.users.get(&key) {
            self.hasher.verify_password(password, phc_hash)
        } else {
            // Perform dummy verification to prevent username enumeration timing leaks.
            let _ = self.hasher.verify_password(password, &self.dummy_hash);
            Err(SecurityError::AuthenticationFailed)
        }
    }

    fn user_exists(&self, username: &str) -> bool {
        self.users.contains_key(&username.to_ascii_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_roundtrip_verifies() -> Result<(), SecurityError> {
        let mgr = PasswordManager::new();
        let secret = SecretString::from("correct-horse-battery-staple".to_string());
        let hash = mgr.hash_password(&secret)?;
        mgr.verify_password(&secret, &hash)?;

        let wrong = SecretString::from("wrong-password".to_string());
        assert!(matches!(
            mgr.verify_password(&wrong, &hash),
            Err(SecurityError::AuthenticationFailed)
        ));
        Ok(())
    }

    #[test]
    fn crypto_policy_rejects_weak_ciphers_and_cleartext_auth() {
        let policy = CryptoPolicy::default();
        assert!(policy
            .validate_cipher_name("TLS_AES_256_GCM_SHA384")
            .is_ok());
        assert!(matches!(
            policy.validate_cipher_name("TLS_RSA_WITH_RC4_128_MD5"),
            Err(SecurityError::ProhibitedAlgorithm(_))
        ));
        assert!(matches!(
            policy.check_auth_transport(false),
            Err(SecurityError::TlsRequired)
        ));
        assert!(policy.check_auth_transport(true).is_ok());
    }

    #[test]
    fn secret_debug_is_redacted_and_wipe_zeroes() {
        let secret = SecretString::from("super-secret-token".to_string());
        let dbg = format!("{secret:?}");
        assert!(!dbg.contains("super-secret-token"));

        let mut raw = *b"sensitive";
        wipe_bytes(&mut raw);
        assert_eq!(raw, [0u8; 9]);
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
    }

    #[test]
    fn login_throttle_locks_and_resets_and_users_file_is_private() -> Result<(), SecurityError> {
        let throttle = LoginThrottle::new(3, std::time::Duration::from_secs(60));
        assert!(!throttle.is_locked("Alice"));
        assert!(!throttle.record_failure("Alice"));
        assert!(!throttle.record_failure("alice"));
        assert!(throttle.record_failure("ALICE"));
        assert!(throttle.is_locked("alice"));
        throttle.record_success("alice");
        assert!(!throttle.is_locked("alice"));

        let path = std::env::temp_dir().join(format!("meghaduta_users_{}.db", std::process::id()));
        FileAuthVerifier::upsert_user_file(
            &path,
            "Alice",
            &SecretString::from("pw123".to_string()),
        )?;
        let verifier = FileAuthVerifier::load(&path, CryptoPolicy::default())?;
        assert!(verifier.user_exists("alice"));
        assert!(verifier.user_exists("ALICE"));
        assert!(!verifier.user_exists("nobody-xyz"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path)
                .map_err(|e| SecurityError::HashingFailed(e.to_string()))?
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "users.db must be 0600");
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }
}
