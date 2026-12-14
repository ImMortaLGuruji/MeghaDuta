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
}
