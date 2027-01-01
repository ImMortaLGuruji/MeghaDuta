//! Dual RSA-SHA256 (RFC 6376 / RFC 8301) and Ed25519-SHA256 (RFC 8463) DKIM signer
//! powered by `ring` with zeroized `SecretBox` key storage.

use std::path::Path;
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, RsaKeyPair, RSA_PKCS1_SHA256};
use secrecy::{ExposeSecret, SecretBox};

use crate::dkim_crypto::{
    build_signing_input_with_sig_header, canonicalize_body, decode_base64, encode_base64,
    split_header_lines, split_headers_and_body, Canon,
};
use crate::{DomainError, Hostname};

/// Default RFC 5322 headers covered by outgoing DKIM signatures.
pub const DEFAULT_SIGNED_HEADERS: &[&str] = &[
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "message-id",
    "mime-version",
    "content-type",
    "reply-to",
];

/// Supported DKIM signing algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkimAlgorithm {
    /// `rsa-sha256` (RFC 6376 / RFC 8301, minimum 2048-bit key enforced by `ring`).
    RsaSha256,
    /// `ed25519-sha256` (RFC 8463).
    Ed25519Sha256,
}

impl DkimAlgorithm {
    /// Returns the DKIM `a=` algorithm tag value.
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::RsaSha256 => "rsa-sha256",
            Self::Ed25519Sha256 => "ed25519-sha256",
        }
    }

    /// Returns the DNS `k=` key type value.
    #[must_use]
    pub const fn key_type(self) -> &'static str {
        match self {
            Self::RsaSha256 => "rsa",
            Self::Ed25519Sha256 => "ed25519",
        }
    }

    /// Parses an algorithm name from configuration (`rsa-sha256` or `ed25519-sha256`).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::InvalidHostname`] if the algorithm string is unsupported.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "rsa-sha256" | "rsa" => Ok(Self::RsaSha256),
            "ed25519-sha256" | "ed25519" => Ok(Self::Ed25519Sha256),
            other => Err(DomainError::InvalidHostname {
                input: other.to_string(),
                reason: "unsupported DKIM algorithm; expected 'rsa-sha256' or 'ed25519-sha256'",
            }),
        }
    }
}

/// Cryptographic DKIM message signer supporting dual-selector rotation.
///
/// Private key bytes are held in a [`SecretBox`] that is zeroized on drop and
/// never printed in [`std::fmt::Debug`].
pub struct DkimSigner {
    domain: Hostname,
    selector: String,
    algorithm: DkimAlgorithm,
    pkcs8_der: SecretBox<Vec<u8>>,
    signed_headers: Vec<String>,
}

impl std::fmt::Debug for DkimSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DkimSigner")
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl DkimSigner {
    /// Creates a [`DkimSigner`] from raw PKCS#8 DER private key bytes.
    ///
    /// Validates the key material immediately so misconfigured keys fail fast at startup.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `selector` is invalid or the PKCS#8 key cannot be parsed.
    pub fn from_pkcs8_der(
        domain: Hostname,
        selector: impl Into<String>,
        algorithm: DkimAlgorithm,
        pkcs8_der: Vec<u8>,
    ) -> Result<Self, DomainError> {
        let selector = selector.into().trim().to_ascii_lowercase();
        let _ = Hostname::parse_dns_record_name(&format!("{selector}._domainkey.{domain}"))?;
        validate_pkcs8_key(algorithm, &pkcs8_der)?;
        Ok(Self {
            domain,
            selector,
            algorithm,
            pkcs8_der: SecretBox::new(Box::new(pkcs8_der)),
            signed_headers: DEFAULT_SIGNED_HEADERS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        })
    }

    /// Creates a [`DkimSigner`] from a PEM-encoded PKCS#8 `PRIVATE KEY` string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if no `PRIVATE KEY` PEM block is found or parsing fails.
    pub fn from_pkcs8_pem(
        domain: Hostname,
        selector: impl Into<String>,
        algorithm: DkimAlgorithm,
        pem: &str,
    ) -> Result<Self, DomainError> {
        let der = extract_pem_private_key(pem).ok_or_else(|| DomainError::InvalidHostname {
            input: "PEM".to_string(),
            reason: "no valid PKCS#8 PRIVATE KEY block found in PEM",
        })?;
        Self::from_pkcs8_der(domain, selector, algorithm, der)
    }

    /// Loads a [`DkimSigner`] from a PKCS#8 PEM file on disk.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if reading or parsing the file fails.
    pub fn from_pkcs8_pem_file(
        domain: Hostname,
        selector: impl Into<String>,
        algorithm: DkimAlgorithm,
        path: &Path,
    ) -> Result<Self, DomainError> {
        let pem = std::fs::read_to_string(path).map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!("reading DKIM key '{}': {err}", path.display()),
        })?;
        Self::from_pkcs8_pem(domain, selector, algorithm, &pem)
    }

    /// Returns the signing domain (`d=` tag).
    #[must_use]
    pub const fn domain(&self) -> &Hostname {
        &self.domain
    }

    /// Returns the selector name (`s=` tag).
    #[must_use]
    pub fn selector(&self) -> &str {
        &self.selector
    }

    /// Returns the signing algorithm (`a=` tag).
    #[must_use]
    pub const fn algorithm(&self) -> DkimAlgorithm {
        self.algorithm
    }

    /// Formats the DNS TXT record value to publish at `<selector>._domainkey.<domain>`.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the stored key fails to decode.
    pub fn public_key_dns_txt(&self) -> Result<String, DomainError> {
        let key_bytes = self.pkcs8_der.expose_secret();
        let pub_b64 = match self.algorithm {
            DkimAlgorithm::Ed25519Sha256 => {
                // Support both PKCS#8 v2 (with embedded public key) and OpenSSL's RFC 8410 v1.
                let kp = Ed25519KeyPair::from_pkcs8(key_bytes)
                    .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(key_bytes))
                    .map_err(|_| DomainError::Storage {
                        retryable: false,
                        message: "dkim-keygen: invalid Ed25519 PKCS#8 key".to_string(),
                    })?;
                encode_base64(kp.public_key().as_ref())
            }
            DkimAlgorithm::RsaSha256 => {
                let kp = RsaKeyPair::from_pkcs8(key_bytes).map_err(|_| DomainError::Storage {
                    retryable: false,
                    message: "dkim-keygen: invalid RSA PKCS#8 key".to_string(),
                })?;
                encode_base64(kp.public().as_ref())
            }
        };
        Ok(format!(
            "v=DKIM1; k={}; p={pub_b64}",
            self.algorithm.key_type()
        ))
    }

    /// Computes a complete `DKIM-Signature: ...` header line (without trailing CRLF)
    /// using `relaxed/relaxed` canonicalization (RFC 6376 §3.4).
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if signing fails.
    pub fn sign_message(
        &self,
        raw_message: &[u8],
        now_unix_secs: i64,
    ) -> Result<String, DomainError> {
        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let canon_body = canonicalize_body(body_raw, Canon::Relaxed);
        let bh_b64 = encode_base64(digest(&SHA256, &canon_body).as_ref());

        // Include only header fields present in the message (preserving order, always keeping `from`).
        let present_headers = split_header_lines(headers_raw);
        let mut h_list = Vec::new();
        for field in &self.signed_headers {
            let count = present_headers
                .iter()
                .filter(|h| {
                    h.split_once(':')
                        .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(field))
                })
                .count();
            for _ in 0..count {
                h_list.push(field.clone());
            }
        }
        if h_list.is_empty() {
            h_list.push("from".to_string());
        }
        let h_tag = h_list.join(":");

        let header_stub = format!(
            "DKIM-Signature: v=1; a={}; c=relaxed/relaxed; d={}; s={}; t={now_unix_secs}; h={h_tag}; bh={bh_b64}; b=",
            self.algorithm.as_tag(),
            self.domain,
            self.selector,
        );

        let signing_input =
            build_signing_input_with_sig_header(headers_raw, &h_list, Canon::Relaxed, &header_stub);

        let sig_bytes = sign_bytes(
            self.algorithm,
            self.pkcs8_der.expose_secret(),
            &signing_input,
        )?;
        let b_b64 = encode_base64(&sig_bytes);
        Ok(format!("{header_stub}{b_b64}"))
    }
}

/// Signs `raw_message` with every signer in `signers` and prepends all resulting
/// `DKIM-Signature` headers (supports dual RSA-SHA256 + Ed25519 signing and key rotation).
///
/// # Errors
///
/// Returns [`DomainError`] if any signer fails.
pub fn sign_and_prepend_all(
    signers: &[Arc<DkimSigner>],
    raw_message: &[u8],
    now_unix_secs: i64,
) -> Result<Vec<u8>, DomainError> {
    if signers.is_empty() {
        return Ok(raw_message.to_vec());
    }
    let mut prefix = Vec::with_capacity(signers.len() * 512);
    for signer in signers {
        let hdr = signer.sign_message(raw_message, now_unix_secs)?;
        prefix.extend_from_slice(hdr.as_bytes());
        prefix.extend_from_slice(b"\r\n");
    }
    let mut out = Vec::with_capacity(prefix.len() + raw_message.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(raw_message);
    Ok(out)
}

pub(crate) fn validate_pkcs8_key(algorithm: DkimAlgorithm, der: &[u8]) -> Result<(), DomainError> {
    match algorithm {
        DkimAlgorithm::Ed25519Sha256 => {
            Ed25519KeyPair::from_pkcs8(der)
                .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(der))
                .map_err(|_| DomainError::Storage {
                    retryable: false,
                    message: "dkim-key: invalid Ed25519 PKCS#8 private key".to_string(),
                })?;
        }
        DkimAlgorithm::RsaSha256 => {
            RsaKeyPair::from_pkcs8(der).map_err(|_| DomainError::Storage {
                retryable: false,
                message: "dkim-key: invalid RSA PKCS#8 private key (minimum 2048-bit required)"
                    .to_string(),
            })?;
        }
    }
    Ok(())
}

pub(crate) fn sign_bytes(
    algorithm: DkimAlgorithm,
    pkcs8_der: &[u8],
    input: &[u8],
) -> Result<Vec<u8>, DomainError> {
    match algorithm {
        DkimAlgorithm::Ed25519Sha256 => {
            let kp = Ed25519KeyPair::from_pkcs8(pkcs8_der)
                .or_else(|_| Ed25519KeyPair::from_pkcs8_maybe_unchecked(pkcs8_der))
                .map_err(|_| DomainError::Storage {
                    retryable: false,
                    message: "dkim-sign: invalid Ed25519 PKCS#8 key".to_string(),
                })?;
            Ok(kp.sign(input).as_ref().to_vec())
        }
        DkimAlgorithm::RsaSha256 => {
            let kp = RsaKeyPair::from_pkcs8(pkcs8_der).map_err(|_| DomainError::Storage {
                retryable: false,
                message: "dkim-sign: invalid RSA PKCS#8 key".to_string(),
            })?;
            let rng = SystemRandom::new();
            let mut sig = vec![0u8; kp.public().modulus_len()];
            kp.sign(&RSA_PKCS1_SHA256, &rng, input, &mut sig)
                .map_err(|_| DomainError::Storage {
                    retryable: false,
                    message: "dkim-sign: RSA-SHA256 signing operation failed".to_string(),
                })?;
            Ok(sig)
        }
    }
}

pub(crate) fn extract_pem_private_key(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let start = pem.find(BEGIN)?;
    let rest = &pem[start + BEGIN.len()..];
    let end = rest.find(END)?;
    decode_base64(&rest[..end]).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_processors::DkimSignatureVerifier;
    use crate::dkim_crypto::RingDkimVerifier;
    use crate::{AuthVerdict, EmailAddress, Envelope, ForwardPath, Mail, Message, ReversePath};
    use bytes::Bytes;

    #[test]
    fn ed25519_signer_round_trips_through_ring_verifier() -> Result<(), Box<dyn std::error::Error>>
    {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| DomainError::NotFound("rng".to_string()))?;
        let domain = Hostname::parse("meghaduta.dev")?;
        let signer = Arc::new(DkimSigner::from_pkcs8_der(
            domain,
            "ed2026",
            DkimAlgorithm::Ed25519Sha256,
            pkcs8.as_ref().to_vec(),
        )?);
        let dns_txt = signer.public_key_dns_txt()?;
        assert!(dns_txt.starts_with("v=DKIM1; k=ed25519; p="));

        let raw = b"From: alice@meghaduta.dev\r\nTo: bob@example.org\r\nSubject: Dual Sign\r\n\r\nHello outbound trust!\r\n";
        let signed = sign_and_prepend_all(&[Arc::clone(&signer)], raw, 1_766_800_000)?;
        let dkim_hdr = crate::auth_processors::extract_header(&signed, "DKIM-Signature")
            .ok_or("missing DKIM-Signature")?;

        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@meghaduta.dev")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@example.org")?)],
            Hostname::parse("mx1.meghaduta.dev")?,
            100,
        )?;
        let mail = Mail::new(env, Message::from_bytes(Bytes::from(signed)));
        let verifier = RingDkimVerifier::new();
        assert_eq!(
            verifier.verify_signature(&mail, &dkim_hdr, &dns_txt),
            AuthVerdict::Pass
        );

        // Verify Debug output redacts private key.
        let dbg = format!("{signer:?}");
        assert!(dbg.contains("[REDACTED]"));
        Ok(())
    }

    #[test]
    fn dual_rsa_2048_and_ed25519_round_trip_if_openssl_available(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let Ok(out) = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
        else {
            return Ok(());
        };
        if !out.status.success() {
            return Ok(());
        }
        let rsa_pem = String::from_utf8(out.stdout)?;
        let domain = Hostname::parse("meghaduta.dev")?;
        let rsa_signer = Arc::new(DkimSigner::from_pkcs8_pem(
            domain.clone(),
            "rsa2026",
            DkimAlgorithm::RsaSha256,
            &rsa_pem,
        )?);
        let rsa_dns = rsa_signer.public_key_dns_txt()?;
        assert!(rsa_dns.starts_with("v=DKIM1; k=rsa; p="));

        let rng = SystemRandom::new();
        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| DomainError::NotFound("rng".to_string()))?;
        let ed_signer = Arc::new(DkimSigner::from_pkcs8_der(
            domain,
            "ed2026",
            DkimAlgorithm::Ed25519Sha256,
            ed_pkcs8.as_ref().to_vec(),
        )?);
        let ed_dns = ed_signer.public_key_dns_txt()?;

        let raw = b"From: alice@meghaduta.dev\r\nTo: bob@example.org\r\nSubject: Dual RSA+Ed25519\r\n\r\nDual selector rotation test!\r\n";
        let signed = sign_and_prepend_all(&[rsa_signer, ed_signer], raw, 1_766_800_010)?;
        let text = String::from_utf8_lossy(&signed).into_owned();
        let sigs: Vec<&str> = text
            .split("\r\n")
            .filter_map(|l| l.strip_prefix("DKIM-Signature: "))
            .collect();
        assert_eq!(sigs.len(), 2);

        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@meghaduta.dev")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@example.org")?)],
            Hostname::parse("mx1.meghaduta.dev")?,
            100,
        )?;
        let mail = Mail::new(env, Message::from_bytes(Bytes::from(signed)));
        let verifier = RingDkimVerifier::new();
        assert_eq!(
            verifier.verify_signature(&mail, sigs[0], &rsa_dns),
            AuthVerdict::Pass
        );
        assert_eq!(
            verifier.verify_signature(&mail, sigs[1], &ed_dns),
            AuthVerdict::Pass
        );
        Ok(())
    }
}
