//! Authenticated Received Chain (ARC, RFC 8617) validation and sealing using `ring`.
//!
//! ARC preserves original authentication results across legitimate intermediaries
//! (mailing lists, forwarders) by prepending cryptographically chained sets of:
//! - `ARC-Authentication-Results` (AAR)
//! - `ARC-Message-Signature` (AMS)
//! - `ARC-Seal` (AS)

use std::collections::BTreeMap;
use std::sync::Arc;

use ring::digest::{digest, SHA256};
use secrecy::{ExposeSecret, SecretBox};

use crate::dkim_crypto::{
    build_signing_input_with_sig_header, canonicalize_body, canonicalize_header_line,
    decode_base64, encode_base64, extract_tag_value, parse_canonicalization, split_header_lines,
    split_headers_and_body, strip_dkim_b_value, verify_asymmetric_signature, Canon,
};
use crate::dkim_signer::{extract_pem_private_key, sign_bytes, validate_pkcs8_key, DkimAlgorithm};
use crate::{
    AuthVerdict, DnsResolver, DomainError, Hostname, Mail, MailProcessor, ProcessingContext,
    ProcessorOutcome, ProcessorOutput,
};
use async_trait::async_trait;

/// Maximum ARC chain instance number (`i=`) per RFC 8617 §5.2.
pub const MAX_ARC_INSTANCE: u32 = 50;

/// Result of validating an ARC chain (`cv=` value in RFC 8617).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArcChainValidation {
    /// No ARC headers were present in the message.
    None,
    /// All ARC sets `1..=N` are contiguous and cryptographically valid.
    Pass,
    /// The ARC chain is malformed, discontinuous, or failed signature verification.
    Fail,
}

impl ArcChainValidation {
    /// Returns the RFC 8617 `cv=` / RFC 8601 `arc=` tag value.
    #[must_use]
    pub const fn as_tag(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Pass => "pass",
            Self::Fail => "fail",
        }
    }
}

/// Complete outcome of validating a message's ARC chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArcValidationResult {
    /// Overall chain validation status (`none`, `pass`, or `fail`).
    pub status: ArcChainValidation,
    /// Highest valid/observed instance number (`0` when `None`).
    pub highest_instance: u32,
}

#[derive(Default)]
struct ArcSet<'a> {
    aar: Option<&'a str>,
    ams: Option<&'a str>,
    seal: Option<&'a str>,
}

/// Validates RFC 8617 ARC chains using DNS TXT lookups and `ring`.
pub struct ArcValidator {
    dns: Arc<dyn DnsResolver>,
}

impl ArcValidator {
    /// Creates a new [`ArcValidator`] backed by `dns`.
    #[must_use]
    pub fn new(dns: Arc<dyn DnsResolver>) -> Self {
        Self { dns }
    }

    /// Validates all ARC sets present in `raw_message`.
    pub async fn validate(&self, raw_message: &[u8]) -> ArcValidationResult {
        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let all_headers = split_header_lines(headers_raw);
        let mut sets: BTreeMap<u32, ArcSet<'_>> = BTreeMap::new();

        for hdr in &all_headers {
            let Some((name, val)) = hdr.split_once(':') else {
                continue;
            };
            let trimmed_name = name.trim();
            let is_aar = trimmed_name.eq_ignore_ascii_case("ARC-Authentication-Results");
            let is_ams = trimmed_name.eq_ignore_ascii_case("ARC-Message-Signature");
            let is_seal = trimmed_name.eq_ignore_ascii_case("ARC-Seal");
            if !(is_aar || is_ams || is_seal) {
                continue;
            }
            let Some(i_str) = extract_tag_value(val, "i") else {
                return ArcValidationResult {
                    status: ArcChainValidation::Fail,
                    highest_instance: 0,
                };
            };
            let Ok(inst) = i_str.parse::<u32>() else {
                return ArcValidationResult {
                    status: ArcChainValidation::Fail,
                    highest_instance: 0,
                };
            };
            if inst == 0 || inst > MAX_ARC_INSTANCE {
                return ArcValidationResult {
                    status: ArcChainValidation::Fail,
                    highest_instance: inst,
                };
            }
            let entry = sets.entry(inst).or_default();
            if is_aar {
                if entry.aar.is_some() {
                    return fail_at(inst);
                }
                entry.aar = Some(hdr.as_str());
            } else if is_ams {
                if entry.ams.is_some() {
                    return fail_at(inst);
                }
                entry.ams = Some(hdr.as_str());
            } else if is_seal {
                if entry.seal.is_some() {
                    return fail_at(inst);
                }
                entry.seal = Some(hdr.as_str());
            }
        }

        if sets.is_empty() {
            return ArcValidationResult {
                status: ArcChainValidation::None,
                highest_instance: 0,
            };
        }

        let max_i = *sets.keys().last().unwrap_or(&0);
        // Contiguous numbering check 1..=max_i.
        for expected in 1..=max_i {
            let Some(set) = sets.get(&expected) else {
                return fail_at(max_i);
            };
            if set.aar.is_none() || set.ams.is_none() || set.seal.is_none() {
                return fail_at(max_i);
            }
        }

        // Verify ARC-Seal chain from 1..=max_i.
        for inst in 1..=max_i {
            let Some(set) = sets.get(&inst) else {
                return fail_at(max_i);
            };
            let Some(seal_hdr) = set.seal else {
                return fail_at(max_i);
            };
            let seal_val = seal_hdr.split_once(':').map_or("", |(_, v)| v);
            let cv = extract_tag_value(seal_val, "cv")
                .unwrap_or_default()
                .to_ascii_lowercase();
            let expected_cv = if inst == 1 { "none" } else { "pass" };
            if cv != expected_cv {
                return fail_at(max_i);
            }

            let Some((alg, key_type, pub_bytes, sig_bytes)) =
                self.fetch_sig_material(seal_val).await
            else {
                return fail_at(max_i);
            };
            let seal_input = build_arc_seal_input(&sets, inst, seal_hdr);
            if verify_asymmetric_signature(&alg, &key_type, &pub_bytes, &seal_input, &sig_bytes)
                != AuthVerdict::Pass
            {
                return fail_at(max_i);
            }
        }

        // Verify the most recent ARC-Message-Signature (AMS) against body + headers.
        if let Some(latest_ams_hdr) = sets.get(&max_i).and_then(|s| s.ams) {
            let ams_val = latest_ams_hdr.split_once(':').map_or("", |(_, v)| v);
            let Some(bh_b64) = extract_tag_value(ams_val, "bh") else {
                return fail_at(max_i);
            };
            let Some(h_tag) = extract_tag_value(ams_val, "h") else {
                return fail_at(max_i);
            };
            let Ok(expected_bh) = decode_base64(&bh_b64) else {
                return fail_at(max_i);
            };
            let (hdr_canon, body_canon) = parse_canonicalization(
                extract_tag_value(ams_val, "c")
                    .as_deref()
                    .unwrap_or("relaxed/relaxed"),
            );
            let canon_body = canonicalize_body(body_raw, body_canon);
            let computed_bh = digest(&SHA256, &canon_body);
            if computed_bh.as_ref() != expected_bh.as_slice() {
                return fail_at(max_i);
            }

            let Some((alg, key_type, pub_bytes, sig_bytes)) =
                self.fetch_sig_material(ams_val).await
            else {
                return fail_at(max_i);
            };
            let signed_fields: Vec<String> = h_tag
                .split(':')
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            let ams_input = build_signing_input_with_sig_header(
                headers_raw,
                &signed_fields,
                hdr_canon,
                latest_ams_hdr,
            );
            if verify_asymmetric_signature(&alg, &key_type, &pub_bytes, &ams_input, &sig_bytes)
                != AuthVerdict::Pass
            {
                return fail_at(max_i);
            }
        }

        ArcValidationResult {
            status: ArcChainValidation::Pass,
            highest_instance: max_i,
        }
    }
}

#[async_trait]
impl MailProcessor for ArcValidator {
    fn id(&self) -> &'static str {
        "arc-validator"
    }

    async fn execute(
        &self,
        mail: Arc<Mail>,
        _ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
        let res = self.validate(mail.message.as_slice()).await;
        Ok((ProcessorOutcome::Continue, ProcessorOutput::Arc(res.status)))
    }
}

impl ArcValidator {
    async fn fetch_sig_material(
        &self,
        tag_val: &str,
    ) -> Option<(String, String, Vec<u8>, Vec<u8>)> {
        let alg = extract_tag_value(tag_val, "a")?.to_ascii_lowercase();
        let d = extract_tag_value(tag_val, "d")?;
        let s = extract_tag_value(tag_val, "s")?;
        let b_b64 = extract_tag_value(tag_val, "b")?;
        let sig_bytes = decode_base64(&b_b64).ok()?;

        let qname = format!("{s}._domainkey.{d}");
        let host = Hostname::parse_dns_record_name(&qname).ok()?;
        let txts = self.dns.lookup_txt(&host).await.ok()?;
        let key_rec = txts.into_iter().find(|t| t.contains("p="))?;
        let pub_b64 = extract_tag_value(&key_rec, "p")?;
        if pub_b64.is_empty() {
            return None;
        }
        let key_type = extract_tag_value(&key_rec, "k")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_else(|| "rsa".to_string());
        let pub_bytes = decode_base64(&pub_b64).ok()?;
        Some((alg, key_type, pub_bytes, sig_bytes))
    }
}

fn fail_at(highest_instance: u32) -> ArcValidationResult {
    ArcValidationResult {
        status: ArcChainValidation::Fail,
        highest_instance,
    }
}

fn build_arc_seal_input(
    sets: &BTreeMap<u32, ArcSet<'_>>,
    upto: u32,
    current_seal: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    for i in 1..=upto {
        if let Some(set) = sets.get(&i) {
            if let Some(aar) = set.aar {
                out.extend_from_slice(canonicalize_header_line(aar, Canon::Relaxed).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            if let Some(ams) = set.ams {
                out.extend_from_slice(canonicalize_header_line(ams, Canon::Relaxed).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            if i < upto {
                if let Some(seal) = set.seal {
                    out.extend_from_slice(
                        canonicalize_header_line(seal, Canon::Relaxed).as_bytes(),
                    );
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
    }
    let stripped = strip_dkim_b_value(current_seal);
    out.extend_from_slice(canonicalize_header_line(&stripped, Canon::Relaxed).as_bytes());
    out
}

/// Cryptographic RFC 8617 ARC sealer emitting chained `ARC-Seal`,
/// `ARC-Message-Signature`, and `ARC-Authentication-Results` header sets.
pub struct ArcSealer {
    authserv_id: Hostname,
    domain: Hostname,
    selector: String,
    algorithm: DkimAlgorithm,
    pkcs8_der: SecretBox<Vec<u8>>,
}

impl std::fmt::Debug for ArcSealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArcSealer")
            .field("authserv_id", &self.authserv_id)
            .field("domain", &self.domain)
            .field("selector", &self.selector)
            .field("algorithm", &self.algorithm)
            .field("pkcs8_der", &"[REDACTED]")
            .finish()
    }
}

impl ArcSealer {
    /// Creates an [`ArcSealer`] from raw PKCS#8 DER private key bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if `selector` is invalid or the key fails validation.
    pub fn from_pkcs8_der(
        authserv_id: Hostname,
        domain: Hostname,
        selector: impl Into<String>,
        algorithm: DkimAlgorithm,
        pkcs8_der: Vec<u8>,
    ) -> Result<Self, DomainError> {
        let selector = selector.into().trim().to_ascii_lowercase();
        let _ = Hostname::parse_dns_record_name(&format!("{selector}._domainkey.{domain}"))?;
        validate_pkcs8_key(algorithm, &pkcs8_der)?;
        Ok(Self {
            authserv_id,
            domain,
            selector,
            algorithm,
            pkcs8_der: SecretBox::new(Box::new(pkcs8_der)),
        })
    }

    /// Creates an [`ArcSealer`] from a PKCS#8 PEM private key string.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if PEM extraction or key validation fails.
    pub fn from_pkcs8_pem(
        authserv_id: Hostname,
        domain: Hostname,
        selector: impl Into<String>,
        algorithm: DkimAlgorithm,
        pem: &str,
    ) -> Result<Self, DomainError> {
        let der = extract_pem_private_key(pem).ok_or_else(|| DomainError::InvalidHostname {
            input: "PEM".to_string(),
            reason: "no valid PKCS#8 PRIVATE KEY block found in PEM",
        })?;
        Self::from_pkcs8_der(authserv_id, domain, selector, algorithm, der)
    }

    /// Seals `raw_message` as the next ARC instance (`prior.highest_instance + 1`)
    /// and returns the sealed message bytes with `ARC-Seal`, `ARC-Message-Signature`,
    /// and `ARC-Authentication-Results` prepended.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if the chain exceeds [`MAX_ARC_INSTANCE`] or signing fails.
    pub fn seal_message(
        &self,
        raw_message: &[u8],
        prior: &ArcValidationResult,
        auth_results_summary: &str,
        now_unix_secs: i64,
    ) -> Result<Vec<u8>, DomainError> {
        let instance = prior.highest_instance.saturating_add(1);
        if instance > MAX_ARC_INSTANCE {
            return Err(DomainError::Storage {
                retryable: false,
                message: format!(
                    "arc-seal: ARC chain exceeds maximum instance limit ({MAX_ARC_INSTANCE})"
                ),
            });
        }

        let (headers_raw, body_raw) = split_headers_and_body(raw_message);
        let existing_headers = split_header_lines(headers_raw);
        let mut prior_sets: BTreeMap<u32, ArcSet<'_>> = BTreeMap::new();
        for hdr in &existing_headers {
            if let Some((name, val)) = hdr.split_once(':') {
                let n = name.trim();
                let inst = extract_tag_value(val, "i").and_then(|v| v.parse::<u32>().ok());
                if let Some(i) = inst {
                    let e = prior_sets.entry(i).or_default();
                    if n.eq_ignore_ascii_case("ARC-Authentication-Results") {
                        e.aar = Some(hdr.as_str());
                    } else if n.eq_ignore_ascii_case("ARC-Message-Signature") {
                        e.ams = Some(hdr.as_str());
                    } else if n.eq_ignore_ascii_case("ARC-Seal") {
                        e.seal = Some(hdr.as_str());
                    }
                }
            }
        }

        let aar_line = format!(
            "ARC-Authentication-Results: i={instance}; {}; {}",
            self.authserv_id,
            auth_results_summary.trim()
        );

        let canon_body = canonicalize_body(body_raw, Canon::Relaxed);
        let bh_b64 = encode_base64(digest(&SHA256, &canon_body).as_ref());
        let h_list: Vec<String> = ["from", "to", "subject", "date", "message-id"]
            .iter()
            .filter(|f| {
                existing_headers.iter().any(|h| {
                    h.split_once(':')
                        .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(f))
                })
            })
            .map(|s| (*s).to_string())
            .collect();
        let h_list = if h_list.is_empty() {
            vec!["from".to_string()]
        } else {
            h_list
        };
        let h_tag = h_list.join(":");

        let ams_stub = format!(
            "ARC-Message-Signature: i={instance}; a={}; c=relaxed/relaxed; d={}; s={}; t={now_unix_secs}; h={h_tag}; bh={bh_b64}; b=",
            self.algorithm.as_tag(),
            self.domain,
            self.selector,
        );
        let ams_input =
            build_signing_input_with_sig_header(headers_raw, &h_list, Canon::Relaxed, &ams_stub);
        let ams_sig = sign_bytes(self.algorithm, self.pkcs8_der.expose_secret(), &ams_input)?;
        let ams_line = format!("{ams_stub}{}", encode_base64(&ams_sig));

        let seal_stub = format!(
            "ARC-Seal: i={instance}; a={}; cv={}; d={}; s={}; t={now_unix_secs}; b=",
            self.algorithm.as_tag(),
            prior.status.as_tag(),
            self.domain,
            self.selector,
        );
        prior_sets.insert(
            instance,
            ArcSet {
                aar: Some(aar_line.as_str()),
                ams: Some(ams_line.as_str()),
                seal: Some(seal_stub.as_str()),
            },
        );
        let seal_input = build_arc_seal_input(&prior_sets, instance, &seal_stub);
        let seal_sig = sign_bytes(self.algorithm, self.pkcs8_der.expose_secret(), &seal_input)?;
        let seal_line = format!("{seal_stub}{}", encode_base64(&seal_sig));

        let mut out = Vec::with_capacity(
            seal_line.len() + ams_line.len() + aar_line.len() + raw_message.len() + 16,
        );
        out.extend_from_slice(seal_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(ams_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(aar_line.as_bytes());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(raw_message);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MxRecord;
    use async_trait::async_trait;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::HashMap;
    use std::net::IpAddr;

    struct StaticDns {
        txt: HashMap<String, Vec<String>>,
    }

    #[async_trait]
    impl DnsResolver for StaticDns {
        async fn lookup_mx(&self, _domain: &Hostname) -> Result<Vec<MxRecord>, DomainError> {
            Ok(vec![])
        }
        async fn lookup_txt(&self, domain: &Hostname) -> Result<Vec<String>, DomainError> {
            Ok(self.txt.get(domain.as_str()).cloned().unwrap_or_default())
        }
        async fn lookup_ips(&self, _host: &Hostname) -> Result<Vec<IpAddr>, DomainError> {
            Ok(vec![])
        }
    }

    #[tokio::test]
    async fn arc_two_hop_seal_validates_and_detects_tampering(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| DomainError::NotFound("rng".to_string()))?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| DomainError::NotFound("kp".to_string()))?;
        let dns_key = format!(
            "v=DKIM1; k=ed25519; p={}",
            encode_base64(kp.public_key().as_ref())
        );

        let mut txt = HashMap::new();
        txt.insert(
            "arc1._domainkey.relay1.example".to_string(),
            vec![dns_key.clone()],
        );
        txt.insert("arc2._domainkey.list.example".to_string(), vec![dns_key]);
        let validator = ArcValidator::new(Arc::new(StaticDns { txt }));

        let sealer1 = ArcSealer::from_pkcs8_der(
            Hostname::parse("mx1.relay1.example")?,
            Hostname::parse("relay1.example")?,
            "arc1",
            DkimAlgorithm::Ed25519Sha256,
            pkcs8.as_ref().to_vec(),
        )?;
        let sealer2 = ArcSealer::from_pkcs8_der(
            Hostname::parse("mx.list.example")?,
            Hostname::parse("list.example")?,
            "arc2",
            DkimAlgorithm::Ed25519Sha256,
            pkcs8.as_ref().to_vec(),
        )?;

        let original = b"From: alice@sender.example\r\nTo: list@list.example\r\nSubject: RFC 8617\r\n\r\nHello ARC!\r\n";
        let initial = validator.validate(original).await;
        assert_eq!(initial.status, ArcChainValidation::None);

        let hop1 =
            sealer1.seal_message(original, &initial, "spf=pass; dkim=pass", 1_766_800_001)?;
        let v1 = validator.validate(&hop1).await;
        assert_eq!(v1.status, ArcChainValidation::Pass);
        assert_eq!(v1.highest_instance, 1);

        let hop2 = sealer2.seal_message(&hop1, &v1, "arc=pass; spf=pass", 1_766_800_002)?;
        let v2 = validator.validate(&hop2).await;
        assert_eq!(v2.status, ArcChainValidation::Pass);
        assert_eq!(v2.highest_instance, 2);

        // Tampering the body must fail ARC validation.
        let tampered = String::from_utf8_lossy(&hop2).replace("Hello ARC!", "Evil ARC!!");
        let v_bad = validator.validate(tampered.as_bytes()).await;
        assert_eq!(v_bad.status, ArcChainValidation::Fail);

        // 3rd hop continues chain cleanly.
        let hop3 = sealer1.seal_message(&hop2, &v2, "arc=pass", 1_766_800_003)?;
        let v3 = validator.validate(&hop3).await;
        assert_eq!(v3.status, ArcChainValidation::Pass);
        assert_eq!(v3.highest_instance, 3);

        // Discontinuous chain (i=1 missing) must fail.
        let gap = String::from_utf8_lossy(&hop2).replace("i=1;", "i=9;");
        assert_eq!(
            validator.validate(gap.as_bytes()).await.status,
            ArcChainValidation::Fail
        );

        // Wrong cv= on i=1 must fail.
        let bad_cv = String::from_utf8_lossy(&hop1).replace("cv=none", "cv=pass");
        assert_eq!(
            validator.validate(bad_cv.as_bytes()).await.status,
            ArcChainValidation::Fail
        );
        Ok(())
    }
}
