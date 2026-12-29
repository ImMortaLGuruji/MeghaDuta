//! Cryptographic DKIM signature verification (`RingDkimVerifier`) supporting
//! RFC 6376 / RFC 8301 (`rsa-sha256`) and RFC 8463 (`ed25519-sha256`).
//!
//! Uses `ring` exclusively (zero `unsafe` code) with exact RFC 6376 `simple` and
//! `relaxed` header/body canonicalization, SHA-256 `bh=` digest checks, and
//! ASN.1 `SubjectPublicKeyInfo` unwrapping for RSA DNS public keys.

use ring::digest::{digest, SHA256};
use ring::signature::{UnparsedPublicKey, ED25519, RSA_PKCS1_2048_8192_SHA256};

use crate::auth_processors::DkimSignatureVerifier;
use crate::{AuthVerdict, Mail};

/// Cryptographic [`DkimSignatureVerifier`] powered by `ring`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RingDkimVerifier;

impl RingDkimVerifier {
    /// Creates a new [`RingDkimVerifier`].
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Canon {
    Simple,
    Relaxed,
}

impl DkimSignatureVerifier for RingDkimVerifier {
    fn verify_signature(
        &self,
        mail: &Mail,
        dkim_header: &str,
        dns_key_record: &str,
    ) -> AuthVerdict {
        let Some(alg) = extract_tag_value(dkim_header, "a").map(|v| v.to_ascii_lowercase()) else {
            return AuthVerdict::PermError;
        };
        let Some(bh_b64) = extract_tag_value(dkim_header, "bh") else {
            return AuthVerdict::PermError;
        };
        let Some(b_b64) = extract_tag_value(dkim_header, "b") else {
            return AuthVerdict::PermError;
        };
        let Some(h_tag) = extract_tag_value(dkim_header, "h") else {
            return AuthVerdict::PermError;
        };
        let Some(pub_b64) = extract_tag_value(dns_key_record, "p") else {
            return AuthVerdict::Fail;
        };
        if pub_b64.is_empty() {
            // Revoked key (RFC 6376 §3.6.1).
            return AuthVerdict::Fail;
        }
        let key_type = extract_tag_value(dns_key_record, "k")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_else(|| "rsa".to_string());

        let (hdr_canon, body_canon) = parse_canonicalization(
            extract_tag_value(dkim_header, "c")
                .as_deref()
                .unwrap_or("simple/simple"),
        );

        let Ok(expected_bh) = decode_base64(&bh_b64) else {
            return AuthVerdict::PermError;
        };
        let Ok(sig_bytes) = decode_base64(&b_b64) else {
            return AuthVerdict::PermError;
        };
        let Ok(pub_bytes) = decode_base64(&pub_b64) else {
            return AuthVerdict::Fail;
        };

        let raw = mail.message.as_slice();
        let (headers_raw, body_raw) = split_headers_and_body(raw);

        // 1. Canonicalize body and verify SHA-256 bh= digest.
        let canon_body = canonicalize_body(body_raw, body_canon);
        let computed_bh = digest(&SHA256, &canon_body);
        if computed_bh.as_ref() != expected_bh.as_slice() {
            return AuthVerdict::Fail;
        }

        // 2. Canonicalize signed headers (bottom-up per RFC 6376 §5.4.2) + DKIM-Signature with empty b=.
        let signed_fields: Vec<String> = h_tag
            .split(':')
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if signed_fields.is_empty() {
            return AuthVerdict::PermError;
        }
        let all_headers = split_header_lines(headers_raw);
        let target_b = b_b64.replace(|c: char| c.is_ascii_whitespace(), "");
        let matching_hdr = all_headers.iter().find(|h| {
            let Some((name, val)) = h.split_once(':') else {
                return false;
            };
            name.trim().eq_ignore_ascii_case("dkim-signature")
                && extract_tag_value(val, "b")
                    .map(|b| b.replace(|c: char| c.is_ascii_whitespace(), ""))
                    .as_deref()
                    == Some(target_b.as_str())
        });
        let signing_input = match matching_hdr {
            Some(sig_raw) => {
                build_signing_input_with_sig_header(headers_raw, &signed_fields, hdr_canon, sig_raw)
            }
            None => {
                let Some(si) = build_signing_input(headers_raw, &signed_fields, hdr_canon) else {
                    return AuthVerdict::Fail;
                };
                si
            }
        };

        // 3. Verify asymmetric signature over signing_input.
        verify_asymmetric_signature(&alg, &key_type, &pub_bytes, &signing_input, &sig_bytes)
    }
}

/// Verifies an asymmetric DKIM or ARC signature using `ring`.
pub(crate) fn verify_asymmetric_signature(
    alg: &str,
    key_type: &str,
    pub_bytes: &[u8],
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> AuthVerdict {
    match alg {
        "rsa-sha256" => {
            if key_type != "rsa" {
                return AuthVerdict::Fail;
            }
            let pkcs1_key = unwrap_rsa_spki(pub_bytes).unwrap_or(pub_bytes);
            let verifier = UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pkcs1_key);
            if verifier.verify(signing_input, sig_bytes).is_ok() {
                AuthVerdict::Pass
            } else {
                AuthVerdict::Fail
            }
        }
        "ed25519-sha256" => {
            if key_type != "ed25519" || pub_bytes.len() != 32 {
                return AuthVerdict::Fail;
            }
            let verifier = UnparsedPublicKey::new(&ED25519, pub_bytes);
            if verifier.verify(signing_input, sig_bytes).is_ok() {
                AuthVerdict::Pass
            } else {
                AuthVerdict::Fail
            }
        }
        _ => AuthVerdict::PermError,
    }
}

pub(crate) fn parse_canonicalization(raw: &str) -> (Canon, Canon) {
    let lower = raw.trim().to_ascii_lowercase();
    let (h, b) = match lower.split_once('/') {
        Some((h, b)) => (h, b),
        None => (lower.as_str(), "simple"),
    };
    let hc = if h == "relaxed" {
        Canon::Relaxed
    } else {
        Canon::Simple
    };
    let bc = if b == "relaxed" {
        Canon::Relaxed
    } else {
        Canon::Simple
    };
    (hc, bc)
}

pub(crate) fn split_headers_and_body(raw: &[u8]) -> (&[u8], &[u8]) {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else {
        (raw, b"")
    }
}

/// Canonicalizes a message body per RFC 6376 §3.4.3 (`simple`) and §3.4.4 (`relaxed`).
pub(crate) fn canonicalize_body(body: &[u8], canon: Canon) -> Vec<u8> {
    match canon {
        Canon::Simple => {
            if body.is_empty() {
                return b"\r\n".to_vec();
            }
            let mut lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
            // Remove trailing empty slice created by final LF.
            if lines.last().is_some_and(|l| l.is_empty()) {
                lines.pop();
            }
            while lines.last().is_some_and(|l| l.iter().all(|&b| b == b'\r')) {
                lines.pop();
            }
            if lines.is_empty() {
                return b"\r\n".to_vec();
            }
            let mut out = Vec::with_capacity(body.len() + 2);
            for line in lines {
                let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
                out.extend_from_slice(trimmed);
                out.extend_from_slice(b"\r\n");
            }
            out
        }
        Canon::Relaxed => {
            if body.is_empty() {
                return Vec::new();
            }
            let mut raw_lines: Vec<&[u8]> = body.split(|&b| b == b'\n').collect();
            if raw_lines.last().is_some_and(|l| l.is_empty()) {
                raw_lines.pop();
            }
            let mut lines: Vec<Vec<u8>> = Vec::with_capacity(raw_lines.len());
            for line in raw_lines {
                let no_cr = line.strip_suffix(b"\r").unwrap_or(line);
                let mut trimmed = no_cr;
                while let Some(&last) = trimmed.last() {
                    if last == b' ' || last == b'\t' {
                        trimmed = &trimmed[..trimmed.len() - 1];
                    } else {
                        break;
                    }
                }
                let mut collapsed = Vec::with_capacity(trimmed.len());
                let mut in_wsp = false;
                for &b in trimmed {
                    if b == b' ' || b == b'\t' {
                        if !in_wsp {
                            collapsed.push(b' ');
                            in_wsp = true;
                        }
                    } else {
                        collapsed.push(b);
                        in_wsp = false;
                    }
                }
                lines.push(collapsed);
            }
            while lines.last().is_some_and(Vec::is_empty) {
                lines.pop();
            }
            let mut out = Vec::with_capacity(body.len());
            for line in lines {
                out.extend_from_slice(&line);
                out.extend_from_slice(b"\r\n");
            }
            out
        }
    }
}

pub(crate) fn split_header_lines(headers_raw: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(headers_raw);
    let mut headers: Vec<String> = Vec::new();
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                last.push_str("\r\n");
                last.push_str(line);
            }
        } else {
            headers.push(line.to_string());
        }
    }
    headers
}

pub(crate) fn canonicalize_header_line(raw_header: &str, canon: Canon) -> String {
    match canon {
        Canon::Simple => raw_header.to_string(),
        Canon::Relaxed => {
            let Some((name, val)) = raw_header.split_once(':') else {
                return raw_header.to_string();
            };
            let norm_name = name.trim().to_ascii_lowercase();
            let unfolded = val.replace("\r\n", " ");
            let mut collapsed = String::with_capacity(unfolded.len());
            let mut in_wsp = false;
            for ch in unfolded.chars() {
                if ch == ' ' || ch == '\t' {
                    if !in_wsp {
                        collapsed.push(' ');
                        in_wsp = true;
                    }
                } else {
                    collapsed.push(ch);
                    in_wsp = false;
                }
            }
            format!("{norm_name}:{}", collapsed.trim())
        }
    }
}

pub(crate) fn strip_dkim_b_value(raw_header: &str) -> String {
    let lower = raw_header.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        // Locate `b=` preceded by `;`, `:`, or whitespace.
        if bytes[pos] == b'b' {
            let prev_ok =
                pos == 0 || matches!(bytes[pos - 1], b';' | b':' | b' ' | b'\t' | b'\r' | b'\n');
            if prev_ok {
                let mut eq = pos + 1;
                while eq < bytes.len() && (bytes[eq] == b' ' || bytes[eq] == b'\t') {
                    eq += 1;
                }
                if eq < bytes.len() && bytes[eq] == b'=' {
                    let val_start = eq + 1;
                    let val_end = raw_header[val_start..]
                        .find(';')
                        .map_or(raw_header.len(), |off| val_start + off);
                    let mut out = String::with_capacity(raw_header.len());
                    out.push_str(&raw_header[..val_start]);
                    out.push_str(&raw_header[val_end..]);
                    return out;
                }
            }
        }
        pos += 1;
    }
    raw_header.to_string()
}

pub(crate) fn build_signing_input(
    headers_raw: &[u8],
    signed_fields: &[String],
    hdr_canon: Canon,
) -> Option<Vec<u8>> {
    build_signing_input_for_header(headers_raw, signed_fields, hdr_canon, "dkim-signature")
}

pub(crate) fn build_signing_input_for_header(
    headers_raw: &[u8],
    signed_fields: &[String],
    hdr_canon: Canon,
    signature_header_name: &str,
) -> Option<Vec<u8>> {
    let all_headers = split_header_lines(headers_raw);
    let sig_raw = all_headers.iter().find(|h| {
        h.split_once(':')
            .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(signature_header_name))
    })?;
    Some(build_signing_input_with_sig_header(
        headers_raw,
        signed_fields,
        hdr_canon,
        sig_raw,
    ))
}

pub(crate) fn build_signing_input_with_sig_header(
    headers_raw: &[u8],
    signed_fields: &[String],
    hdr_canon: Canon,
    sig_raw: &str,
) -> Vec<u8> {
    let all_headers = split_header_lines(headers_raw);
    let mut used = vec![false; all_headers.len()];
    let mut out = Vec::new();

    for field in signed_fields {
        // Bottom-up match per RFC 6376 §5.4.2.
        if let Some((idx, raw_hdr)) = all_headers.iter().enumerate().rev().find(|(idx, h)| {
            !used[*idx]
                && h.split_once(':')
                    .is_some_and(|(n, _)| n.trim().eq_ignore_ascii_case(field))
        }) {
            used[idx] = true;
            out.extend_from_slice(canonicalize_header_line(raw_hdr, hdr_canon).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }

    // Append the exact signature header with empty b= value and NO trailing CRLF.
    let stripped = strip_dkim_b_value(sig_raw);
    out.extend_from_slice(canonicalize_header_line(&stripped, hdr_canon).as_bytes());
    out
}

pub(crate) fn extract_tag_value(raw: &str, tag: &str) -> Option<String> {
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case(tag) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Encodes bytes using standard RFC 4648 Base64.
pub(crate) fn encode_base64(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TBL[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TBL[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 Base64, ignoring ASCII whitespace.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, ()> {
    let filtered: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if filtered.is_empty() {
        return Ok(Vec::new());
    }
    #[allow(clippy::manual_is_multiple_of)]
    if filtered.len() % 4 != 0 {
        return Err(());
    }
    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    #[allow(clippy::chunks_exact_to_as_chunks)]
    for chunk in filtered.chunks_exact(4) {
        let a = b64_val(chunk[0])?;
        let b = b64_val(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(b64_val(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(b64_val(chunk[3])?)
        };
        out.push((a << 2) | (b >> 4));
        if let Some(cv) = c {
            out.push((b << 4) | (cv >> 2));
            if let Some(dv) = d {
                out.push((cv << 6) | dv);
            }
        } else if d.is_some() {
            return Err(());
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, ()> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(()),
    }
}

/// Extracts the inner PKCS#1 `RSAPublicKey` bytes from a DER `SubjectPublicKeyInfo` wrapper.
fn unwrap_rsa_spki(der: &[u8]) -> Option<&[u8]> {
    let (_, outer_body) = read_der_tlv(der, 0x30)?;
    // Skip AlgorithmIdentifier SEQUENCE.
    let (after_alg, _) = read_der_tlv(outer_body, 0x30)?;
    // Read BIT STRING containing unused-bits byte (0x00) + inner RSAPublicKey.
    let (_, bit_string_body) = read_der_tlv(after_alg, 0x03)?;
    if bit_string_body.first().copied() != Some(0) {
        return None;
    }
    let inner = &bit_string_body[1..];
    if inner.first().copied() == Some(0x30) {
        Some(inner)
    } else {
        None
    }
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if input.first().copied()? != expected_tag {
        return None;
    }
    let len_byte = *input.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = input.get(2..2 + count)?;
        let mut val = 0usize;
        for &b in len_slice {
            val = val.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (val, 2 + count)
    };
    let body = input.get(hdr_len..hdr_len.checked_add(len)?)?;
    let rest = input.get(hdr_len + len..)?;
    Some((rest, body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EmailAddress, Envelope, ForwardPath, Hostname, Message, ReversePath};
    use bytes::Bytes;
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};

    #[test]
    fn ed25519_dkim_sign_verify_and_tamper_detection() -> Result<(), Box<dyn std::error::Error>> {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| crate::DomainError::NotFound("rng".to_string()))?;
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
            .map_err(|_| crate::DomainError::NotFound("kp".to_string()))?;
        let pub_b64 = encode_base64(kp.public_key().as_ref());
        let dns_key = format!("v=DKIM1; k=ed25519; p={pub_b64}");

        let body = b"Hello DKIM   world!\r\n\r\n";
        let canon_body = canonicalize_body(body, Canon::Relaxed);
        let bh_b64 = encode_base64(digest(&SHA256, &canon_body).as_ref());

        let header_stub = format!(
            "DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=ed1; h=from:subject; bh={bh_b64}; b="
        );
        let base_headers = b"From: alice@example.org\r\nSubject: Signed   Test\r\n";
        let mut raw_stub = Vec::new();
        raw_stub.extend_from_slice(base_headers);
        raw_stub.extend_from_slice(header_stub.as_bytes());
        let signing_input = build_signing_input(
            &raw_stub,
            &["from".to_string(), "subject".to_string()],
            Canon::Relaxed,
        )
        .ok_or_else(|| crate::DomainError::NotFound("signing input".to_string()))?;
        let sig = kp.sign(&signing_input);
        let b_b64 = encode_base64(sig.as_ref());

        let full_msg = format!(
            "From: alice@example.org\r\nSubject: Signed   Test\r\nDKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=ed1; h=from:subject; bh={bh_b64}; b={b_b64}\r\n\r\nHello DKIM   world!\r\n\r\n"
        );
        let dkim_val = format!(
            "v=1; a=ed25519-sha256; c=relaxed/relaxed; d=example.org; s=ed1; h=from:subject; bh={bh_b64}; b={b_b64}"
        );
        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@example.org")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@local.test")?)],
            Hostname::parse("mx.example.org")?,
            100,
        )?;
        let mail = Mail::new(
            env.clone(),
            Message::from_bytes(Bytes::from(full_msg.clone())),
        );
        let verifier = RingDkimVerifier::new();
        assert_eq!(
            verifier.verify_signature(&mail, &dkim_val, &dns_key),
            AuthVerdict::Pass
        );

        // Tamper 1 byte of body -> Fail
        let tampered_body = full_msg.replace("Hello DKIM", "HellX DKIM");
        let mail_bad_body = Mail::new(env.clone(), Message::from_bytes(Bytes::from(tampered_body)));
        assert_eq!(
            verifier.verify_signature(&mail_bad_body, &dkim_val, &dns_key),
            AuthVerdict::Fail
        );

        // Tamper 1 byte of Subject -> Fail
        let tampered_hdr = full_msg.replace("Signed   Test", "Signed   Evil");
        let mail_bad_hdr = Mail::new(env, Message::from_bytes(Bytes::from(tampered_hdr)));
        assert_eq!(
            verifier.verify_signature(&mail_bad_hdr, &dkim_val, &dns_key),
            AuthVerdict::Fail
        );

        Ok(())
    }
}
