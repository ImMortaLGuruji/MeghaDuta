//! Streaming/zero-allocation-friendly Base64, Quoted-Printable, and RFC 2047 decoders.

use bytes::{Bytes, BytesMut};

use crate::MimeError;

/// Decodes a Base64-encoded MIME body per RFC 2045 §6.8, ignoring ASCII whitespace (`\r`, `\n`, ` `, `\t`).
///
/// # Errors
///
/// Returns [`MimeError::DecodeError`] if invalid Base64 characters or malformed padding are found.
pub fn decode_base64(input: &[u8]) -> Result<Bytes, MimeError> {
    let mut out = BytesMut::with_capacity((input.len() / 4) * 3 + 3);
    let mut buf = [0u8; 4];
    let mut count = 0usize;
    let mut pad_count = 0usize;
    let mut seen_padding = false;

    for &b in input {
        if b == b'\r' || b == b'\n' || b == b' ' || b == b'\t' {
            continue;
        }
        if b == b'=' {
            seen_padding = true;
            buf[count] = 0;
            count += 1;
            pad_count += 1;
            if pad_count > 2 {
                return Err(MimeError::DecodeError(
                    "excessive '=' padding in base64 stream".to_string(),
                ));
            }
        } else {
            if seen_padding {
                return Err(MimeError::DecodeError(
                    "non-padding base64 character after '='".to_string(),
                ));
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => {
                    return Err(MimeError::DecodeError(format!(
                        "invalid base64 byte 0x{b:02x}"
                    )));
                }
            };
            buf[count] = val;
            count += 1;
        }

        if count == 4 {
            let n = ((u32::from(buf[0])) << 18)
                | ((u32::from(buf[1])) << 12)
                | ((u32::from(buf[2])) << 6)
                | u32::from(buf[3]);

            out.extend_from_slice(&[((n >> 16) & 0xff) as u8]);
            if pad_count < 2 {
                out.extend_from_slice(&[((n >> 8) & 0xff) as u8]);
            }
            if pad_count == 0 {
                out.extend_from_slice(&[(n & 0xff) as u8]);
            }
            count = 0;
            pad_count = 0;
        }
    }

    if count != 0 {
        return Err(MimeError::DecodeError(
            "truncated base64 quantum at end of stream".to_string(),
        ));
    }

    Ok(out.freeze())
}

/// Decodes a Quoted-Printable MIME body per RFC 2045 §6.7.
///
/// Handles `=\r\n` soft line breaks and `=XX` hexadecimal octets.
///
/// # Errors
///
/// Returns [`MimeError::DecodeError`] if a `=` escape is truncated or has invalid hex digits.
pub fn decode_quoted_printable(input: &[u8]) -> Result<Bytes, MimeError> {
    let mut out = BytesMut::with_capacity(input.len());
    let mut i = 0usize;

    while i < input.len() {
        let b = input[i];
        if b == b'=' {
            if i + 2 < input.len() && input[i + 1] == b'\r' && input[i + 2] == b'\n' {
                // Soft line break: skip `=\r\n`
                i += 3;
                continue;
            }
            if i + 1 < input.len() && input[i + 1] == b'\n' {
                // Tolerate soft LF in decoded QP
                i += 2;
                continue;
            }
            if i + 2 >= input.len() {
                return Err(MimeError::DecodeError(
                    "truncated quoted-printable escape at end of input".to_string(),
                ));
            }
            let hi = hex_nibble(input[i + 1])?;
            let lo = hex_nibble(input[i + 2])?;
            out.extend_from_slice(&[(hi << 4) | lo]);
            i += 3;
        } else {
            out.extend_from_slice(&[b]);
            i += 1;
        }
    }

    Ok(out.freeze())
}

fn hex_nibble(b: u8) -> Result<u8, MimeError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(MimeError::DecodeError(format!(
            "invalid hex digit 0x{b:02x} in quoted-printable escape"
        ))),
    }
}

/// Decodes RFC 2047 encoded-words (`=?charset?B|Q?text?=`) in header values.
///
/// Unrecognized or malformed encoded-words are preserved verbatim so header
/// inspection never fails destructively.
#[must_use]
pub fn decode_rfc2047_words(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find("=?") {
        result.push_str(&rest[..start]);
        let after_start = &rest[start + 2..];
        if let Some(end) = after_start.find("?=") {
            let word = &after_start[..end];
            if let Some(decoded) = try_decode_single_word(word) {
                result.push_str(&decoded);
                rest = &after_start[end + 2..];
                continue;
            }
        }
        result.push_str("=?");
        rest = after_start;
    }

    result.push_str(rest);
    result
}

fn try_decode_single_word(word: &str) -> Option<String> {
    let mut parts = word.splitn(3, '?');
    let charset = parts.next()?;
    let encoding = parts.next()?;
    let payload = parts.next()?;

    if !charset.eq_ignore_ascii_case("utf-8") && !charset.eq_ignore_ascii_case("us-ascii") {
        return None;
    }

    let bytes = if encoding.eq_ignore_ascii_case("B") {
        decode_base64(payload.as_bytes()).ok()?
    } else if encoding.eq_ignore_ascii_case("Q") {
        let normalized: Vec<u8> = payload
            .bytes()
            .map(|b| if b == b'_' { b' ' } else { b })
            .collect();
        decode_quoted_printable(&normalized).ok()?
    } else {
        return None;
    };

    String::from_utf8(bytes.to_vec()).ok()
}
