//! Bounded, zero-copy-body RFC 2045–2049 recursive MIME parser.

use bytes::Bytes;
use meghaduta_domain::Message;
use memchr::memchr;

use crate::{ContentType, Header, MimeError, MimePart, MimeTree, PartBody, TransferEncoding};

/// Maximum line length in octets including `\r\n` (RFC 5321 §4.5.3.1.6).
pub const MAX_LINE_LEN: usize = 1000;
/// Maximum total header block size in bytes (64 KB).
pub const MAX_HEADER_BLOCK_BYTES: usize = 65_536;
/// Maximum MIME `multipart/*` recursion depth.
pub const MAX_MIME_DEPTH: usize = 10;
/// Maximum total MIME parts per message.
pub const MAX_MIME_PARTS: usize = 1000;

/// Streaming/bounded RFC 2045–2049 MIME parser with strict anti-DoS ceilings.
#[derive(Debug, Clone)]
pub struct MimeParser {
    /// Maximum allowed line length in octets (including CRLF).
    pub max_line_len: usize,
    /// Maximum allowed header block size in bytes.
    pub max_header_block_bytes: usize,
    /// Maximum allowed `multipart/*` nesting depth.
    pub max_depth: usize,
    /// Maximum allowed total MIME parts.
    pub max_parts: usize,
}

impl Default for MimeParser {
    fn default() -> Self {
        Self {
            max_line_len: MAX_LINE_LEN,
            max_header_block_bytes: MAX_HEADER_BLOCK_BYTES,
            max_depth: MAX_MIME_DEPTH,
            max_parts: MAX_MIME_PARTS,
        }
    }
}

impl MimeParser {
    /// Creates a [`MimeParser`] with the normative MeghaDūta anti-DoS limits.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a domain [`Message`] into a typed [`MimeTree`].
    ///
    /// # Errors
    ///
    /// Returns [`MimeError`] if any RFC syntax or anti-DoS bound is violated.
    pub fn parse_message(&self, message: &Message) -> Result<MimeTree, MimeError> {
        self.parse(message.as_bytes())
    }

    /// Parses raw RFC 5322 / MIME [`Bytes`] into a typed [`MimeTree`].
    ///
    /// # Errors
    ///
    /// Returns [`MimeError`] if line lengths, header block size, depth, part count,
    /// line endings, NUL bytes, or duplicate `From:` invariants are violated.
    pub fn parse(&self, raw: Bytes) -> Result<MimeTree, MimeError> {
        self.scan_line_invariants(&raw)?;
        let mut state = ParseState {
            total_parts: 0,
            max_depth_seen: 1,
        };
        let root = self.parse_part(&raw, 1, true, &mut state)?;
        Ok(MimeTree {
            root,
            total_parts: state.total_parts,
            max_depth: state.max_depth_seen,
        })
    }

    /// Scans the entire raw byte stream using `memchr` to enforce:
    /// - Zero `NUL` (`0x00`) bytes.
    /// - Strict `<CRLF>` line endings (rejecting bare `<LF>` and bare `<CR>`).
    /// - Line length `<= max_line_len` (1,000 octets including `\r\n`).
    fn scan_line_invariants(&self, raw: &[u8]) -> Result<(), MimeError> {
        if memchr(0, raw).is_some() {
            return Err(MimeError::NulByteNotAllowed);
        }

        let mut line_start = 0usize;
        let mut i = 0usize;
        while i < raw.len() {
            match raw[i] {
                b'\r' => {
                    if i + 1 >= raw.len() || raw[i + 1] != b'\n' {
                        return Err(MimeError::InvalidLineEnding);
                    }
                    let line_len = (i + 2) - line_start;
                    if line_len > self.max_line_len {
                        return Err(MimeError::LineTooLong {
                            len: line_len,
                            max: self.max_line_len,
                        });
                    }
                    i += 2;
                    line_start = i;
                }
                b'\n' => {
                    return Err(MimeError::InvalidLineEnding);
                }
                _ => {
                    let current_len = (i + 1) - line_start;
                    if current_len > self.max_line_len {
                        return Err(MimeError::LineTooLong {
                            len: current_len,
                            max: self.max_line_len,
                        });
                    }
                    i += 1;
                }
            }
        }
        Ok(())
    }

    fn parse_part(
        &self,
        slice: &Bytes,
        depth: usize,
        is_top_level: bool,
        state: &mut ParseState,
    ) -> Result<MimePart, MimeError> {
        if depth > self.max_depth {
            return Err(MimeError::MaxDepthExceeded {
                depth,
                max: self.max_depth,
            });
        }
        state.max_depth_seen = state.max_depth_seen.max(depth);
        state.total_parts += 1;
        if state.total_parts > self.max_parts {
            return Err(MimeError::MaxPartsExceeded {
                max: self.max_parts,
            });
        }

        let (header_bytes, body_bytes) =
            split_headers_and_body(slice, self.max_header_block_bytes)?;
        let headers = parse_headers(header_bytes, is_top_level)?;

        let content_type = match headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Content-Type"))
        {
            Some(h) => ContentType::parse(&h.value)?,
            None => ContentType::default(),
        };

        let transfer_encoding = headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Content-Transfer-Encoding"))
            .map_or(TransferEncoding::SevenBit, |h| {
                TransferEncoding::parse(&h.value)
            });

        let body = match &content_type {
            ContentType::Multipart { boundary, .. } => {
                let child_slices = split_multipart_body(&body_bytes, boundary)?;
                let mut parts = Vec::with_capacity(child_slices.len());
                for child in child_slices {
                    parts.push(self.parse_part(&child, depth + 1, false, state)?);
                }
                PartBody::Multipart {
                    boundary: boundary.clone(),
                    parts,
                }
            }
            _ => PartBody::Leaf(body_bytes),
        };

        Ok(MimePart {
            headers,
            content_type,
            transfer_encoding,
            body,
        })
    }
}

struct ParseState {
    total_parts: usize,
    max_depth_seen: usize,
}

fn split_headers_and_body(
    slice: &Bytes,
    max_header_block_bytes: usize,
) -> Result<(&[u8], Bytes), MimeError> {
    if let Some(pos) = slice.windows(4).position(|w| w == b"\r\n\r\n") {
        let header_end = pos + 2; // include trailing CRLF of last header
        if header_end > max_header_block_bytes {
            return Err(MimeError::HeaderBlockTooLarge {
                size: header_end,
                max: max_header_block_bytes,
            });
        }
        let body = slice.slice(pos + 4..);
        return Ok((&slice[..pos], body));
    }

    // Empty body with leading CRLF or header-only entity
    if slice.starts_with(b"\r\n") {
        return Ok((&[], slice.slice(2..)));
    }

    if slice.len() > max_header_block_bytes {
        return Err(MimeError::HeaderBlockTooLarge {
            size: slice.len(),
            max: max_header_block_bytes,
        });
    }
    Ok((slice.as_ref(), Bytes::new()))
}

fn parse_headers(
    header_bytes: &[u8],
    check_duplicate_from: bool,
) -> Result<Vec<Header>, MimeError> {
    if header_bytes.is_empty() {
        return Ok(Vec::new());
    }
    let text = std::str::from_utf8(header_bytes)
        .map_err(|_| MimeError::MalformedHeader("non-UTF8 bytes in header block".to_string()))?;

    let mut headers: Vec<Header> = Vec::new();
    let mut from_count = 0usize;

    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = headers.last_mut() {
                last.value.push(' ');
                last.value.push_str(line.trim());
                continue;
            }
            return Err(MimeError::MalformedHeader(
                "folded header line without preceding header".to_string(),
            ));
        }

        let Some((name_raw, val_raw)) = line.split_once(':') else {
            return Err(MimeError::MalformedHeader(line.to_string()));
        };
        let name = name_raw.trim();
        if name.is_empty() {
            return Err(MimeError::MalformedHeader(
                "empty header field name".to_string(),
            ));
        }
        if check_duplicate_from && name.eq_ignore_ascii_case("From") {
            from_count += 1;
            if from_count > 1 {
                return Err(MimeError::DuplicateFromHeader);
            }
        }
        headers.push(Header {
            name: name.to_string(),
            value: val_raw.trim().to_string(),
        });
    }

    Ok(headers)
}

fn split_multipart_body(body: &Bytes, boundary: &str) -> Result<Vec<Bytes>, MimeError> {
    let delim = format!("--{boundary}");
    let close_delim = format!("--{boundary}--");

    let mut parts = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut offset = 0usize;
    let raw = body.as_ref();

    while offset <= raw.len() {
        let line_end = match raw[offset..].windows(2).position(|w| w == b"\r\n") {
            Some(rel) => offset + rel,
            None => raw.len(),
        };
        let line = &raw[offset..line_end];
        let next_offset = if line_end + 2 <= raw.len() {
            line_end + 2
        } else {
            raw.len() + 1
        };

        if line == close_delim.as_bytes() {
            if let Some(start) = current_start {
                let part_end = offset.saturating_sub(2);
                if part_end >= start {
                    parts.push(body.slice(start..part_end));
                } else {
                    parts.push(Bytes::new());
                }
            }
            return Ok(parts);
        }

        if line == delim.as_bytes() {
            if let Some(start) = current_start {
                let part_end = offset.saturating_sub(2);
                if part_end >= start {
                    parts.push(body.slice(start..part_end));
                } else {
                    parts.push(Bytes::new());
                }
            }
            current_start = Some(next_offset.min(raw.len()));
        }

        offset = next_offset;
    }

    Err(MimeError::InvalidMultipart(format!(
        "missing closing boundary '--{boundary}--'"
    )))
}
