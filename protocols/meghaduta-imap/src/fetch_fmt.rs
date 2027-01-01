//! RFC 9051 IMAP `BODYSTRUCTURE`, `ENVELOPE`, `INTERNALDATE`, and MIME section formatting.

use bytes::Bytes;
use meghaduta_mime::{ContentType, MimeParser, MimePart, PartBody, TransferEncoding};
use time::OffsetDateTime;

/// Formats a recursive RFC 9051 `BODYSTRUCTURE` s-expression from `raw` using `meghaduta-mime`.
#[must_use]
pub fn format_bodystructure(raw: &[u8]) -> String {
    let parser = MimeParser::new();
    match parser.parse(Bytes::copy_from_slice(raw)) {
        Ok(tree) => format_part_structure(&tree.root),
        Err(_) => {
            let lines = raw.iter().filter(|&&b| b == b'\n').count();
            format!(
                "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {lines})",
                raw.len()
            )
        }
    }
}

fn format_part_structure(part: &MimePart) -> String {
    match &part.body {
        PartBody::Multipart { parts, .. } => {
            let subtype = match &part.content_type {
                ContentType::Multipart { subtype, .. } => subtype.to_ascii_uppercase(),
                _ => "MIXED".to_string(),
            };
            let mut out = String::from("(");
            for child in parts {
                out.push_str(&format_part_structure(child));
            }
            out.push_str(&format!(" \"{subtype}\")"));
            out
        }
        PartBody::Leaf(body_bytes) => {
            let (ty, sub, params) = match &part.content_type {
                ContentType::Text { subtype, charset } => {
                    let cs = charset.as_deref().unwrap_or("UTF-8");
                    (
                        "TEXT".to_string(),
                        subtype.to_ascii_uppercase(),
                        format!("(\"CHARSET\" \"{}\")", escape_imap_str(cs)),
                    )
                }
                ContentType::Application { subtype } => (
                    "APPLICATION".to_string(),
                    subtype.to_ascii_uppercase(),
                    "NIL".to_string(),
                ),
                ContentType::Message { subtype } => (
                    "MESSAGE".to_string(),
                    subtype.to_ascii_uppercase(),
                    "NIL".to_string(),
                ),
                ContentType::Multipart { subtype, .. } => (
                    "MULTIPART".to_string(),
                    subtype.to_ascii_uppercase(),
                    "NIL".to_string(),
                ),
                ContentType::Other {
                    media_type,
                    subtype,
                    params,
                } => {
                    let p = if params.is_empty() {
                        "NIL".to_string()
                    } else {
                        let pairs: Vec<String> = params
                            .iter()
                            .map(|(k, v)| {
                                format!(
                                    "\"{}\" \"{}\"",
                                    escape_imap_str(&k.to_ascii_uppercase()),
                                    escape_imap_str(v)
                                )
                            })
                            .collect();
                        format!("({})", pairs.join(" "))
                    };
                    (
                        media_type.to_ascii_uppercase(),
                        subtype.to_ascii_uppercase(),
                        p,
                    )
                }
            };
            let enc = match &part.transfer_encoding {
                TransferEncoding::SevenBit => "7BIT",
                TransferEncoding::EightBit => "8BIT",
                TransferEncoding::Binary => "BINARY",
                TransferEncoding::Base64 => "BASE64",
                TransferEncoding::QuotedPrintable => "QUOTED-PRINTABLE",
                TransferEncoding::Other(s) => s.as_str(),
            };
            let size = body_bytes.len();
            if ty == "TEXT" {
                let lines = body_bytes.iter().filter(|&&b| b == b'\n').count();
                format!("(\"{ty}\" \"{sub}\" {params} NIL NIL \"{enc}\" {size} {lines})")
            } else {
                format!("(\"{ty}\" \"{sub}\" {params} NIL NIL \"{enc}\" {size})")
            }
        }
    }
}

/// Formats an RFC 9051 `ENVELOPE` list extracted from the top-level headers of `raw`.
#[must_use]
pub fn format_envelope(raw: &[u8]) -> String {
    let hdr = meghaduta_domain::auth_processors::extract_header;
    let date = opt_imap_quoted(hdr(raw, "Date").as_deref());
    let subject = opt_imap_quoted(hdr(raw, "Subject").as_deref());
    let from = format_addr_list(hdr(raw, "From").as_deref());
    let sender = format_addr_list(hdr(raw, "Sender").or_else(|| hdr(raw, "From")).as_deref());
    let reply_to = format_addr_list(hdr(raw, "Reply-To").or_else(|| hdr(raw, "From")).as_deref());
    let to = format_addr_list(hdr(raw, "To").as_deref());
    let cc = format_addr_list(hdr(raw, "Cc").as_deref());
    let bcc = format_addr_list(hdr(raw, "Bcc").as_deref());
    let in_reply_to = opt_imap_quoted(hdr(raw, "In-Reply-To").as_deref());
    let msg_id = opt_imap_quoted(hdr(raw, "Message-ID").as_deref());
    format!("({date} {subject} {from} {sender} {reply_to} {to} {cc} {bcc} {in_reply_to} {msg_id})")
}

/// Formats an RFC 9051 `INTERNALDATE` string (UTC).
#[must_use]
pub fn format_internaldate(dt: OffsetDateTime) -> String {
    let utc = dt.to_offset(time::UtcOffset::UTC);
    let mon = match utc.month() {
        time::Month::January => "Jan",
        time::Month::February => "Feb",
        time::Month::March => "Mar",
        time::Month::April => "Apr",
        time::Month::May => "May",
        time::Month::June => "Jun",
        time::Month::July => "Jul",
        time::Month::August => "Aug",
        time::Month::September => "Sep",
        time::Month::October => "Oct",
        time::Month::November => "Nov",
        time::Month::December => "Dec",
    };
    format!(
        "\"{:02}-{mon}-{:04} {:02}:{:02}:{:02} +0000\"",
        utc.day(),
        utc.year(),
        utc.hour(),
        utc.minute(),
        utc.second()
    )
}

/// Extracts a specific IMAP `BODY[...]` section (supports `""`, `HEADER`, `TEXT`,
/// `HEADER.FIELDS (...)`, and dotted MIME part paths such as `1`, `1.2`, `2.1`).
#[must_use]
pub fn extract_mime_section(raw: &[u8], section: &str) -> Option<Vec<u8>> {
    let trimmed = section.trim();
    if trimmed.is_empty() {
        return Some(raw.to_vec());
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper == "HEADER" {
        return Some(extract_header_bytes(raw).to_vec());
    }
    if upper == "TEXT" {
        return Some(extract_body_bytes(raw).to_vec());
    }
    if let Some(fields_raw) = upper.strip_prefix("HEADER.FIELDS") {
        let wanted: Vec<String> = fields_raw
            .trim()
            .trim_start_matches('(')
            .trim_end_matches(')')
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        return Some(filter_headers(extract_header_bytes(raw), &wanted));
    }

    // Dotted numeric MIME part path (e.g. "1.2")
    let indices: Vec<usize> = trimmed
        .split('.')
        .map(|p| p.parse::<usize>().ok().filter(|&v| v > 0))
        .collect::<Option<Vec<_>>>()?;

    let parser = MimeParser::new();
    let tree = parser.parse(Bytes::copy_from_slice(raw)).ok()?;
    let mut current = &tree.root;
    for idx in indices {
        match &current.body {
            PartBody::Multipart { parts, .. } => {
                current = parts.get(idx - 1)?;
            }
            PartBody::Leaf(_) if idx == 1 => {
                // Single-part message: BODY[1] maps to the root leaf body.
            }
            PartBody::Leaf(_) => return None,
        }
    }
    match &current.body {
        PartBody::Leaf(bytes) => Some(bytes.to_vec()),
        PartBody::Multipart { .. } => Some(raw.to_vec()),
    }
}

/// Extracts raw header block bytes (including terminating blank line).
#[must_use]
pub fn extract_header_bytes(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[..pos + 4]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[..pos + 2]
    } else {
        raw
    }
}

fn extract_body_bytes(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[pos + 4..]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[pos + 2..]
    } else {
        b""
    }
}

fn filter_headers(header_bytes: &[u8], wanted: &[String]) -> Vec<u8> {
    let text = String::from_utf8_lossy(header_bytes);
    let mut out = Vec::new();
    let mut keep = false;
    for line in text.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if keep {
                out.extend_from_slice(line.as_bytes());
                out.extend_from_slice(b"\r\n");
            }
            continue;
        }
        keep = line
            .split_once(':')
            .is_some_and(|(n, _)| wanted.contains(&n.trim().to_ascii_lowercase()));
        if keep {
            out.extend_from_slice(line.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn opt_imap_quoted(val: Option<&str>) -> String {
    match val {
        Some(v) => format!("\"{}\"", escape_imap_str(v)),
        None => "NIL".to_string(),
    }
}

fn format_addr_list(val: Option<&str>) -> String {
    let Some(raw) = val else {
        return "NIL".to_string();
    };
    let mut items = Vec::new();
    for part in raw.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (display, addr) = if let Some((name, rest)) = p.split_once('<') {
            let clean_name = name.trim().trim_matches('"');
            let email = rest.split('>').next().unwrap_or("").trim();
            (
                if clean_name.is_empty() {
                    None
                } else {
                    Some(clean_name)
                },
                email,
            )
        } else {
            (None, p)
        };
        let (mailbox, host) = addr.rsplit_once('@').unwrap_or((addr, ""));
        items.push(format!(
            "({} NIL \"{}\" \"{}\")",
            opt_imap_quoted(display),
            escape_imap_str(mailbox),
            escape_imap_str(host)
        ));
    }
    if items.is_empty() {
        "NIL".to_string()
    } else {
        format!("({})", items.join(" "))
    }
}

fn escape_imap_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}
