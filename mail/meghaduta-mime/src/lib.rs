//! Streaming, bounded RFC 2045-2049 MIME parser and transfer-encoding decoders.
//!
//! Enforces MeghaDūta's defense-in-depth anti-DoS ceilings:
//! - Line length `<= 1,000` octets (RFC 5321 §4.5.3.1.6).
//! - Header block `<= 65,536` bytes (64 KB).
//! - MIME recursion depth `<= 10` levels.
//! - Total MIME parts `<= 1,000` per message.
//! - Strict `<CRLF>` line endings, zero `NUL` bytes, and no duplicate `From:` headers.

pub mod encoding;
pub mod error;
pub mod parser;
pub mod types;

pub use encoding::{decode_base64, decode_quoted_printable, decode_rfc2047_words};
pub use error::MimeError;
pub use parser::{
    MimeParser, MAX_HEADER_BLOCK_BYTES, MAX_LINE_LEN, MAX_MIME_DEPTH, MAX_MIME_PARTS,
};
pub use types::{ContentType, Header, MimePart, MimeTree, PartBody, TransferEncoding};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn parses_nested_multipart_and_decodes_bodies() -> Result<(), MimeError> {
        let raw = concat!(
            "From: alice@example.com\r\n",
            "To: bob@example.org\r\n",
            "Subject: =?UTF-8?B?SGVsbG8gV29ybGQ=?=\r\n",
            "Content-Type: multipart/mixed; boundary=\"outer\"\r\n",
            "\r\n",
            "--outer\r\n",
            "Content-Type: multipart/alternative; boundary=\"inner\"\r\n",
            "\r\n",
            "--inner\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n",
            "\r\n",
            "Hello=20World!=\r\n\r\n",
            "--inner\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "PGI+SGk8L2I+\r\n",
            "--inner--\r\n",
            "--outer--\r\n"
        );

        let parser = MimeParser::new();
        let tree = parser.parse(Bytes::from_static(raw.as_bytes()))?;

        assert_eq!(tree.total_parts, 4);
        assert_eq!(tree.max_depth, 3);
        let subj = tree
            .root
            .header("subject")
            .map(Header::decoded_value)
            .unwrap_or_default();
        assert_eq!(subj, "Hello World");

        let PartBody::Multipart { parts: outer, .. } = &tree.root.body else {
            return Err(MimeError::InvalidMultipart("expected outer".to_string()));
        };
        let PartBody::Multipart { parts: inner, .. } = &outer[0].body else {
            return Err(MimeError::InvalidMultipart("expected inner".to_string()));
        };
        assert_eq!(
            inner[0].decode_body()?,
            Some(Bytes::from_static(b"Hello World!"))
        );
        assert_eq!(
            inner[1].decode_body()?,
            Some(Bytes::from_static(b"<b>Hi</b>"))
        );
        Ok(())
    }

    #[test]
    fn enforces_line_length_and_smuggling_defenses() {
        let parser = MimeParser::new();

        // Line > 1000 octets
        let long_line = format!("Subject: {}\r\n\r\n", "a".repeat(995));
        assert!(matches!(
            parser.parse(Bytes::from(long_line)),
            Err(MimeError::LineTooLong { .. })
        ));

        // Bare LF rejected
        assert!(matches!(
            parser.parse(Bytes::from_static(b"Subject: hi\n\r\nbody")),
            Err(MimeError::InvalidLineEnding)
        ));

        // NUL byte rejected
        assert!(matches!(
            parser.parse(Bytes::from_static(b"Subject: h\0i\r\n\r\n")),
            Err(MimeError::NulByteNotAllowed)
        ));

        // Duplicate From: rejected
        assert!(matches!(
            parser.parse(Bytes::from_static(
                b"From: a@b.com\r\nFrom: c@d.com\r\n\r\n"
            )),
            Err(MimeError::DuplicateFromHeader)
        ));
    }

    #[test]
    fn enforces_recursion_depth_and_part_limits() {
        let parser = MimeParser::new();

        // 11 nested levels exceeds MAX_MIME_DEPTH = 10
        let mut msg = String::new();
        for i in 0..11 {
            msg.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n"
            ));
        }
        msg.push_str("Content-Type: text/plain\r\n\r\nleaf\r\n");
        for i in (0..11).rev() {
            msg.push_str(&format!("--b{i}--\r\n"));
        }
        assert!(matches!(
            parser.parse(Bytes::from(msg)),
            Err(MimeError::MaxDepthExceeded { .. })
        ));

        // > 1000 parts exceeds MAX_MIME_PARTS = 1000
        let mut many = String::from("Content-Type: multipart/mixed; boundary=\"m\"\r\n\r\n");
        for _ in 0..1001 {
            many.push_str("--m\r\n\r\nx\r\n");
        }
        many.push_str("--m--\r\n");
        assert!(matches!(
            parser.parse(Bytes::from(many)),
            Err(MimeError::MaxPartsExceeded { .. })
        ));
    }

    #[test]
    fn enforces_header_block_ceiling() {
        let parser = MimeParser::new();
        let mut big = String::new();
        for i in 0..700 {
            big.push_str(&format!("X-Pad-{i}: {}\r\n", "x".repeat(90)));
        }
        big.push_str("\r\nbody");
        assert!(matches!(
            parser.parse(Bytes::from(big)),
            Err(MimeError::HeaderBlockTooLarge { .. })
        ));
    }
}
