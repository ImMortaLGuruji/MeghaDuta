//! Typed MIME tree structures (`MimeTree`, `MimePart`, `ContentType`, `TransferEncoding`, `Header`).

use std::collections::BTreeMap;

use bytes::Bytes;

use crate::{encoding, MimeError};

/// Parsed RFC 5322 / MIME header field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Header field name (preserved as parsed; compare case-insensitively).
    pub name: String,
    /// Unfolded header field value.
    pub value: String,
}

impl Header {
    /// Returns the header value with RFC 2047 encoded-words decoded.
    #[must_use]
    pub fn decoded_value(&self) -> String {
        encoding::decode_rfc2047_words(&self.value)
    }
}

/// Typed `Content-Type` header representation (RFC 2045 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentType {
    /// `text/*` (default `text/plain; charset=us-ascii`).
    Text {
        /// Subtype (e.g., `"plain"`, `"html"`).
        subtype: String,
        /// Optional `charset` parameter.
        charset: Option<String>,
    },
    /// `multipart/*` container requiring a `boundary` parameter.
    Multipart {
        /// Subtype (e.g., `"mixed"`, `"alternative"`, `"related"`).
        subtype: String,
        /// Multipart boundary delimiter (without leading `--`).
        boundary: String,
    },
    /// `message/*` encapsulated message (e.g., `message/rfc822`).
    Message {
        /// Subtype.
        subtype: String,
    },
    /// `application/*` binary or structured part.
    Application {
        /// Subtype.
        subtype: String,
    },
    /// Any other `type/subtype` with optional parameters.
    Other {
        /// Top-level media type.
        media_type: String,
        /// Subtype.
        subtype: String,
        /// Normalized lowercase parameter map.
        params: BTreeMap<String, String>,
    },
}

impl Default for ContentType {
    fn default() -> Self {
        Self::Text {
            subtype: "plain".to_string(),
            charset: Some("us-ascii".to_string()),
        }
    }
}

impl ContentType {
    /// Parses a `Content-Type` header value into a typed [`ContentType`].
    ///
    /// # Errors
    ///
    /// Returns [`MimeError::InvalidMultipart`] if a `multipart/*` type lacks a `boundary`.
    pub fn parse(raw: &str) -> Result<Self, MimeError> {
        let mut segments = raw.split(';');
        let media = segments.next().unwrap_or("").trim();
        let Some((ty_raw, sub_raw)) = media.split_once('/') else {
            return Ok(Self::default());
        };
        let media_type = ty_raw.trim().to_ascii_lowercase();
        let subtype = sub_raw.trim().to_ascii_lowercase();

        let mut params = BTreeMap::new();
        for param in segments {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().trim_matches('"').to_string();
                params.insert(key, val);
            }
        }

        match media_type.as_str() {
            "text" => Ok(Self::Text {
                subtype,
                charset: params.get("charset").cloned(),
            }),
            "multipart" => {
                let Some(boundary) = params.get("boundary").cloned() else {
                    return Err(MimeError::InvalidMultipart(
                        "multipart/* content-type missing boundary parameter".to_string(),
                    ));
                };
                if boundary.is_empty() || boundary.len() > 70 {
                    return Err(MimeError::InvalidMultipart(
                        "multipart boundary length must be 1..=70 octets".to_string(),
                    ));
                }
                Ok(Self::Multipart { subtype, boundary })
            }
            "message" => Ok(Self::Message { subtype }),
            "application" => Ok(Self::Application { subtype }),
            _ => Ok(Self::Other {
                media_type,
                subtype,
                params,
            }),
        }
    }
}

/// `Content-Transfer-Encoding` mechanism (RFC 2045 §6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TransferEncoding {
    /// `7bit` (default).
    #[default]
    SevenBit,
    /// `8bit`.
    EightBit,
    /// `binary`.
    Binary,
    /// `base64`.
    Base64,
    /// `quoted-printable`.
    QuotedPrintable,
    /// Non-standard encoding token.
    Other(String),
}

impl TransferEncoding {
    /// Parses a `Content-Transfer-Encoding` header value.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "7bit" | "" => Self::SevenBit,
            "8bit" => Self::EightBit,
            "binary" => Self::Binary,
            "base64" => Self::Base64,
            "quoted-printable" => Self::QuotedPrintable,
            other => Self::Other(other.to_string()),
        }
    }
}

/// Body payload of a [`MimePart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PartBody {
    /// Leaf part containing a zero-copy [`Bytes`] slice of the raw body.
    Leaf(Bytes),
    /// Multipart container holding child [`MimePart`]s.
    Multipart {
        /// Boundary delimiter string.
        boundary: String,
        /// Parsed child parts.
        parts: Vec<MimePart>,
    },
}

/// Recursive node in a parsed [`MimeTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimePart {
    /// Headers belonging to this MIME entity.
    pub headers: Vec<Header>,
    /// Parsed `Content-Type`.
    pub content_type: ContentType,
    /// Parsed `Content-Transfer-Encoding`.
    pub transfer_encoding: TransferEncoding,
    /// Leaf bytes or child multipart parts.
    pub body: PartBody,
}

impl MimePart {
    /// Looks up the first header matching `name` (case-insensitively).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&Header> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name))
    }

    /// Decodes a leaf part's body according to its [`TransferEncoding`].
    ///
    /// Returns `Ok(None)` if this part is a `Multipart` container.
    ///
    /// # Errors
    ///
    /// Returns [`MimeError::DecodeError`] if Base64 or Quoted-Printable decoding fails.
    pub fn decode_body(&self) -> Result<Option<Bytes>, MimeError> {
        let PartBody::Leaf(raw) = &self.body else {
            return Ok(None);
        };
        let decoded = match self.transfer_encoding {
            TransferEncoding::Base64 => encoding::decode_base64(raw)?,
            TransferEncoding::QuotedPrintable => encoding::decode_quoted_printable(raw)?,
            TransferEncoding::SevenBit
            | TransferEncoding::EightBit
            | TransferEncoding::Binary
            | TransferEncoding::Other(_) => raw.clone(),
        };
        Ok(Some(decoded))
    }
}

/// Complete parsed MIME hierarchy for an RFC 5322 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MimeTree {
    /// Root MIME entity.
    pub root: MimePart,
    /// Total number of MIME parts parsed (always `<= 1000`).
    pub total_parts: usize,
    /// Maximum nesting depth observed (always `<= 10`).
    pub max_depth: usize,
}
