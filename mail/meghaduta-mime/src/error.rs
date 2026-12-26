//! Error types for RFC 2045-2049 MIME parsing and transfer-encoding decoding.

use meghaduta_domain::DomainError;

/// Errors returned by [`crate::MimeParser`] and transfer-encoding decoders.
#[derive(Debug, thiserror::Error)]
pub enum MimeError {
    /// A line exceeded the RFC 5321/5322 1,000-octet ceiling.
    #[error("line length {len} octets exceeds maximum {max} octets")]
    LineTooLong {
        /// Observed line length including CRLF.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },

    /// A `NUL` (`0x00`) byte was encountered in the message stream.
    #[error("NUL (0x00) byte is not permitted in RFC 5322 / MIME input")]
    NulByteNotAllowed,

    /// Bare `<LF>` or bare `<CR>` line ending encountered (SMTP/MIME smuggling defense).
    #[error("invalid line ending: bare CR or bare LF encountered without CRLF")]
    InvalidLineEnding,

    /// Total header block exceeded the 65,536-byte (64 KB) ceiling.
    #[error("header block size {size} bytes exceeds maximum {max} bytes")]
    HeaderBlockTooLarge {
        /// Observed header block size in bytes.
        size: usize,
        /// Configured ceiling.
        max: usize,
    },

    /// More than one `From:` header was present at the top-level message.
    #[error("duplicate From: header is prohibited")]
    DuplicateFromHeader,

    /// Malformed header line (missing `:` separator or empty header name).
    #[error("malformed header line: {0}")]
    MalformedHeader(String),

    /// MIME `multipart/*` nesting exceeded the 10-level recursion ceiling.
    #[error("MIME recursion depth {depth} exceeds maximum {max}")]
    MaxDepthExceeded {
        /// Observed recursion depth.
        depth: usize,
        /// Configured ceiling.
        max: usize,
    },

    /// Total MIME parts exceeded the 1,000-part ceiling.
    #[error("total MIME parts exceeded maximum {max}")]
    MaxPartsExceeded {
        /// Configured ceiling.
        max: usize,
    },

    /// A `multipart/*` part lacked a valid `boundary` parameter or closing delimiter.
    #[error("invalid multipart structure: {0}")]
    InvalidMultipart(String),

    /// Base64 or Quoted-Printable decoding failed.
    #[error("transfer-encoding decode error: {0}")]
    DecodeError(String),
}

impl From<MimeError> for DomainError {
    fn from(err: MimeError) -> Self {
        Self::Processor {
            processor: "meghaduta-mime".to_string(),
            message: err.to_string(),
        }
    }
}
