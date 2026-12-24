//! Error types for the RFC 5321/6409 SMTP protocol daemon.

use meghaduta_domain::DomainError;
use meghaduta_networking::NetworkingError;
use meghaduta_security::SecurityError;

/// Errors produced by SMTP wire framing, state transitions, and ingress processing.
#[derive(Debug, thiserror::Error)]
pub enum SmtpError {
    /// Client line exceeded the RFC 5321 §4.5.3.1.6 ceiling of 1,000 octets.
    #[error("client line exceeded maximum RFC 5321 length of 1000 octets")]
    LineTooLong,

    /// Bare `<LF>`, bare `<CR>`, or `NUL` (`0x00`) smuggling sequence encountered.
    #[error("protocol syntax violation: bare CR, bare LF, or NUL byte is not allowed")]
    SmugglingViolation,

    /// Message `DATA` payload exceeded configured `SIZE` limit.
    #[error("message size exceeded maximum allowed {max_bytes} bytes")]
    MessageTooLarge {
        /// Configured `SIZE` limit in bytes.
        max_bytes: usize,
    },

    /// Underlying socket I/O error.
    #[error("I/O error during SMTP socket stream: {0}")]
    Io(#[from] std::io::Error),

    /// In-band policy rejection (e.g., DMARC `p=reject` returning `550 5.7.1`).
    #[error("in-band policy rejection: {code} {enhanced_status} {message}")]
    PolicyRejected {
        /// Three-digit SMTP reply code.
        code: u16,
        /// Enhanced status code (RFC 3463).
        enhanced_status: &'static str,
        /// Rejection reason.
        message: String,
    },

    /// Domain validation or repository persistence failure.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    /// Networking or TLS failure.
    #[error("networking error: {0}")]
    Networking(#[from] NetworkingError),

    /// Security or SASL authentication failure.
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
}
