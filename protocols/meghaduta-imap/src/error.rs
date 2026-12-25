//! Error types for the RFC 9051 IMAP4rev2 protocol daemon.

use meghaduta_domain::DomainError;
use meghaduta_mailbox::MailboxError;
use meghaduta_networking::NetworkingError;
use meghaduta_security::SecurityError;

/// Errors produced by IMAP wire framing, command parsing, and session execution.
#[derive(Debug, thiserror::Error)]
pub enum ImapError {
    /// IMAP line exceeded maximum permitted length or contained invalid framing.
    #[error("IMAP framing error: {0}")]
    Framing(String),

    /// Underlying socket I/O error.
    #[error("I/O error during IMAP socket stream: {0}")]
    Io(#[from] std::io::Error),

    /// Domain or repository error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    /// Mailbox or quota error.
    #[error("mailbox error: {0}")]
    Mailbox(#[from] MailboxError),

    /// Networking or TLS error.
    #[error("networking error: {0}")]
    Networking(#[from] NetworkingError),

    /// Security or authentication error.
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
}
