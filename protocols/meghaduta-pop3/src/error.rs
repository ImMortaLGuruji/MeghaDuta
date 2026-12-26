//! Error types for the RFC 1939 POP3 protocol daemon.

use meghaduta_domain::DomainError;
use meghaduta_mailbox::MailboxError;
use meghaduta_networking::NetworkingError;
use meghaduta_security::SecurityError;

/// Errors produced by POP3 wire framing, locking, and session execution.
#[derive(Debug, thiserror::Error)]
pub enum Pop3Error {
    /// POP3 command line exceeded maximum permitted length or contained invalid framing.
    #[error("POP3 framing error: {0}")]
    Framing(String),

    /// Mailbox is exclusively locked by another active POP3 session.
    #[error("mailbox for '{user}' is locked by another POP3 session")]
    MailboxLocked {
        /// Locked account username.
        user: String,
    },

    /// Underlying socket I/O error.
    #[error("I/O error during POP3 socket stream: {0}")]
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
