//! Domain-level error types for `meghaduta-domain`.

/// Errors produced by domain value-object parsing, invariant checks, and repository ports.
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// Email address failed RFC 5321/5322 syntax or length validation.
    #[error("invalid email address '{input}': {reason}")]
    InvalidEmailAddress {
        /// Raw input string.
        input: String,
        /// Reason parsing failed.
        reason: &'static str,
    },

    /// Hostname failed DNS label or length validation.
    #[error("invalid hostname '{input}': {reason}")]
    InvalidHostname {
        /// Raw input string.
        input: String,
        /// Reason parsing failed.
        reason: &'static str,
    },

    /// Identifier contained prohibited path traversal or control characters.
    #[error("unsafe identifier '{input}': {reason}")]
    UnsafeIdentifier {
        /// Raw input string.
        input: String,
        /// Reason identifier was rejected.
        reason: &'static str,
    },

    /// Envelope violated RFC 5321 transaction constraints.
    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),

    /// Requested domain entity was not found in storage.
    #[error("entity not found: {0}")]
    NotFound(String),

    /// Entity already exists in storage.
    #[error("entity already exists: {0}")]
    AlreadyExists(String),

    /// Storage adapter failure surfaced through a domain port.
    #[error("storage error ({retryable}): {message}")]
    Storage {
        /// Whether the caller may retry the operation.
        retryable: bool,
        /// Underlying failure context.
        message: String,
    },

    /// DNS resolver failure surfaced through [`crate::ports::DnsResolver`].
    #[error("DNS resolution error ({retryable}): {message}")]
    Dns {
        /// Whether the failure is transient (`TempError`) or permanent.
        retryable: bool,
        /// Underlying failure context.
        message: String,
    },

    /// Pipeline processor execution error.
    #[error("processor '{processor}' failed: {message}")]
    Processor {
        /// Identifier of the failing processor.
        processor: String,
        /// Failure context.
        message: String,
    },
}
