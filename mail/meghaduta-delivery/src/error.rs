//! Error types for outbound MTA delivery planning, relay transport, and DSN generation.

use meghaduta_domain::DomainError;
use meghaduta_networking::NetworkingError;

/// Errors produced by [`crate::DeliveryPlanner`], [`crate::OutboundRelayEngine`], and [`crate::DeliveryService`].
#[derive(Debug, thiserror::Error)]
pub enum DeliveryError {
    /// Target IP address or MX exchange was blocked by outbound SSRF or self-MX loop guardrails.
    #[error("outbound target blocked by security policy: {0}")]
    TargetBlocked(String),

    /// Remote MTA returned a transient `4xx` response.
    #[error("transient SMTP deferral: {0}")]
    TransientFailure(String),

    /// Remote MTA returned a permanent `5xx` rejection.
    #[error("permanent SMTP rejection: {0}")]
    PermanentFailure(String),

    /// Underlying socket I/O error.
    #[error("outbound transport I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Domain or repository error.
    #[error("domain error: {0}")]
    Domain(#[from] DomainError),

    /// Networking or TLS error.
    #[error("networking error: {0}")]
    Networking(#[from] NetworkingError),
}
