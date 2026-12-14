//! Structured tracing subscriber initialization and correlation span propagation.
//!
//! All MeghaDūta components emit structured key-value logs via `tracing` with
//! `trace_id`, `correlation_id`, and `causation_id` attached to spans.

use tracing_subscriber::EnvFilter;

/// Errors returned during telemetry subscriber initialization.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// Invalid log filter directive string.
    #[error("invalid log filter directive '{directive}': {reason}")]
    InvalidFilter {
        /// Filter string that failed to parse.
        directive: String,
        /// Underlying parser error description.
        reason: String,
    },

    /// A global tracing subscriber has already been installed.
    #[error("global tracing subscriber already initialized: {0}")]
    AlreadyInitialized(String),
}

/// Configuration for structured logging and span emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryConfig {
    /// Log level filter directive (e.g., `"info"`, `"debug,meghaduta_smtp=trace"`).
    pub level: String,
    /// Emit JSON-formatted log lines when `true`, or compact human-readable lines when `false`.
    pub json_format: bool,
    /// Logical service name attached to spans.
    pub service_name: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            json_format: true,
            service_name: "meghaduta".to_string(),
        }
    }
}

/// Trace and causal correlation context propagated across async tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpanContext {
    /// Distributed W3C trace identifier (128-bit hex or UUID string).
    pub trace_id: u128,
    /// Transaction correlation identifier.
    pub correlation_id: u128,
    /// Direct parent span/event causation identifier.
    pub causation_id: u128,
}

impl SpanContext {
    /// Creates a root [`SpanContext`] where `causation_id` equals `correlation_id`.
    #[must_use]
    pub const fn root(trace_id: u128, correlation_id: u128) -> Self {
        Self {
            trace_id,
            correlation_id,
            causation_id: correlation_id,
        }
    }

    /// Derives a child [`SpanContext`] with a new `causation_id`.
    #[must_use]
    pub const fn child(self, causation_id: u128) -> Self {
        Self {
            trace_id: self.trace_id,
            correlation_id: self.correlation_id,
            causation_id,
        }
    }

    /// Builds a `tracing::Span` carrying structured `trace_id`, `correlation_id`,
    /// and `causation_id` fields.
    #[must_use]
    pub fn into_span(self, target: &'static str) -> tracing::Span {
        tracing::info_span!(
            "meghaduta.ctx",
            target = target,
            trace_id = format_args!("{:032x}", self.trace_id),
            correlation_id = format_args!("{:032x}", self.correlation_id),
            causation_id = format_args!("{:032x}", self.causation_id),
        )
    }
}

/// Initializes the global structured `tracing` subscriber.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidFilter`] if `config.level` is invalid, or
/// [`TelemetryError::AlreadyInitialized`] if a global subscriber is already set.
pub fn init_telemetry(config: &TelemetryConfig) -> Result<(), TelemetryError> {
    let filter =
        EnvFilter::try_new(&config.level).map_err(|err| TelemetryError::InvalidFilter {
            directive: config.level.clone(),
            reason: err.to_string(),
        })?;

    if config.json_format {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init()
            .map_err(|err| TelemetryError::AlreadyInitialized(err.to_string()))?;
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .compact()
            .try_init()
            .map_err(|err| TelemetryError::AlreadyInitialized(err.to_string()))?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_context_derives_child_preserving_trace() {
        let root = SpanContext::root(0x1234, 0xabcd);
        assert_eq!(root.causation_id, 0xabcd);

        let child = root.child(0xef01);
        assert_eq!(child.trace_id, 0x1234);
        assert_eq!(child.correlation_id, 0xabcd);
        assert_eq!(child.causation_id, 0xef01);
    }

    #[test]
    fn invalid_filter_is_rejected() {
        let cfg = TelemetryConfig {
            level: "invalid[[[filter".to_string(),
            ..TelemetryConfig::default()
        };
        assert!(matches!(
            init_telemetry(&cfg),
            Err(TelemetryError::InvalidFilter { .. })
        ));
    }
}
