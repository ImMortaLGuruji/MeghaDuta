//! Pipeline processor contract (`MailProcessor`, `ProcessorOutcome`, `ProcessorOutput`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use uuid::Uuid;

use crate::{AuthVerdict, DomainError, Mail};

/// Control-flow decision returned by a [`MailProcessor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessorOutcome {
    /// Proceed to the next processor in the pipeline.
    Continue,
    /// Defer processing and reschedule with `backoff`.
    Retry {
        /// Delay before retrying.
        backoff: Duration,
        /// Human-readable deferral reason.
        reason: String,
    },
    /// Reject the message with an SMTP status code and enhanced status code.
    Reject {
        /// Three-digit SMTP reply code (e.g., `550`).
        smtp_code: u16,
        /// Enhanced status code (e.g., `"5.7.1"`).
        enhanced_code: &'static str,
        /// Human-readable rejection message.
        message: String,
    },
    /// Quarantine the message instead of normal inbox delivery.
    Quarantine {
        /// Quarantine reason.
        reason: String,
    },
    /// Skip remaining optional processors while keeping the message accepted.
    Skip {
        /// Skip reason.
        reason: String,
    },
    /// Halt pipeline execution cleanly.
    Stop {
        /// Stop reason.
        reason: String,
    },
}

/// Typed analytical output produced by a [`MailProcessor`] (Functional Output Pattern).
#[derive(Debug, Clone, PartialEq)]
pub enum ProcessorOutput {
    /// No analytical output produced.
    None,
    /// SPF evaluation verdict.
    Spf(AuthVerdict),
    /// DKIM verification verdict.
    Dkim(AuthVerdict),
    /// DMARC evaluation verdict.
    Dmarc(AuthVerdict),
    /// ARC chain validation verdict (`none`, `pass`, or `fail`).
    Arc(crate::arc::ArcChainValidation),
    /// Combined per-method SPF, DKIM, and DMARC verdicts for RFC 8601 `Authentication-Results`.
    AuthSummary {
        /// SPF evaluation verdict.
        spf: AuthVerdict,
        /// SPF `smtp.mailfrom` domain.
        spf_domain: Option<String>,
        /// DKIM verification verdict.
        dkim: AuthVerdict,
        /// DKIM `header.d` signing domain.
        dkim_domain: Option<String>,
        /// DMARC evaluation verdict.
        dmarc: AuthVerdict,
        /// DMARC `header.from` domain.
        dmarc_domain: Option<String>,
    },
    /// Spam score assigned by a filter.
    SpamScore(f32),
}

/// Immutable context passed to [`MailProcessor::execute`].
#[derive(Debug, Clone)]
pub struct ProcessingContext {
    /// Distributed trace identifier.
    pub trace_id: Uuid,
    /// End-to-end session correlation identifier.
    pub correlation_id: Uuid,
    /// Remote peer IP address, if originating from a network session.
    pub client_ip: Option<IpAddr>,
}

/// Domain processing unit executed by `meghaduta-scheduler`.
#[async_trait]
pub trait MailProcessor: Send + Sync {
    /// Unique identifier for this processor.
    fn id(&self) -> &'static str;

    /// Identifiers of upstream processors that must execute first.
    fn dependencies(&self) -> Vec<&'static str> {
        Vec::new()
    }

    /// Executes this processor against an immutable [`Arc<Mail>`].
    async fn execute(
        &self,
        mail: Arc<Mail>,
        ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError>;
}
