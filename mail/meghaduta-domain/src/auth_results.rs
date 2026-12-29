//! RFC 8601 `Authentication-Results` boundary header generation and spoofing defense.
//!
//! At the administrative boundary (Port 25 MX ingress), an MTA MUST strip or rename
//! any pre-existing `Authentication-Results` header that claims its own `authserv-id`
//! before prepending its freshly evaluated verdicts.

use crate::arc::ArcChainValidation;
use crate::{AuthVerdict, Hostname};

/// Structured RFC 8601 `Authentication-Results` record emitted at SMTP ingress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticationResults {
    /// Local authentication service identifier (normally the server hostname).
    pub authserv_id: Hostname,
    /// Optional SPF verdict and `smtp.mailfrom` domain.
    pub spf: Option<(AuthVerdict, Option<String>)>,
    /// Optional DKIM verdict and `header.d` signing domain.
    pub dkim: Option<(AuthVerdict, Option<String>)>,
    /// Optional DMARC verdict and `header.from` domain.
    pub dmarc: Option<(AuthVerdict, Option<String>)>,
    /// Optional ARC chain validation status.
    pub arc: Option<ArcChainValidation>,
}

impl AuthenticationResults {
    /// Creates an empty [`AuthenticationResults`] stamped with `authserv_id`.
    #[must_use]
    pub const fn new(authserv_id: Hostname) -> Self {
        Self {
            authserv_id,
            spf: None,
            dkim: None,
            dmarc: None,
            arc: None,
        }
    }

    /// Formats the RFC 8601 header value (excluding the `Authentication-Results: ` prefix).
    #[must_use]
    pub fn format_header_value(&self) -> String {
        let mut parts = vec![self.authserv_id.as_str().to_string()];
        if let Some((verdict, mailfrom)) = &self.spf {
            match mailfrom {
                Some(d) => parts.push(format!("spf={} smtp.mailfrom={d}", verdict_tag(*verdict))),
                None => parts.push(format!("spf={}", verdict_tag(*verdict))),
            }
        }
        if let Some((verdict, domain)) = &self.dkim {
            match domain {
                Some(d) => parts.push(format!("dkim={} header.d={d}", verdict_tag(*verdict))),
                None => parts.push(format!("dkim={}", verdict_tag(*verdict))),
            }
        }
        if let Some((verdict, from)) = &self.dmarc {
            match from {
                Some(d) => parts.push(format!("dmarc={} header.from={d}", verdict_tag(*verdict))),
                None => parts.push(format!("dmarc={}", verdict_tag(*verdict))),
            }
        }
        if let Some(arc_status) = self.arc {
            parts.push(format!("arc={}", arc_status.as_tag()));
        }
        if parts.len() == 1 {
            parts.push("none".to_string());
        }
        parts.join("; ")
    }

    /// Formats the complete header line without trailing CRLF.
    #[must_use]
    pub fn format_header_line(&self) -> String {
        format!("Authentication-Results: {}", self.format_header_value())
    }
}

/// Converts an [`AuthVerdict`] into its lowercase RFC 8601 token.
#[must_use]
pub const fn verdict_tag(verdict: AuthVerdict) -> &'static str {
    match verdict {
        AuthVerdict::Pass => "pass",
        AuthVerdict::Fail => "fail",
        AuthVerdict::SoftFail => "softfail",
        AuthVerdict::Neutral => "neutral",
        AuthVerdict::TempError => "temperror",
        AuthVerdict::PermError => "permerror",
        AuthVerdict::None => "none",
    }
}

/// Removes any incoming `Authentication-Results` header (including folded lines)
/// whose `authserv-id` matches `authserv_id` (case-insensitive), neutralizing spoofed
/// upstream headers per RFC 8601 §5.
#[must_use]
pub fn strip_forged_auth_results(raw_message: &[u8], authserv_id: &str) -> Vec<u8> {
    let split = raw_message
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| (pos, pos + 4));
    let (headers_bytes, rest_bytes) = match split {
        Some((h_end, b_start)) => (&raw_message[..h_end], &raw_message[b_start..]),
        None => (raw_message, b"".as_slice()),
    };

    let headers_str = String::from_utf8_lossy(headers_bytes);
    let mut kept_blocks: Vec<String> = Vec::new();
    let mut current_block = String::new();
    let mut drop_current = false;

    for line in headers_str.split("\r\n") {
        if line.is_empty() {
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if !drop_current {
                current_block.push_str("\r\n");
                current_block.push_str(line);
            }
            continue;
        }
        if !current_block.is_empty() && !drop_current {
            kept_blocks.push(std::mem::take(&mut current_block));
        } else {
            current_block.clear();
        }
        drop_current = is_forged_auth_results_line(line, authserv_id);
        if !drop_current {
            current_block.push_str(line);
        }
    }
    if !current_block.is_empty() && !drop_current {
        kept_blocks.push(current_block);
    }

    let mut out = Vec::with_capacity(raw_message.len());
    for (idx, block) in kept_blocks.iter().enumerate() {
        if idx > 0 {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(block.as_bytes());
    }
    if split.is_some() {
        if !kept_blocks.is_empty() {
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(rest_bytes);
    }
    out
}

/// Strips forged `Authentication-Results` headers claiming `results.authserv_id`
/// and prepends the authoritative `results` header at the top of the message.
#[must_use]
pub fn prepend_auth_results(raw_message: &[u8], results: &AuthenticationResults) -> Vec<u8> {
    let cleaned = strip_forged_auth_results(raw_message, results.authserv_id.as_str());
    let line = results.format_header_line();
    let mut out = Vec::with_capacity(line.len() + 2 + cleaned.len());
    out.extend_from_slice(line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(&cleaned);
    out
}

fn is_forged_auth_results_line(line: &str, authserv_id: &str) -> bool {
    let Some((name, val)) = line.split_once(':') else {
        return false;
    };
    if !name.trim().eq_ignore_ascii_case("Authentication-Results") {
        return false;
    }
    let first_tok = val
        .trim_start()
        .split([';', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    first_tok.eq_ignore_ascii_case(authserv_id.trim_end_matches('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_forged_auth_results_and_prepends_authoritative() -> Result<(), crate::DomainError> {
        let host = Hostname::parse("mx1.meghaduta.dev")?;
        let raw = b"Authentication-Results: mx1.meghaduta.dev; dkim=pass\r\n\
\t header.d=bank.example\r\n\
Authentication-Results: trusted.upstream.org; spf=pass\r\n\
From: spoof@bank.example\r\n\
\r\nBody";
        let mut ar = AuthenticationResults::new(host);
        ar.spf = Some((AuthVerdict::Fail, Some("bank.example".to_string())));
        ar.dkim = Some((AuthVerdict::Fail, None));
        ar.dmarc = Some((AuthVerdict::Fail, Some("bank.example".to_string())));
        ar.arc = Some(ArcChainValidation::None);

        let updated = prepend_auth_results(raw, &ar);
        let text = String::from_utf8_lossy(&updated);
        assert!(text.starts_with(
            "Authentication-Results: mx1.meghaduta.dev; spf=fail smtp.mailfrom=bank.example; dkim=fail; dmarc=fail header.from=bank.example; arc=none\r\n"
        ));
        assert!(!text.contains("dkim=pass"));
        assert!(text.contains("trusted.upstream.org; spf=pass"));
        assert!(text.ends_with("\r\n\r\nBody"));
        Ok(())
    }
}
