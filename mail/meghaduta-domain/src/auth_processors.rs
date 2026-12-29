//! In-band Email-Domain Authentication & Policy processors (SPF, DKIM, DMARC).
//!
//! These [`MailProcessor`] implementations evaluate sender authenticity using
//! [`DnsResolver`] and enforce RFC 7208 (SPF), RFC 6376 / 8301 (DKIM), and
//! RFC 7489 (DMARC) policies in-band during SMTP ingress.
//!
//! # Security Invariant (Fail-Closed DKIM)
//!
//! Without a cryptographic signature verifier wired in (via [`DkimSignatureVerifier`]),
//! [`DkimProcessor`] MUST NOT return [`AuthVerdict::Pass`]. Instead it validates header
//! tags and DNS key syntax and returns [`AuthVerdict::TempError`] so forged
//! `DKIM-Signature` headers can never bypass DMARC `p=reject`.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;

use crate::{
    AuthVerdict, DnsResolver, DomainError, EmailAddress, Hostname, Mail, MailProcessor,
    ProcessingContext, ProcessorOutcome, ProcessorOutput, ReversePath,
};

/// Maximum SPF DNS-mechanism lookups per evaluation (RFC 7208 §4.6.4).
pub const MAX_SPF_LOOKUPS: usize = 10;

/// Maximum SPF void lookups (NXDOMAIN / empty answer) per evaluation (RFC 7208 §4.6.4).
pub const MAX_SPF_VOID_LOOKUPS: usize = 2;

/// Pluggable cryptographic DKIM signature verification port (RFC 6376).
///
/// Implementations perform header/body canonicalization (`simple`/`relaxed`),
/// SHA-256 `bh=` digest comparison, and RSA/Ed25519 signature verification
/// over `b=` using the DNS public key (`p=`).
pub trait DkimSignatureVerifier: Send + Sync {
    /// Verifies the cryptographic signature and body hash for `mail`.
    fn verify_signature(&self, mail: &Mail, dkim_header: &str, dns_key_record: &str)
        -> AuthVerdict;
}

/// Evaluates SPF (RFC 7208) against the envelope sender domain and client IP.
pub struct SpfProcessor {
    dns: Arc<dyn DnsResolver>,
}

impl SpfProcessor {
    /// Creates a new [`SpfProcessor`] using `dns`.
    #[must_use]
    pub fn new(dns: Arc<dyn DnsResolver>) -> Self {
        Self { dns }
    }

    /// Evaluates SPF for `mail` and `ctx`, returning an [`AuthVerdict`].
    pub async fn evaluate(&self, mail: &Mail, ctx: &ProcessingContext) -> AuthVerdict {
        let Some(client_ip) = ctx.client_ip else {
            return AuthVerdict::None;
        };
        if client_ip.is_loopback() {
            return AuthVerdict::Pass;
        }
        let domain_str = match &mail.envelope.reverse_path {
            ReversePath::Address(addr) => addr.domain().to_string(),
            ReversePath::Null => mail.envelope.ehlo_domain.as_str().to_string(),
        };
        let Ok(domain) = Hostname::parse(&domain_str) else {
            return AuthVerdict::PermError;
        };
        let mut budget = SpfBudget::default();
        self.evaluate_domain(&domain, client_ip, &mut budget).await
    }

    async fn evaluate_domain(
        &self,
        domain: &Hostname,
        client_ip: IpAddr,
        budget: &mut SpfBudget,
    ) -> AuthVerdict {
        let key = domain.as_str().to_ascii_lowercase();
        if !budget.visited.insert(key) {
            return AuthVerdict::PermError;
        }
        let Ok(txt_records) = self.dns.lookup_txt(domain).await else {
            return AuthVerdict::TempError;
        };
        let Some(spf_rec) = txt_records
            .into_iter()
            .find(|r| r.to_ascii_lowercase().starts_with("v=spf1"))
        else {
            budget.void_lookups += 1;
            if budget.void_lookups > MAX_SPF_VOID_LOOKUPS {
                return AuthVerdict::PermError;
            }
            return AuthVerdict::None;
        };
        self.evaluate_record_recursive(domain, &spf_rec, client_ip, budget)
            .await
    }

    fn evaluate_record_recursive<'a>(
        &'a self,
        current_domain: &'a Hostname,
        record: &'a str,
        client_ip: IpAddr,
        budget: &'a mut SpfBudget,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = AuthVerdict> + Send + 'a>> {
        Box::pin(async move {
            let mut qualifier_default = AuthVerdict::Neutral;
            let mut redirect_target: Option<String> = None;

            for token in record.split_whitespace().skip(1) {
                let (qual, mech) = match token.as_bytes().first() {
                    Some(b'+') => (AuthVerdict::Pass, &token[1..]),
                    Some(b'-') => (AuthVerdict::Fail, &token[1..]),
                    Some(b'~') => (AuthVerdict::SoftFail, &token[1..]),
                    Some(b'?') => (AuthVerdict::Neutral, &token[1..]),
                    _ => (AuthVerdict::Pass, token),
                };
                let lower = mech.to_ascii_lowercase();
                if lower == "all" {
                    qualifier_default = qual;
                    break;
                }
                if let Some(target) = lower.strip_prefix("redirect=") {
                    redirect_target = Some(target.to_string());
                    continue;
                }
                if is_dns_lookup_mechanism(&lower) {
                    budget.lookups += 1;
                    if budget.lookups > MAX_SPF_LOOKUPS {
                        return AuthVerdict::PermError;
                    }
                }
                if let Some(ip4_spec) = lower.strip_prefix("ip4:") {
                    if ip4_matches_cidr(client_ip, ip4_spec) {
                        return qual;
                    }
                } else if let Some(ip6_spec) = lower.strip_prefix("ip6:") {
                    if ip6_matches_cidr(client_ip, ip6_spec) {
                        return qual;
                    }
                } else if let Some(inc) = lower.strip_prefix("include:") {
                    let Ok(inc_host) = Hostname::parse(inc) else {
                        return AuthVerdict::PermError;
                    };
                    match self.evaluate_domain(&inc_host, client_ip, budget).await {
                        AuthVerdict::Pass => return qual,
                        AuthVerdict::TempError => return AuthVerdict::TempError,
                        AuthVerdict::PermError => return AuthVerdict::PermError,
                        AuthVerdict::None => {} // continue per RFC 7208 §5.2
                        _ => {}
                    }
                } else if lower == "a" || lower.starts_with("a:") || lower.starts_with("a/") {
                    let (target_host, cidr) = parse_mech_domain_cidr(&lower, "a", current_domain);
                    let Ok(host) = target_host else {
                        return AuthVerdict::PermError;
                    };
                    let Ok(ips) = self.dns.lookup_ips(&host).await else {
                        return AuthVerdict::TempError;
                    };
                    if ips.is_empty() {
                        budget.void_lookups += 1;
                        if budget.void_lookups > MAX_SPF_VOID_LOOKUPS {
                            return AuthVerdict::PermError;
                        }
                    } else if ips
                        .iter()
                        .any(|ip| ip_matches_optional_cidr(client_ip, *ip, cidr))
                    {
                        return qual;
                    }
                } else if lower == "mx" || lower.starts_with("mx:") || lower.starts_with("mx/") {
                    let (target_host, cidr) = parse_mech_domain_cidr(&lower, "mx", current_domain);
                    let Ok(host) = target_host else {
                        return AuthVerdict::PermError;
                    };
                    let Ok(mxs) = self.dns.lookup_mx(&host).await else {
                        return AuthVerdict::TempError;
                    };
                    if mxs.is_empty() {
                        budget.void_lookups += 1;
                        if budget.void_lookups > MAX_SPF_VOID_LOOKUPS {
                            return AuthVerdict::PermError;
                        }
                    } else {
                        for mx in mxs.into_iter().take(MAX_SPF_LOOKUPS) {
                            let Ok(ips) = self.dns.lookup_ips(&mx.exchange).await else {
                                return AuthVerdict::TempError;
                            };
                            if ips
                                .iter()
                                .any(|ip| ip_matches_optional_cidr(client_ip, *ip, cidr))
                            {
                                return qual;
                            }
                        }
                    }
                }
            }

            if let Some(target) = redirect_target {
                budget.lookups += 1;
                if budget.lookups > MAX_SPF_LOOKUPS {
                    return AuthVerdict::PermError;
                }
                let Ok(redir_host) = Hostname::parse(&target) else {
                    return AuthVerdict::PermError;
                };
                return self.evaluate_domain(&redir_host, client_ip, budget).await;
            }
            qualifier_default
        })
    }
}

#[derive(Default)]
struct SpfBudget {
    lookups: usize,
    void_lookups: usize,
    visited: HashSet<String>,
}

fn parse_mech_domain_cidr(
    lower: &str,
    prefix: &str,
    current_domain: &Hostname,
) -> (Result<Hostname, DomainError>, Option<u32>) {
    let rest = lower.strip_prefix(prefix).unwrap_or("");
    let (dom_part, cidr_part) = if let Some(after_colon) = rest.strip_prefix(':') {
        match after_colon.split_once('/') {
            Some((d, c)) => (Some(d), Some(c)),
            None => (Some(after_colon), None),
        }
    } else if let Some(after_slash) = rest.strip_prefix('/') {
        (None, Some(after_slash))
    } else {
        (None, None)
    };
    let host = match dom_part {
        Some(d) => Hostname::parse(d),
        None => Ok(current_domain.clone()),
    };
    let cidr = cidr_part.and_then(|c| c.parse::<u32>().ok());
    (host, cidr)
}

fn ip_matches_optional_cidr(client_ip: IpAddr, candidate: IpAddr, cidr: Option<u32>) -> bool {
    match (client_ip, candidate) {
        (IpAddr::V4(_), IpAddr::V4(net)) => {
            let spec = match cidr {
                Some(p) if p <= 32 => format!("{net}/{p}"),
                None => net.to_string(),
                _ => return false,
            };
            ip4_matches_cidr(client_ip, &spec)
        }
        (IpAddr::V6(_), IpAddr::V6(net)) => {
            let spec = match cidr {
                Some(p) if p <= 128 => format!("{net}/{p}"),
                None => net.to_string(),
                _ => return false,
            };
            ip6_matches_cidr(client_ip, &spec)
        }
        _ => false,
    }
}

#[async_trait]
impl MailProcessor for SpfProcessor {
    fn id(&self) -> &'static str {
        "spf-evaluator"
    }

    async fn execute(
        &self,
        mail: Arc<Mail>,
        ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
        let verdict = self.evaluate(&mail, ctx).await;
        Ok((ProcessorOutcome::Continue, ProcessorOutput::Spf(verdict)))
    }
}

#[cfg(test)]
fn evaluate_spf_record(record: &str, client_ip: IpAddr) -> (AuthVerdict, usize) {
    let mut lookups = 0usize;
    let void_lookups = 0usize;
    let mut qualifier_default = AuthVerdict::Neutral;

    for token in record.split_whitespace().skip(1) {
        let (qual, mech) = match token.as_bytes().first() {
            Some(b'+') => (AuthVerdict::Pass, &token[1..]),
            Some(b'-') => (AuthVerdict::Fail, &token[1..]),
            Some(b'~') => (AuthVerdict::SoftFail, &token[1..]),
            Some(b'?') => (AuthVerdict::Neutral, &token[1..]),
            _ => (AuthVerdict::Pass, token),
        };
        let lower = mech.to_ascii_lowercase();
        if lower == "all" {
            qualifier_default = qual;
            break;
        }
        if is_dns_lookup_mechanism(&lower) {
            lookups += 1;
            if lookups > MAX_SPF_LOOKUPS || void_lookups > MAX_SPF_VOID_LOOKUPS {
                return (AuthVerdict::PermError, void_lookups);
            }
        }
        if let Some(ip4_spec) = lower.strip_prefix("ip4:") {
            if ip4_matches_cidr(client_ip, ip4_spec) {
                return (qual, void_lookups);
            }
        } else if let Some(ip6_spec) = lower.strip_prefix("ip6:") {
            if ip6_matches_cidr(client_ip, ip6_spec) {
                return (qual, void_lookups);
            }
        }
    }
    (qualifier_default, void_lookups)
}

fn is_dns_lookup_mechanism(lower: &str) -> bool {
    lower == "a"
        || lower.starts_with("a:")
        || lower.starts_with("a/")
        || lower == "mx"
        || lower.starts_with("mx:")
        || lower.starts_with("mx/")
        || lower == "ptr"
        || lower.starts_with("ptr:")
        || lower.starts_with("include:")
        || lower.starts_with("exists:")
        || lower.starts_with("redirect=")
}

fn ip4_matches_cidr(ip: IpAddr, spec: &str) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let (addr_str, prefix) = match spec.split_once('/') {
        Some((a, p)) => match p.parse::<u32>() {
            Ok(v) if v <= 32 => (a, v),
            _ => return false,
        },
        None => (spec, 32),
    };
    let Ok(net) = addr_str.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    if prefix == 0 {
        return true;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(v4) & mask) == (u32::from(net) & mask)
}

fn ip6_matches_cidr(ip: IpAddr, spec: &str) -> bool {
    let IpAddr::V6(v6) = ip else {
        return false;
    };
    let (addr_str, prefix) = match spec.split_once('/') {
        Some((a, p)) => match p.parse::<u32>() {
            Ok(v) if v <= 128 => (a, v),
            _ => return false,
        },
        None => (spec, 128),
    };
    let Ok(net) = addr_str.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    if prefix == 0 {
        return true;
    }
    let mask = if prefix == 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix)
    };
    (u128::from(v6) & mask) == (u128::from(net) & mask)
}

/// Evaluates DKIM (RFC 6376 / RFC 8301) header tags, DNS public key validity,
/// and (when configured) cryptographic signature verification.
pub struct DkimProcessor {
    dns: Arc<dyn DnsResolver>,
    verifier: Option<Arc<dyn DkimSignatureVerifier>>,
}

impl DkimProcessor {
    /// Creates a new [`DkimProcessor`] using `dns` without a cryptographic backend
    /// (fails closed with [`AuthVerdict::TempError`] rather than returning a fake `Pass`).
    #[must_use]
    pub fn new(dns: Arc<dyn DnsResolver>) -> Self {
        Self {
            dns,
            verifier: None,
        }
    }

    /// Creates a [`DkimProcessor`] wired to a real cryptographic [`DkimSignatureVerifier`].
    #[must_use]
    pub fn with_verifier(
        dns: Arc<dyn DnsResolver>,
        verifier: Arc<dyn DkimSignatureVerifier>,
    ) -> Self {
        Self {
            dns,
            verifier: Some(verifier),
        }
    }

    /// Evaluates DKIM signature headers and DNS key record for `mail`.
    pub async fn evaluate(&self, mail: &Mail) -> (AuthVerdict, Option<String>) {
        let Some(sig_val) = extract_header(mail.message.as_slice(), "DKIM-Signature") else {
            return (AuthVerdict::None, None);
        };
        let d = extract_tag(&sig_val, "d");
        let s = extract_tag(&sig_val, "s");
        let bh = extract_tag(&sig_val, "bh");
        let b = extract_tag(&sig_val, "b");
        // Reject risky l= body-length tags per security policy.
        if extract_tag(&sig_val, "l").is_some() {
            return (AuthVerdict::Fail, d);
        }
        let (Some(domain_str), Some(selector), Some(bh_val), Some(b_val)) = (d, s, bh, b) else {
            return (AuthVerdict::PermError, None);
        };
        if bh_val.is_empty() || b_val.is_empty() {
            return (AuthVerdict::PermError, Some(domain_str));
        }

        let query_name = format!("{selector}._domainkey.{domain_str}");
        let Ok(host) = Hostname::parse_dns_record_name(&query_name) else {
            return (AuthVerdict::PermError, Some(domain_str));
        };
        let Ok(txts) = self.dns.lookup_txt(&host).await else {
            return (AuthVerdict::TempError, Some(domain_str));
        };
        let Some(key_rec) = txts.into_iter().find(|t| t.contains("p=")) else {
            return (AuthVerdict::Fail, Some(domain_str));
        };
        let Some(pub_key_b64) = extract_tag(&key_rec, "p") else {
            return (AuthVerdict::Fail, Some(domain_str));
        };
        let key_type = extract_tag(&key_rec, "k")
            .map(|v| v.to_ascii_lowercase())
            .unwrap_or_else(|| "rsa".to_string());
        // RFC 8301: reject empty (revoked) keys, <1024-bit RSA keys (< ~160 b64 chars),
        // or truncated Ed25519 keys (< 43 b64 chars for 32 raw bytes).
        let min_b64_len = if key_type == "ed25519" { 43 } else { 160 };
        if pub_key_b64.is_empty() || pub_key_b64.len() < min_b64_len {
            return (AuthVerdict::Fail, Some(domain_str));
        }

        // Fail closed when no cryptographic verifier is attached: NEVER emit Pass
        // based solely on unverified header tags and DNS key presence.
        match &self.verifier {
            Some(verifier) => (
                verifier.verify_signature(mail, &sig_val, &key_rec),
                Some(domain_str),
            ),
            None => (AuthVerdict::TempError, Some(domain_str)),
        }
    }
}

#[async_trait]
impl MailProcessor for DkimProcessor {
    fn id(&self) -> &'static str {
        "dkim-evaluator"
    }

    async fn execute(
        &self,
        mail: Arc<Mail>,
        _ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
        let (verdict, _) = self.evaluate(&mail).await;
        Ok((ProcessorOutcome::Continue, ProcessorOutput::Dkim(verdict)))
    }
}

/// Evaluates DMARC (RFC 7489) alignment and policy (`p=reject` returns `550 5.7.1`).
pub struct DmarcProcessor {
    dns: Arc<dyn DnsResolver>,
    spf: SpfProcessor,
    dkim: DkimProcessor,
}

impl DmarcProcessor {
    /// Creates a new [`DmarcProcessor`] using `dns` (fail-closed DKIM without verifier).
    #[must_use]
    pub fn new(dns: Arc<dyn DnsResolver>) -> Self {
        Self {
            spf: SpfProcessor::new(Arc::clone(&dns)),
            dkim: DkimProcessor::new(Arc::clone(&dns)),
            dns,
        }
    }

    /// Creates a [`DmarcProcessor`] wired with a cryptographic [`DkimSignatureVerifier`].
    #[must_use]
    pub fn with_verifier(
        dns: Arc<dyn DnsResolver>,
        verifier: Arc<dyn DkimSignatureVerifier>,
    ) -> Self {
        Self {
            spf: SpfProcessor::new(Arc::clone(&dns)),
            dkim: DkimProcessor::with_verifier(Arc::clone(&dns), verifier),
            dns,
        }
    }

    /// Evaluates DMARC using precomputed SPF and DKIM results to avoid duplicate DNS lookups.
    pub async fn evaluate_with_results(
        &self,
        mail: &Mail,
        spf_verdict: AuthVerdict,
        dkim_result: (AuthVerdict, Option<String>),
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
        let spf_domain = match &mail.envelope.reverse_path {
            ReversePath::Address(a) => a.domain().to_string(),
            ReversePath::Null => mail.envelope.ehlo_domain.as_str().to_string(),
        };
        let (dkim_verdict, dkim_domain) = dkim_result;
        let summary =
            |dmarc: AuthVerdict, dmarc_domain: Option<String>| ProcessorOutput::AuthSummary {
                spf: spf_verdict,
                spf_domain: Some(spf_domain.clone()),
                dkim: dkim_verdict,
                dkim_domain: dkim_domain.clone(),
                dmarc,
                dmarc_domain,
            };

        let Some(from_raw) = extract_header(mail.message.as_slice(), "From") else {
            return Ok((ProcessorOutcome::Continue, summary(AuthVerdict::None, None)));
        };
        let Some(from_domain) = extract_domain_from_header(&from_raw) else {
            return Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::PermError, None),
            ));
        };

        let Ok(dmarc_host) = Hostname::parse_dns_record_name(&format!("_dmarc.{from_domain}"))
        else {
            return Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::PermError, Some(from_domain)),
            ));
        };
        let Ok(txts) = self.dns.lookup_txt(&dmarc_host).await else {
            return Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::TempError, Some(from_domain)),
            ));
        };
        let Some(dmarc_rec) = txts
            .into_iter()
            .find(|t| t.to_ascii_lowercase().starts_with("v=dmarc1"))
        else {
            return Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::None, Some(from_domain)),
            ));
        };

        let strict_spf =
            extract_tag(&dmarc_rec, "aspf").is_some_and(|v| v.eq_ignore_ascii_case("s"));
        let strict_dkim =
            extract_tag(&dmarc_rec, "adkim").is_some_and(|v| v.eq_ignore_ascii_case("s"));

        let spf_aligned = spf_verdict == AuthVerdict::Pass
            && domains_align(&spf_domain, &from_domain, strict_spf);

        let dkim_aligned = dkim_verdict == AuthVerdict::Pass
            && dkim_domain
                .as_deref()
                .is_some_and(|d| domains_align(d, &from_domain, strict_dkim));

        if spf_aligned || dkim_aligned {
            return Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::Pass, Some(from_domain)),
            ));
        }

        let policy = extract_tag(&dmarc_rec, "p")
            .unwrap_or_default()
            .to_ascii_lowercase();
        match policy.as_str() {
            "reject" => Ok((
                ProcessorOutcome::Reject {
                    smtp_code: 550,
                    enhanced_code: "5.7.1",
                    message: format!("DMARC policy reject for {from_domain}"),
                },
                summary(AuthVerdict::Fail, Some(from_domain)),
            )),
            "quarantine" => Ok((
                ProcessorOutcome::Quarantine {
                    reason: format!("DMARC policy quarantine for {from_domain}"),
                },
                summary(AuthVerdict::Fail, Some(from_domain)),
            )),
            _ => Ok((
                ProcessorOutcome::Continue,
                summary(AuthVerdict::Fail, Some(from_domain)),
            )),
        }
    }
}

#[async_trait]
impl MailProcessor for DmarcProcessor {
    fn id(&self) -> &'static str {
        "dmarc-evaluator"
    }

    fn dependencies(&self) -> Vec<&'static str> {
        vec!["spf-evaluator", "dkim-evaluator"]
    }

    async fn execute(
        &self,
        mail: Arc<Mail>,
        ctx: &ProcessingContext,
    ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
        let spf_verdict = self.spf.evaluate(&mail, ctx).await;
        let dkim_result = self.dkim.evaluate(&mail).await;
        self.evaluate_with_results(&mail, spf_verdict, dkim_result)
            .await
    }
}

/// Checks DMARC domain alignment (strict exact match or relaxed organizational-domain match).
fn domains_align(auth_domain: &str, from_domain: &str, strict: bool) -> bool {
    if auth_domain.eq_ignore_ascii_case(from_domain) {
        return true;
    }
    if strict {
        return false;
    }
    organizational_domain(auth_domain).eq_ignore_ascii_case(organizational_domain(from_domain))
}

/// Extracts the registrable organizational domain using Mozilla's Public Suffix List
/// (PSL), accurately handling multi-label suffixes such as `.co.uk`, `.com.au`, `.gov.in`,
/// and private suffixes such as `github.io`.
#[must_use]
pub fn organizational_domain(domain: &str) -> &str {
    let trimmed = domain.trim_end_matches('.');
    if trimmed.is_empty() {
        return trimmed;
    }
    psl::domain(trimmed.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .unwrap_or(trimmed)
}

/// Extracts and unfolds (RFC 5322 §2.2.3) the first header matching `name`.
pub fn extract_header(raw: &[u8], name: &str) -> Option<String> {
    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let header_bytes = split_pos.map_or(raw, |pos| &raw[..pos]);
    let header_text = String::from_utf8_lossy(header_bytes);

    let mut current_name: Option<String> = None;
    let mut current_val = String::new();

    for line in header_text.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            if current_name.is_some() {
                current_val.push(' ');
                current_val.push_str(line.trim());
            }
            continue;
        }
        if let Some(prev) = current_name.take() {
            if prev.eq_ignore_ascii_case(name) {
                return Some(current_val.trim().to_string());
            }
            current_val.clear();
        }
        if let Some((k, v)) = line.split_once(':') {
            current_name = Some(k.trim().to_string());
            current_val.push_str(v.trim());
        }
    }
    if let Some(prev) = current_name {
        if prev.eq_ignore_ascii_case(name) {
            return Some(current_val.trim().to_string());
        }
    }
    None
}

fn extract_tag(raw: &str, tag: &str) -> Option<String> {
    for part in raw.split(';') {
        if let Some((k, v)) = part.trim().split_once('=') {
            if k.trim().eq_ignore_ascii_case(tag) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_domain_from_header(from_val: &str) -> Option<String> {
    let token = if let Some((_, after)) = from_val.split_once('<') {
        after.split('>').next().unwrap_or("")
    } else {
        from_val.trim()
    };
    EmailAddress::parse(token)
        .ok()
        .map(|a| a.domain().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Envelope, ForwardPath, Message, MxRecord};
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use uuid::Uuid;

    struct StaticDns {
        txt: HashMap<String, Vec<String>>,
    }

    #[async_trait]
    impl DnsResolver for StaticDns {
        async fn lookup_mx(&self, _domain: &Hostname) -> Result<Vec<MxRecord>, DomainError> {
            Ok(vec![])
        }
        async fn lookup_txt(&self, domain: &Hostname) -> Result<Vec<String>, DomainError> {
            Ok(self.txt.get(domain.as_str()).cloned().unwrap_or_default())
        }
        async fn lookup_ips(&self, _host: &Hostname) -> Result<Vec<IpAddr>, DomainError> {
            Ok(vec![])
        }
    }

    fn make_mail(from_env: &str, raw: &'static [u8]) -> Result<Mail, DomainError> {
        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse(from_env)?),
            vec![ForwardPath::new(EmailAddress::parse("bob@local.test")?)],
            Hostname::parse("sender.example.com")?,
            100,
        )?;
        Ok(Mail::new(env, Message::from_bytes(Bytes::from_static(raw))))
    }

    #[tokio::test]
    async fn forged_dkim_header_does_not_bypass_dmarc_reject() -> Result<(), DomainError> {
        let mut txt = HashMap::new();
        txt.insert(
            "_dmarc.bank.example".to_string(),
            vec!["v=DMARC1; p=reject".to_string()],
        );
        txt.insert(
            "s1._domainkey.bank.example".to_string(),
            vec![format!("v=DKIM1; k=rsa; p={}", "A".repeat(220))],
        );
        txt.insert(
            "bank.example".to_string(),
            vec!["v=spf1 ip4:198.51.100.0/24 -all".to_string()],
        );
        let dns: Arc<dyn DnsResolver> = Arc::new(StaticDns { txt });
        let dkim = DkimProcessor::new(Arc::clone(&dns));
        let dmarc = DmarcProcessor::new(dns);

        let mail = make_mail(
            "attacker@bank.example",
            b"From: ceo@bank.example\r\n\
              DKIM-Signature: v=1; a=rsa-sha256; d=bank.example; s=s1;\r\n\
              \tbh=fakehash; b=fakesig\r\n\
              \r\nWire money",
        )?;
        let (dkim_verdict, _) = dkim.evaluate(&mail).await;
        assert_ne!(dkim_verdict, AuthVerdict::Pass);

        let ctx = ProcessingContext {
            trace_id: Uuid::now_v7(),
            correlation_id: Uuid::now_v7(),
            client_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))),
        };
        let (outcome, _) = dmarc.execute(Arc::new(mail), &ctx).await?;
        assert!(matches!(
            outcome,
            ProcessorOutcome::Reject {
                smtp_code: 550,
                enhanced_code: "5.7.1",
                ..
            }
        ));
        Ok(())
    }

    #[test]
    fn psl_organizational_domain_handles_100_plus_multi_label_suffixes() {
        let cases: &[(&str, &str)] = &[
            // UK
            ("mail.bbc.co.uk", "bbc.co.uk"),
            ("a.b.service.org.uk", "service.org.uk"),
            ("mx.cam.ac.uk", "cam.ac.uk"),
            ("portal.hmrc.gov.uk", "hmrc.gov.uk"),
            ("sub.example.me.uk", "example.me.uk"),
            ("x.example.ltd.uk", "example.ltd.uk"),
            ("x.example.plc.uk", "example.plc.uk"),
            ("x.example.net.uk", "example.net.uk"),
            ("x.example.nhs.uk", "example.nhs.uk"),
            // `*.sch.uk` is a wildcard public suffix in Mozilla's PSL!
            ("x.example.sch.uk", "x.example.sch.uk"),
            // Australia
            ("alerts.example.com.au", "example.com.au"),
            ("x.example.net.au", "example.net.au"),
            ("x.example.org.au", "example.org.au"),
            ("x.example.edu.au", "example.edu.au"),
            ("x.example.gov.au", "example.gov.au"),
            ("x.example.id.au", "example.id.au"),
            ("x.example.asn.au", "example.asn.au"),
            ("x.example.nsw.gov.au", "nsw.gov.au"),
            ("x.example.vic.gov.au", "example.vic.gov.au"),
            ("x.example.qld.gov.au", "example.qld.gov.au"),
            // India
            ("sub.dept.gov.in", "dept.gov.in"),
            ("mail.example.co.in", "example.co.in"),
            ("mail.example.net.in", "example.net.in"),
            ("mail.example.org.in", "example.org.in"),
            ("mail.example.ac.in", "example.ac.in"),
            ("mail.example.edu.in", "example.edu.in"),
            ("mail.example.res.in", "example.res.in"),
            ("mail.example.nic.in", "example.nic.in"),
            ("mail.example.firm.in", "example.firm.in"),
            ("mail.example.gen.in", "example.gen.in"),
            // Japan
            ("mx.example.co.jp", "example.co.jp"),
            ("mx.example.ne.jp", "example.ne.jp"),
            ("mx.example.or.jp", "example.or.jp"),
            ("mx.example.ac.jp", "example.ac.jp"),
            ("mx.example.go.jp", "example.go.jp"),
            ("mx.example.ad.jp", "example.ad.jp"),
            ("mx.example.ed.jp", "example.ed.jp"),
            ("mx.example.gr.jp", "example.gr.jp"),
            ("mx.example.lg.jp", "example.lg.jp"),
            ("mx.example.tokyo.jp", "example.tokyo.jp"),
            // Brazil
            ("a.example.com.br", "example.com.br"),
            ("a.example.net.br", "example.net.br"),
            ("a.example.org.br", "example.org.br"),
            ("a.example.gov.br", "example.gov.br"),
            ("a.example.edu.br", "example.edu.br"),
            ("a.example.ind.br", "example.ind.br"),
            ("a.example.inf.br", "example.inf.br"),
            ("a.example.art.br", "example.art.br"),
            // New Zealand / South Africa / Singapore / HK
            ("a.example.co.nz", "example.co.nz"),
            ("a.example.org.nz", "example.org.nz"),
            ("a.example.net.nz", "example.net.nz"),
            ("a.example.govt.nz", "example.govt.nz"),
            ("a.example.ac.nz", "example.ac.nz"),
            ("a.example.co.za", "example.co.za"),
            ("a.example.org.za", "example.org.za"),
            ("a.example.gov.za", "example.gov.za"),
            ("a.example.ac.za", "example.ac.za"),
            ("a.example.com.sg", "example.com.sg"),
            ("a.example.edu.sg", "example.edu.sg"),
            ("a.example.gov.sg", "example.gov.sg"),
            ("a.example.org.sg", "example.org.sg"),
            ("a.example.com.hk", "example.com.hk"),
            ("a.example.edu.hk", "example.edu.hk"),
            ("a.example.gov.hk", "example.gov.hk"),
            ("a.example.org.hk", "example.org.hk"),
            // Korea / Taiwan / China / Europe / Americas
            ("a.example.co.kr", "example.co.kr"),
            ("a.example.or.kr", "example.or.kr"),
            ("a.example.go.kr", "example.go.kr"),
            ("a.example.ac.kr", "example.ac.kr"),
            ("a.example.com.tw", "example.com.tw"),
            ("a.example.org.tw", "example.org.tw"),
            ("a.example.gov.tw", "example.gov.tw"),
            ("a.example.edu.tw", "example.edu.tw"),
            ("a.example.com.cn", "example.com.cn"),
            ("a.example.net.cn", "example.net.cn"),
            ("a.example.org.cn", "example.org.cn"),
            ("a.example.gov.cn", "example.gov.cn"),
            ("a.example.edu.cn", "example.edu.cn"),
            ("a.example.co.il", "example.co.il"),
            ("a.example.org.il", "example.org.il"),
            ("a.example.ac.il", "example.ac.il"),
            ("a.example.com.tr", "example.com.tr"),
            ("a.example.org.tr", "example.org.tr"),
            ("a.example.gov.tr", "example.gov.tr"),
            ("a.example.com.mx", "example.com.mx"),
            ("a.example.org.mx", "example.org.mx"),
            ("a.example.gob.mx", "example.gob.mx"),
            ("a.example.edu.mx", "example.edu.mx"),
            ("a.example.com.ar", "example.com.ar"),
            ("a.example.org.ar", "example.org.ar"),
            ("a.example.gov.ar", "example.gov.ar"),
            ("a.example.com.pl", "example.com.pl"),
            ("a.example.org.pl", "example.org.pl"),
            ("a.example.gov.pl", "example.gov.pl"),
            ("a.example.edu.pl", "example.edu.pl"),
            ("a.example.co.id", "example.co.id"),
            ("a.example.or.id", "example.or.id"),
            ("a.example.go.id", "example.go.id"),
            ("a.example.ac.id", "example.ac.id"),
            // Trailing dot & standard TLDs
            ("mx1.example.org.", "example.org"),
            ("deep.sub.example.com", "example.com"),
            ("a.example.dev", "example.dev"),
            ("a.example.io", "example.io"),
            // Private / shared-hosting public suffixes
            ("user.github.io", "user.github.io"),
            ("sub.user.github.io", "user.github.io"),
            ("team.gitlab.io", "team.gitlab.io"),
            ("app.pages.dev", "app.pages.dev"),
            ("site.vercel.app", "site.vercel.app"),
            ("site.netlify.app", "site.netlify.app"),
            ("myblog.blogspot.com", "myblog.blogspot.com"),
            ("notes.wordpress.com", "wordpress.com"),
            ("demo.herokuapp.com", "demo.herokuapp.com"),
            ("svc.fly.dev", "svc.fly.dev"),
            ("app.azurewebsites.net", "app.azurewebsites.net"),
            ("proj.appspot.com", "proj.appspot.com"),
            ("d123.cloudfront.net", "d123.cloudfront.net"),
        ];
        assert!(cases.len() >= 100);
        let mut mismatches = Vec::new();
        for (input, expected) in cases {
            let actual = organizational_domain(input);
            if actual != *expected {
                mismatches.push(format!("{input}: got {actual}, expected {expected}"));
            }
        }
        assert!(
            mismatches.is_empty(),
            "PSL mismatches:\n{}",
            mismatches.join("\n")
        );
        assert!(domains_align("mail.bbc.co.uk", "news.bbc.co.uk", false));
        assert!(!domains_align("evil.co.uk", "bbc.co.uk", false));
        assert!(!domains_align("alice.github.io", "bob.github.io", false));
        assert!(!domains_align("foo.appspot.com", "bar.appspot.com", false));
        assert!(!domains_align("a.dept.gov.in", "b.other.gov.in", false));
    }

    #[test]
    fn spf_supports_ipv6_and_enforces_lookup_limit() {
        let ip6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1));
        assert_eq!(
            evaluate_spf_record("v=spf1 ip6:2001:db8::/32 -all", ip6).0,
            AuthVerdict::Pass
        );
        let too_many = "v=spf1 include:a include:b include:c include:d include:e include:f include:g include:h include:i include:j include:k -all";
        assert_eq!(evaluate_spf_record(too_many, ip6).0, AuthVerdict::PermError);
    }

    #[test]
    fn dmarc_relaxed_vs_strict_alignment() {
        assert!(domains_align("mail.example.com", "example.com", false));
        assert!(!domains_align("mail.example.com", "example.com", true));
        assert!(domains_align("example.com", "example.com", true));
    }

    #[tokio::test]
    async fn spf_recursive_include_mx_and_cycle_detection() -> Result<(), DomainError> {
        struct RichDns {
            txt: HashMap<String, Vec<String>>,
            mx: HashMap<String, Vec<MxRecord>>,
            ips: HashMap<String, Vec<IpAddr>>,
        }
        #[async_trait]
        impl DnsResolver for RichDns {
            async fn lookup_mx(&self, domain: &Hostname) -> Result<Vec<MxRecord>, DomainError> {
                Ok(self.mx.get(domain.as_str()).cloned().unwrap_or_default())
            }
            async fn lookup_txt(&self, domain: &Hostname) -> Result<Vec<String>, DomainError> {
                Ok(self.txt.get(domain.as_str()).cloned().unwrap_or_default())
            }
            async fn lookup_ips(&self, host: &Hostname) -> Result<Vec<IpAddr>, DomainError> {
                Ok(self.ips.get(host.as_str()).cloned().unwrap_or_default())
            }
        }

        let mut txt = HashMap::new();
        txt.insert(
            "origin.example".to_string(),
            vec!["v=spf1 include:esp.example -all".to_string()],
        );
        txt.insert(
            "esp.example".to_string(),
            vec!["v=spf1 mx -all".to_string()],
        );
        txt.insert(
            "loop.example".to_string(),
            vec!["v=spf1 include:loop.example -all".to_string()],
        );
        let mut mx = HashMap::new();
        mx.insert(
            "esp.example".to_string(),
            vec![MxRecord {
                preference: 10,
                exchange: Hostname::parse("mail.esp.example")?,
            }],
        );
        let mut ips = HashMap::new();
        ips.insert(
            "mail.esp.example".to_string(),
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))],
        );

        let spf = SpfProcessor::new(Arc::new(RichDns { txt, mx, ips }));
        let ctx_ok = ProcessingContext {
            trace_id: Uuid::now_v7(),
            correlation_id: Uuid::now_v7(),
            client_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))),
        };
        let mail_ok = make_mail("a@origin.example", b"Subject: hi\r\n\r\nbody")?;
        assert_eq!(spf.evaluate(&mail_ok, &ctx_ok).await, AuthVerdict::Pass);

        let mail_loop = make_mail("a@loop.example", b"Subject: hi\r\n\r\nbody")?;
        assert_eq!(
            spf.evaluate(&mail_loop, &ctx_ok).await,
            AuthVerdict::PermError
        );
        Ok(())
    }
}
