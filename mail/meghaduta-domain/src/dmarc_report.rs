//! RFC 7489 DMARC aggregate (`rua`) and forensic (`ruf`) report generation,
//! gzip compression, and rate-limited observation collection.

use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Mutex;

use flate2::write::GzEncoder;
use flate2::Compression;

use crate::auth_results::verdict_tag;
use crate::{AuthVerdict, DomainError};

/// DMARC disposition applied to an evaluated message (RFC 7489 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DmarcDisposition {
    /// No special action taken (`none`).
    None,
    /// Quarantined (`quarantine`).
    Quarantine,
    /// Rejected (`reject`).
    Reject,
}

impl DmarcDisposition {
    /// Returns the RFC 7489 XML `<disposition>` token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Quarantine => "quarantine",
            Self::Reject => "reject",
        }
    }
}

/// Single DMARC evaluation observation recorded for aggregate or forensic reporting.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DmarcObservation {
    /// Remote sending client IP address.
    pub source_ip: IpAddr,
    /// Disposition applied to the message.
    pub disposition: DmarcDisposition,
    /// Raw DKIM verification verdict.
    pub dkim_result: AuthVerdict,
    /// Raw SPF evaluation verdict.
    pub spf_result: AuthVerdict,
    /// Domain extracted from the RFC 5322 `From:` header.
    pub header_from: String,
    /// Envelope `MAIL FROM` domain (or `EHLO` domain for null sender).
    pub envelope_from: String,
    /// Optional DKIM `d=` domain if a signature was present.
    pub dkim_domain: Option<String>,
}

/// Aggregated DMARC `<record>` entry with message count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcAggregateRecord {
    /// Shared observation attributes.
    pub observation: DmarcObservation,
    /// Number of messages matching this observation in the reporting window.
    pub count: u64,
}

/// Complete RFC 7489 DMARC aggregate XML report (`<feedback>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmarcAggregateReport {
    /// Reporting organization name.
    pub org_name: String,
    /// Contact email address of the reporting organization.
    pub email: String,
    /// Unique report identifier.
    pub report_id: String,
    /// Reporting window start (Unix epoch seconds).
    pub begin_unix: i64,
    /// Reporting window end (Unix epoch seconds).
    pub end_unix: i64,
    /// Evaluated organizational policy domain.
    pub policy_domain: String,
    /// Published `p=` policy (`none`, `quarantine`, `reject`).
    pub policy_p: String,
    /// Published `adkim=` alignment mode (`r` or `s`).
    pub policy_adkim: String,
    /// Published `aspf=` alignment mode (`r` or `s`).
    pub policy_aspf: String,
    /// Aggregated evaluation records.
    pub records: Vec<DmarcAggregateRecord>,
}

impl DmarcAggregateReport {
    /// Formats the RFC 7489 standard attachment filename (`org!domain!begin!end.xml.gz`).
    #[must_use]
    pub fn attachment_filename(&self) -> String {
        format!(
            "{}!{}!{}!{}.xml.gz",
            sanitize_filename_token(&self.org_name),
            sanitize_filename_token(&self.policy_domain),
            self.begin_unix,
            self.end_unix
        )
    }

    /// Serializes this report as RFC 7489 Appendix C XML with strict entity escaping.
    #[must_use]
    pub fn to_xml(&self) -> String {
        let mut xml = String::with_capacity(512 + self.records.len() * 320);
        xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        xml.push_str("<feedback>\n");
        xml.push_str("  <report_metadata>\n");
        xml.push_str(&format!(
            "    <org_name>{}</org_name>\n",
            xml_escape(&self.org_name)
        ));
        xml.push_str(&format!("    <email>{}</email>\n", xml_escape(&self.email)));
        xml.push_str(&format!(
            "    <report_id>{}</report_id>\n",
            xml_escape(&self.report_id)
        ));
        xml.push_str("    <date_range>\n");
        xml.push_str(&format!("      <begin>{}</begin>\n", self.begin_unix));
        xml.push_str(&format!("      <end>{}</end>\n", self.end_unix));
        xml.push_str("    </date_range>\n");
        xml.push_str("  </report_metadata>\n");

        xml.push_str("  <policy_published>\n");
        xml.push_str(&format!(
            "    <domain>{}</domain>\n",
            xml_escape(&self.policy_domain)
        ));
        xml.push_str(&format!(
            "    <adkim>{}</adkim>\n",
            xml_escape(&self.policy_adkim)
        ));
        xml.push_str(&format!(
            "    <aspf>{}</aspf>\n",
            xml_escape(&self.policy_aspf)
        ));
        xml.push_str(&format!("    <p>{}</p>\n", xml_escape(&self.policy_p)));
        xml.push_str("    <pct>100</pct>\n");
        xml.push_str("  </policy_published>\n");

        for rec in &self.records {
            let obs = &rec.observation;
            let dkim_aligned = if obs.dkim_result == AuthVerdict::Pass {
                "pass"
            } else {
                "fail"
            };
            let spf_aligned = if obs.spf_result == AuthVerdict::Pass {
                "pass"
            } else {
                "fail"
            };
            xml.push_str("  <record>\n");
            xml.push_str("    <row>\n");
            xml.push_str(&format!("      <source_ip>{}</source_ip>\n", obs.source_ip));
            xml.push_str(&format!("      <count>{}</count>\n", rec.count));
            xml.push_str("      <policy_evaluated>\n");
            xml.push_str(&format!(
                "        <disposition>{}</disposition>\n",
                obs.disposition.as_str()
            ));
            xml.push_str(&format!("        <dkim>{dkim_aligned}</dkim>\n"));
            xml.push_str(&format!("        <spf>{spf_aligned}</spf>\n"));
            xml.push_str("      </policy_evaluated>\n");
            xml.push_str("    </row>\n");
            xml.push_str("    <identifiers>\n");
            xml.push_str(&format!(
                "      <header_from>{}</header_from>\n",
                xml_escape(&obs.header_from)
            ));
            xml.push_str(&format!(
                "      <envelope_from>{}</envelope_from>\n",
                xml_escape(&obs.envelope_from)
            ));
            xml.push_str("    </identifiers>\n");
            xml.push_str("    <auth_results>\n");
            if let Some(ref dkim_d) = obs.dkim_domain {
                xml.push_str("      <dkim>\n");
                xml.push_str(&format!(
                    "        <domain>{}</domain>\n",
                    xml_escape(dkim_d)
                ));
                xml.push_str(&format!(
                    "        <result>{}</result>\n",
                    verdict_tag(obs.dkim_result)
                ));
                xml.push_str("      </dkim>\n");
            }
            xml.push_str("      <spf>\n");
            xml.push_str(&format!(
                "        <domain>{}</domain>\n",
                xml_escape(&obs.envelope_from)
            ));
            xml.push_str(&format!(
                "        <result>{}</result>\n",
                verdict_tag(obs.spf_result)
            ));
            xml.push_str("      </spf>\n");
            xml.push_str("    </auth_results>\n");
            xml.push_str("  </record>\n");
        }

        xml.push_str("</feedback>\n");
        xml
    }

    /// Serializes and gzip-compresses this aggregate report for `rua=` delivery.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Storage`] if gzip compression fails.
    pub fn to_gzip_xml(&self) -> Result<Vec<u8>, DomainError> {
        let xml = self.to_xml();
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(xml.as_bytes())
            .map_err(|err| DomainError::Storage {
                retryable: false,
                message: format!("dmarc-report-gzip: {err}"),
            })?;
        encoder.finish().map_err(|err| DomainError::Storage {
            retryable: false,
            message: format!("dmarc-report-gzip: {err}"),
        })
    }

    /// Formats a complete RFC 5322 `multipart/mixed` message carrying the gzipped
    /// XML aggregate report as a Base64-encoded attachment suitable for `rua=` queueing.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError`] if gzip compression fails.
    pub fn build_rfc5322_report_message(
        &self,
        recipient_email: &str,
    ) -> Result<Vec<u8>, DomainError> {
        let gz = self.to_gzip_xml()?;
        let b64 = crate::dkim_crypto::encode_base64(&gz);
        let filename = self.attachment_filename();
        let boundary = format!("md-dmarc-{}", sanitize_filename_token(&self.report_id));
        let mut msg = format!(
            "From: {}\r\n\
To: {recipient_email}\r\n\
Subject: Report Domain: {} Submitter: {} Report-ID: {}\r\n\
Auto-Submitted: auto-generated\r\n\
MIME-Version: 1.0\r\n\
Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\
\r\n\
--{boundary}\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
\r\n\
DMARC aggregate report attached ({filename}).\r\n\
--{boundary}\r\n\
Content-Type: application/gzip; name=\"{filename}\"\r\n\
Content-Transfer-Encoding: base64\r\n\
Content-Disposition: attachment; filename=\"{filename}\"\r\n\
\r\n",
            self.email, self.policy_domain, self.org_name, self.report_id
        );
        for chunk in b64.as_bytes().chunks(76) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                msg.push_str(line);
                msg.push_str("\r\n");
            }
        }
        msg.push_str(&format!("--{boundary}--\r\n"));
        Ok(msg.into_bytes())
    }
}

/// Rate limiter preventing excessive DMARC report emissions to a single destination domain.
pub struct DmarcReportRateLimiter {
    max_per_window: u32,
    window_secs: i64,
    state: Mutex<HashMap<String, (i64, u32)>>,
}

impl DmarcReportRateLimiter {
    /// Creates a new [`DmarcReportRateLimiter`] allowing at most `max_per_window`
    /// reports per domain inside each `window_secs` interval.
    #[must_use]
    pub fn new(max_per_window: u32, window_secs: i64) -> Self {
        Self {
            max_per_window: max_per_window.max(1),
            window_secs: window_secs.max(1),
            state: Mutex::new(HashMap::new()),
        }
    }

    /// Returns `true` and records a slot if a report may be sent to `domain` at `now_unix`.
    pub fn allow(&self, domain: &str, now_unix: i64) -> bool {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = domain.to_ascii_lowercase();
        let entry = guard.entry(key).or_insert((now_unix, 0));
        if now_unix.saturating_sub(entry.0) >= self.window_secs {
            *entry = (now_unix, 1);
            return true;
        }
        if entry.1 >= self.max_per_window {
            return false;
        }
        entry.1 = entry.1.saturating_add(1);
        true
    }
}

/// Generates an RFC 7489 / RFC 6591 forensic (`ruf`) failure report body.
#[must_use]
pub fn build_forensic_report(
    obs: &DmarcObservation,
    authserv_id: &str,
    sample_headers: &str,
) -> String {
    format!(
        "Feedback-Type: auth-failure\r\n\
Version: 1\r\n\
Original-Mail-From: {}\r\n\
Arrival-Date: unreported\r\n\
Source-IP: {}\r\n\
Auth-Failure: dmarc\r\n\
Reported-Domain: {}\r\n\
Authentication-Results: {authserv_id}; spf={}; dkim={}; dmarc=fail\r\n\
\r\n\
{sample_headers}\r\n",
        obs.envelope_from,
        obs.source_ip,
        obs.header_from,
        verdict_tag(obs.spf_result),
        verdict_tag(obs.dkim_result),
    )
}

/// Thread-safe bounded collector aggregating DMARC observations per organizational domain.
pub struct DmarcReportCollector {
    max_entries: usize,
    buckets: Mutex<HashMap<String, HashMap<DmarcObservation, u64>>>,
}

impl DmarcReportCollector {
    /// Creates a new collector bounded to at most `max_entries` distinct observation buckets.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Records a single [`DmarcObservation`], incrementing its aggregate count.
    /// Returns `false` if the collector reached its capacity bound.
    pub fn record(&self, policy_domain: &str, obs: DmarcObservation) -> bool {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let domain_key = policy_domain.to_ascii_lowercase();
        let total: usize = guard.values().map(HashMap::len).sum();
        let inner = guard.entry(domain_key).or_default();
        if let Some(count) = inner.get_mut(&obs) {
            *count = count.saturating_add(1);
            return true;
        }
        if total >= self.max_entries {
            return false;
        }
        inner.insert(obs, 1);
        true
    }

    /// Drains all accumulated observations and builds [`DmarcAggregateReport`]s
    /// for the given reporting window.
    #[must_use]
    pub fn drain_reports(
        &self,
        org_name: &str,
        email: &str,
        begin_unix: i64,
        end_unix: i64,
        max_domains: usize,
    ) -> Vec<DmarcAggregateReport> {
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let drained = std::mem::take(&mut *guard);
        drained
            .into_iter()
            .take(max_domains)
            .map(|(domain, obs_map)| {
                let records = obs_map
                    .into_iter()
                    .map(|(observation, count)| DmarcAggregateRecord { observation, count })
                    .collect();
                DmarcAggregateReport {
                    org_name: org_name.to_string(),
                    email: email.to_string(),
                    report_id: format!("{domain}-{begin_unix}-{end_unix}"),
                    begin_unix,
                    end_unix,
                    policy_domain: domain,
                    policy_p: "none".to_string(),
                    policy_adkim: "r".to_string(),
                    policy_aspf: "r".to_string(),
                    records,
                }
            })
            .collect()
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn sanitize_filename_token(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use std::io::Read;
    use std::net::Ipv4Addr;

    #[test]
    fn aggregate_report_escapes_xml_and_round_trips_gzip() -> Result<(), Box<dyn std::error::Error>>
    {
        let collector = DmarcReportCollector::new(100);
        let obs = DmarcObservation {
            source_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
            disposition: DmarcDisposition::Reject,
            dkim_result: AuthVerdict::Fail,
            spf_result: AuthVerdict::Pass,
            header_from: "bank.example".to_string(),
            envelope_from: "mailer.example".to_string(),
            dkim_domain: Some("evil<script>.example".to_string()),
        };
        assert!(collector.record("bank.example", obs.clone()));
        assert!(collector.record("bank.example", obs));

        let reports = collector.drain_reports(
            "MeghaDuta",
            "dmarc@meghaduta.dev",
            1_766_700_000,
            1_766_786_400,
            10,
        );
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].records[0].count, 2);

        let xml = reports[0].to_xml();
        assert!(xml.contains("evil&lt;script&gt;.example"));
        assert!(!xml.contains("<script>"));
        assert!(xml.contains("<count>2</count>"));

        let gz = reports[0].to_gzip_xml()?;
        let mut decoded = String::new();
        GzDecoder::new(gz.as_slice()).read_to_string(&mut decoded)?;
        assert_eq!(decoded, xml);
        assert_eq!(
            reports[0].attachment_filename(),
            "MeghaDuta!bank.example!1766700000!1766786400.xml.gz"
        );

        let rfc5322 = reports[0].build_rfc5322_report_message("dmarc@bank.example")?;
        let rfc5322_str = String::from_utf8_lossy(&rfc5322);
        assert!(rfc5322_str.contains("Content-Type: application/gzip"));
        assert!(rfc5322_str.contains("Auto-Submitted: auto-generated"));

        let rl = DmarcReportRateLimiter::new(1, 3600);
        assert!(rl.allow("bank.example", 1000));
        assert!(!rl.allow("bank.example", 1500));
        assert!(rl.allow("bank.example", 4700));
        Ok(())
    }
}
