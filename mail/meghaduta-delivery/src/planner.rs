//! MX resolution and SSRF-safe delivery target planning.

use std::net::SocketAddr;
use std::sync::Arc;

use meghaduta_domain::{DnsResolver, Hostname};

use crate::ssrf::{is_routable_ip, is_self_mx};
use crate::DeliveryError;

/// Planned remote MTA target ready for outbound SMTP connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryTarget {
    /// MX preference weight.
    pub preference: u16,
    /// Target MX hostname.
    pub mx_host: Hostname,
    /// Publicly routable socket addresses on port 25 (or configured port).
    pub addrs: Vec<SocketAddr>,
}

/// Resolves and orders remote MX targets while enforcing SSRF and self-MX loop defenses.
pub struct DeliveryPlanner {
    dns: Arc<dyn DnsResolver>,
    local_hostname: Hostname,
    smtp_port: u16,
}

impl DeliveryPlanner {
    /// Creates a new [`DeliveryPlanner`].
    #[must_use]
    pub fn new(dns: Arc<dyn DnsResolver>, local_hostname: Hostname, smtp_port: u16) -> Self {
        Self {
            dns,
            local_hostname,
            smtp_port,
        }
    }

    /// Resolves ordered [`DeliveryTarget`]s for `recipient_domain`.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError::TargetBlocked`] if all resolved targets are non-routable
    /// or self-MX, or [`DeliveryError::Domain`] if DNS resolution fails.
    pub async fn plan(
        &self,
        recipient_domain: &Hostname,
    ) -> Result<Vec<DeliveryTarget>, DeliveryError> {
        let mut mx_records = self.dns.lookup_mx(recipient_domain).await?;
        if mx_records.is_empty() {
            // RFC 5321 §5.1: implicit MX fallback to domain A/AAAA record.
            mx_records.push(meghaduta_domain::MxRecord {
                preference: 0,
                exchange: recipient_domain.clone(),
            });
        }
        mx_records.sort_by_key(|r| r.preference);

        let mut targets = Vec::new();
        for mx in mx_records {
            if is_self_mx(&mx.exchange, &self.local_hostname) {
                tracing::warn!(mx = %mx.exchange, "skipping self-MX target to prevent loop");
                continue;
            }
            let ips = self.dns.lookup_ips(&mx.exchange).await?;
            let routable: Vec<SocketAddr> = ips
                .into_iter()
                .filter(|ip| is_routable_ip(*ip))
                .map(|ip| SocketAddr::new(ip, self.smtp_port))
                .collect();

            if routable.is_empty() {
                continue;
            }
            targets.push(DeliveryTarget {
                preference: mx.preference,
                mx_host: mx.exchange,
                addrs: routable,
            });
        }

        if targets.is_empty() {
            return Err(DeliveryError::TargetBlocked(format!(
                "no routable non-self MX targets for {recipient_domain}"
            )));
        }
        Ok(targets)
    }
}
