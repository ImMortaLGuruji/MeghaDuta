//! Asynchronous DNS resolver adapter implementing `meghaduta_domain::DnsResolver`
//! via `hickory-resolver`.
//!
//! Enforces bounded DNS query timeouts and provides [`SpfLookupBudget`] to
//! enforce the RFC 7208 §4.6.4 limits (10 total DNS lookups, 2 void lookups).

use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError as HickoryDnsError, NetError};
use hickory_resolver::proto::rr::RData;
use hickory_resolver::{Resolver, TokioResolver};
use meghaduta_domain::{DnsResolver, DomainError, Hostname, MxRecord};
use tokio::time::timeout;

/// Default bounded DNS query timeout (5 seconds).
pub const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum total DNS-mechanism lookups permitted during a single SPF evaluation (RFC 7208 §4.6.4).
pub const MAX_SPF_DNS_LOOKUPS: u8 = 10;

/// Maximum void (NXDOMAIN / zero-answer) lookups permitted during SPF evaluation (RFC 7208 §4.6.4).
pub const MAX_SPF_VOID_LOOKUPS: u8 = 2;

/// Errors returned by DNS resolver configuration or SPF lookup budget checks.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    /// DNS query exceeded its bounded timeout.
    #[error("DNS query timed out after {0:?}")]
    Timeout(Duration),

    /// SPF lookup budget exceeded (RFC 7208 §4.6.4 `PermError`).
    #[error("SPF lookup limit exceeded ({reason})")]
    SpfLimitExceeded {
        /// Description of the exceeded limit.
        reason: &'static str,
    },

    /// Underlying `hickory-resolver` failure.
    #[error("hickory resolver error: {0}")]
    Resolve(String),
}

impl From<DnsError> for DomainError {
    fn from(err: DnsError) -> Self {
        match err {
            DnsError::Timeout(_) => Self::Dns {
                retryable: true,
                message: err.to_string(),
            },
            DnsError::SpfLimitExceeded { .. } => Self::Dns {
                retryable: false,
                message: err.to_string(),
            },
            DnsError::Resolve(msg) => Self::Dns {
                retryable: true,
                message: msg,
            },
        }
    }
}

/// Tracks RFC 7208 §4.6.4 SPF DNS lookup limits (10 total, 2 void).
#[derive(Debug, Clone, Default)]
pub struct SpfLookupBudget {
    total_lookups: u8,
    void_lookups: u8,
}

impl SpfLookupBudget {
    /// Creates a fresh [`SpfLookupBudget`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            total_lookups: 0,
            void_lookups: 0,
        }
    }

    /// Consumes one DNS lookup from the budget.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SpfLimitExceeded`] (`PermError`) if more than 10 lookups occur.
    pub fn record_lookup(&mut self) -> Result<(), DnsError> {
        self.total_lookups = self.total_lookups.saturating_add(1);
        if self.total_lookups > MAX_SPF_DNS_LOOKUPS {
            return Err(DnsError::SpfLimitExceeded {
                reason: "exceeded 10 DNS-mechanism lookups (RFC 7208 §4.6.4)",
            });
        }
        Ok(())
    }

    /// Consumes one void lookup from the budget.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::SpfLimitExceeded`] (`PermError`) if more than 2 void lookups occur.
    pub fn record_void_lookup(&mut self) -> Result<(), DnsError> {
        self.void_lookups = self.void_lookups.saturating_add(1);
        if self.void_lookups > MAX_SPF_VOID_LOOKUPS {
            return Err(DnsError::SpfLimitExceeded {
                reason: "exceeded 2 void lookups (RFC 7208 §4.6.4)",
            });
        }
        Ok(())
    }
}

/// Asynchronous [`DnsResolver`] implementation backed by `hickory-resolver`.
#[derive(Clone)]
pub struct HickoryDnsResolver {
    resolver: TokioResolver,
    query_timeout: Duration,
}

impl HickoryDnsResolver {
    /// Creates a new [`HickoryDnsResolver`] using `ResolverConfig::default()`
    /// with the given `query_timeout` and DNSSEC validation enabled.
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the resolver cannot be constructed.
    pub fn try_new(query_timeout: Duration) -> Result<Self, DnsError> {
        let mut opts = ResolverOpts::default();
        opts.validate = true;
        let resolver = Resolver::builder_with_config(
            ResolverConfig::default(),
            TokioRuntimeProvider::default(),
        )
        .with_options(opts)
        .build()
        .map_err(|err| DnsError::Resolve(err.to_string()))?;
        Ok(Self {
            resolver,
            query_timeout,
        })
    }

    /// Creates a [`HickoryDnsResolver`] with [`DEFAULT_DNS_TIMEOUT`].
    ///
    /// # Errors
    ///
    /// Returns [`DnsError::Resolve`] if the resolver cannot be constructed.
    pub fn with_timeout(query_timeout: Duration) -> Result<Self, DnsError> {
        Self::try_new(query_timeout)
    }
}

#[async_trait]
impl DnsResolver for HickoryDnsResolver {
    async fn lookup_mx(&self, domain: &Hostname) -> Result<Vec<MxRecord>, DomainError> {
        let lookup = match timeout(self.query_timeout, self.resolver.mx_lookup(domain.as_str()))
            .await
            .map_err(|_| DnsError::Timeout(self.query_timeout))?
        {
            Ok(res) => res,
            Err(NetError::Dns(HickoryDnsError::NoRecordsFound(_))) => {
                // RFC 5321 §5.1: empty MX result signals implicit fallback to A/AAAA.
                return Ok(Vec::new());
            }
            Err(err) => {
                let retryable = !matches!(err, NetError::Dns(HickoryDnsError::DnssecBogus));
                return Err(DomainError::Dns {
                    retryable,
                    message: format!("MX lookup failed for {domain}: {err}"),
                });
            }
        };

        let mut records = Vec::new();
        for record in lookup.answers() {
            if let RData::MX(mx) = &record.data {
                let raw_host = mx.exchange.to_utf8();
                if let Ok(exchange) = Hostname::parse(&raw_host) {
                    records.push(MxRecord {
                        preference: mx.preference,
                        exchange,
                    });
                }
            }
        }
        records.sort_by_key(|r| r.preference);
        Ok(records)
    }

    async fn lookup_txt(&self, domain: &Hostname) -> Result<Vec<String>, DomainError> {
        let lookup = match timeout(
            self.query_timeout,
            self.resolver.txt_lookup(domain.as_str()),
        )
        .await
        .map_err(|_| DnsError::Timeout(self.query_timeout))?
        {
            Ok(res) => res,
            Err(NetError::Dns(HickoryDnsError::NoRecordsFound(_))) => {
                // Absence of TXT record yields empty set (AuthVerdict::None), not TempError.
                return Ok(Vec::new());
            }
            Err(err) => {
                let retryable = !matches!(err, NetError::Dns(HickoryDnsError::DnssecBogus));
                return Err(DomainError::Dns {
                    retryable,
                    message: format!("TXT lookup failed for {domain}: {err}"),
                });
            }
        };

        let mut out = Vec::new();
        for record in lookup.answers() {
            if let RData::TXT(txt) = &record.data {
                let combined: String = txt
                    .txt_data
                    .iter()
                    .filter_map(|chunk| std::str::from_utf8(chunk).ok())
                    .collect();
                out.push(combined);
            }
        }
        Ok(out)
    }

    async fn lookup_ips(&self, host: &Hostname) -> Result<Vec<IpAddr>, DomainError> {
        let lookup = match timeout(self.query_timeout, self.resolver.lookup_ip(host.as_str()))
            .await
            .map_err(|_| DnsError::Timeout(self.query_timeout))?
        {
            Ok(res) => res,
            Err(NetError::Dns(HickoryDnsError::NoRecordsFound(_))) => {
                return Ok(Vec::new());
            }
            Err(err) => {
                let retryable = !matches!(err, NetError::Dns(HickoryDnsError::DnssecBogus));
                return Err(DomainError::Dns {
                    retryable,
                    message: format!("A/AAAA lookup failed for {host}: {err}"),
                });
            }
        };

        Ok(lookup.iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_lookup_budget_enforces_rfc_7208_limits() -> Result<(), DnsError> {
        let mut budget = SpfLookupBudget::new();
        for _ in 0..10 {
            budget.record_lookup()?;
        }
        assert!(matches!(
            budget.record_lookup(),
            Err(DnsError::SpfLimitExceeded { .. })
        ));

        let mut void_budget = SpfLookupBudget::new();
        void_budget.record_void_lookup()?;
        void_budget.record_void_lookup()?;
        assert!(matches!(
            void_budget.record_void_lookup(),
            Err(DnsError::SpfLimitExceeded { .. })
        ));
        Ok(())
    }
}
