//! Outbound MTA delivery planner, SMTP client relay engine, retry scheduler, and DSN generator.
//!
//! Enforces MeghaDūta's outbound security and reliability invariants:
//! - SSRF prevention: rejects loopback, link-local, multicast, CGNAT, and RFC 1918 private IPs.
//! - Self-MX loop prevention.
//! - Transient `4xx` exponential backoff retries via [`meghaduta_domain::RetryPolicy`].
//! - Permanent `5xx` or retry-exhausted RFC 3464 DSN generation via [`DsnGenerator`].

pub mod dsn;
pub mod error;
pub mod planner;
pub mod relay;
pub mod ssrf;

use std::sync::Arc;

use meghaduta_domain::{
    Delivery, DeliveryRepository, DeliveryStatus, Hostname, MailRepository, ReversePath,
};
use time::OffsetDateTime;

pub use dsn::DsnGenerator;
pub use error::DeliveryError;
pub use planner::{DeliveryPlanner, DeliveryTarget};
pub use relay::{dot_stuff, OutboundRelayEngine, RelayOutcome};
pub use ssrf::{is_routable_ip, is_self_mx};

/// High-level outbound delivery coordinator executing due [`Delivery`] records.
pub struct DeliveryService {
    delivery_repo: Arc<dyn DeliveryRepository>,
    mail_repo: Arc<dyn MailRepository>,
    planner: DeliveryPlanner,
    relay: OutboundRelayEngine,
    dsn: DsnGenerator,
}

impl DeliveryService {
    /// Creates a new [`DeliveryService`].
    #[must_use]
    pub fn new(
        delivery_repo: Arc<dyn DeliveryRepository>,
        mail_repo: Arc<dyn MailRepository>,
        planner: DeliveryPlanner,
        relay: OutboundRelayEngine,
        dsn: DsnGenerator,
    ) -> Self {
        Self {
            delivery_repo,
            mail_repo,
            planner,
            relay,
            dsn,
        }
    }

    /// Processes up to `limit` due [`Delivery`] records, updating delivery state
    /// and generating DSNs on permanent failure or retry exhaustion.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] if repository queries fail.
    pub async fn process_due(&self, limit: usize) -> Result<usize, DeliveryError> {
        let due = self.delivery_repo.list_due(limit).await?;
        let mut processed = 0usize;

        for mut record in due {
            processed += 1;
            self.deliver_one(&mut record).await?;
        }
        Ok(processed)
    }

    async fn deliver_one(&self, record: &mut Delivery) -> Result<(), DeliveryError> {
        let mail = self.mail_repo.load(&record.mail_id).await?;
        let domain = Hostname::parse(record.recipient.domain())?;

        record.status = DeliveryStatus::Attempting;
        record.attempts += 1;
        self.delivery_repo.save(record).await?;

        let targets = match self.planner.plan(&domain).await {
            Ok(t) => t,
            Err(DeliveryError::TargetBlocked(reason)) => {
                self.mark_permanent_failure(record, &mail.envelope.reverse_path, reason)
                    .await?;
                return Ok(());
            }
            Err(err) => {
                self.mark_transient_failure(record, &mail.envelope.reverse_path, err.to_string())
                    .await?;
                return Ok(());
            }
        };

        let mut last_transient: Option<String> = None;
        for target in targets {
            record.destination_mx = Some(target.mx_host);
            for addr in target.addrs {
                match self
                    .relay
                    .send_to_addr(addr, &mail, &record.recipient)
                    .await
                {
                    Ok(RelayOutcome::Delivered { smtp_response }) => {
                        record.status = DeliveryStatus::Delivered;
                        record.last_smtp_response = Some(smtp_response);
                        self.delivery_repo.save(record).await?;
                        return Ok(());
                    }
                    Ok(RelayOutcome::PermanentFailure { smtp_response }) => {
                        self.mark_permanent_failure(
                            record,
                            &mail.envelope.reverse_path,
                            smtp_response,
                        )
                        .await?;
                        return Ok(());
                    }
                    Ok(RelayOutcome::TransientFailure { smtp_response }) => {
                        tracing::debug!(addr = %addr, response = %smtp_response, "transient 4xx; trying next MX address");
                        last_transient = Some(smtp_response);
                    }
                    Err(err) => {
                        tracing::debug!(addr = %addr, error = %err, "relay attempt failed; trying next address");
                        last_transient = Some(err.to_string());
                    }
                }
            }
        }

        self.mark_transient_failure(
            record,
            &mail.envelope.reverse_path,
            last_transient.unwrap_or_else(|| "all MX targets unreachable".to_string()),
        )
        .await?;
        Ok(())
    }

    async fn mark_transient_failure(
        &self,
        record: &mut Delivery,
        reverse_path: &ReversePath,
        reason: String,
    ) -> Result<(), DeliveryError> {
        if record.attempts >= record.retry_schedule.max_attempts {
            return self
                .mark_permanent_failure(record, reverse_path, reason)
                .await;
        }
        let backoff = record.retry_schedule.backoff_for_attempt(record.attempts);
        let delta =
            time::Duration::try_from(backoff).unwrap_or_else(|_| time::Duration::seconds(60));
        record.status = DeliveryStatus::TransientFailure;
        record.next_attempt_at = OffsetDateTime::now_utc() + delta;
        record.last_smtp_response = Some(reason);
        self.delivery_repo.save(record).await?;
        Ok(())
    }

    async fn mark_permanent_failure(
        &self,
        record: &mut Delivery,
        reverse_path: &ReversePath,
        reason: String,
    ) -> Result<(), DeliveryError> {
        record.status = DeliveryStatus::PermanentFailure;
        record.last_smtp_response = Some(reason.clone());
        self.delivery_repo.save(record).await?;

        if let ReversePath::Address(sender) = reverse_path {
            let bounce = self.dsn.build_dsn(sender, record, &reason)?;
            self.mail_repo.store(&bounce).await?;
            // Schedule the generated DSN bounce for outbound/local delivery (with null reverse-path).
            let bounce_delivery = Delivery::new(bounce.id, sender.clone(), record.retry_schedule);
            self.delivery_repo.save(&bounce_delivery).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use bytes::Bytes;
    use meghaduta_domain::{
        DnsResolver, DomainError, EmailAddress, Envelope, ForwardPath, Mail, MailId, Message,
        MxRecord, RetryPolicy,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    struct MockDns {
        mx: Vec<MxRecord>,
        ips: Vec<IpAddr>,
    }

    #[async_trait]
    impl DnsResolver for MockDns {
        async fn lookup_mx(&self, _domain: &Hostname) -> Result<Vec<MxRecord>, DomainError> {
            Ok(self.mx.clone())
        }
        async fn lookup_txt(&self, _domain: &Hostname) -> Result<Vec<String>, DomainError> {
            Ok(vec![])
        }
        async fn lookup_ips(&self, _host: &Hostname) -> Result<Vec<IpAddr>, DomainError> {
            Ok(self.ips.clone())
        }
    }

    #[test]
    fn ssrf_guard_blocks_private_loopback_and_link_local() {
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 5, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(!is_routable_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 1, 0, 0, 1
        ))));
        // IPv4-mapped IPv6 SSRF bypass protection
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001
        ))));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0x0a00, 0x0001
        ))));
        assert!(!is_routable_ip(IpAddr::V6(Ipv6Addr::new(
            0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe
        ))));
        assert!(is_routable_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
    }

    #[tokio::test]
    async fn planner_blocks_ssrf_and_self_mx() -> Result<(), DomainError> {
        let local = Hostname::parse("mx1.meghaduta.dev")?;
        let dns = Arc::new(MockDns {
            mx: vec![
                MxRecord {
                    preference: 10,
                    exchange: local.clone(),
                },
                MxRecord {
                    preference: 20,
                    exchange: Hostname::parse("ssrf.example.com")?,
                },
            ],
            ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        });
        let planner = DeliveryPlanner::new(dns, local, 25);
        let res = planner.plan(&Hostname::parse("example.com")?).await;
        assert!(matches!(res, Err(DeliveryError::TargetBlocked(_))));
        Ok(())
    }

    #[tokio::test]
    async fn relay_engine_sends_dot_stuffed_mail_over_stream() -> Result<(), DeliveryError> {
        let local = Hostname::parse("mx1.meghaduta.dev")?;
        let relay = OutboundRelayEngine::new(local.clone(), Duration::from_secs(5));
        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@meghaduta.dev")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@example.org")?)],
            local,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(b"Subject: Hi\r\n\r\n.dotline\r\n")),
        );
        let rcpt = EmailAddress::parse("bob@example.org")?;

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move {
            let (r, mut w) = tokio::io::split(&mut server);
            let mut lines = BufReader::new(r).lines();
            let _ = w.write_all(b"220 remote.example.org ESMTP\r\n").await;
            let _ = lines.next_line().await; // EHLO
            let _ = w.write_all(b"250 remote.example.org\r\n").await;
            let _ = lines.next_line().await; // MAIL FROM
            let _ = w.write_all(b"250 OK\r\n").await;
            let _ = lines.next_line().await; // RCPT TO
            let _ = w.write_all(b"250 OK\r\n").await;
            let _ = lines.next_line().await; // DATA
            let _ = w.write_all(b"354 Go ahead\r\n").await;
            let mut body = Vec::new();
            while let Ok(Some(l)) = lines.next_line().await {
                if l == "." {
                    break;
                }
                body.push(l);
            }
            let _ = w.write_all(b"250 2.0.0 Queued\r\n").await;
            let _ = lines.next_line().await; // QUIT
            body
        });

        let outcome = relay.send_over_stream(&mut client, &mail, &rcpt).await?;
        assert!(matches!(outcome, RelayOutcome::Delivered { .. }));
        let received = server_task
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        assert_eq!(received, vec!["Subject: Hi", "", "..dotline"]);
        Ok(())
    }

    #[test]
    fn dsn_generator_creates_null_sender_bounce() -> Result<(), DomainError> {
        let local = Hostname::parse("mx1.meghaduta.dev")?;
        let dsn = DsnGenerator::new(local)?;
        let sender = EmailAddress::parse("alice@meghaduta.dev")?;
        let rcpt = EmailAddress::parse("missing@example.org")?;
        let dlv = Delivery::new(MailId::new(), rcpt, RetryPolicy::default());
        let bounce = dsn.build_dsn(&sender, &dlv, "550 5.1.1 User unknown")?;
        assert_eq!(bounce.envelope.reverse_path, ReversePath::Null);
        assert_eq!(bounce.envelope.forward_paths[0].address(), &sender);
        Ok(())
    }
}
