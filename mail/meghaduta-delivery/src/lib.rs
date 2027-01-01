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

use bytes::Bytes;
use meghaduta_domain::{
    sign_and_prepend_all, Delivery, DeliveryRepository, DeliveryStatus, DkimSigner, EmailAddress,
    Hostname, Mail, MailRepository, Message, ReversePath,
};
use time::OffsetDateTime;

pub use dsn::DsnGenerator;
pub use error::DeliveryError;
pub use planner::{DeliveryPlanner, DeliveryTarget};
pub use relay::{dot_stuff, OutboundRelayEngine, OutboundTlsPolicy, RelayOutcome, TlsSessionInfo};
pub use ssrf::{is_routable_ip, is_self_mx};

/// Failure to hand a message to a local mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalDeliveryError {
    /// Never retried; produces a DSN.
    Permanent(String),
    /// Retried on the delivery schedule.
    Transient(String),
}

/// Delivery path for recipients hosted on this server.
#[async_trait::async_trait]
pub trait LocalDelivery: Send + Sync {
    /// Whether `domain` is hosted locally.
    fn handles(&self, domain: &str) -> bool;

    /// Queues `mail` for the local `recipient`.
    async fn deliver(
        &self,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<(), LocalDeliveryError>;
}

/// High-level outbound delivery coordinator executing due [`Delivery`] records.
pub struct DeliveryService {
    delivery_repo: Arc<dyn DeliveryRepository>,
    mail_repo: Arc<dyn MailRepository>,
    planner: DeliveryPlanner,
    relay: OutboundRelayEngine,
    dsn: DsnGenerator,
    dkim_signers: Vec<Arc<DkimSigner>>,
    local: Option<Arc<dyn LocalDelivery>>,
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
            dkim_signers: Vec::new(),
            local: None,
        }
    }

    /// Routes recipients of local domains back into the local queue.
    #[must_use]
    pub fn with_local_delivery(mut self, local: Arc<dyn LocalDelivery>) -> Self {
        self.local = Some(local);
        self
    }

    /// Attaches one or more [`DkimSigner`] instances (for dual RSA-SHA256 / Ed25519
    /// signing and selector rotation) applied to outbound messages before relay.
    #[must_use]
    pub fn with_dkim_signers(mut self, signers: Vec<Arc<DkimSigner>>) -> Self {
        self.dkim_signers = signers;
        self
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
        let loaded_mail = self.mail_repo.load(&record.mail_id).await?;
        // Our own domains never go out over MX: the planner would block them as self-MX.
        if let Some(local) = self.local.clone() {
            if local.handles(record.recipient.domain()) {
                record.attempts += 1;
                let reverse = &loaded_mail.envelope.reverse_path;
                match local.deliver(&loaded_mail, &record.recipient).await {
                    Ok(()) => {
                        record.status = DeliveryStatus::Delivered;
                        record.last_smtp_response = Some("250 2.0.0 queued locally".to_string());
                        self.delivery_repo.save(record).await?;
                    }
                    Err(LocalDeliveryError::Permanent(reason)) => {
                        self.mark_permanent_failure(record, reverse, reason).await?;
                    }
                    Err(LocalDeliveryError::Transient(reason)) => {
                        self.mark_transient_failure(record, reverse, reason).await?;
                    }
                }
                return Ok(());
            }
        }
        let mail = if self.dkim_signers.is_empty() {
            loaded_mail
        } else {
            let now = OffsetDateTime::now_utc().unix_timestamp();
            match sign_and_prepend_all(&self.dkim_signers, loaded_mail.message.as_slice(), now) {
                Ok(signed_bytes) => Mail {
                    id: loaded_mail.id,
                    envelope: loaded_mail.envelope.clone(),
                    message: Message::from_bytes(Bytes::from(signed_bytes)),
                },
                Err(err) => {
                    tracing::warn!(
                        mail_id = %loaded_mail.id,
                        error = %err,
                        "DKIM signing failed; proceeding with unsigned message"
                    );
                    loaded_mail
                }
            }
        };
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
            record.destination_mx = Some(target.mx_host.clone());
            for addr in target.addrs {
                match self
                    .relay
                    .send_to_addr_with_host(addr, target.mx_host.as_str(), &mail, &record.recipient)
                    .await
                {
                    Ok(RelayOutcome::Delivered {
                        smtp_response,
                        tls_info,
                    }) => {
                        if let Some(ref tls) = tls_info {
                            tracing::info!(
                                delivery_id = %record.delivery_id,
                                mx = %target.mx_host,
                                tls_version = %tls.protocol_version,
                                cipher_suite = %tls.cipher_suite,
                                "outbound delivery completed over TLS"
                            );
                        } else {
                            tracing::info!(
                                delivery_id = %record.delivery_id,
                                mx = %target.mx_host,
                                "outbound delivery completed over plaintext"
                            );
                        }
                        record.status = DeliveryStatus::Delivered;
                        record.last_smtp_response = Some(match tls_info {
                            Some(tls) => format!(
                                "{smtp_response} [tls={} cipher={}]",
                                tls.protocol_version, tls.cipher_suite
                            ),
                            None => smtp_response,
                        });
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

    #[tokio::test]
    async fn relay_upgrades_via_starttls_and_records_telemetry(
    ) -> Result<(), Box<dyn std::error::Error>> {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["mx.remote.test".to_string()])?;
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

        let server_cfg = rustls::ServerConfig::builder_with_protocol_versions(&[
            &rustls::version::TLS13,
            &rustls::version::TLS12,
        ])
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der)?;
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_protocol_versions(&[
                &rustls::version::TLS13,
                &rustls::version::TLS12,
            ])
            .with_root_certificates(root_store)
            .with_no_client_auth(),
        );

        let local = Hostname::parse("mx1.meghaduta.dev")?;
        let relay = OutboundRelayEngine::new(local.clone(), Duration::from_secs(5))
            .with_tls_config(
                client_cfg,
                OutboundTlsPolicy {
                    enabled: true,
                    require_tls: true,
                    require_tls_domains: Vec::new(),
                },
            );
        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@meghaduta.dev")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@remote.test")?)],
            local,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(b"Subject: TLS\r\n\r\nSecret body\r\n")),
        );
        let rcpt = EmailAddress::parse("bob@remote.test")?;

        let (client, mut server) = tokio::io::duplex(16384);
        let server_task = tokio::spawn(async move {
            let mut plain = BufReader::new(&mut server);
            let _ = plain
                .get_mut()
                .write_all(b"220 mx.remote.test ESMTP\r\n")
                .await;
            let mut line = String::new();
            let _ = plain.read_line(&mut line).await; // EHLO
            let _ = plain
                .get_mut()
                .write_all(b"250-mx.remote.test\r\n250 STARTTLS\r\n")
                .await;
            line.clear();
            let _ = plain.read_line(&mut line).await; // STARTTLS
            let _ = plain
                .get_mut()
                .write_all(b"220 2.0.0 Ready to start TLS\r\n")
                .await;
            let _ = plain.get_mut().flush().await;

            let tls = acceptor.accept(&mut server).await?;
            let mut tls_buf = BufReader::new(tls);
            let mut commands = Vec::new();
            for reply in [
                "250-mx.remote.test\r\n250 SMTPUTF8\r\n", // post-TLS EHLO
                "250 2.1.0 OK\r\n",                       // MAIL FROM
                "250 2.1.5 OK\r\n",                       // RCPT TO
                "354 End data\r\n",                       // DATA
            ] {
                line.clear();
                let _ = tls_buf.read_line(&mut line).await;
                commands.push(line.trim().to_string());
                let _ = tls_buf.get_mut().write_all(reply.as_bytes()).await;
                let _ = tls_buf.get_mut().flush().await;
            }
            loop {
                line.clear();
                let n = tls_buf.read_line(&mut line).await?;
                if n == 0 || line == ".\r\n" {
                    break;
                }
            }
            let _ = tls_buf
                .get_mut()
                .write_all(b"250 2.0.0 Queued over TLS\r\n")
                .await;
            let _ = tls_buf.get_mut().flush().await;
            Ok::<Vec<String>, std::io::Error>(commands)
        });

        let outcome = relay
            .send_over_owned_stream(client, "mx.remote.test", &mail, &rcpt)
            .await?;
        let commands = server_task.await??;
        assert!(commands[0].starts_with("EHLO "));
        match outcome {
            RelayOutcome::Delivered {
                smtp_response,
                tls_info,
            } => {
                assert!(smtp_response.contains("Queued over TLS"));
                let info = tls_info.ok_or("expected TLS session info")?;
                assert_eq!(info.server_name, "mx.remote.test");
                assert!(
                    info.protocol_version.contains("TLSv1_3")
                        || info.protocol_version.contains("TLSv1_2")
                );
                assert!(info
                    .peer_cert_sha256
                    .as_deref()
                    .is_some_and(|fp| fp.len() == 64));
            }
            other => return Err(format!("unexpected outcome: {other:?}").into()),
        }
        Ok(())
    }

    #[tokio::test]
    async fn relay_require_tls_rejects_plaintext_only_server(
    ) -> Result<(), Box<dyn std::error::Error>> {
        let local = Hostname::parse("mx1.meghaduta.dev")?;
        let relay = OutboundRelayEngine::new(local.clone(), Duration::from_secs(5))
            .with_tls_policy(OutboundTlsPolicy {
                enabled: true,
                require_tls: false,
                require_tls_domains: vec!["plain.test".to_string()],
            });
        let env = Envelope::new(
            ReversePath::Address(EmailAddress::parse("alice@meghaduta.dev")?),
            vec![ForwardPath::new(EmailAddress::parse("bob@plain.test")?)],
            local,
            100,
        )?;
        let mail = Mail::new(
            env,
            Message::from_bytes(Bytes::from_static(b"Subject: Hi\r\n\r\nBody")),
        );
        let rcpt = EmailAddress::parse("bob@plain.test")?;

        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            let mut r = BufReader::new(&mut server);
            let _ = r.get_mut().write_all(b"220 plain.test ESMTP\r\n").await;
            let mut line = String::new();
            let _ = r.read_line(&mut line).await;
            let _ = r.get_mut().write_all(b"250 plain.test\r\n").await;
        });

        let outcome = relay
            .send_over_owned_stream(client, "plain.test", &mail, &rcpt)
            .await?;
        let _ = server_task.await;
        assert!(matches!(outcome, RelayOutcome::TransientFailure { .. }));
        Ok(())
    }
}
