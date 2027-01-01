//! RFC 5321/6409 SMTP server state machine, `STARTTLS`, SASL AUTH, and Two-Phase Ingress.
//!
//! Enforces MeghaDūta's SMTP security and framing invariants:
//! - 1,000-octet line length ceiling (RFC 5321 §4.5.3.1.6).
//! - Strict `<CRLF>` line endings (rejecting bare `<LF>`, bare `<CR>`, and `NUL`).
//! - Byte-level dot-unstuffing (`..` -> `.`) in `DATA` streams.
//! - In-band `550 5.7.1` rejection when policy processors (e.g., DMARC) reject a message.
//! - `BDAT`/`CHUNKING` and `VRFY`/`EXPN` disabled.

pub mod codec;
pub mod command;
pub mod error;
pub mod lmtp;
pub mod server;
pub mod session;

pub use codec::{CodecMode, SmtpCodec, SmtpFrame, MAX_SMTP_LINE_LEN};
pub use command::{ParseCommandError, SmtpCommand};
pub use error::SmtpError;
pub use lmtp::{LmtpDeliverer, LmtpRecipientStatus, LmtpSession};
pub use server::SmtpServer;
pub use session::{
    IngressNotifier, NoopIngressNotifier, SmtpConfig, SmtpListenerMode, SmtpSession,
    MAX_CONSECUTIVE_ERRORS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use meghaduta_domain::{
        DomainError, Mail, MailId, MailProcessor, MailRepository, ProcessingContext,
        ProcessorOutcome, ProcessorOutput,
    };
    use meghaduta_security::CryptoPolicy;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::Mutex;

    /// Asserts the mandatory trace header is on top and returns what follows it.
    fn after_received(raw: &[u8]) -> &[u8] {
        assert!(raw.starts_with(b"Received: from "));
        let mut rest = raw;
        loop {
            let end = rest
                .iter()
                .position(|b| *b == b'\n')
                .map_or(rest.len(), |i| i + 1);
            rest = &rest[end..];
            if !rest.starts_with(b"\t") {
                return rest;
            }
        }
    }

    #[derive(Default)]
    struct InMemoryMailRepo {
        stored: Mutex<HashMap<MailId, Mail>>,
    }

    #[async_trait]
    impl MailRepository for InMemoryMailRepo {
        async fn store(&self, mail: &Mail) -> Result<(), DomainError> {
            self.stored.lock().await.insert(mail.id, mail.clone());
            Ok(())
        }

        async fn load(&self, id: &MailId) -> Result<Mail, DomainError> {
            self.stored
                .lock()
                .await
                .get(id)
                .cloned()
                .ok_or_else(|| DomainError::NotFound(id.to_string()))
        }

        async fn delete(&self, id: &MailId) -> Result<(), DomainError> {
            self.stored.lock().await.remove(id);
            Ok(())
        }
    }

    struct RejectDmarcProcessor;

    #[async_trait]
    impl MailProcessor for RejectDmarcProcessor {
        fn id(&self) -> &'static str {
            "dmarc-reject-test"
        }

        async fn execute(
            &self,
            _mail: Arc<Mail>,
            _ctx: &ProcessingContext,
        ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
            Ok((
                ProcessorOutcome::Reject {
                    smtp_code: 550,
                    enhanced_code: "5.7.1",
                    message: "DMARC policy reject".to_string(),
                },
                ProcessorOutput::None,
            ))
        }
    }

    fn test_config() -> SmtpConfig {
        SmtpConfig {
            hostname: "mx1.meghaduta.test".to_string(),
            local_domains: vec!["meghaduta.test".to_string(), "example.org".to_string()],
            max_message_bytes: 1024 * 1024,
            max_recipients: 100,
            inactivity_timeout: Duration::from_secs(5),
            mode: SmtpListenerMode::Relay,
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        }
    }

    #[tokio::test]
    async fn smtp_session_accepts_dot_stuffed_mail_and_stores() -> Result<(), SmtpError> {
        let repo = Arc::new(InMemoryMailRepo::default());
        let notifier = Arc::new(NoopIngressNotifier);
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo.clone(),
            None,
            vec![],
            notifier,
        );

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();

        let greeting = lines.next_line().await?.unwrap_or_default();
        assert!(greeting.starts_with("220 "));

        c_write.write_all(b"EHLO client.example.com\r\n").await?;
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            if l.starts_with("250 ") {
                break;
            }
        }

        c_write
            .write_all(b"MAIL FROM:<alice@example.com>\r\n")
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));

        c_write.write_all(b"RCPT TO:<bob@example.org>\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));

        c_write.write_all(b"DATA\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("354 "));

        c_write
            .write_all(b"Subject: Test\r\n\r\n..leading dot\r\n.\r\n")
            .await?;
        let data_resp = lines.next_line().await?.unwrap_or_default();
        assert!(data_resp.starts_with("250 2.0.0 OK"));

        c_write.write_all(b"QUIT\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("221 "));

        let res = server_task
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))??;
        assert!(!res);

        let stored = repo.stored.lock().await;
        assert_eq!(stored.len(), 1);
        let mail = stored
            .values()
            .next()
            .ok_or_else(|| DomainError::NotFound("stored mail".to_string()))?;
        assert_eq!(
            after_received(mail.message.as_slice()),
            b"Authentication-Results: mx1.meghaduta.test; none\r\nSubject: Test\r\n\r\n.leading dot\r\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn smtp_strips_forged_auth_results_and_accepts_smtputf8() -> Result<(), SmtpError> {
        let repo = Arc::new(InMemoryMailRepo::default());
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo.clone(),
            None,
            vec![],
            Arc::new(NoopIngressNotifier),
        );

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;

        c_write.write_all(b"EHLO peer.example\r\n").await?;
        loop {
            let l = lines.next_line().await?.unwrap_or_default();
            if l.starts_with("250 ") {
                break;
            }
        }
        c_write
            .write_all("MAIL FROM:<josé@bücher.example> SMTPUTF8\r\n".as_bytes())
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        c_write
            .write_all("RCPT TO:<müller@example.org>\r\n".as_bytes())
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        c_write.write_all(b"DATA\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(
                b"Authentication-Results: mx1.meghaduta.test; dkim=pass\r\n\
From: alice@example.com\r\n\r\nUtf8 body\r\n.\r\n",
            )
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 2.0.0 OK"));
        c_write.write_all(b"QUIT\r\n").await?;
        let _ = server_task.await;

        let stored = repo.stored.lock().await;
        let mail = stored
            .values()
            .next()
            .ok_or_else(|| DomainError::NotFound("stored mail".to_string()))?;
        let raw = String::from_utf8_lossy(after_received(mail.message.as_slice()));
        assert!(raw.starts_with("Authentication-Results: mx1.meghaduta.test; none\r\n"));
        assert!(!raw.contains("dkim=pass"));
        Ok(())
    }

    #[tokio::test]
    async fn smtp_stamps_full_auth_summary_and_arc_into_auth_results() -> Result<(), SmtpError> {
        use meghaduta_domain::{ArcChainValidation, AuthVerdict};

        struct SummaryProc;
        #[async_trait]
        impl MailProcessor for SummaryProc {
            fn id(&self) -> &'static str {
                "summary-test"
            }
            async fn execute(
                &self,
                _mail: Arc<Mail>,
                _ctx: &ProcessingContext,
            ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
                Ok((
                    ProcessorOutcome::Continue,
                    ProcessorOutput::AuthSummary {
                        spf: AuthVerdict::Pass,
                        spf_domain: Some("sender.example".to_string()),
                        dkim: AuthVerdict::Pass,
                        dkim_domain: Some("sender.example".to_string()),
                        dmarc: AuthVerdict::Pass,
                        dmarc_domain: Some("sender.example".to_string()),
                    },
                ))
            }
        }

        struct ArcProc;
        #[async_trait]
        impl MailProcessor for ArcProc {
            fn id(&self) -> &'static str {
                "arc-test"
            }
            async fn execute(
                &self,
                _mail: Arc<Mail>,
                _ctx: &ProcessingContext,
            ) -> Result<(ProcessorOutcome, ProcessorOutput), DomainError> {
                Ok((
                    ProcessorOutcome::Continue,
                    ProcessorOutput::Arc(ArcChainValidation::Pass),
                ))
            }
        }

        let repo = Arc::new(InMemoryMailRepo::default());
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo.clone(),
            None,
            vec![Arc::new(SummaryProc), Arc::new(ArcProc)],
            Arc::new(NoopIngressNotifier),
        );

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });
        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;
        c_write.write_all(b"HELO peer.example\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"MAIL FROM:<alice@sender.example>\r\n")
            .await?;
        let _ = lines.next_line().await?;
        c_write.write_all(b"RCPT TO:<bob@example.org>\r\n").await?;
        let _ = lines.next_line().await?;
        c_write.write_all(b"DATA\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(
                b"Authentication-Results: mx1.meghaduta.test; dmarc=pass\r\n\
From: alice@sender.example\r\n\r\nHello\r\n.\r\n",
            )
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        c_write.write_all(b"QUIT\r\n").await?;
        let _ = server_task.await;

        let stored = repo.stored.lock().await;
        let mail = stored
            .values()
            .next()
            .ok_or_else(|| DomainError::NotFound("stored mail".to_string()))?;
        let raw = String::from_utf8_lossy(after_received(mail.message.as_slice()));
        assert!(raw.starts_with(
            "Authentication-Results: mx1.meghaduta.test; spf=pass smtp.mailfrom=sender.example; dkim=pass header.d=sender.example; dmarc=pass header.from=sender.example; arc=pass\r\n"
        ));
        Ok(())
    }

    #[tokio::test]
    async fn smtp_inband_dmarc_rejects_with_550_5_7_1() -> Result<(), SmtpError> {
        let repo = Arc::new(InMemoryMailRepo::default());
        let notifier = Arc::new(NoopIngressNotifier);
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo.clone(),
            None,
            vec![Arc::new(RejectDmarcProcessor)],
            notifier,
        );

        let (mut client, mut server) = tokio::io::duplex(8192);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;

        c_write.write_all(b"HELO bad.example\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"MAIL FROM:<spoof@example.com>\r\n")
            .await?;
        let _ = lines.next_line().await?;
        c_write.write_all(b"RCPT TO:<bob@example.org>\r\n").await?;
        let _ = lines.next_line().await?;
        c_write.write_all(b"DATA\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"Subject: Spoof\r\n\r\nhi\r\n.\r\n")
            .await?;

        let resp = lines.next_line().await?.unwrap_or_default();
        assert!(resp.starts_with("550 5.7.1"));
        c_write.write_all(b"QUIT\r\n").await?;
        let _ = lines.next_line().await?;
        let _ = server_task.await;
        assert!(repo.stored.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn smtp_rejects_bare_lf_smuggling_and_disables_bdat() -> Result<(), SmtpError> {
        let repo = Arc::new(InMemoryMailRepo::default());
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo,
            None,
            vec![],
            Arc::new(NoopIngressNotifier),
        );

        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;

        c_write.write_all(b"BDAT 10\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("502 "));

        // Bare LF triggers immediate 500 and error termination.
        c_write.write_all(b"NOOP\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("500 "));
        let res = server_task
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        assert!(matches!(res, Err(SmtpError::SmugglingViolation)));
        Ok(())
    }

    #[tokio::test]
    async fn smtp_denies_open_relay_and_queue_failure_returns_451() -> Result<(), SmtpError> {
        struct FailingNotifier;
        #[async_trait]
        impl IngressNotifier for FailingNotifier {
            async fn on_mail_accepted(&self, _mail_id: MailId) -> Result<(), SmtpError> {
                Err(SmtpError::Io(std::io::Error::other("spool full")))
            }
        }

        let repo = Arc::new(InMemoryMailRepo::default());
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo.clone(),
            None,
            vec![],
            Arc::new(FailingNotifier),
        );

        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });

        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;
        c_write.write_all(b"HELO peer.example\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"MAIL FROM:<alice@example.com>\r\n")
            .await?;
        let _ = lines.next_line().await?;

        // External recipient on Port 25 must be denied (anti-open-relay).
        c_write
            .write_all(b"RCPT TO:<victim@external-domain.net>\r\n")
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("550 5.7.1"));

        // Local recipient accepted, then queue failure MUST return 451 (never 250 OK).
        c_write.write_all(b"RCPT TO:<bob@example.org>\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        c_write.write_all(b"DATA\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"From: alice@example.com\r\n\r\nhello\r\n.\r\n")
            .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("451 4.3.0"));
        assert!(repo.stored.lock().await.is_empty());

        c_write.write_all(b"QUIT\r\n").await?;
        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn smtp_rejects_unknown_local_recipient_with_550_5_1_1() -> Result<(), SmtpError> {
        struct AliceOnlyAuth;
        #[async_trait]
        impl meghaduta_security::AuthVerifier for AliceOnlyAuth {
            async fn verify(
                &self,
                _u: &str,
                _p: &secrecy::SecretString,
                _tls: bool,
            ) -> Result<(), meghaduta_security::SecurityError> {
                Ok(())
            }
            fn user_exists(&self, username: &str) -> bool {
                username.eq_ignore_ascii_case("alice")
            }
        }

        let repo = Arc::new(InMemoryMailRepo::default());
        let mut session = SmtpSession::new(
            test_config(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            false,
            repo,
            Some(Arc::new(AliceOnlyAuth)),
            vec![],
            Arc::new(NoopIngressNotifier),
        );
        let (mut client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move { session.run(&mut server).await });
        let (c_read, mut c_write) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(c_read).lines();
        let _ = lines.next_line().await?;
        c_write.write_all(b"HELO peer.example\r\n").await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"MAIL FROM:<sender@external.example>\r\n")
            .await?;
        let _ = lines.next_line().await?;
        c_write
            .write_all(b"RCPT TO:<nobody-xyz@example.org>\r\n")
            .await?;
        let resp = lines.next_line().await?.unwrap_or_default();
        assert!(resp.starts_with("550 5.1.1"), "got: {resp}");
        c_write
            .write_all(b"RCPT TO:<Alice@example.org>\r\n")
            .await?;
        let ok = lines.next_line().await?.unwrap_or_default();
        assert!(ok.starts_with("250 2.1.5"), "got: {ok}");
        c_write.write_all(b"QUIT\r\n").await?;
        let _ = server_task.await;
        Ok(())
    }
}
