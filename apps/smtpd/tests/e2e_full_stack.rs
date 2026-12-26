//! Tier 3 End-to-End Integration Test exercising the complete MeghaDūta stack
//! over real `127.0.0.1` TCP sockets and real Maildir++ / Spool disk storage:
//! SMTP Ingress -> Maildir + Queue -> MIME Parse + Metadata + Mailbox -> IMAP -> POP3.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::{
    AuthVerdict, FolderId, MailEventPayload, MailId, MailMetadata, MailRepository,
    MailboxRepository, MetadataRepository,
};
use meghaduta_events::{DomainEvent, EventBus};
use meghaduta_imap::{ImapConfig, ImapServer};
use meghaduta_mime::MimeParser;
use meghaduta_networking::{ConnectionLimiter, NetworkListener};
use meghaduta_pop3::{Pop3Config, Pop3LockManager, Pop3Server};
use meghaduta_queue::{JobStatus, QueueService, QueueStorage};
use meghaduta_security::{AuthVerifier, CryptoPolicy, PasswordManager, SecurityError};
use meghaduta_smtp::{IngressNotifier, SmtpConfig, SmtpError, SmtpListenerMode, SmtpServer};
use meghaduta_storage_maildir::{
    FilesystemQueueStorage, MaildirMailRepository, MaildirMailboxRepository,
    MaildirMetadataRepository,
};
use secrecy::SecretString;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use uuid::Uuid;

struct Argon2AuthVerifier {
    expected_user: String,
    phc_hash: String,
    mgr: PasswordManager,
}

#[async_trait]
impl AuthVerifier for Argon2AuthVerifier {
    async fn verify(
        &self,
        username: &str,
        password: &SecretString,
        _is_tls: bool,
    ) -> Result<(), SecurityError> {
        if username != self.expected_user {
            return Err(SecurityError::AuthenticationFailed);
        }
        self.mgr.verify_password(password, &self.phc_hash)
    }
}

struct QueueNotifier {
    queue: Arc<QueueService>,
}

#[async_trait]
impl IngressNotifier for QueueNotifier {
    async fn on_mail_accepted(&self, mail_id: MailId) -> Result<(), SmtpError> {
        self.queue
            .enqueue_mail(mail_id, 1, 5)
            .await
            .map_err(|e| SmtpError::Io(std::io::Error::other(e.to_string())))?;
        Ok(())
    }
}

#[tokio::test]
async fn full_stack_smtp_queue_mime_maildir_imap_pop3_e2e() -> Result<(), Box<dyn std::error::Error>>
{
    let base = std::env::temp_dir().join(format!("meghaduta_e2e_{}", MailId::new()));
    let maildir_root = base.join("maildir");
    let spool_dir = base.join("spool");

    let mail_repo = Arc::new(MaildirMailRepository::new(
        maildir_root.clone(),
        "mx1.meghaduta.test",
    ));
    let mailbox_repo = Arc::new(MaildirMailboxRepository::new(maildir_root.clone()));
    let meta_repo = Arc::new(MaildirMetadataRepository::new(maildir_root.clone()));
    let queue_storage = Arc::new(FilesystemQueueStorage::new(spool_dir));
    let queue_svc = Arc::new(QueueService::new(queue_storage.clone()));
    let event_bus: EventBus<MailEventPayload> = EventBus::new();

    // Provision Argon2id user credentials
    let pwd_mgr = PasswordManager::new();
    let user_pass = SecretString::from("hunter2-secure-pass".to_string());
    let phc_hash = pwd_mgr.hash_password(&user_pass)?;
    let auth_verifier = Arc::new(Argon2AuthVerifier {
        expected_user: "alice".to_string(),
        phc_hash,
        mgr: pwd_mgr,
    });

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // 1. Start SMTP server on ephemeral port
    let smtp_listener = NetworkListener::bind(loopback, ConnectionLimiter::new(16, 16)).await?;
    let smtp_addr = smtp_listener.local_addr()?;
    let smtp_server = SmtpServer::new(
        SmtpConfig {
            hostname: "mx1.meghaduta.test".to_string(),
            local_domains: vec!["meghaduta.test".to_string()],
            max_message_bytes: 1024 * 1024,
            max_recipients: 50,
            inactivity_timeout: Duration::from_secs(10),
            mode: SmtpListenerMode::Relay,
            tls: None,
            crypto_policy: CryptoPolicy::default(),
        },
        mail_repo.clone(),
        None,
        vec![],
        Arc::new(QueueNotifier {
            queue: Arc::clone(&queue_svc),
        }),
    );
    let smtp_task = tokio::spawn(async move { smtp_server.serve(smtp_listener).await });

    // 2. Connect via real TCP to SMTP and transmit a dot-stuffed message
    {
        let stream = TcpStream::connect(smtp_addr).await?;
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("220 "));
        w.write_all(b"EHLO sender.example.com\r\n").await?;
        while let Some(l) = lines.next_line().await? {
            if l.starts_with("250 ") {
                break;
            }
        }
        w.write_all(b"MAIL FROM:<sender@example.com>\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        w.write_all(b"RCPT TO:<alice@meghaduta.test>\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 "));
        w.write_all(b"DATA\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("354 "));
        w.write_all(
            b"From: sender@example.com\r\nTo: alice@meghaduta.test\r\nSubject: E2E Test\r\n\r\n..Hello full stack!\r\n.\r\n",
        )
        .await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 2.0.0 OK"));
        w.write_all(b"QUIT\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("221 "));
    }

    // 3. Worker step: claim queued job, parse MIME, save metadata, deliver to Maildir INBOX
    let job = queue_svc
        .claim("e2e-worker", Duration::from_secs(30))
        .await?
        .ok_or("expected queued ProcessingJob after SMTP 250 OK")?;
    let mail = mail_repo.load(&job.mail_id).await?;
    let tree = MimeParser::new().parse_message(&mail.message)?;
    assert_eq!(tree.total_parts, 1);

    let mut meta = MailMetadata::new(mail.id);
    meta.spf = Some(AuthVerdict::Pass);
    meta_repo.save(&meta).await?;

    let inbox = FolderId::inbox();
    let msg_ref = mailbox_repo
        .append_reference("alice", &inbox, mail.id, Default::default())
        .await?;
    assert_eq!(msg_ref.uid.get(), 1);
    event_bus.publish(DomainEvent::root(
        Uuid::now_v7(),
        Uuid::now_v7(),
        MailEventPayload::MailStored {
            user: "alice".to_string(),
            mail_id: mail.id,
            folder: inbox.clone(),
        },
    ));
    queue_svc.ack_complete(&job.job_id, "e2e-worker").await?;
    assert!(matches!(
        queue_storage.load(&job.job_id).await?.status,
        JobStatus::Completed
    ));

    // 4. Start IMAP server (with check_auth_transport disabled for plain loopback test)
    let imap_listener = NetworkListener::bind(loopback, ConnectionLimiter::new(16, 16)).await?;
    let imap_addr = imap_listener.local_addr()?;
    let imap_server = ImapServer::new(
        ImapConfig {
            hostname: "imap.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(10),
            tls: None,
            crypto_policy: CryptoPolicy {
                require_tls_for_auth: false,
                ..CryptoPolicy::default()
            },
        },
        mail_repo.clone(),
        mailbox_repo.clone(),
        auth_verifier.clone(),
        event_bus.clone(),
    );
    let imap_task = tokio::spawn(async move { imap_server.serve(imap_listener).await });

    // Connect via real TCP to IMAP, login with Argon2id password, fetch body, mark \Seen
    {
        let stream = TcpStream::connect(imap_addr).await?;
        let (r, mut w) = stream.into_split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await?;
        assert!(line.starts_with("* OK"));

        w.write_all(b"A001 LOGIN alice hunter2-secure-pass\r\n")
            .await?;
        line.clear();
        reader.read_line(&mut line).await?;
        assert!(line.starts_with("A001 OK"));

        w.write_all(b"A002 SELECT INBOX\r\n").await?;
        loop {
            line.clear();
            reader.read_line(&mut line).await?;
            if line.starts_with("A002 OK") {
                break;
            }
        }

        w.write_all(b"A003 FETCH 1 (UID FLAGS BODY[])\r\n").await?;
        let mut fetched = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            fetched.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&fetched).contains("A003 OK") {
                break;
            }
        }
        let fetched_str = String::from_utf8_lossy(&fetched);
        assert!(fetched_str.contains(".Hello full stack!"));

        w.write_all(b"A004 STORE 1 +FLAGS (\\Seen)\r\n").await?;
        loop {
            line.clear();
            reader.read_line(&mut line).await?;
            if line.starts_with("A004 OK") {
                break;
            }
        }
        assert!(maildir_root
            .join("users")
            .join("alice")
            .join("cur")
            .join(format!("{}:2,S", mail.id))
            .exists());

        w.write_all(b"A005 LOGOUT\r\n").await?;
    }

    // 5. Start POP3 server and retrieve + delete + QUIT purge over real TCP
    let pop3_listener = NetworkListener::bind(loopback, ConnectionLimiter::new(16, 16)).await?;
    let pop3_addr = pop3_listener.local_addr()?;
    let pop3_server = Pop3Server::new(
        Pop3Config {
            hostname: "pop3.meghaduta.test".to_string(),
            inactivity_timeout: Duration::from_secs(10),
            tls: None,
            crypto_policy: CryptoPolicy {
                require_tls_for_auth: false,
                ..CryptoPolicy::default()
            },
        },
        mail_repo.clone(),
        mailbox_repo.clone(),
        auth_verifier,
        Pop3LockManager::new(),
    );
    let pop3_task = tokio::spawn(async move { pop3_server.serve(pop3_listener).await });

    {
        let stream = TcpStream::connect(pop3_addr).await?;
        let (r, mut w) = stream.into_split();
        let mut lines = BufReader::new(r).lines();

        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK"));
        w.write_all(b"USER alice\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK"));
        w.write_all(b"PASS hunter2-secure-pass\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK"));
        w.write_all(b"STAT\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK 1 "));
        w.write_all(b"DELE 1\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK"));
        w.write_all(b"QUIT\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("+OK"));
    }

    assert!(mailbox_repo
        .list_references("alice", &inbox)
        .await?
        .is_empty());

    smtp_task.abort();
    imap_task.abort();
    pop3_task.abort();
    let _ = tokio::fs::remove_dir_all(&base).await;
    Ok(())
}
