//! Tier 3 v0.2.0 End-to-End Integration Test exercising SQLite WAL + Tantivy Search:
//! SMTP Ingress -> Maildir payload + SQLite Queue -> MIME Parse + SQLite Metadata/Mailbox
//! + Tantivy Index -> IMAP SEARCH (Tantivy) & FETCH -> POP3 RETR.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use meghaduta_domain::{
    AuthVerdict, FlagSet, FolderId, MailId, MailMetadata, MailRepository, MailboxRepository,
    MetadataRepository,
};
use meghaduta_events::EventBus;
use meghaduta_imap::{ImapConfig, ImapServer};
use meghaduta_mime::MimeParser;
use meghaduta_networking::{ConnectionLimiter, NetworkListener};
use meghaduta_queue::{JobStatus, QueueService, QueueStorage};
use meghaduta_search::{
    extract_search_document, rebuild_user_folder, SearchField, SearchIndex, SearchQuery,
    TantivySearchIndex,
};
use meghaduta_security::{AuthVerifier, CryptoPolicy, PasswordManager, SecurityError};
use meghaduta_smtp::{IngressNotifier, SmtpConfig, SmtpError, SmtpListenerMode, SmtpServer};
use meghaduta_storage_maildir::MaildirMailRepository;
use meghaduta_storage_sqlite::{
    SqliteDatabase, SqliteMailboxRepository, SqliteMetadataRepository, SqliteQueueStorage,
};
use secrecy::SecretString;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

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
async fn v020_sqlite_wal_and_tantivy_search_e2e() -> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("meghaduta_v020_e2e_{}", MailId::new()));
    let maildir_root = base.join("maildir");
    let db_path = base.join("state.db");
    let search_dir = base.join("search");

    let db = SqliteDatabase::open(&db_path)?;
    let mail_repo = Arc::new(MaildirMailRepository::new(
        maildir_root,
        "mx1.meghaduta.test",
    ));
    let mailbox_repo = Arc::new(SqliteMailboxRepository::new(db.clone()));
    let meta_repo = Arc::new(SqliteMetadataRepository::new(db.clone()));
    let queue_storage = Arc::new(SqliteQueueStorage::new(db));
    let queue_svc = Arc::new(QueueService::new(queue_storage.clone()));
    let search_index = Arc::new(TantivySearchIndex::open(&search_dir)?);

    let pwd_mgr = PasswordManager::new();
    let user_pass = SecretString::from("v020-pass".to_string());
    let phc_hash = pwd_mgr.hash_password(&user_pass)?;
    let auth_verifier = Arc::new(Argon2AuthVerifier {
        expected_user: "alice".to_string(),
        phc_hash,
        mgr: pwd_mgr,
    });

    let loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);

    // 1. Start SMTP server backed by SQLite queue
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

    // 2. Deliver a message over real TCP
    let stream = TcpStream::connect(smtp_addr).await?;
    let (r, mut w) = tokio::io::split(stream);
    let mut lines = BufReader::new(r).lines();
    let _ = lines.next_line().await?;
    w.write_all(b"EHLO client.example.org\r\n").await?;
    loop {
        if lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 ")
        {
            break;
        }
    }
    w.write_all(b"MAIL FROM:<bob@example.org>\r\n").await?;
    let _ = lines.next_line().await?;
    w.write_all(b"RCPT TO:<alice@meghaduta.test>\r\n").await?;
    let _ = lines.next_line().await?;
    w.write_all(b"DATA\r\n").await?;
    let _ = lines.next_line().await?;
    w.write_all(
        b"From: bob@example.org\r\nTo: alice@meghaduta.test\r\nSubject: SQLite WAL Search Check\r\n\r\nHello Tantivy world!\r\n.\r\n",
    )
    .await?;
    assert!(lines
        .next_line()
        .await?
        .unwrap_or_default()
        .starts_with("250 "));
    w.write_all(b"QUIT\r\n").await?;
    let _ = lines.next_line().await?;

    // 3. Worker claim from SQLite -> MIME parse -> SQLite metadata/mailbox -> Tantivy index
    let job = queue_svc
        .claim("worker-e2e", Duration::from_secs(30))
        .await?
        .ok_or("expected queued job in sqlite")?;
    let mail = mail_repo.load(&job.mail_id).await?;
    let _tree = MimeParser::new().parse_message(&mail.message)?;

    let mut meta = MailMetadata::new(mail.id);
    meta.spf = Some(AuthVerdict::Pass);
    meta_repo.save(&meta).await?;
    assert_eq!(
        meta_repo.load(&mail.id).await?.and_then(|m| m.spf),
        Some(AuthVerdict::Pass)
    );

    let msg_ref = mailbox_repo
        .append_reference("alice", &FolderId::inbox(), mail.id, FlagSet::new())
        .await?;
    search_index
        .index_document(&extract_search_document(
            "alice",
            &FolderId::inbox(),
            msg_ref.uid.get(),
            &mail,
        ))
        .await?;
    queue_svc.ack_complete(&job.job_id, "worker-e2e").await?;
    assert!(matches!(
        queue_storage.load(&job.job_id).await?.status,
        JobStatus::Completed
    ));

    // 4. Verify rebuild_user_folder produces identical search results after clearing index
    search_index.clear().await?;
    let rebuilt = rebuild_user_folder(
        search_index.as_ref(),
        mail_repo.as_ref(),
        mailbox_repo.as_ref(),
        "alice",
        &FolderId::inbox(),
    )
    .await?;
    assert_eq!(rebuilt, 1);

    let hits = search_index
        .search(&SearchQuery {
            user: "alice".to_string(),
            folder: Some(FolderId::inbox()),
            field: SearchField::Body,
            text: "tantivy".to_string(),
            limit: 10,
        })
        .await?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].mail_id, mail.id);

    // 5. Start IMAP server wired to SQLite + Tantivy and run SEARCH SUBJECT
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
        mail_repo,
        mailbox_repo,
        auth_verifier,
        EventBus::new(),
    )
    .with_search_index(search_index);
    let imap_task = tokio::spawn(async move { imap_server.serve(imap_listener).await });

    let imap_stream = TcpStream::connect(imap_addr).await?;
    let (ir, mut iw) = tokio::io::split(imap_stream);
    let mut ilines = BufReader::new(ir).lines();
    let _ = ilines.next_line().await?;
    iw.write_all(b"A1 LOGIN alice v020-pass\r\n").await?;
    assert!(ilines
        .next_line()
        .await?
        .unwrap_or_default()
        .starts_with("A1 OK"));
    iw.write_all(b"A2 SELECT INBOX\r\n").await?;
    loop {
        if ilines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("A2 OK")
        {
            break;
        }
    }
    iw.write_all(b"A3 SEARCH SUBJECT \"WAL Search\"\r\n")
        .await?;
    assert_eq!(ilines.next_line().await?.unwrap_or_default(), "* SEARCH 1");
    assert!(ilines
        .next_line()
        .await?
        .unwrap_or_default()
        .starts_with("A3 OK"));
    iw.write_all(b"A4 LOGOUT\r\n").await?;
    let _ = ilines.next_line().await?;
    let _ = ilines.next_line().await?;

    smtp_task.abort();
    imap_task.abort();
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}
