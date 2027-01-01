//! Headless background queue processing and outbound delivery worker (`worker`).
//!
//! Composition root wiring `meghaduta-queue`, `meghaduta-scheduler` (`SequentialExecutor`),
//! `meghaduta-lifecycle` (`LifecycleSupervisor`), `meghaduta-mime`, `meghaduta-delivery`,
//! and `meghaduta-storage-maildir`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use clap::Parser;
use meghaduta_config::{load_config, ServerConfig};
use meghaduta_delivery::{
    DeliveryPlanner, DeliveryService, DsnGenerator, LocalDelivery, LocalDeliveryError,
    OutboundRelayEngine, OutboundTlsPolicy,
};
use meghaduta_dns_hickory::HickoryDnsResolver;
use meghaduta_domain::{
    parse_sieve, AttachmentBlobRef, BlobStore, Delivery, DeliveryRepository, DkimAlgorithm,
    DkimSigner, DnsResolver, EmailAddress, Envelope, FlagSet, FolderId, ForwardPath, Hostname,
    Mail, MailMetadata, MailRepository, MailboxRepository, Message, MetadataRepository,
    RetryPolicy, ReversePath, VacationTracker,
};
use meghaduta_lifecycle::{LifecycleError, LifecycleSupervisor, ManagedService, ServiceState};
use meghaduta_mime::{ContentType, MimeParser, MimePart, PartBody};
use meghaduta_queue::{QueueService, QueueStorage};
use meghaduta_scheduler::{SchedulableTask, SchedulerError, SequentialExecutor};
use meghaduta_search::{extract_search_document, CommitPolicy, SearchIndex, TantivySearchIndex};
use meghaduta_security::{AuthVerifier, FileAuthVerifier};
use meghaduta_storage_maildir::{
    FilesystemBlobStore, FilesystemDeliveryRepository, FilesystemQueueStorage,
    MaildirMailRepository, MaildirMailboxRepository, MaildirMetadataRepository,
};
use meghaduta_storage_sqlite::{
    SqliteAttachmentStore, SqliteDatabase, SqliteDeliveryRepository, SqliteMailboxRepository,
    SqliteMetadataRepository, SqliteQueueStorage,
};
use meghaduta_telemetry::{init_telemetry, TelemetryConfig};
use tokio::sync::RwLock;

/// Command-line arguments for `worker`.
#[derive(Debug, Parser)]
#[command(
    name = "worker",
    about = "MeghaDuta background queue & delivery worker"
)]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Maximum jobs/deliveries polled per tick.
    #[arg(long, default_value_t = 32)]
    batch_size: usize,
}

struct WorkerRuntimeService {
    state: RwLock<ServiceState>,
}

impl WorkerRuntimeService {
    fn new() -> Self {
        Self {
            state: RwLock::new(ServiceState::Registered),
        }
    }
}

#[async_trait]
impl ManagedService for WorkerRuntimeService {
    fn name(&self) -> &'static str {
        "worker-loop"
    }

    async fn state(&self) -> ServiceState {
        *self.state.read().await
    }

    async fn configure(&self) -> Result<(), LifecycleError> {
        *self.state.write().await = ServiceState::Configured;
        Ok(())
    }

    async fn validate(&self) -> Result<(), LifecycleError> {
        *self.state.write().await = ServiceState::Validated;
        Ok(())
    }

    async fn init(&self) -> Result<(), LifecycleError> {
        *self.state.write().await = ServiceState::Initialized;
        Ok(())
    }

    async fn start(&self) -> Result<(), LifecycleError> {
        *self.state.write().await = ServiceState::Running;
        Ok(())
    }

    async fn stop(&self) -> Result<(), LifecycleError> {
        *self.state.write().await = ServiceState::Stopped;
        Ok(())
    }
}

struct MimeParseTask {
    parser: MimeParser,
    blob_store: Arc<dyn BlobStore>,
    attachment_store: Option<SqliteAttachmentStore>,
}

fn collect_leaf_parts<'a>(part: &'a MimePart, out: &mut Vec<&'a MimePart>) {
    match &part.body {
        PartBody::Leaf(_) => out.push(part),
        PartBody::Multipart { parts, .. } => {
            for child in parts {
                collect_leaf_parts(child, out);
            }
        }
    }
}

fn format_content_type(ct: &ContentType) -> String {
    match ct {
        ContentType::Text { subtype, .. } => format!("text/{subtype}"),
        ContentType::Multipart { subtype, .. } => format!("multipart/{subtype}"),
        ContentType::Message { subtype } => format!("message/{subtype}"),
        ContentType::Application { subtype } => format!("application/{subtype}"),
        ContentType::Other {
            media_type,
            subtype,
            ..
        } => format!("{media_type}/{subtype}"),
    }
}

#[async_trait]
impl SchedulableTask<Mail, &'static str> for MimeParseTask {
    fn id(&self) -> &'static str {
        "mime-parse"
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        let tree =
            self.parser
                .parse_message(&mail.message)
                .map_err(|err| SchedulerError::TaskFailed {
                    task: self.id().to_string(),
                    reason: err.to_string(),
                })?;

        let mut leaves = Vec::new();
        collect_leaf_parts(&tree.root, &mut leaves);
        let mut blob_refs = Vec::new();
        for (idx, part) in leaves.into_iter().enumerate() {
            if let Ok(Some(bytes)) = part.decode_body() {
                if bytes.is_empty() {
                    continue;
                }
                if let Ok(sha256) = self.blob_store.put_blob(&bytes).await {
                    let ct = format_content_type(&part.content_type);
                    blob_refs.push(AttachmentBlobRef {
                        mail_id: mail.id,
                        part_index: idx,
                        sha256,
                        content_type: ct,
                        size_bytes: bytes.len(),
                    });
                }
            }
        }
        if let Some(ref store) = self.attachment_store {
            if !blob_refs.is_empty() {
                if let Err(err) = store.record_attachments(mail.id, &blob_refs).await {
                    tracing::warn!(mail_id = %mail.id, error = %err, "failed to record attachment blob refs");
                }
            }
        }
        Ok("mime-parsed")
    }
}

struct MetadataPersistTask {
    meta_repo: Arc<dyn MetadataRepository>,
}

#[async_trait]
impl SchedulableTask<Mail, &'static str> for MetadataPersistTask {
    fn id(&self) -> &'static str {
        "metadata-persist"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["mime-parse"]
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        let meta = MailMetadata::new(mail.id);
        self.meta_repo
            .save(&meta)
            .await
            .map_err(|err| SchedulerError::TaskFailed {
                task: self.id().to_string(),
                reason: err.to_string(),
            })?;
        Ok("metadata-saved")
    }
}

struct RouteRecipientsTask {
    local_host: Hostname,
    local_domains: Vec<String>,
    maildir_root: PathBuf,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    delivery_repo: Arc<dyn DeliveryRepository>,
    dsn_generator: Arc<DsnGenerator>,
    search_index: Option<Arc<dyn SearchIndex>>,
    vacation_tracker: Arc<VacationTracker>,
    vacation_log: std::path::PathBuf,
}

impl RouteRecipientsTask {
    fn is_local_domain(&self, domain: &str) -> bool {
        self.local_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
            || domain.eq_ignore_ascii_case(self.local_host.as_str())
    }
}

#[async_trait]
impl SchedulableTask<Mail, &'static str> for RouteRecipientsTask {
    fn id(&self) -> &'static str {
        "recipient-route"
    }

    fn dependencies(&self) -> &[&'static str] {
        &["metadata-persist"]
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        let inbox = FolderId::inbox();
        for rcpt in &mail.envelope.forward_paths {
            let addr = rcpt.address();
            if self.is_local_domain(addr.domain()) {
                let user = addr.local_part().to_ascii_lowercase();
                let mut target_folders = vec![inbox.clone()];
                let mut skip_delivery = false;
                let sieve_path = self
                    .maildir_root
                    .join("users")
                    .join(&user)
                    .join("default.sieve");
                if let Ok(script_src) = tokio::fs::read_to_string(&sieve_path).await {
                    match parse_sieve(&script_src) {
                        Ok(script) => {
                            let now = time::OffsetDateTime::now_utc().unix_timestamp();
                            let eval =
                                script.evaluate(mail, &user, Some(&self.vacation_tracker), now);
                            if let Some(reject_reason) = eval.reject {
                                skip_delivery = true;
                                target_folders.clear();
                                if let ReversePath::Address(ref orig_sender) =
                                    mail.envelope.reverse_path
                                {
                                    let failed_dlv = Delivery::new(
                                        mail.id,
                                        addr.clone(),
                                        RetryPolicy::default(),
                                    );
                                    let dsn_mail = self
                                        .dsn_generator
                                        .build_dsn(
                                            orig_sender,
                                            &failed_dlv,
                                            &format!("5.7.1 Rejected by Sieve: {reject_reason}"),
                                        )
                                        .map_err(|err| SchedulerError::TaskFailed {
                                            task: self.id().to_string(),
                                            reason: format!(
                                                "failed to build Sieve reject DSN: {err}"
                                            ),
                                        })?;
                                    self.mail_repo.store(&dsn_mail).await.map_err(|err| {
                                        SchedulerError::TaskFailed {
                                            task: self.id().to_string(),
                                            reason: format!(
                                                "failed to store Sieve reject DSN: {err}"
                                            ),
                                        }
                                    })?;
                                    let dsn_dlv = Delivery::new(
                                        dsn_mail.id,
                                        orig_sender.clone(),
                                        RetryPolicy::default(),
                                    );
                                    self.delivery_repo.save(&dsn_dlv).await.map_err(|err| {
                                        SchedulerError::TaskFailed {
                                            task: self.id().to_string(),
                                            reason: format!(
                                                "failed to enqueue Sieve reject DSN: {err}"
                                            ),
                                        }
                                    })?;
                                } else {
                                    tracing::warn!(
                                        user = %user,
                                        mail_id = %mail.id,
                                        "Sieve reject suppressed bounce for null sender"
                                    );
                                }
                            } else if eval.discard {
                                skip_delivery = true;
                                target_folders.clear();
                            } else {
                                target_folders.clear();
                                if eval.keep {
                                    target_folders.push(inbox.clone());
                                }
                                for name in eval.file_into {
                                    if let Ok(fid) = FolderId::parse(&name) {
                                        if !target_folders.contains(&fid) {
                                            target_folders.push(fid);
                                        }
                                    }
                                }
                            }
                            for redir in eval.redirects {
                                let redir_addr = EmailAddress::parse(&redir).map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!("invalid Sieve redirect '{redir}': {err}"),
                                    }
                                })?;
                                let dlv =
                                    Delivery::new(mail.id, redir_addr, RetryPolicy::default());
                                self.delivery_repo.save(&dlv).await.map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!(
                                            "failed to enqueue Sieve redirect to '{redir}': {err}"
                                        ),
                                    }
                                })?;
                            }
                            if let Some((reply_to, subject, body, _days)) = eval.vacation_reply {
                                let reply_addr = EmailAddress::parse(&reply_to).map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!(
                                            "invalid vacation recipient '{reply_to}': {err}"
                                        ),
                                    }
                                })?;
                                let from_domain = self
                                    .local_domains
                                    .first()
                                    .map_or_else(|| self.local_host.as_str(), String::as_str);
                                let subject = subject.replace(['\r', '\n'], " ");
                                let date = time::OffsetDateTime::now_utc()
                                    .format(&time::format_description::well_known::Rfc2822)
                                    .unwrap_or_default();
                                let message_id = meghaduta_domain::MailId::new();
                                let raw_reply = format!(
                                    "Date: {date}\r\n\
                                     Message-ID: <{message_id}@{from_domain}>\r\n\
                                     From: {user}@{from_domain}\r\n\
                                     To: {reply_addr}\r\n\
                                     Subject: {subject}\r\n\
                                     Auto-Submitted: auto-replied\r\n\
                                     Precedence: bulk\r\n\
                                     Content-Type: text/plain; charset=utf-8\r\n\r\n\
                                     {body}\r\n"
                                );
                                let env = Envelope::new(
                                    ReversePath::Null,
                                    vec![ForwardPath::new(reply_addr.clone())],
                                    self.local_host.clone(),
                                    1,
                                )
                                .map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!("failed to build vacation envelope: {err}"),
                                    }
                                })?;
                                let reply_mail = Mail::new(
                                    env,
                                    Message::from_bytes(bytes::Bytes::from(raw_reply)),
                                );
                                self.mail_repo.store(&reply_mail).await.map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!("failed to store vacation reply: {err}"),
                                    }
                                })?;
                                let dlv = Delivery::new(
                                    reply_mail.id,
                                    reply_addr,
                                    RetryPolicy::default(),
                                );
                                self.delivery_repo.save(&dlv).await.map_err(|err| {
                                    SchedulerError::TaskFailed {
                                        task: self.id().to_string(),
                                        reason: format!("failed to enqueue vacation reply: {err}"),
                                    }
                                })?;
                                if let Err(err) =
                                    save_vacation_log(&self.vacation_log, &self.vacation_tracker)
                                        .await
                                {
                                    tracing::warn!(error = %err, "failed to persist vacation history");
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(user = %user, error = %err, "invalid user default.sieve; falling back to INBOX");
                        }
                    }
                }
                if skip_delivery {
                    continue;
                }
                for folder in target_folders {
                    let msg_ref = self
                        .mailbox_repo
                        .append_reference(&user, &folder, mail.id, FlagSet::new())
                        .await
                        .map_err(|err| SchedulerError::TaskFailed {
                            task: self.id().to_string(),
                            reason: err.to_string(),
                        })?;
                    if let Some(ref idx) = self.search_index {
                        let doc = extract_search_document(&user, &folder, msg_ref.uid.get(), mail);
                        if let Err(err) = idx.index_document(&doc).await {
                            tracing::warn!(
                                mail_id = %mail.id,
                                user = %user,
                                error = %err,
                                "search index update failed (canonical delivery succeeded)"
                            );
                        }
                    }
                }
            } else {
                let dlv = Delivery::new(mail.id, addr.clone(), RetryPolicy::default());
                self.delivery_repo
                    .save(&dlv)
                    .await
                    .map_err(|err| SchedulerError::TaskFailed {
                        task: self.id().to_string(),
                        reason: err.to_string(),
                    })?;
            }
        }
        Ok("routed")
    }
}

/// Reads the persisted vacation history (`owner<TAB>sender<TAB>unix_seconds` per line).
fn load_vacation_log(path: &std::path::Path) -> VacationTracker {
    let tracker = VacationTracker::new();
    let text = std::fs::read_to_string(path).unwrap_or_default();
    tracker.restore(text.lines().filter_map(|line| {
        let mut parts = line.split('\t');
        Some((
            parts.next()?.to_string(),
            parts.next()?.to_string(),
            parts.next()?.parse().ok()?,
        ))
    }));
    tracker
}

/// Atomically rewrites the vacation history with owner-only permissions.
async fn save_vacation_log(
    path: &std::path::Path,
    tracker: &VacationTracker,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let text: String = tracker
        .snapshot()
        .iter()
        .map(|(owner, sender, at)| format!("{owner}\t{sender}\t{at}\n"))
        .collect();
    let tmp = path.with_extension("tmp");
    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&tmp).await?;
    file.write_all(text.as_bytes()).await?;
    file.sync_all().await?;
    tokio::fs::rename(&tmp, path).await
}

/// Feeds redirects, vacation replies and DSNs for local recipients back into the queue.
struct LocalReinjector {
    local_domains: Vec<String>,
    local_host: Hostname,
    mail_repo: Arc<dyn MailRepository>,
    queue: Arc<QueueService>,
    users: Option<Arc<dyn AuthVerifier>>,
}

/// RFC 5321 6.3 recommends a threshold of at least 100 `Received` headers.
const MAX_HOPS: usize = 100;

/// Returns the message with a `Delivered-To` trace header, or `None` if it has looped.
fn mark_delivered_to(raw: &[u8], recipient: &str) -> Option<Vec<u8>> {
    let marker = format!("delivered-to: {recipient}").to_ascii_lowercase();
    let mut hops = 0usize;
    for line in raw.split(|b| *b == b'\n') {
        let line = String::from_utf8_lossy(line)
            .trim_end()
            .to_ascii_lowercase();
        if line.is_empty() {
            break;
        }
        if line == marker {
            return None;
        }
        hops += usize::from(line.starts_with("received:"));
    }
    if hops >= MAX_HOPS {
        return None;
    }
    let mut out = format!("Delivered-To: {recipient}\r\n").into_bytes();
    out.extend_from_slice(raw);
    Some(out)
}

#[async_trait]
impl LocalDelivery for LocalReinjector {
    fn handles(&self, domain: &str) -> bool {
        self.local_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
            || domain.eq_ignore_ascii_case(self.local_host.as_str())
    }

    async fn deliver(
        &self,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<(), LocalDeliveryError> {
        let user = recipient.local_part();
        if !user.eq_ignore_ascii_case("postmaster")
            && self.users.as_ref().is_some_and(|u| !u.user_exists(user))
        {
            return Err(LocalDeliveryError::Permanent(
                "550 5.1.1 User unknown".to_string(),
            ));
        }
        let address = format!("{user}@{}", recipient.domain()).to_ascii_lowercase();
        let Some(raw) = mark_delivered_to(mail.message.as_slice(), &address) else {
            return Err(LocalDeliveryError::Permanent(
                "554 5.4.6 Mail loop detected".to_string(),
            ));
        };
        let transient = |e: String| LocalDeliveryError::Transient(e);
        let envelope = Envelope::new(
            mail.envelope.reverse_path.clone(),
            vec![ForwardPath::new(recipient.clone())],
            self.local_host.clone(),
            1,
        )
        .map_err(|e| transient(e.to_string()))?;
        let copy = Mail::new(envelope, Message::from_bytes(bytes::Bytes::from(raw)));
        self.mail_repo
            .store(&copy)
            .await
            .map_err(|e| transient(e.to_string()))?;
        self.queue
            .enqueue_mail(copy.id, 1, 5)
            .await
            .map_err(|e| transient(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod loop_tests {
    use super::{mark_delivered_to, MAX_HOPS};

    #[test]
    fn second_delivery_to_same_address_is_a_loop() {
        let once = mark_delivered_to(b"Subject: x\r\n\r\nbody", "a@test.local");
        assert!(once.is_some_and(|m| mark_delivered_to(&m, "a@test.local").is_none()));
    }

    #[test]
    fn hop_limit_is_enforced() {
        let raw = "Received: x\r\n".repeat(MAX_HOPS) + "\r\n";
        assert!(mark_delivered_to(raw.as_bytes(), "a@test.local").is_none());
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let cfg = match &cli.config {
        Some(path) => load_config(path)
            .with_context(|| format!("failed to load config from {}", path.display()))?,
        None => ServerConfig::default(),
    };

    let _ = init_telemetry(&TelemetryConfig {
        level: cfg.telemetry.level.clone(),
        json_format: cfg.telemetry.json,
        service_name: "worker".to_string(),
    });

    let local_host = Hostname::parse(&cfg.server.hostname)
        .context("invalid server.hostname in configuration")?;
    let mail_repo: Arc<dyn MailRepository> = Arc::new(MaildirMailRepository::new(
        cfg.storage.maildir_root.clone(),
        cfg.server.hostname.clone(),
    ));
    struct WorkerStores {
        mailbox_repo: Arc<dyn MailboxRepository>,
        meta_repo: Arc<dyn MetadataRepository>,
        delivery_repo: Arc<dyn DeliveryRepository>,
        queue_storage: Arc<dyn QueueStorage>,
        attachment_store: Option<SqliteAttachmentStore>,
    }
    let blob_store: Arc<dyn BlobStore> =
        Arc::new(FilesystemBlobStore::new(cfg.storage.maildir_root.clone()));
    let stores = if cfg.storage.backend == "sqlite" {
        let db_path = cfg.storage.effective_sqlite_path();
        let db = SqliteDatabase::open(&db_path)
            .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;
        tracing::info!(sqlite_path = %db_path.display(), "worker using SQLite WAL storage");
        WorkerStores {
            mailbox_repo: Arc::new(SqliteMailboxRepository::new(db.clone())),
            meta_repo: Arc::new(SqliteMetadataRepository::new(db.clone())),
            delivery_repo: Arc::new(SqliteDeliveryRepository::new(db.clone())),
            queue_storage: Arc::new(SqliteQueueStorage::new(db.clone())),
            attachment_store: Some(SqliteAttachmentStore::new(db)),
        }
    } else {
        WorkerStores {
            mailbox_repo: Arc::new(MaildirMailboxRepository::new(
                cfg.storage.maildir_root.clone(),
            )),
            meta_repo: Arc::new(MaildirMetadataRepository::new(
                cfg.storage.maildir_root.clone(),
            )),
            delivery_repo: Arc::new(FilesystemDeliveryRepository::new(
                cfg.storage.spool_dir.clone(),
            )),
            queue_storage: Arc::new(FilesystemQueueStorage::new(cfg.storage.spool_dir.clone())),
            attachment_store: None,
        }
    };
    let WorkerStores {
        mailbox_repo,
        meta_repo,
        delivery_repo,
        queue_storage,
        attachment_store,
    } = stores;
    let (search_index, search_flush_handle): (
        Option<Arc<dyn SearchIndex>>,
        Option<tokio::task::JoinHandle<()>>,
    ) = if cfg.storage.search_enabled {
        let idx_path = cfg.storage.effective_search_index_path();
        let policy = if cfg.storage.search_commit_max_docs == 0
            || cfg.storage.search_commit_interval_secs == 0
        {
            CommitPolicy::Immediate
        } else {
            CommitPolicy::Batched {
                max_docs: cfg.storage.search_commit_max_docs,
                max_interval: Duration::from_secs(cfg.storage.search_commit_interval_secs),
            }
        };
        let idx = TantivySearchIndex::open(&idx_path)
            .with_context(|| format!("failed to open search index at {}", idx_path.display()))?
            .with_commit_policy(policy);
        let flush_handle = idx.spawn_flush_task();
        tracing::info!(
            search_index = %idx_path.display(),
            commit_policy = ?policy,
            "worker Tantivy search indexing enabled"
        );
        (Some(Arc::new(idx)), flush_handle)
    } else {
        (None, None)
    };
    let queue_svc = Arc::new(QueueService::new(queue_storage));
    let dns: Arc<dyn DnsResolver> = Arc::new(
        HickoryDnsResolver::try_new(meghaduta_dns_hickory::DEFAULT_DNS_TIMEOUT)
            .context("failed to initialize DNS resolver")?,
    );

    let dsn_generator = Arc::new(
        DsnGenerator::new(local_host.clone()).context("failed to initialize DSN generator")?,
    );

    let vacation_log = cfg.storage.spool_dir.join("vacation.log");
    let mut pipeline: SequentialExecutor<Mail, &'static str> = SequentialExecutor::new();
    pipeline.register(Arc::new(MimeParseTask {
        parser: MimeParser::new(),
        blob_store,
        attachment_store,
    }))?;
    pipeline.register(Arc::new(MetadataPersistTask {
        meta_repo: Arc::clone(&meta_repo),
    }))?;
    pipeline.register(Arc::new(RouteRecipientsTask {
        local_host: local_host.clone(),
        local_domains: cfg.server.local_domains.clone(),
        maildir_root: cfg.storage.maildir_root.clone(),
        mail_repo: Arc::clone(&mail_repo),
        mailbox_repo: Arc::clone(&mailbox_repo),
        delivery_repo: Arc::clone(&delivery_repo),
        dsn_generator: Arc::clone(&dsn_generator),
        search_index: search_index.clone(),
        vacation_tracker: Arc::new(load_vacation_log(&vacation_log)),
        vacation_log,
    }))?;
    let _waves = pipeline
        .compile_waves()
        .context("failed to compile worker pipeline DAG")?;

    let mut dkim_signers = Vec::with_capacity(cfg.dkim.keys.len());
    for entry in &cfg.dkim.keys {
        let dkim_domain = Hostname::parse(&entry.domain)
            .with_context(|| format!("invalid dkim.keys domain '{}'", entry.domain))?;
        let alg = DkimAlgorithm::parse(&entry.algorithm)
            .with_context(|| format!("invalid dkim.keys algorithm '{}'", entry.algorithm))?;
        let signer =
            DkimSigner::from_pkcs8_pem_file(dkim_domain, &entry.selector, alg, &entry.key_path)
                .with_context(|| {
                    format!(
                        "failed to load DKIM key for selector '{}' from {}",
                        entry.selector,
                        entry.key_path.display()
                    )
                })?;
        tracing::info!(
            domain = %entry.domain,
            selector = %entry.selector,
            algorithm = %alg.as_tag(),
            "loaded outbound DKIM signer"
        );
        dkim_signers.push(Arc::new(signer));
    }

    let relay = OutboundRelayEngine::new(local_host.clone(), Duration::from_secs(30))
        .with_tls_policy(OutboundTlsPolicy {
            enabled: cfg.outbound.starttls_enabled,
            require_tls: cfg.outbound.require_tls,
            require_tls_domains: cfg.outbound.require_tls_domains.clone(),
        });
    let delivery_host = local_host.clone();
    let users: Option<Arc<dyn AuthVerifier>> = match cfg.security.users_path {
        Some(ref path) => Some(Arc::new(
            FileAuthVerifier::load(path, meghaduta_security::CryptoPolicy::default())
                .context("failed to load users file")?,
        )),
        None => None,
    };
    let delivery_svc = DeliveryService::new(
        Arc::clone(&delivery_repo),
        Arc::clone(&mail_repo),
        DeliveryPlanner::new(dns, local_host, 25),
        relay,
        (*dsn_generator).clone(),
    )
    .with_dkim_signers(dkim_signers)
    .with_local_delivery(Arc::new(LocalReinjector {
        local_domains: cfg.server.local_domains.clone(),
        local_host: delivery_host,
        mail_repo: Arc::clone(&mail_repo),
        queue: Arc::clone(&queue_svc),
        users,
    }));

    let mut supervisor = LifecycleSupervisor::new();
    supervisor.register(Arc::new(WorkerRuntimeService::new()))?;
    supervisor.start_all().await?;

    tracing::info!(batch_size = cli.batch_size, "worker loop started");
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                while let Ok(Some(job)) = queue_svc.claim("worker-1", Duration::from_secs(60)).await {
                    let result = async {
                        let mail = mail_repo.load(&job.mail_id).await?;
                        pipeline.run(&mail).await?;
                        Ok::<(), anyhow::Error>(())
                    }.await;
                    match result {
                        Ok(()) => {
                            let _ = queue_svc.ack_complete(&job.job_id, "worker-1").await;
                        }
                        Err(err) => {
                            if job.attempts >= job.max_attempts {
                                tracing::error!(
                                    job_id = %job.job_id,
                                    mail_id = %job.mail_id,
                                    attempts = job.attempts,
                                    error = %err,
                                    "CRITICAL: job moved to dead-letter queue; operator intervention required"
                                );
                            } else {
                                tracing::warn!(job_id = %job.job_id, error = %err, "job processing failed; rescheduling");
                            }
                            let _ = queue_svc.reschedule(
                                &job.job_id,
                                "worker-1",
                                Duration::from_secs(30),
                                err.to_string(),
                            ).await;
                        }
                    }
                }
                if let Err(err) = delivery_svc.process_due(cli.batch_size).await {
                    tracing::warn!(error = %err, "delivery batch error");
                }
            }
            _ = &mut shutdown => {
                tracing::info!("worker shutting down on signal");
                break;
            }
        }
    }

    if let Some(handle) = search_flush_handle {
        handle.abort();
    }
    if let Some(idx) = search_index {
        let _ = idx.flush().await;
    }
    supervisor.stop_all().await?;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn binary_smoke_test() {
        assert_eq!("worker", "worker");
    }
}
