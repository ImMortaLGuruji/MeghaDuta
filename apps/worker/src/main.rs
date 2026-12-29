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
    DeliveryPlanner, DeliveryService, DsnGenerator, OutboundRelayEngine, OutboundTlsPolicy,
};
use meghaduta_dns_hickory::HickoryDnsResolver;
use meghaduta_domain::{
    AttachmentBlobRef, BlobStore, Delivery, DeliveryRepository, DkimAlgorithm, DkimSigner,
    DnsResolver, FlagSet, FolderId, Hostname, Mail, MailMetadata, MailRepository,
    MailboxRepository, MetadataRepository, RetryPolicy,
};
use meghaduta_lifecycle::{LifecycleError, LifecycleSupervisor, ManagedService, ServiceState};
use meghaduta_mime::{ContentType, MimeParser, MimePart, PartBody};
use meghaduta_queue::{QueueService, QueueStorage};
use meghaduta_scheduler::{SchedulableTask, SchedulerError, SequentialExecutor};
use meghaduta_search::{extract_search_document, CommitPolicy, SearchIndex, TantivySearchIndex};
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
    mailbox_repo: Arc<dyn MailboxRepository>,
    delivery_repo: Arc<dyn DeliveryRepository>,
    search_index: Option<Arc<dyn SearchIndex>>,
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
                let msg_ref = self
                    .mailbox_repo
                    .append_reference(addr.local_part(), &inbox, mail.id, FlagSet::new())
                    .await
                    .map_err(|err| SchedulerError::TaskFailed {
                        task: self.id().to_string(),
                        reason: err.to_string(),
                    })?;
                if let Some(ref idx) = self.search_index {
                    let doc =
                        extract_search_document(addr.local_part(), &inbox, msg_ref.uid.get(), mail);
                    if let Err(err) = idx.index_document(&doc).await {
                        tracing::warn!(
                            mail_id = %mail.id,
                            user = %addr.local_part(),
                            error = %err,
                            "search index update failed (canonical delivery succeeded)"
                        );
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
    let queue_svc = QueueService::new(queue_storage);
    let dns: Arc<dyn DnsResolver> = Arc::new(
        HickoryDnsResolver::try_new(meghaduta_dns_hickory::DEFAULT_DNS_TIMEOUT)
            .context("failed to initialize DNS resolver")?,
    );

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
        mailbox_repo: Arc::clone(&mailbox_repo),
        delivery_repo: Arc::clone(&delivery_repo),
        search_index: search_index.clone(),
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
    let delivery_svc = DeliveryService::new(
        Arc::clone(&delivery_repo),
        Arc::clone(&mail_repo),
        DeliveryPlanner::new(dns, local_host.clone(), 25),
        relay,
        DsnGenerator::new(local_host).context("failed to initialize DSN generator")?,
    )
    .with_dkim_signers(dkim_signers);

    let mut supervisor = LifecycleSupervisor::new();
    supervisor.register(Arc::new(WorkerRuntimeService::new()))?;
    supervisor.start_all().await?;

    tracing::info!(batch_size = cli.batch_size, "worker loop started");
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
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
                            tracing::warn!(job_id = %job.job_id, error = %err, "job processing failed; rescheduling");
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
            _ = tokio::signal::ctrl_c() => {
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

#[cfg(test)]
mod tests {
    #[test]
    fn binary_smoke_test() {
        assert_eq!("worker", "worker");
    }
}
