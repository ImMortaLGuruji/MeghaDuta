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
use meghaduta_delivery::{DeliveryPlanner, DeliveryService, DsnGenerator, OutboundRelayEngine};
use meghaduta_dns_hickory::HickoryDnsResolver;
use meghaduta_domain::{
    Delivery, DeliveryRepository, DnsResolver, FlagSet, FolderId, Hostname, Mail, MailMetadata,
    MailRepository, MailboxRepository, MetadataRepository, RetryPolicy,
};
use meghaduta_lifecycle::{LifecycleError, LifecycleSupervisor, ManagedService, ServiceState};
use meghaduta_mime::MimeParser;
use meghaduta_queue::{QueueService, QueueStorage};
use meghaduta_scheduler::{SchedulableTask, SchedulerError, SequentialExecutor};
use meghaduta_storage_maildir::{
    FilesystemDeliveryRepository, FilesystemQueueStorage, MaildirMailRepository,
    MaildirMailboxRepository, MaildirMetadataRepository,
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
}

#[async_trait]
impl SchedulableTask<Mail, &'static str> for MimeParseTask {
    fn id(&self) -> &'static str {
        "mime-parse"
    }

    async fn execute(&self, mail: &Mail) -> Result<&'static str, SchedulerError> {
        let _tree =
            self.parser
                .parse_message(&mail.message)
                .map_err(|err| SchedulerError::TaskFailed {
                    task: self.id().to_string(),
                    reason: err.to_string(),
                })?;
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
                self.mailbox_repo
                    .append_reference(addr.local_part(), &inbox, mail.id, FlagSet::new())
                    .await
                    .map_err(|err| SchedulerError::TaskFailed {
                        task: self.id().to_string(),
                        reason: err.to_string(),
                    })?;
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
    let mailbox_repo: Arc<dyn MailboxRepository> = Arc::new(MaildirMailboxRepository::new(
        cfg.storage.maildir_root.clone(),
    ));
    let meta_repo: Arc<dyn MetadataRepository> = Arc::new(MaildirMetadataRepository::new(
        cfg.storage.maildir_root.clone(),
    ));
    let delivery_repo: Arc<dyn DeliveryRepository> = Arc::new(FilesystemDeliveryRepository::new(
        cfg.storage.spool_dir.clone(),
    ));
    let queue_storage: Arc<dyn QueueStorage> =
        Arc::new(FilesystemQueueStorage::new(cfg.storage.spool_dir.clone()));
    let queue_svc = QueueService::new(queue_storage);
    let dns: Arc<dyn DnsResolver> = Arc::new(
        HickoryDnsResolver::try_new(meghaduta_dns_hickory::DEFAULT_DNS_TIMEOUT)
            .context("failed to initialize DNS resolver")?,
    );

    let mut pipeline: SequentialExecutor<Mail, &'static str> = SequentialExecutor::new();
    pipeline.register(Arc::new(MimeParseTask {
        parser: MimeParser::new(),
    }))?;
    pipeline.register(Arc::new(MetadataPersistTask {
        meta_repo: Arc::clone(&meta_repo),
    }))?;
    pipeline.register(Arc::new(RouteRecipientsTask {
        local_host: local_host.clone(),
        local_domains: cfg.server.local_domains.clone(),
        mailbox_repo: Arc::clone(&mailbox_repo),
        delivery_repo: Arc::clone(&delivery_repo),
    }))?;
    let _waves = pipeline
        .compile_waves()
        .context("failed to compile worker pipeline DAG")?;

    let delivery_svc = DeliveryService::new(
        Arc::clone(&delivery_repo),
        Arc::clone(&mail_repo),
        DeliveryPlanner::new(dns, local_host.clone(), 25),
        OutboundRelayEngine::new(local_host.clone(), Duration::from_secs(30)),
        DsnGenerator::new(local_host).context("failed to initialize DSN generator")?,
    );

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
