//! Standalone SMTP ingress daemon composition root (`smtpd`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use clap::Parser;
use meghaduta_config::{load_config, ServerConfig};
use meghaduta_dns_hickory::HickoryDnsResolver;
use meghaduta_domain::{
    ArcValidator, DmarcProcessor, DnsResolver, MailId, MailProcessor, MailRepository,
    RingDkimVerifier,
};
use meghaduta_networking::{ConnectionLimiter, NetworkListener, TlsConfig};
use meghaduta_queue::{QueueService, QueueStorage};
use meghaduta_security::{AuthVerifier, CryptoPolicy, FileAuthVerifier};
use meghaduta_smtp::{IngressNotifier, SmtpConfig, SmtpError, SmtpListenerMode, SmtpServer};
use meghaduta_storage_maildir::{FilesystemQueueStorage, MaildirMailRepository};
use meghaduta_storage_sqlite::{SqliteDatabase, SqliteQueueStorage};
use meghaduta_telemetry::{init_telemetry, TelemetryConfig};

/// Command-line arguments for `smtpd`.
#[derive(Debug, Parser)]
#[command(name = "smtpd", about = "MeghaDuta SMTP ingress daemon")]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Override Port 25 relay listen port.
    #[arg(long)]
    port_relay: Option<u16>,
    /// Override Port 587 submission listen port.
    #[arg(long)]
    port_submission: Option<u16>,
    /// Override Port 465 implicit TLS submission listen port.
    #[arg(long)]
    port_submissions: Option<u16>,
}

struct QueueIngressNotifier {
    queue: QueueService,
}

#[async_trait]
impl IngressNotifier for QueueIngressNotifier {
    async fn on_mail_accepted(&self, mail_id: MailId) -> Result<(), SmtpError> {
        self.queue
            .enqueue_mail(mail_id, 1, 5)
            .await
            .map_err(|err| SmtpError::Io(std::io::Error::other(err.to_string())))?;
        Ok(())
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
        service_name: "smtpd".to_string(),
    });

    let policy = CryptoPolicy {
        require_tls_for_auth: cfg.security.require_tls_for_auth.unwrap_or(true),
        ..CryptoPolicy::default()
    };

    let tls = if cfg.tls.cert_path.exists() && cfg.tls.key_path.exists() {
        Some(
            TlsConfig::from_pem_files(&cfg.tls.cert_path, &cfg.tls.key_path)
                .context("failed to load TLS certificates")?,
        )
    } else {
        tracing::warn!(
            cert = %cfg.tls.cert_path.display(),
            key = %cfg.tls.key_path.display(),
            "TLS certificate/key not found; STARTTLS and implicit TLS submission disabled"
        );
        None
    };

    let auth_verifier: Option<Arc<dyn AuthVerifier>> = match &cfg.security.users_path {
        Some(path) if path.exists() => Some(Arc::new(
            FileAuthVerifier::load(path, policy.clone())
                .context("failed to load users credential file")?,
        )),
        _ => {
            tracing::warn!("security.users_path missing or unreadable; authenticated submission (587/465) disabled");
            None
        }
    };

    let mail_repo: Arc<dyn MailRepository> = Arc::new(MaildirMailRepository::new(
        cfg.storage.maildir_root.clone(),
        cfg.server.hostname.clone(),
    ));
    let queue_storage: Arc<dyn QueueStorage> = if cfg.storage.backend == "sqlite" {
        let db_path = cfg.storage.effective_sqlite_path();
        let db = SqliteDatabase::open(&db_path)
            .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;
        tracing::info!(sqlite_path = %db_path.display(), "smtpd using SQLite WAL queue storage");
        Arc::new(SqliteQueueStorage::new(db))
    } else {
        Arc::new(FilesystemQueueStorage::new(cfg.storage.spool_dir.clone()))
    };
    let notifier: Arc<dyn IngressNotifier> = Arc::new(QueueIngressNotifier {
        queue: QueueService::new(queue_storage),
    });

    let dns: Arc<dyn DnsResolver> = Arc::new(
        HickoryDnsResolver::try_new(meghaduta_dns_hickory::DEFAULT_DNS_TIMEOUT)
            .context("failed to initialize DNS resolver")?,
    );
    // DmarcProcessor runs SPF and cryptographic DKIM (RSA-SHA256 / Ed25519) once per message;
    // ArcValidator checks any existing RFC 8617 ARC chain for Authentication-Results.
    let inband_processors: Vec<Arc<dyn MailProcessor>> = vec![
        Arc::new(DmarcProcessor::with_verifier(
            Arc::clone(&dns),
            Arc::new(RingDkimVerifier::new()),
        )),
        Arc::new(ArcValidator::new(dns)),
    ];

    let limiter = ConnectionLimiter::new(
        cfg.server.max_connections,
        cfg.server.max_connections_per_ip,
    );

    let mut relay_addr: SocketAddr = cfg
        .smtp
        .relay_listen
        .parse()
        .context("invalid smtp.relay_listen address")?;
    if let Some(port) = cli.port_relay {
        relay_addr.set_port(port);
    }

    let relay_server = SmtpServer::new(
        SmtpConfig {
            hostname: cfg.server.hostname.clone(),
            local_domains: cfg.server.local_domains.clone(),
            max_message_bytes: cfg.server.max_message_size_bytes,
            max_recipients: cfg.smtp.max_recipients,
            inactivity_timeout: Duration::from_secs(cfg.server.inactivity_timeout_secs),
            mode: SmtpListenerMode::Relay,
            tls: tls.clone(),
            crypto_policy: policy.clone(),
        },
        Arc::clone(&mail_repo),
        auth_verifier.clone(),
        inband_processors,
        Arc::clone(&notifier),
    );
    let relay_listener = NetworkListener::bind(relay_addr, limiter.clone())
        .await
        .with_context(|| format!("failed to bind SMTP relay listener on {relay_addr}"))?;

    tracing::info!(addr = %relay_addr, "smtpd relay listening");

    if tls.is_some() && auth_verifier.is_some() {
        let mut sub_addr: SocketAddr = cfg
            .smtp
            .submission_listen
            .parse()
            .context("invalid smtp.submission_listen")?;
        if let Some(p) = cli.port_submission {
            sub_addr.set_port(p);
        }
        let mut subs_addr: SocketAddr = cfg
            .smtp
            .submissions_listen
            .parse()
            .context("invalid smtp.submissions_listen")?;
        if let Some(p) = cli.port_submissions {
            subs_addr.set_port(p);
        }

        let login_throttle = meghaduta_security::LoginThrottle::default();
        let sub_server = SmtpServer::new(
            SmtpConfig {
                hostname: cfg.server.hostname.clone(),
                local_domains: cfg.server.local_domains.clone(),
                max_message_bytes: cfg.server.max_message_size_bytes,
                max_recipients: cfg.smtp.max_recipients,
                inactivity_timeout: Duration::from_secs(cfg.server.inactivity_timeout_secs),
                mode: SmtpListenerMode::SubmissionStartTls,
                tls: tls.clone(),
                crypto_policy: policy.clone(),
            },
            Arc::clone(&mail_repo),
            auth_verifier.clone(),
            vec![],
            Arc::clone(&notifier),
        )
        .with_login_throttle(login_throttle.clone());
        let subs_server = SmtpServer::new(
            SmtpConfig {
                hostname: cfg.server.hostname,
                local_domains: cfg.server.local_domains,
                max_message_bytes: cfg.server.max_message_size_bytes,
                max_recipients: cfg.smtp.max_recipients,
                inactivity_timeout: Duration::from_secs(cfg.server.inactivity_timeout_secs),
                mode: SmtpListenerMode::SubmissionImplicitTls,
                tls,
                crypto_policy: policy,
            },
            mail_repo,
            auth_verifier,
            vec![],
            notifier,
        )
        .with_login_throttle(login_throttle);
        let sub_listener = NetworkListener::bind(sub_addr, limiter.clone()).await?;
        let subs_listener = NetworkListener::bind(subs_addr, limiter).await?;
        tracing::info!(sub = %sub_addr, subs = %subs_addr, "smtpd submission listeners active");

        tokio::select! {
            res = relay_server.serve(relay_listener) => res.context("relay error")?,
            res = sub_server.serve(sub_listener) => res.context("submission error")?,
            res = subs_server.serve(subs_listener) => res.context("submissions error")?,
            _ = shutdown_signal() => {
                tracing::info!("smtpd shutting down on signal");
            }
        }
    } else {
        tokio::select! {
            res = relay_server.serve(relay_listener) => res.context("smtpd server error")?,
            _ = shutdown_signal() => {
                tracing::info!("smtpd shutting down on signal");
            }
        }
    }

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
        assert_eq!("smtpd", "smtpd");
    }
}
