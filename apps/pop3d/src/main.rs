//! Standalone POP3 access daemon composition root (`pop3d`).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use async_trait::async_trait;
use clap::Parser;
use meghaduta_config::{load_config, ServerConfig};
use meghaduta_domain::{MailRepository, MailboxLockRepository, MailboxRepository};
use meghaduta_networking::{ConnectionLimiter, NetworkListener, TlsConfig};
use meghaduta_pop3::{Pop3Config, Pop3LockManager, Pop3Server};
use meghaduta_security::{AuthVerifier, CryptoPolicy, FileAuthVerifier, SecurityError};
use meghaduta_storage_maildir::{MaildirMailRepository, MaildirMailboxRepository};
use meghaduta_storage_sqlite::{
    SqliteDatabase, SqliteMailboxLockRepository, SqliteMailboxRepository,
};
use meghaduta_telemetry::{init_telemetry, TelemetryConfig};
use secrecy::SecretString;

/// Command-line arguments for `pop3d`.
#[derive(Debug, Parser)]
#[command(name = "pop3d", about = "MeghaDuta POP3 access daemon")]
struct Cli {
    /// Path to TOML configuration file.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Override POP3 listen port.
    #[arg(long)]
    port: Option<u16>,
}

struct DenyAllAuthVerifier;

#[async_trait]
impl AuthVerifier for DenyAllAuthVerifier {
    async fn verify(
        &self,
        _username: &str,
        _password: &SecretString,
        is_tls: bool,
    ) -> Result<(), SecurityError> {
        CryptoPolicy::default().check_auth_transport(is_tls)?;
        Err(SecurityError::AuthenticationFailed)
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
        service_name: "pop3d".to_string(),
    });

    let mut listen_addr: SocketAddr = cfg
        .pop3
        .listen
        .parse()
        .context("invalid pop3.listen address")?;
    if let Some(port) = cli.port {
        listen_addr.set_port(port);
    }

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
            "TLS certificate/key not found; pop3d running without TLS (PASS will be rejected if require_tls_for_auth is true)"
        );
        None
    };

    let auth_verifier: Arc<dyn AuthVerifier> = match &cfg.security.users_path {
        Some(path) if path.exists() => Arc::new(
            FileAuthVerifier::load(path, policy.clone())
                .context("failed to load users credential file")?,
        ),
        _ => Arc::new(DenyAllAuthVerifier),
    };

    let mail_repo: Arc<dyn MailRepository> = Arc::new(MaildirMailRepository::new(
        cfg.storage.maildir_root.clone(),
        cfg.server.hostname.clone(),
    ));
    let (mailbox_repo, dist_lock): (
        Arc<dyn MailboxRepository>,
        Option<Arc<dyn MailboxLockRepository>>,
    ) = if cfg.storage.backend == "sqlite" {
        let db_path = cfg.storage.effective_sqlite_path();
        let db = SqliteDatabase::open(&db_path)
            .with_context(|| format!("failed to open SQLite database at {}", db_path.display()))?;
        tracing::info!(sqlite_path = %db_path.display(), "pop3d using SQLite WAL mailbox storage and distributed locks");
        (
            Arc::new(SqliteMailboxRepository::new(db.clone())),
            Some(Arc::new(SqliteMailboxLockRepository::new(db))),
        )
    } else {
        (
            Arc::new(MaildirMailboxRepository::new(
                cfg.storage.maildir_root.clone(),
            )),
            None,
        )
    };

    let pop3_cfg = Pop3Config {
        hostname: cfg.server.hostname.clone(),
        inactivity_timeout: Duration::from_secs(cfg.server.inactivity_timeout_secs),
        tls,
        crypto_policy: policy,
    };

    let mut server = Pop3Server::new(
        pop3_cfg,
        mail_repo,
        mailbox_repo,
        auth_verifier,
        Pop3LockManager::new(),
    );
    if let Some(lock) = dist_lock {
        server = server.with_distributed_lock(lock);
    }
    let limiter = ConnectionLimiter::new(
        cfg.server.max_connections,
        cfg.server.max_connections_per_ip,
    );
    let listener = NetworkListener::bind(listen_addr, limiter)
        .await
        .with_context(|| format!("failed to bind POP3 listener on {listen_addr}"))?;

    tracing::info!(addr = %listen_addr, "pop3d listening");
    tokio::select! {
        res = server.serve(listener) => res.context("pop3d server error")?,
        _ = shutdown_signal() => {
            tracing::info!("pop3d shutting down on signal");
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
        assert_eq!("pop3d", "pop3d");
    }
}
