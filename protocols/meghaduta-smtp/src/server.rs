//! `SmtpServer` listener loop accepting TCP/TLS connections and spawning [`SmtpSession`] actors.

use std::sync::Arc;

use meghaduta_domain::{MailProcessor, MailRepository};
use meghaduta_networking::{NetworkListener, NetworkingError};
use meghaduta_security::{AuthVerifier, LoginThrottle};

use crate::session::{IngressNotifier, SmtpConfig, SmtpListenerMode, SmtpSession};
use crate::SmtpError;

/// Asynchronous RFC 5321/6409 SMTP server daemon.
pub struct SmtpServer {
    config: SmtpConfig,
    mail_repo: Arc<dyn MailRepository>,
    auth_verifier: Option<Arc<dyn AuthVerifier>>,
    inband_processors: Vec<Arc<dyn MailProcessor>>,
    notifier: Arc<dyn IngressNotifier>,
    login_throttle: LoginThrottle,
}

impl SmtpServer {
    /// Shares a failed-`AUTH` throttle between listeners.
    #[must_use]
    pub fn with_login_throttle(mut self, throttle: LoginThrottle) -> Self {
        self.login_throttle = throttle;
        self
    }

    /// Creates a new [`SmtpServer`] with the supplied dependencies.
    #[must_use]
    pub fn new(
        config: SmtpConfig,
        mail_repo: Arc<dyn MailRepository>,
        auth_verifier: Option<Arc<dyn AuthVerifier>>,
        inband_processors: Vec<Arc<dyn MailProcessor>>,
        notifier: Arc<dyn IngressNotifier>,
    ) -> Self {
        Self {
            config,
            mail_repo,
            auth_verifier,
            inband_processors,
            notifier,
            login_throttle: LoginThrottle::default(),
        }
    }

    /// Runs the accept loop on `listener` until shutdown is signaled.
    ///
    /// # Errors
    ///
    /// Returns [`SmtpError`] if an unrecoverable listener error occurs.
    pub async fn serve(&self, mut listener: NetworkListener) -> Result<(), SmtpError> {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer, permit)) => {
                    let cfg = self.config.clone();
                    let mail_repo = Arc::clone(&self.mail_repo);
                    let auth = self.auth_verifier.clone();
                    let procs = self.inband_processors.clone();
                    let notifier = Arc::clone(&self.notifier);
                    let throttle = self.login_throttle.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let implicit_tls = cfg.mode == SmtpListenerMode::SubmissionImplicitTls;

                        if implicit_tls {
                            let Some(tls) = cfg.tls.clone() else {
                                tracing::error!("implicit TLS mode configured without TlsConfig");
                                return;
                            };
                            match tls.acceptor().accept(stream).await {
                                Ok(mut tls_stream) => {
                                    let mut session = SmtpSession::new(
                                        cfg,
                                        peer.ip(),
                                        true,
                                        mail_repo,
                                        auth,
                                        procs,
                                        notifier,
                                    )
                                    .with_login_throttle(throttle);
                                    if let Err(err) = session.run(&mut tls_stream).await {
                                        tracing::debug!(peer = %peer, error = %err, "smtp implicit tls session ended");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(peer = %peer, error = %err, "smtp implicit tls handshake failed");
                                }
                            }
                            return;
                        }

                        let tls_opt = cfg.tls.clone();
                        let mut session = SmtpSession::new(
                            cfg,
                            peer.ip(),
                            false,
                            mail_repo,
                            auth,
                            procs,
                            notifier,
                        )
                        .with_login_throttle(throttle);
                        match session.run(&mut stream).await {
                            Ok(true) => {
                                if let Some(tls) = tls_opt {
                                    match tls.acceptor().accept(stream).await {
                                        Ok(mut tls_stream) => {
                                            if let Err(err) =
                                                session.run_after_starttls(&mut tls_stream).await
                                            {
                                                tracing::debug!(peer = %peer, error = %err, "smtp starttls session ended");
                                            }
                                        }
                                        Err(err) => {
                                            tracing::debug!(peer = %peer, error = %err, "smtp starttls handshake failed");
                                        }
                                    }
                                }
                            }
                            Ok(false) => {}
                            Err(err) => {
                                tracing::debug!(peer = %peer, error = %err, "smtp session ended");
                            }
                        }
                    });
                }
                Err(NetworkingError::Stopped) => return Ok(()),
                Err(err) => return Err(SmtpError::Networking(err)),
            }
        }
    }
}
