//! `Pop3Server` listener accepting TLS connections and spawning [`Pop3Session`] actors.

use std::sync::Arc;

use meghaduta_domain::{MailRepository, MailboxLockRepository, MailboxRepository};
use meghaduta_networking::{NetworkListener, NetworkingError};
use meghaduta_security::{AuthVerifier, LoginThrottle};

use crate::lock::Pop3LockManager;
use crate::session::{Pop3Config, Pop3Session};
use crate::Pop3Error;

/// Asynchronous RFC 1939 POP3 server daemon.
pub struct Pop3Server {
    config: Pop3Config,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    login_throttle: LoginThrottle,
    lock_manager: Pop3LockManager,
    distributed_lock: Option<Arc<dyn MailboxLockRepository>>,
}

impl Pop3Server {
    /// Creates a new [`Pop3Server`].
    #[must_use]
    pub fn new(
        config: Pop3Config,
        mail_repo: Arc<dyn MailRepository>,
        mailbox_repo: Arc<dyn MailboxRepository>,
        auth_verifier: Arc<dyn AuthVerifier>,
        lock_manager: Pop3LockManager,
    ) -> Self {
        Self {
            config,
            mail_repo,
            mailbox_repo,
            auth_verifier,
            login_throttle: LoginThrottle::default(),
            lock_manager,
            distributed_lock: None,
        }
    }

    /// Attaches an optional cross-process [`MailboxLockRepository`] shared by spawned sessions.
    #[must_use]
    pub fn with_distributed_lock(mut self, lock: Arc<dyn MailboxLockRepository>) -> Self {
        self.distributed_lock = Some(lock);
        self
    }

    /// Runs the accept loop on `listener` until shutdown is signaled.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error`] if an unrecoverable listener error occurs.
    pub async fn serve(&self, mut listener: NetworkListener) -> Result<(), Pop3Error> {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer, permit)) => {
                    let cfg = self.config.clone();
                    let mail_repo = Arc::clone(&self.mail_repo);
                    let mailbox_repo = Arc::clone(&self.mailbox_repo);
                    let auth = Arc::clone(&self.auth_verifier);
                    let throttle = self.login_throttle.clone();
                    let locks = self.lock_manager.clone();
                    let dist_lock = self.distributed_lock.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let build_session = |is_tls: bool| {
                            let mut s = Pop3Session::new(
                                cfg.clone(),
                                is_tls,
                                Arc::clone(&mail_repo),
                                Arc::clone(&mailbox_repo),
                                Arc::clone(&auth),
                                locks.clone(),
                            )
                            .with_login_throttle(throttle.clone())
                            .with_peer_ip(peer.ip());
                            if let Some(ref dl) = dist_lock {
                                s = s.with_distributed_lock(Arc::clone(dl));
                            }
                            s
                        };
                        if let Some(tls) = cfg.tls.clone() {
                            match tls.acceptor().accept(stream).await {
                                Ok(mut tls_stream) => {
                                    let mut session = build_session(true);
                                    if let Err(err) = session.run(&mut tls_stream).await {
                                        tracing::debug!(peer = %peer, error = %err, "pop3 tls session ended");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(peer = %peer, error = %err, "pop3 tls handshake failed");
                                }
                            }
                        } else {
                            let mut session = build_session(false);
                            if let Err(err) = session.run(&mut stream).await {
                                tracing::debug!(peer = %peer, error = %err, "pop3 session ended");
                            }
                        }
                    });
                }
                Err(NetworkingError::Stopped) => return Ok(()),
                Err(err) => return Err(Pop3Error::Networking(err)),
            }
        }
    }

    /// Runs an explicit-`STLS` accept loop (RFC 2595, e.g., Port 110) upgrading
    /// plaintext connections to TLS when the client issues `STLS`.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error`] if an unrecoverable listener error occurs.
    pub async fn serve_starttls(&self, mut listener: NetworkListener) -> Result<(), Pop3Error> {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer, permit)) => {
                    let cfg = self.config.clone();
                    let mail_repo = Arc::clone(&self.mail_repo);
                    let mailbox_repo = Arc::clone(&self.mailbox_repo);
                    let auth = Arc::clone(&self.auth_verifier);
                    let throttle = self.login_throttle.clone();
                    let locks = self.lock_manager.clone();
                    let dist_lock = self.distributed_lock.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let mut session = Pop3Session::new(
                            cfg.clone(),
                            false,
                            mail_repo,
                            mailbox_repo,
                            auth,
                            locks,
                        )
                        .with_login_throttle(throttle)
                        .with_peer_ip(peer.ip());
                        if let Some(ref dl) = dist_lock {
                            session = session.with_distributed_lock(Arc::clone(dl));
                        }
                        match session.run_until_stls(&mut stream).await {
                            Ok(true) => {
                                if let Some(tls) = cfg.tls.clone() {
                                    match tls.acceptor().accept(stream).await {
                                        Ok(mut tls_stream) => {
                                            if let Err(err) =
                                                session.run_after_stls(&mut tls_stream).await
                                            {
                                                tracing::debug!(peer = %peer, error = %err, "pop3 stls session ended");
                                            }
                                        }
                                        Err(err) => {
                                            tracing::debug!(peer = %peer, error = %err, "pop3 stls handshake failed");
                                        }
                                    }
                                }
                            }
                            Ok(false) => {}
                            Err(err) => {
                                tracing::debug!(peer = %peer, error = %err, "pop3 session ended");
                            }
                        }
                    });
                }
                Err(NetworkingError::Stopped) => return Ok(()),
                Err(err) => return Err(Pop3Error::Networking(err)),
            }
        }
    }
}
