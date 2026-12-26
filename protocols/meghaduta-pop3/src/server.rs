//! `Pop3Server` listener accepting TLS connections and spawning [`Pop3Session`] actors.

use std::sync::Arc;

use meghaduta_domain::{MailRepository, MailboxRepository};
use meghaduta_networking::{NetworkListener, NetworkingError};
use meghaduta_security::AuthVerifier;

use crate::lock::Pop3LockManager;
use crate::session::{Pop3Config, Pop3Session};
use crate::Pop3Error;

/// Asynchronous RFC 1939 POP3 server daemon.
pub struct Pop3Server {
    config: Pop3Config,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    lock_manager: Pop3LockManager,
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
            lock_manager,
        }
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
                    let locks = self.lock_manager.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(tls) = cfg.tls.clone() {
                            match tls.acceptor().accept(stream).await {
                                Ok(mut tls_stream) => {
                                    let mut session = Pop3Session::new(
                                        cfg,
                                        true,
                                        mail_repo,
                                        mailbox_repo,
                                        auth,
                                        locks,
                                    );
                                    if let Err(err) = session.run(&mut tls_stream).await {
                                        tracing::debug!(peer = %peer, error = %err, "pop3 tls session ended");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(peer = %peer, error = %err, "pop3 tls handshake failed");
                                }
                            }
                        } else {
                            let mut session =
                                Pop3Session::new(cfg, false, mail_repo, mailbox_repo, auth, locks);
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
}
