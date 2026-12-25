//! `ImapServer` listener accepting TLS connections and spawning [`ImapSession`] actors.

use std::sync::Arc;

use meghaduta_domain::{MailEventPayload, MailRepository, MailboxRepository};
use meghaduta_events::EventBus;
use meghaduta_networking::{NetworkListener, NetworkingError};
use meghaduta_security::AuthVerifier;

use crate::session::{ImapConfig, ImapSession};
use crate::ImapError;

/// Asynchronous RFC 9051 IMAP4rev2 server daemon.
pub struct ImapServer {
    config: ImapConfig,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    event_bus: EventBus<MailEventPayload>,
}

impl ImapServer {
    /// Creates a new [`ImapServer`] with the supplied repositories and event bus.
    #[must_use]
    pub fn new(
        config: ImapConfig,
        mail_repo: Arc<dyn MailRepository>,
        mailbox_repo: Arc<dyn MailboxRepository>,
        auth_verifier: Arc<dyn AuthVerifier>,
        event_bus: EventBus<MailEventPayload>,
    ) -> Self {
        Self {
            config,
            mail_repo,
            mailbox_repo,
            auth_verifier,
            event_bus,
        }
    }

    /// Runs the accept loop on `listener` until shutdown is signaled.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError`] if an unrecoverable listener error occurs.
    pub async fn serve(&self, mut listener: NetworkListener) -> Result<(), ImapError> {
        loop {
            match listener.accept().await {
                Ok((mut stream, peer, permit)) => {
                    let cfg = self.config.clone();
                    let mail_repo = Arc::clone(&self.mail_repo);
                    let mailbox_repo = Arc::clone(&self.mailbox_repo);
                    let auth = Arc::clone(&self.auth_verifier);
                    let bus = self.event_bus.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(tls) = cfg.tls.clone() {
                            match tls.acceptor().accept(stream).await {
                                Ok(mut tls_stream) => {
                                    let mut session = ImapSession::new(
                                        cfg,
                                        true,
                                        mail_repo,
                                        mailbox_repo,
                                        auth,
                                        bus,
                                    );
                                    if let Err(err) = session.run(&mut tls_stream).await {
                                        tracing::debug!(peer = %peer, error = %err, "imap tls session ended");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(peer = %peer, error = %err, "imap tls handshake failed");
                                }
                            }
                        } else {
                            let mut session =
                                ImapSession::new(cfg, false, mail_repo, mailbox_repo, auth, bus);
                            if let Err(err) = session.run(&mut stream).await {
                                tracing::debug!(peer = %peer, error = %err, "imap session ended");
                            }
                        }
                    });
                }
                Err(NetworkingError::Stopped) => return Ok(()),
                Err(err) => return Err(ImapError::Networking(err)),
            }
        }
    }
}
