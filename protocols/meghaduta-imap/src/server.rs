//! `ImapServer` listener accepting TLS connections and spawning [`ImapSession`] actors.

use std::sync::Arc;
use std::time::Duration;

use meghaduta_domain::{MailEventPayload, MailRepository, MailboxRepository};
use meghaduta_events::EventBus;
use meghaduta_networking::{NetworkListener, NetworkingError};
use meghaduta_search::SearchIndex;
use meghaduta_security::{AuthVerifier, LoginThrottle};

use crate::session::{ImapConfig, ImapSession};
use crate::ImapError;

/// Asynchronous RFC 9051 IMAP4rev2 server daemon.
pub struct ImapServer {
    config: ImapConfig,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    login_throttle: LoginThrottle,
    event_bus: EventBus<MailEventPayload>,
    search_index: Option<Arc<dyn SearchIndex>>,
    idle_poll_interval: Duration,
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
            login_throttle: LoginThrottle::default(),
            event_bus,
            search_index: None,
            idle_poll_interval: Duration::from_secs(2),
        }
    }

    /// Attaches an optional derived [`SearchIndex`] shared across all spawned sessions.
    #[must_use]
    pub fn with_search_index(mut self, index: Arc<dyn SearchIndex>) -> Self {
        self.search_index = Some(index);
        self
    }

    /// Sets the cross-process `IDLE` polling interval for spawned sessions.
    #[must_use]
    pub fn with_idle_poll_interval(mut self, interval: Duration) -> Self {
        self.idle_poll_interval = interval;
        self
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
                    let throttle = self.login_throttle.clone();
                    let bus = self.event_bus.clone();
                    let search_index = self.search_index.clone();
                    let idle_poll = self.idle_poll_interval;

                    tokio::spawn(async move {
                        let _permit = permit;
                        let build_session = |is_tls: bool| {
                            let mut s = ImapSession::new(
                                cfg.clone(),
                                is_tls,
                                Arc::clone(&mail_repo),
                                Arc::clone(&mailbox_repo),
                                Arc::clone(&auth),
                                bus.clone(),
                            )
                            .with_login_throttle(throttle.clone())
                            .with_peer_ip(peer.ip())
                            .with_idle_poll_interval(idle_poll);
                            if let Some(ref idx) = search_index {
                                s = s.with_search_index(Arc::clone(idx));
                            }
                            s
                        };
                        if let Some(tls) = cfg.tls.clone() {
                            match tls.acceptor().accept(stream).await {
                                Ok(mut tls_stream) => {
                                    let mut session = build_session(true);
                                    if let Err(err) = session.run(&mut tls_stream).await {
                                        tracing::debug!(peer = %peer, error = %err, "imap tls session ended");
                                    }
                                }
                                Err(err) => {
                                    tracing::debug!(peer = %peer, error = %err, "imap tls handshake failed");
                                }
                            }
                        } else {
                            let mut session = build_session(false);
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
