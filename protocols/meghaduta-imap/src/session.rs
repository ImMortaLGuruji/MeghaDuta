//! RFC 9051 IMAP4rev2 session state machine with RFC 2177 `IDLE` push notifications.

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use meghaduta_domain::{
    Flag, FlagSet, FolderId, MailEventPayload, MailRepository, MailboxRepository,
};
use meghaduta_events::{recv_event, EventBus};
use meghaduta_networking::TlsConfig;
use meghaduta_security::{AuthVerifier, CryptoPolicy, SecurityError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Decoder;

use crate::codec::ImapCodec;
use crate::command::{ImapCommand, ParseImapError, SequenceRange, StoreAction, TaggedCommand};
use crate::ImapError;

/// Configuration for [`ImapSession`] and [`crate::ImapServer`].
#[derive(Clone)]
pub struct ImapConfig {
    /// Server hostname announced in `* OK` greeting.
    pub hostname: String,
    /// Inactivity timeout when not in `IDLE`.
    pub inactivity_timeout: Duration,
    /// Optional TLS configuration for implicit TLS (port 993).
    pub tls: Option<TlsConfig>,
    /// Platform cryptographic policy enforcing TLS before `LOGIN`.
    pub crypto_policy: CryptoPolicy,
}

impl std::fmt::Debug for ImapConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImapConfig")
            .field("hostname", &self.hostname)
            .field("inactivity_timeout", &self.inactivity_timeout)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AuthState {
    NotAuthenticated,
    Authenticated {
        user: String,
    },
    Selected {
        user: String,
        folder: FolderId,
        read_only: bool,
    },
}

/// Per-connection RFC 9051 IMAP4rev2 session state machine.
pub struct ImapSession {
    config: ImapConfig,
    is_tls: bool,
    state: AuthState,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    event_bus: EventBus<MailEventPayload>,
}

impl ImapSession {
    /// Creates a new [`ImapSession`].
    #[must_use]
    pub fn new(
        config: ImapConfig,
        is_tls: bool,
        mail_repo: Arc<dyn MailRepository>,
        mailbox_repo: Arc<dyn MailboxRepository>,
        auth_verifier: Arc<dyn AuthVerifier>,
        event_bus: EventBus<MailEventPayload>,
    ) -> Self {
        Self {
            config,
            is_tls,
            state: AuthState::NotAuthenticated,
            mail_repo,
            mailbox_repo,
            auth_verifier,
            event_bus,
        }
    }

    /// Drives the IMAP session over `stream` until `LOGOUT` or EOF.
    ///
    /// # Errors
    ///
    /// Returns [`ImapError`] on framing or I/O failures.
    pub async fn run<S>(&mut self, stream: &mut S) -> Result<(), ImapError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut codec = ImapCodec::new();
        let mut read_buf = BytesMut::with_capacity(4096);

        let caps = if !self.is_tls && self.config.crypto_policy.require_tls_for_auth {
            "IMAP4rev2 IDLE LOGINDISABLED"
        } else {
            "IMAP4rev2 IDLE"
        };
        write_line(
            stream,
            &format!(
                "* OK [CAPABILITY {caps}] {} MeghaDuta IMAP4rev2",
                self.config.hostname
            ),
        )
        .await?;

        loop {
            let Some(line) = read_line(
                stream,
                &mut codec,
                &mut read_buf,
                self.config.inactivity_timeout,
            )
            .await?
            else {
                return Ok(());
            };

            let tagged = match TaggedCommand::parse(&line) {
                Ok(cmd) => cmd,
                Err(ParseImapError::BadSyntax(msg)) => {
                    write_line(stream, &format!("* BAD {msg}")).await?;
                    continue;
                }
            };

            let tag = tagged.tag;
            match tagged.command {
                ImapCommand::Capability => {
                    let caps = if !self.is_tls && self.config.crypto_policy.require_tls_for_auth {
                        "IMAP4rev2 IDLE LOGINDISABLED"
                    } else {
                        "IMAP4rev2 IDLE"
                    };
                    write_line(stream, &format!("* CAPABILITY {caps}")).await?;
                    write_line(stream, &format!("{tag} OK CAPABILITY completed")).await?;
                }
                ImapCommand::Noop => {
                    write_line(stream, &format!("{tag} OK NOOP completed")).await?;
                }
                ImapCommand::Logout => {
                    write_line(stream, "* BYE MeghaDuta IMAP4rev2 logging out").await?;
                    write_line(stream, &format!("{tag} OK LOGOUT completed")).await?;
                    return Ok(());
                }
                ImapCommand::Login { username, password } => {
                    if let Err(SecurityError::TlsRequired) =
                        self.config.crypto_policy.check_auth_transport(self.is_tls)
                    {
                        write_line(stream, &format!("{tag} NO [PRIVACYREQUIRED] TLS required"))
                            .await?;
                        continue;
                    }
                    match self
                        .auth_verifier
                        .verify(&username, &password, self.is_tls)
                        .await
                    {
                        Ok(()) => {
                            self.state = AuthState::Authenticated { user: username };
                            write_line(stream, &format!("{tag} OK LOGIN completed")).await?;
                        }
                        Err(_) => {
                            write_line(
                                stream,
                                &format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials"),
                            )
                            .await?;
                        }
                    }
                }
                ImapCommand::List { .. } => {
                    let Some(user) = self.authenticated_user() else {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    };
                    let _ = user;
                    for name in ["INBOX", "Sent", "Drafts", "Trash"] {
                        write_line(stream, &format!("* LIST () \"/\" \"{name}\"")).await?;
                    }
                    write_line(stream, &format!("{tag} OK LIST completed")).await?;
                }
                ImapCommand::Select(mailbox_name) => {
                    self.handle_select(stream, &tag, &mailbox_name, false)
                        .await?;
                }
                ImapCommand::Examine(mailbox_name) => {
                    self.handle_select(stream, &tag, &mailbox_name, true)
                        .await?;
                }
                ImapCommand::Fetch {
                    uid_mode,
                    range,
                    items,
                } => {
                    self.handle_fetch(stream, &tag, uid_mode, &range, &items)
                        .await?;
                }
                ImapCommand::Store {
                    uid_mode,
                    range,
                    action,
                    silent,
                    flags,
                } => {
                    self.handle_store(stream, &tag, uid_mode, &range, action, silent, &flags)
                        .await?;
                }
                ImapCommand::Search { uid_mode, criteria } => {
                    self.handle_search(stream, &tag, uid_mode, &criteria)
                        .await?;
                }
                ImapCommand::Expunge => {
                    self.handle_expunge(stream, &tag).await?;
                }
                ImapCommand::Idle => {
                    self.handle_idle(stream, &tag, &mut codec, &mut read_buf)
                        .await?;
                }
                ImapCommand::Close => {
                    if let AuthState::Selected {
                        user,
                        folder,
                        read_only,
                    } = &self.state
                    {
                        if !read_only {
                            let _ = self.mailbox_repo.expunge(user, folder).await?;
                        }
                        self.state = AuthState::Authenticated { user: user.clone() };
                        write_line(stream, &format!("{tag} OK CLOSE completed")).await?;
                    } else {
                        write_line(stream, &format!("{tag} NO No mailbox selected")).await?;
                    }
                }
            }
        }
    }

    async fn handle_select<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        tag: &str,
        mailbox_name: &str,
        read_only: bool,
    ) -> Result<(), ImapError> {
        let Some(user) = self.authenticated_user().map(str::to_string) else {
            write_line(stream, &format!("{tag} NO Authentication required")).await?;
            return Ok(());
        };
        let folder = match FolderId::parse(mailbox_name) {
            Ok(f) => f,
            Err(_) => {
                write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
                return Ok(());
            }
        };
        let info = self.mailbox_repo.ensure_folder(&user, &folder).await?;
        write_line(stream, &format!("* {} EXISTS", info.message_count)).await?;
        write_line(
            stream,
            "* FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft)",
        )
        .await?;
        write_line(
            stream,
            &format!("* OK [UIDVALIDITY {}]", info.uid_validity.get()),
        )
        .await?;
        write_line(stream, &format!("* OK [UIDNEXT {}]", info.next_uid.get())).await?;

        self.state = AuthState::Selected {
            user,
            folder,
            read_only,
        };
        let mode = if read_only { "READ-ONLY" } else { "READ-WRITE" };
        write_line(stream, &format!("{tag} OK [{mode}] SELECT completed")).await?;
        Ok(())
    }

    async fn handle_fetch<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        range: &SequenceRange,
        items: &str,
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = &self.state
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };

        let refs = self.mailbox_repo.list_references(user, folder).await?;
        let max_val = if uid_mode {
            refs.last().map_or(1, |r| r.uid.get())
        } else {
            u32::try_from(refs.len()).unwrap_or(u32::MAX)
        };

        let wants_body = items.contains("BODY") || items.contains("RFC822");
        let is_peek = items.contains("BODY.PEEK");
        let wants_size = items.contains("RFC822.SIZE");

        for (idx, msg_ref) in refs.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let target = if uid_mode { msg_ref.uid.get() } else { seq };
            if !range.contains(target, max_val) {
                continue;
            }

            let mut current_flags = msg_ref.flags.clone();
            if wants_body && !is_peek && !*read_only && !current_flags.contains(&Flag::Seen) {
                current_flags.insert(Flag::Seen);
                let _ = self
                    .mailbox_repo
                    .update_flags(user, folder, msg_ref.uid, current_flags.clone())
                    .await;
            }
            let flags_str = format_flags(&current_flags);
            if wants_body || wants_size {
                let mail = self.mail_repo.load(&msg_ref.mail_id).await?;
                let raw = mail.message.as_slice();
                if wants_body {
                    let header = format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags_str}) BODY[] {{{}}}\r\n",
                        msg_ref.uid.get(),
                        raw.len()
                    );
                    stream.write_all(header.as_bytes()).await?;
                    stream.write_all(raw).await?;
                    stream.write_all(b")\r\n").await?;
                    stream.flush().await?;
                } else {
                    write_line(
                        stream,
                        &format!(
                            "* {seq} FETCH (UID {} FLAGS ({flags_str}) RFC822.SIZE {})",
                            msg_ref.uid.get(),
                            raw.len()
                        ),
                    )
                    .await?;
                }
            } else {
                write_line(
                    stream,
                    &format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags_str}))",
                        msg_ref.uid.get()
                    ),
                )
                .await?;
            }
        }

        write_line(stream, &format!("{tag} OK FETCH completed")).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_store<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        range: &SequenceRange,
        action: StoreAction,
        silent: bool,
        flags: &[Flag],
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = &self.state
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };
        if *read_only {
            write_line(stream, &format!("{tag} NO Mailbox is read-only")).await?;
            return Ok(());
        }

        let refs = self.mailbox_repo.list_references(user, folder).await?;
        let max_val = if uid_mode {
            refs.last().map_or(1, |r| r.uid.get())
        } else {
            u32::try_from(refs.len()).unwrap_or(u32::MAX)
        };

        for (idx, msg_ref) in refs.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let target = if uid_mode { msg_ref.uid.get() } else { seq };
            if !range.contains(target, max_val) {
                continue;
            }

            let mut updated = match action {
                StoreAction::Replace => FlagSet::new(),
                StoreAction::Add | StoreAction::Remove => msg_ref.flags.clone(),
            };
            match action {
                StoreAction::Replace | StoreAction::Add => {
                    for f in flags {
                        updated.insert(f.clone());
                    }
                }
                StoreAction::Remove => {
                    for f in flags {
                        updated.remove(f);
                    }
                }
            }

            self.mailbox_repo
                .update_flags(user, folder, msg_ref.uid, updated.clone())
                .await?;
            if !silent {
                write_line(
                    stream,
                    &format!(
                        "* {seq} FETCH (UID {} FLAGS ({}))",
                        msg_ref.uid.get(),
                        format_flags(&updated)
                    ),
                )
                .await?;
            }
        }

        write_line(stream, &format!("{tag} OK STORE completed")).await?;
        Ok(())
    }

    async fn handle_search<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        criteria: &str,
    ) -> Result<(), ImapError> {
        let AuthState::Selected { user, folder, .. } = &self.state else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };

        let refs = self.mailbox_repo.list_references(user, folder).await?;
        let mut hits = Vec::new();
        for (idx, r) in refs.iter().enumerate() {
            let matched = match criteria {
                "" | "ALL" => true,
                "UNSEEN" => !r.flags.contains(&Flag::Seen),
                "SEEN" => r.flags.contains(&Flag::Seen),
                "FLAGGED" => r.flags.contains(&Flag::Flagged),
                "DELETED" => r.flags.contains(&Flag::Deleted),
                _ => {
                    write_line(
                        stream,
                        &format!("{tag} NO Unsupported SEARCH criteria: {criteria}"),
                    )
                    .await?;
                    return Ok(());
                }
            };
            if matched {
                let id = if uid_mode {
                    r.uid.get()
                } else {
                    u32::try_from(idx + 1).unwrap_or(u32::MAX)
                };
                hits.push(id.to_string());
            }
        }

        let resp = if hits.is_empty() {
            "* SEARCH".to_string()
        } else {
            format!("* SEARCH {}", hits.join(" "))
        };
        write_line(stream, &resp).await?;
        write_line(stream, &format!("{tag} OK SEARCH completed")).await?;
        Ok(())
    }

    async fn handle_expunge<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = &self.state
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };
        if *read_only {
            write_line(stream, &format!("{tag} NO Mailbox is read-only")).await?;
            return Ok(());
        }

        // Snapshot references before expunge so exact sequence numbers are emitted per RFC 9051 §7.5.1.
        let before = self.mailbox_repo.list_references(user, folder).await?;
        let expunged = self.mailbox_repo.expunge(user, folder).await?;
        let expunged_set: std::collections::HashSet<_> = expunged.into_iter().collect();
        let mut removed = 0usize;
        for (idx, item) in before.iter().enumerate() {
            if expunged_set.contains(&item.mail_id) {
                let seq = idx + 1 - removed;
                write_line(stream, &format!("* {seq} EXPUNGE")).await?;
                removed += 1;
            }
        }
        write_line(stream, &format!("{tag} OK EXPUNGE completed")).await?;
        Ok(())
    }

    async fn handle_idle<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
        codec: &mut ImapCodec,
        read_buf: &mut BytesMut,
    ) -> Result<(), ImapError> {
        let AuthState::Selected { user, folder, .. } = &self.state else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };

        let mut rx = self.event_bus.subscribe();
        write_line(stream, "+ idling").await?;

        loop {
            if let Some(line) = codec.decode(read_buf)? {
                if line.trim().eq_ignore_ascii_case("DONE") {
                    write_line(stream, &format!("{tag} OK IDLE terminated")).await?;
                    return Ok(());
                }
            }

            tokio::select! {
                ev = recv_event(&mut rx) => {
                    match ev {
                        Ok(domain_ev) => {
                            if let MailEventPayload::MailStored { user: target_user, folder: target_folder, .. } = domain_ev.payload {
                                if target_user.eq_ignore_ascii_case(user) && &target_folder == folder {
                                    let count = self.mailbox_repo.list_references(user, folder).await?.len();
                                    write_line(stream, &format!("* {count} EXISTS")).await?;
                                }
                            }
                        }
                        Err(meghaduta_events::EventError::Lagged { .. }) => {
                            // Resync count after lag.
                            let count = self.mailbox_repo.list_references(user, folder).await?.len();
                            write_line(stream, &format!("* {count} EXISTS")).await?;
                        }
                        Err(meghaduta_events::EventError::Closed) => {
                            // Exit IDLE cleanly instead of busy-looping when the bus drops.
                            write_line(stream, &format!("{tag} OK IDLE terminated")).await?;
                            return Ok(());
                        }
                        Err(meghaduta_events::EventError::HandlerFailed(_)) => {}
                    }
                }
                read_res = stream.read_buf(read_buf) => {
                    match read_res {
                        Ok(0) => return Ok(()),
                        Ok(_) => {}
                        Err(err) => return Err(ImapError::Io(err)),
                    }
                }
            }
        }
    }

    fn authenticated_user(&self) -> Option<&str> {
        match &self.state {
            AuthState::NotAuthenticated => None,
            AuthState::Authenticated { user } | AuthState::Selected { user, .. } => Some(user),
        }
    }
}

fn format_flags(flags: &FlagSet) -> String {
    let parts: Vec<String> = flags.iter().map(flag_to_imap).collect();
    parts.join(" ")
}

fn flag_to_imap(flag: &Flag) -> String {
    match flag {
        Flag::Seen => "\\Seen".to_string(),
        Flag::Answered => "\\Answered".to_string(),
        Flag::Flagged => "\\Flagged".to_string(),
        Flag::Deleted => "\\Deleted".to_string(),
        Flag::Draft => "\\Draft".to_string(),
        Flag::Custom(s) => s.clone(),
    }
}

async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    codec: &mut ImapCodec,
    read_buf: &mut BytesMut,
    inactivity_timeout: Duration,
) -> Result<Option<String>, ImapError> {
    loop {
        if let Some(line) = codec.decode(read_buf)? {
            return Ok(Some(line));
        }
        match timeout(inactivity_timeout, stream.read_buf(read_buf)).await {
            Ok(Ok(0)) | Err(_) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(ImapError::Io(err)),
        }
    }
}

async fn write_line<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> Result<(), ImapError> {
    stream.write_all(line.as_bytes()).await?;
    if !line.ends_with("\r\n") {
        stream.write_all(b"\r\n").await?;
    }
    stream.flush().await?;
    Ok(())
}
