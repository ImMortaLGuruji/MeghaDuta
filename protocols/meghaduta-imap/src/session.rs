//! RFC 9051 IMAP4rev2 session state machine with RFC 2177 `IDLE` push notifications.

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use meghaduta_domain::{
    Flag, FlagSet, FolderId, MailEventPayload, MailRepository, MailboxRepository,
};
use meghaduta_events::{recv_event, EventBus};
use meghaduta_networking::TlsConfig;
use meghaduta_search::{extract_search_document, SearchField, SearchIndex, SearchQuery};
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
    search_index: Option<Arc<dyn SearchIndex>>,
    idle_poll_interval: Duration,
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
            search_index: None,
            idle_poll_interval: Duration::from_secs(2),
        }
    }

    /// Attaches an optional derived [`SearchIndex`] (e.g., Tantivy) for `SEARCH`.
    #[must_use]
    pub fn with_search_index(mut self, index: Arc<dyn SearchIndex>) -> Self {
        self.search_index = Some(index);
        self
    }

    /// Configures the cross-process `IDLE` polling interval for detecting external deliveries.
    #[must_use]
    pub fn with_idle_poll_interval(mut self, interval: Duration) -> Self {
        self.idle_poll_interval = interval;
        self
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

        let wants_body = items.contains("BODY[]")
            || items.contains("BODY.PEEK[]")
            || items.contains("RFC822") && !items.contains("RFC822.SIZE")
            || (items.contains("BODY[") && !items.contains("BODY[HEADER]"))
            || (items.contains("BODY.PEEK[") && !items.contains("BODY.PEEK[HEADER]"));
        let wants_header = items.contains("BODY[HEADER]") || items.contains("BODY.PEEK[HEADER]");
        let wants_bodystructure = items.contains("BODYSTRUCTURE");
        let is_peek = items.contains("BODY.PEEK");
        let wants_size = items.contains("RFC822.SIZE");
        let partial_range = parse_partial_range(items);

        for (idx, msg_ref) in refs.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let target = if uid_mode { msg_ref.uid.get() } else { seq };
            if !range.contains(target, max_val) {
                continue;
            }

            let mut current_flags = msg_ref.flags.clone();
            if (wants_body || wants_header)
                && !is_peek
                && !*read_only
                && !current_flags.contains(&Flag::Seen)
            {
                current_flags.insert(Flag::Seen);
                let _ = self
                    .mailbox_repo
                    .update_flags(user, folder, msg_ref.uid, current_flags.clone())
                    .await;
            }
            let flags_str = format_flags(&current_flags);
            if wants_body || wants_header || wants_size || wants_bodystructure {
                let mail = self.mail_repo.load(&msg_ref.mail_id).await?;
                let raw = mail.message.as_slice();
                let mut extras = String::new();
                if wants_size {
                    extras.push_str(&format!(" RFC822.SIZE {}", raw.len()));
                }
                if wants_bodystructure {
                    let lines = raw.iter().filter(|&&b| b == b'\n').count();
                    extras.push_str(&format!(
                        " BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"UTF-8\") NIL NIL \"7BIT\" {} {lines})",
                        raw.len()
                    ));
                }

                if wants_body || wants_header {
                    let (label, full_slice) = if wants_header && !wants_body {
                        ("BODY[HEADER]", extract_header_bytes(raw))
                    } else {
                        ("BODY[]", raw)
                    };
                    let (payload, section_label) = match partial_range {
                        Some((start, count)) => {
                            let s = start.min(full_slice.len());
                            let e = s.saturating_add(count).min(full_slice.len());
                            (&full_slice[s..e], format!("{label}<{start}>"))
                        }
                        None => (full_slice, label.to_string()),
                    };
                    let header = format!(
                        "* {seq} FETCH (UID {} FLAGS ({flags_str}){extras} {section_label} {{{}}}\r\n",
                        msg_ref.uid.get(),
                        payload.len()
                    );
                    stream.write_all(header.as_bytes()).await?;
                    stream.write_all(payload).await?;
                    stream.write_all(b")\r\n").await?;
                    stream.flush().await?;
                } else {
                    write_line(
                        stream,
                        &format!(
                            "* {seq} FETCH (UID {} FLAGS ({flags_str}){extras})",
                            msg_ref.uid.get(),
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
        let trimmed = criteria.trim();
        let upper = trimmed.to_ascii_uppercase();
        let mut hits = Vec::new();

        if let Some((field, needle)) = parse_text_search_criteria(trimmed) {
            if let Some(index) = &self.search_index {
                let found = index
                    .search(&SearchQuery {
                        user: user.clone(),
                        folder: Some(folder.clone()),
                        field,
                        text: needle.clone(),
                        limit: refs.len().max(100),
                    })
                    .await
                    .map_err(|err| ImapError::Io(std::io::Error::other(err.to_string())))?;
                let matched_ids: std::collections::HashSet<_> =
                    found.into_iter().map(|h| h.mail_id).collect();
                for (idx, r) in refs.iter().enumerate() {
                    if matched_ids.contains(&r.mail_id) {
                        let id = if uid_mode {
                            r.uid.get()
                        } else {
                            u32::try_from(idx + 1).unwrap_or(u32::MAX)
                        };
                        hits.push(id.to_string());
                    }
                }
            } else {
                let needle_lower = needle.to_ascii_lowercase();
                for (idx, r) in refs.iter().enumerate() {
                    let mail = self.mail_repo.load(&r.mail_id).await?;
                    let doc = extract_search_document(user, folder, r.uid.get(), &mail);
                    let matched = match field {
                        SearchField::From => doc.from.to_ascii_lowercase().contains(&needle_lower),
                        SearchField::To => doc.to.to_ascii_lowercase().contains(&needle_lower),
                        SearchField::Subject => {
                            doc.subject.to_ascii_lowercase().contains(&needle_lower)
                        }
                        SearchField::Body => doc.body.to_ascii_lowercase().contains(&needle_lower),
                        SearchField::AllText => {
                            doc.from.to_ascii_lowercase().contains(&needle_lower)
                                || doc.to.to_ascii_lowercase().contains(&needle_lower)
                                || doc.subject.to_ascii_lowercase().contains(&needle_lower)
                                || doc.body.to_ascii_lowercase().contains(&needle_lower)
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
            }
        } else if let Some(pred) = parse_date_size_search_criteria(trimmed) {
            for (idx, r) in refs.iter().enumerate() {
                let matched = match pred {
                    DateSizePred::Since(d) => r.received_at.date() >= d,
                    DateSizePred::Before(d) => r.received_at.date() < d,
                    DateSizePred::On(d) => r.received_at.date() == d,
                    DateSizePred::Larger(n) => {
                        self.mail_repo.load(&r.mail_id).await?.message.size_bytes() > n
                    }
                    DateSizePred::Smaller(n) => {
                        self.mail_repo.load(&r.mail_id).await?.message.size_bytes() < n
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
        } else {
            for (idx, r) in refs.iter().enumerate() {
                let matched = match upper.as_str() {
                    "" | "ALL" => true,
                    "UNSEEN" => !r.flags.contains(&Flag::Seen),
                    "SEEN" => r.flags.contains(&Flag::Seen),
                    "FLAGGED" => r.flags.contains(&Flag::Flagged),
                    "DELETED" => r.flags.contains(&Flag::Deleted),
                    "ANSWERED" => r.flags.contains(&Flag::Answered),
                    "DRAFT" => r.flags.contains(&Flag::Draft),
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
        let initial_refs = self.mailbox_repo.list_references(user, folder).await?;
        let mut last_watermark = (
            initial_refs.len(),
            initial_refs.last().map_or(0u32, |r| r.uid.get()),
        );
        let mut poll_interval = tokio::time::interval(self.idle_poll_interval);
        poll_interval.tick().await;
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
                                    let refs = self.mailbox_repo.list_references(user, folder).await?;
                                    last_watermark = (refs.len(), refs.last().map_or(0u32, |r| r.uid.get()));
                                    write_line(stream, &format!("* {} EXISTS", refs.len())).await?;
                                }
                            }
                        }
                        Err(meghaduta_events::EventError::Lagged { .. }) => {
                            // Resync count after lag.
                            let refs = self.mailbox_repo.list_references(user, folder).await?;
                            last_watermark = (refs.len(), refs.last().map_or(0u32, |r| r.uid.get()));
                            write_line(stream, &format!("* {} EXISTS", refs.len())).await?;
                        }
                        Err(meghaduta_events::EventError::Closed) => {
                            // Exit IDLE cleanly instead of busy-looping when the bus drops.
                            write_line(stream, &format!("{tag} OK IDLE terminated")).await?;
                            return Ok(());
                        }
                        Err(meghaduta_events::EventError::HandlerFailed(_)) => {}
                    }
                }
                _ = poll_interval.tick() => {
                    // Cross-process IDLE wakeup: detect new deliveries committed by a separate worker process.
                    let refs = self.mailbox_repo.list_references(user, folder).await?;
                    let wm = (refs.len(), refs.last().map_or(0u32, |r| r.uid.get()));
                    if wm != last_watermark {
                        last_watermark = wm;
                        write_line(stream, &format!("* {} EXISTS", refs.len())).await?;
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

fn parse_text_search_criteria(raw: &str) -> Option<(SearchField, String)> {
    let (keyword, rest) = raw.split_once(' ')?;
    let field = match keyword.to_ascii_uppercase().as_str() {
        "FROM" => SearchField::From,
        "TO" => SearchField::To,
        "SUBJECT" => SearchField::Subject,
        "BODY" => SearchField::Body,
        "TEXT" => SearchField::AllText,
        _ => return None,
    };
    let val = rest.trim();
    let unquoted = if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 {
        &val[1..val.len() - 1]
    } else {
        val
    };
    if unquoted.is_empty() {
        return None;
    }
    Some((field, unquoted.to_string()))
}

fn parse_partial_range(items: &str) -> Option<(usize, usize)> {
    let start_idx = items.find('<')?;
    let rest = &items[start_idx + 1..];
    let end_idx = rest.find('>')?;
    let inner = &rest[..end_idx];
    let (off_s, cnt_s) = inner.split_once('.')?;
    let offset = off_s.parse::<usize>().ok()?;
    let count = cnt_s.parse::<usize>().ok()?;
    Some((offset, count))
}

fn extract_header_bytes(raw: &[u8]) -> &[u8] {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        &raw[..pos + 4]
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        &raw[..pos + 2]
    } else {
        raw
    }
}

enum DateSizePred {
    Since(time::Date),
    Before(time::Date),
    On(time::Date),
    Larger(usize),
    Smaller(usize),
}

fn parse_date_size_search_criteria(raw: &str) -> Option<DateSizePred> {
    let (keyword, rest) = raw.split_once(' ')?;
    let arg = rest.trim().trim_matches('"');
    match keyword.to_ascii_uppercase().as_str() {
        "SINCE" => parse_imap_date(arg).map(DateSizePred::Since),
        "BEFORE" => parse_imap_date(arg).map(DateSizePred::Before),
        "ON" => parse_imap_date(arg).map(DateSizePred::On),
        "LARGER" => arg.parse::<usize>().ok().map(DateSizePred::Larger),
        "SMALLER" => arg.parse::<usize>().ok().map(DateSizePred::Smaller),
        _ => None,
    }
}

/// Parses an RFC 9051 `date-text` token (`DD-Mon-YYYY`, e.g., `26-Dec-2026`).
fn parse_imap_date(raw: &str) -> Option<time::Date> {
    let mut parts = raw.split('-');
    let day = parts.next()?.parse::<u8>().ok()?;
    let mon_str = parts.next()?;
    let year = parts.next()?.parse::<i32>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let month = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => time::Month::January,
        "feb" => time::Month::February,
        "mar" => time::Month::March,
        "apr" => time::Month::April,
        "may" => time::Month::May,
        "jun" => time::Month::June,
        "jul" => time::Month::July,
        "aug" => time::Month::August,
        "sep" => time::Month::September,
        "oct" => time::Month::October,
        "nov" => time::Month::November,
        "dec" => time::Month::December,
        _ => return None,
    };
    time::Date::from_calendar_date(year, month, day).ok()
}
