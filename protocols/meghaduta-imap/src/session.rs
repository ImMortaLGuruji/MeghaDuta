//! RFC 9051 IMAP4rev2 session state machine with RFC 2177 `IDLE`, RFC 6851 `MOVE`,
//! RFC 2342 `NAMESPACE`, RFC 6154 `SPECIAL-USE`, and RFC 7162 `CONDSTORE`/`QRESYNC`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use meghaduta_domain::{
    EmailAddress, Envelope, Flag, FlagSet, FolderId, ForwardPath, Hostname, Mail, MailEventPayload,
    MailRepository, MailboxRepository, Message, ReversePath,
};
use meghaduta_events::{recv_event, EventBus};
use meghaduta_networking::TlsConfig;
use meghaduta_search::{SearchIndex, SearchQuery};
use meghaduta_security::{AuthVerifier, CryptoPolicy, LoginThrottle, SecurityError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Decoder;

use crate::codec::ImapCodec;
use crate::command::{ImapCommand, ParseImapError, SequenceSet, StoreAction, TaggedCommand};
use crate::fetch_fmt::{
    extract_mime_section, format_bodystructure, format_envelope, format_internaldate,
};
use crate::search_ast::{eval_search_expr, extract_simple_text_query, parse_search_expr};
use crate::ImapError;

/// Maximum permitted `APPEND` literal payload size (35 MiB).
pub const MAX_APPEND_BYTES: usize = 36_700_160;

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
    login_throttle: LoginThrottle,
    peer_ip: Option<std::net::IpAddr>,
    failed_logins: u32,
    event_bus: EventBus<MailEventPayload>,
    search_index: Option<Arc<dyn SearchIndex>>,
    idle_poll_interval: Duration,
    subscriptions: BTreeSet<String>,
    highest_modseq: u64,
    uid_modseqs: HashMap<(String, u32), u64>,
    vanished_uids: Vec<u32>,
    qresync_enabled: bool,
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
            login_throttle: LoginThrottle::default(),
            peer_ip: None,
            failed_logins: 0,
            event_bus,
            search_index: None,
            idle_poll_interval: Duration::from_secs(2),
            subscriptions: BTreeSet::new(),
            highest_modseq: 1,
            uid_modseqs: HashMap::new(),
            vanished_uids: Vec::new(),
            qresync_enabled: false,
        }
    }

    /// Sets the client address used to scope failed-login throttling.
    #[must_use]
    pub const fn with_peer_ip(mut self, ip: std::net::IpAddr) -> Self {
        self.peer_ip = Some(ip);
        self
    }

    /// Attaches a shared [`LoginThrottle`] for cross-session failed-login rate limiting.
    #[must_use]
    pub fn with_login_throttle(mut self, throttle: LoginThrottle) -> Self {
        self.login_throttle = throttle;
        self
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

        let caps = self.capability_string();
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
                    if let Some((tag, _)) = line.trim().split_once(' ') {
                        if !tag.is_empty() {
                            write_line(stream, &format!("{tag} BAD {msg}")).await?;
                            continue;
                        }
                    }
                    write_line(stream, &format!("* BAD {msg}")).await?;
                    continue;
                }
            };

            let tag = tagged.tag;
            match tagged.command {
                ImapCommand::Capability => {
                    let caps = self.capability_string();
                    write_line(stream, &format!("* CAPABILITY {caps}")).await?;
                    write_line(stream, &format!("{tag} OK CAPABILITY completed")).await?;
                }
                ImapCommand::Noop => {
                    write_line(stream, &format!("{tag} OK NOOP completed")).await?;
                }
                ImapCommand::Namespace => {
                    if self.authenticated_user().is_none() {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    }
                    write_line(stream, "* NAMESPACE ((\"\" \"/\")) NIL NIL").await?;
                    write_line(stream, &format!("{tag} OK NAMESPACE completed")).await?;
                }
                ImapCommand::Enable(caps) => {
                    if self.authenticated_user().is_none() {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    }
                    let mut enabled = Vec::new();
                    for cap in caps {
                        if cap == "QRESYNC" {
                            self.qresync_enabled = true;
                            enabled.push("QRESYNC");
                        } else if cap == "CONDSTORE" {
                            enabled.push("CONDSTORE");
                        } else if cap == "IMAP4REV2" {
                            enabled.push("IMAP4rev2");
                        }
                    }
                    if !enabled.is_empty() {
                        write_line(stream, &format!("* ENABLED {}", enabled.join(" "))).await?;
                    }
                    write_line(stream, &format!("{tag} OK ENABLE completed")).await?;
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
                    let user_canon = username.to_ascii_lowercase();
                    if self
                        .login_throttle
                        .is_locked(&LoginThrottle::key(self.peer_ip, &user_canon))
                    {
                        write_line(
                            stream,
                            &format!(
                                "{tag} NO [AUTHENTICATIONFAILED] Too many failed attempts; try again later"
                            ),
                        )
                        .await?;
                        continue;
                    }
                    match self
                        .auth_verifier
                        .verify(&user_canon, &password, self.is_tls)
                        .await
                    {
                        Ok(()) => {
                            self.login_throttle
                                .record_success(&LoginThrottle::key(self.peer_ip, &user_canon));
                            self.failed_logins = 0;
                            self.state = AuthState::Authenticated { user: user_canon };
                            write_line(stream, &format!("{tag} OK LOGIN completed")).await?;
                        }
                        Err(_) => {
                            let _ = self
                                .login_throttle
                                .record_failure(&LoginThrottle::key(self.peer_ip, &user_canon));
                            self.failed_logins = self.failed_logins.saturating_add(1);
                            write_line(
                                stream,
                                &format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials"),
                            )
                            .await?;
                            if self.failed_logins >= 5 {
                                write_line(stream, "* BYE Too many failed login attempts").await?;
                                return Ok(());
                            }
                        }
                    }
                }
                ImapCommand::List { reference, mailbox } => {
                    let Some(user) = self.authenticated_user().map(str::to_string) else {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    };
                    let pattern = if reference.is_empty() {
                        mailbox
                    } else {
                        format!("{reference}{mailbox}")
                    };
                    let mut names: BTreeSet<String> = ["INBOX", "Sent", "Drafts", "Trash"]
                        .into_iter()
                        .map(str::to_string)
                        .collect();
                    if let Ok(existing) = self.mailbox_repo.list_folders(&user).await {
                        for f in existing {
                            names.insert(f.as_str().to_string());
                        }
                    }
                    for name in names {
                        if !wildcard_match(&pattern, &name) {
                            continue;
                        }
                        let attrs = special_use_attr(&name).unwrap_or("");
                        write_line(stream, &format!("* LIST ({attrs}) \"/\" \"{name}\"")).await?;
                    }
                    write_line(stream, &format!("{tag} OK LIST completed")).await?;
                }
                ImapCommand::Create(mailbox_name) => {
                    let Some(user) = self.authenticated_user().map(str::to_string) else {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    };
                    match FolderId::parse(&mailbox_name) {
                        Ok(folder) => {
                            let _ = self.mailbox_repo.ensure_folder(&user, &folder).await?;
                            write_line(stream, &format!("{tag} OK CREATE completed")).await?;
                        }
                        Err(_) => {
                            write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
                        }
                    }
                }
                ImapCommand::Delete(mailbox_name) => {
                    let Some(user) = self.authenticated_user().map(str::to_string) else {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    };
                    match FolderId::parse(&mailbox_name) {
                        Ok(folder) => match self.mailbox_repo.delete_folder(&user, &folder).await {
                            Ok(()) => {
                                write_line(stream, &format!("{tag} OK DELETE completed")).await?;
                            }
                            Err(err) => {
                                write_line(stream, &format!("{tag} NO {err}")).await?;
                            }
                        },
                        Err(_) => {
                            write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
                        }
                    }
                }
                ImapCommand::Rename { from, to } => {
                    let Some(user) = self.authenticated_user().map(str::to_string) else {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    };
                    match (FolderId::parse(&from), FolderId::parse(&to)) {
                        (Ok(src), Ok(dst)) => {
                            match self.mailbox_repo.rename_folder(&user, &src, &dst).await {
                                Ok(()) => {
                                    write_line(stream, &format!("{tag} OK RENAME completed"))
                                        .await?;
                                }
                                Err(err) => {
                                    write_line(stream, &format!("{tag} NO {err}")).await?;
                                }
                            }
                        }
                        _ => {
                            write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
                        }
                    }
                }
                ImapCommand::Subscribe(mb) => {
                    if self.authenticated_user().is_none() {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    }
                    self.subscriptions.insert(mb);
                    write_line(stream, &format!("{tag} OK SUBSCRIBE completed")).await?;
                }
                ImapCommand::Unsubscribe(mb) => {
                    if self.authenticated_user().is_none() {
                        write_line(stream, &format!("{tag} NO Authentication required")).await?;
                        continue;
                    }
                    self.subscriptions.remove(&mb);
                    write_line(stream, &format!("{tag} OK UNSUBSCRIBE completed")).await?;
                }
                ImapCommand::Status { mailbox, items } => {
                    self.handle_status(stream, &tag, &mailbox, &items).await?;
                }
                ImapCommand::Select(mailbox_name) => {
                    self.handle_select(stream, &tag, &mailbox_name, false)
                        .await?;
                }
                ImapCommand::Examine(mailbox_name) => {
                    self.handle_select(stream, &tag, &mailbox_name, true)
                        .await?;
                }
                ImapCommand::Append {
                    mailbox,
                    flags,
                    size,
                } => {
                    self.handle_append(
                        stream,
                        &tag,
                        &mailbox,
                        &flags,
                        size,
                        &mut codec,
                        &mut read_buf,
                    )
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
                ImapCommand::Copy {
                    uid_mode,
                    range,
                    mailbox,
                } => {
                    self.handle_copy_move(stream, &tag, uid_mode, &range, &mailbox, false)
                        .await?;
                }
                ImapCommand::Move {
                    uid_mode,
                    range,
                    mailbox,
                } => {
                    self.handle_copy_move(stream, &tag, uid_mode, &range, &mailbox, true)
                        .await?;
                }
                ImapCommand::Search { uid_mode, criteria } => {
                    self.handle_search(stream, &tag, uid_mode, &criteria)
                        .await?;
                }
                ImapCommand::Expunge => {
                    self.handle_expunge(stream, &tag, None).await?;
                }
                ImapCommand::UidExpunge(range) => {
                    self.handle_expunge(stream, &tag, Some(&range)).await?;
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

    fn capability_string(&self) -> &'static str {
        if !self.is_tls && self.config.crypto_policy.require_tls_for_auth {
            "IMAP4rev1 IMAP4rev2 IDLE NAMESPACE SPECIAL-USE MOVE UIDPLUS CONDSTORE QRESYNC LOGINDISABLED"
        } else {
            "IMAP4rev1 IMAP4rev2 IDLE NAMESPACE SPECIAL-USE MOVE UIDPLUS CONDSTORE QRESYNC"
        }
    }

    fn bump_modseq(&mut self, folder: &FolderId, uid: u32) -> u64 {
        self.highest_modseq = self.highest_modseq.saturating_add(1);
        self.uid_modseqs
            .insert((folder.as_str().to_string(), uid), self.highest_modseq);
        self.highest_modseq
    }

    fn modseq_for(&self, folder: &FolderId, uid: u32) -> u64 {
        self.uid_modseqs
            .get(&(folder.as_str().to_string(), uid))
            .copied()
            .unwrap_or(1)
    }

    async fn handle_status<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        tag: &str,
        mailbox_name: &str,
        items: &str,
    ) -> Result<(), ImapError> {
        let Some(user) = self.authenticated_user().map(str::to_string) else {
            write_line(stream, &format!("{tag} NO Authentication required")).await?;
            return Ok(());
        };
        let Ok(folder) = FolderId::parse(mailbox_name) else {
            write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
            return Ok(());
        };
        let info = self.mailbox_repo.ensure_folder(&user, &folder).await?;
        let refs = self.mailbox_repo.list_references(&user, &folder).await?;
        let unseen = refs
            .iter()
            .filter(|r| !r.flags.contains(&Flag::Seen))
            .count();

        let mut parts = Vec::new();
        if items.contains("MESSAGES") {
            parts.push(format!("MESSAGES {}", info.message_count));
        }
        if items.contains("UIDNEXT") {
            parts.push(format!("UIDNEXT {}", info.next_uid.get()));
        }
        if items.contains("UIDVALIDITY") {
            parts.push(format!("UIDVALIDITY {}", info.uid_validity.get()));
        }
        if items.contains("UNSEEN") {
            parts.push(format!("UNSEEN {unseen}"));
        }
        if items.contains("RECENT") {
            parts.push("RECENT 0".to_string());
        }
        if items.contains("HIGHESTMODSEQ") {
            parts.push(format!("HIGHESTMODSEQ {}", self.highest_modseq));
        }
        write_line(
            stream,
            &format!("* STATUS \"{}\" ({})", folder.as_str(), parts.join(" ")),
        )
        .await?;
        write_line(stream, &format!("{tag} OK STATUS completed")).await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_append<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        tag: &str,
        mailbox_name: &str,
        flags: &[Flag],
        size: usize,
        codec: &mut ImapCodec,
        read_buf: &mut BytesMut,
    ) -> Result<(), ImapError> {
        let Some(user) = self.authenticated_user().map(str::to_string) else {
            write_line(stream, &format!("{tag} NO Authentication required")).await?;
            return Ok(());
        };
        if size > MAX_APPEND_BYTES {
            write_line(stream, &format!("{tag} NO [LIMIT] APPEND size exceeded")).await?;
            return Ok(());
        }
        let Ok(folder) = FolderId::parse(mailbox_name) else {
            write_line(stream, &format!("{tag} NO Invalid mailbox name")).await?;
            return Ok(());
        };
        write_line(stream, "+ Ready for literal data").await?;

        let mut payload = Vec::with_capacity(size);
        let take_existing = read_buf.len().min(size);
        if take_existing > 0 {
            payload.extend_from_slice(&read_buf.split_to(take_existing));
        }
        while payload.len() < size {
            let remaining = size - payload.len();
            let mut chunk = vec![0u8; remaining.min(8192)];
            let n = timeout(self.config.inactivity_timeout, stream.read(&mut chunk))
                .await
                .map_err(|_| ImapError::Io(std::io::Error::other("APPEND literal timeout")))??;
            if n == 0 {
                return Err(ImapError::Io(std::io::Error::other(
                    "unexpected EOF during APPEND",
                )));
            }
            payload.extend_from_slice(&chunk[..n]);
        }
        // Consume trailing CRLF terminating the APPEND literal (RFC 9051 §6.3.11).
        let _ = read_line(stream, codec, read_buf, self.config.inactivity_timeout).await?;

        let ehlo = Hostname::parse(&self.config.hostname)
            .or_else(|_| Hostname::parse("localhost"))
            .map_err(ImapError::Domain)?;
        let rcpt_addr = EmailAddress::parse(&format!("{user}@localhost"))
            .or_else(|_| EmailAddress::parse("user@localhost"))
            .map_err(ImapError::Domain)?;
        let env = Envelope::new(
            ReversePath::Null,
            vec![ForwardPath::new(rcpt_addr)],
            ehlo,
            100,
        )?;
        let mail = Mail::new(env, Message::from_bytes(Bytes::from(payload)));
        self.mail_repo.store(&mail).await?;

        let mut flag_set = FlagSet::new();
        for f in flags {
            flag_set.insert(f.clone());
        }
        let info = self.mailbox_repo.ensure_folder(&user, &folder).await?;
        let msg_ref = self
            .mailbox_repo
            .append_reference(&user, &folder, mail.id, flag_set)
            .await?;
        let _ = self.bump_modseq(&folder, msg_ref.uid.get());
        write_line(
            stream,
            &format!(
                "{tag} OK [APPENDUID {} {}] APPEND completed",
                info.uid_validity.get(),
                msg_ref.uid.get()
            ),
        )
        .await?;
        Ok(())
    }

    async fn handle_copy_move<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        range: &SequenceSet,
        dest_name: &str,
        is_move: bool,
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = self.state.clone()
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };
        if is_move && read_only {
            write_line(stream, &format!("{tag} NO Mailbox is read-only")).await?;
            return Ok(());
        }
        let Ok(dest) = FolderId::parse(dest_name) else {
            write_line(stream, &format!("{tag} NO [TRYCREATE] Invalid destination")).await?;
            return Ok(());
        };
        let refs = self.mailbox_repo.list_references(&user, &folder).await?;
        let max_val = if uid_mode {
            refs.last().map_or(1, |r| r.uid.get())
        } else {
            u32::try_from(refs.len()).unwrap_or(u32::MAX)
        };
        let dest_info = self.mailbox_repo.ensure_folder(&user, &dest).await?;
        let mut src_uids = Vec::new();
        let mut dst_uids = Vec::new();
        let mut expunged_seqs = Vec::new();
        let mut removed = 0usize;

        for (idx, r) in refs.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let target = if uid_mode { r.uid.get() } else { seq };
            if !range.contains(target, max_val) {
                continue;
            }
            let moved_ref = if is_move {
                self.mailbox_repo
                    .move_reference(&user, &folder, r.uid, &dest)
                    .await?
            } else {
                self.mailbox_repo
                    .copy_reference(&user, &folder, r.uid, &dest)
                    .await?
            };
            src_uids.push(r.uid.get());
            dst_uids.push(moved_ref.uid.get());
            let _ = self.bump_modseq(&dest, moved_ref.uid.get());
            if is_move {
                self.vanished_uids.push(r.uid.get());
                expunged_seqs.push(idx + 1 - removed);
                removed += 1;
            }
        }

        if !src_uids.is_empty() {
            let src_list = src_uids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let dst_list = dst_uids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            write_line(
                stream,
                &format!(
                    "* OK [COPYUID {} {src_list} {dst_list}] Copied",
                    dest_info.uid_validity.get()
                ),
            )
            .await?;
        }
        if is_move {
            for seq in expunged_seqs {
                write_line(stream, &format!("* {seq} EXPUNGE")).await?;
            }
            write_line(stream, &format!("{tag} OK MOVE completed")).await?;
        } else {
            write_line(stream, &format!("{tag} OK COPY completed")).await?;
        }
        Ok(())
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
            &format!("* OK [UIDVALIDITY {}] UIDs valid", info.uid_validity.get()),
        )
        .await?;
        write_line(
            stream,
            &format!("* OK [UIDNEXT {}] Predicted next UID", info.next_uid.get()),
        )
        .await?;
        write_line(
            stream,
            &format!("* OK [HIGHESTMODSEQ {}] Highest", self.highest_modseq),
        )
        .await?;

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
        &mut self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        range: &SequenceSet,
        items: &str,
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = self.state.clone()
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };

        let refs = self.mailbox_repo.list_references(&user, &folder).await?;
        let max_val = if uid_mode {
            refs.last().map_or(1, |r| r.uid.get())
        } else {
            u32::try_from(refs.len()).unwrap_or(u32::MAX)
        };

        let section_req = parse_body_section(items);
        let is_peek = items.contains("BODY.PEEK");
        let wants_rfc822 = items.contains("RFC822") && !items.contains("RFC822.SIZE");
        let wants_bodystructure = items.contains("BODYSTRUCTURE");
        let wants_envelope = items.contains("ENVELOPE");
        let wants_internaldate = items.contains("INTERNALDATE");
        let wants_size = items.contains("RFC822.SIZE");
        let wants_modseq = items.contains("MODSEQ");
        let partial_range = parse_partial_range(items);

        for (idx, msg_ref) in refs.iter().enumerate() {
            let seq = u32::try_from(idx + 1).unwrap_or(u32::MAX);
            let target = if uid_mode { msg_ref.uid.get() } else { seq };
            if !range.contains(target, max_val) {
                continue;
            }

            let mut current_flags = msg_ref.flags.clone();
            if (section_req.is_some() || wants_rfc822)
                && !is_peek
                && !read_only
                && !current_flags.contains(&Flag::Seen)
            {
                current_flags.insert(Flag::Seen);
                let _ = self
                    .mailbox_repo
                    .update_flags(&user, &folder, msg_ref.uid, current_flags.clone())
                    .await;
                let _ = self.bump_modseq(&folder, msg_ref.uid.get());
            }
            let flags_str = format_flags(&current_flags);
            let mut extras = String::new();
            if wants_modseq {
                extras.push_str(&format!(
                    " MODSEQ ({})",
                    self.modseq_for(&folder, msg_ref.uid.get())
                ));
            }
            if wants_internaldate {
                extras.push_str(&format!(
                    " INTERNALDATE {}",
                    format_internaldate(msg_ref.received_at)
                ));
            }

            if section_req.is_some()
                || wants_rfc822
                || wants_size
                || wants_bodystructure
                || wants_envelope
            {
                let mail = self.mail_repo.load(&msg_ref.mail_id).await?;
                let raw = mail.message.as_slice();
                if wants_size {
                    extras.push_str(&format!(" RFC822.SIZE {}", raw.len()));
                }
                if wants_envelope {
                    extras.push_str(&format!(" ENVELOPE {}", format_envelope(raw)));
                }
                if wants_bodystructure {
                    extras.push_str(&format!(" BODYSTRUCTURE {}", format_bodystructure(raw)));
                }

                if let Some(sec) = section_req.as_deref().or(wants_rfc822.then_some("")) {
                    let full_bytes = extract_mime_section(raw, sec).unwrap_or_default();
                    let label = format!("BODY[{sec}]");
                    let (payload, section_label) = match partial_range {
                        Some((start, count)) => {
                            let s = start.min(full_bytes.len());
                            let e = s.saturating_add(count).min(full_bytes.len());
                            (&full_bytes[s..e], format!("{label}<{start}>"))
                        }
                        None => (full_bytes.as_slice(), label),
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
                        "* {seq} FETCH (UID {} FLAGS ({flags_str}){extras})",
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
        &mut self,
        stream: &mut S,
        tag: &str,
        uid_mode: bool,
        range: &SequenceSet,
        action: StoreAction,
        silent: bool,
        flags: &[Flag],
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = self.state.clone()
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };
        if read_only {
            write_line(stream, &format!("{tag} NO Mailbox is read-only")).await?;
            return Ok(());
        }

        let refs = self.mailbox_repo.list_references(&user, &folder).await?;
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
                .update_flags(&user, &folder, msg_ref.uid, updated.clone())
                .await?;
            let modseq = self.bump_modseq(&folder, msg_ref.uid.get());
            if !silent {
                write_line(
                    stream,
                    &format!(
                        "* {seq} FETCH (UID {} MODSEQ ({modseq}) FLAGS ({}))",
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

        let expr = match parse_search_expr(criteria) {
            Ok(e) => e,
            Err(err) => {
                write_line(stream, &format!("{tag} NO {err}")).await?;
                return Ok(());
            }
        };

        let refs = self.mailbox_repo.list_references(user, folder).await?;
        let tantivy_hits: Option<HashSet<_>> = if let (Some(index), Some((field, needle))) =
            (&self.search_index, extract_simple_text_query(&expr))
        {
            let found = index
                .search(&SearchQuery {
                    user: user.clone(),
                    folder: Some(folder.clone()),
                    field,
                    text: needle.to_string(),
                    limit: refs.len().max(100),
                })
                .await
                .map_err(|err| ImapError::Io(std::io::Error::other(err.to_string())))?;
            Some(found.into_iter().map(|h| h.mail_id).collect())
        } else {
            None
        };

        let mut hits = Vec::new();
        for (idx, r) in refs.iter().enumerate() {
            let mail = self.mail_repo.load(&r.mail_id).await?;
            let modseq = self.modseq_for(folder, r.uid.get());
            if eval_search_expr(&expr, r, &mail, user, modseq, tantivy_hits.as_ref()) {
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
        &mut self,
        stream: &mut S,
        tag: &str,
        uid_range: Option<&SequenceSet>,
    ) -> Result<(), ImapError> {
        let AuthState::Selected {
            user,
            folder,
            read_only,
        } = self.state.clone()
        else {
            write_line(stream, &format!("{tag} NO Select a mailbox first")).await?;
            return Ok(());
        };
        if read_only {
            write_line(stream, &format!("{tag} NO Mailbox is read-only")).await?;
            return Ok(());
        }

        let before = self.mailbox_repo.list_references(&user, &folder).await?;
        let expunged = match uid_range {
            Some(range) => {
                let max_uid = before.last().map_or(1, |r| r.uid.get());
                let target_uids: Vec<_> = before
                    .iter()
                    .filter(|r| range.contains(r.uid.get(), max_uid))
                    .map(|r| r.uid)
                    .collect();
                self.mailbox_repo
                    .expunge_uids(&user, &folder, &target_uids)
                    .await?
            }
            None => self.mailbox_repo.expunge(&user, &folder).await?,
        };

        let expunged_set: HashSet<_> = expunged.into_iter().collect();
        let mut removed = 0usize;
        let mut removed_uids = Vec::new();
        for (idx, item) in before.iter().enumerate() {
            if expunged_set.contains(&item.mail_id) {
                let seq = idx + 1 - removed;
                write_line(stream, &format!("* {seq} EXPUNGE")).await?;
                removed_uids.push(item.uid.get());
                self.vanished_uids.push(item.uid.get());
                removed += 1;
            }
        }
        if !removed_uids.is_empty() {
            self.highest_modseq = self.highest_modseq.saturating_add(1);
            if self.qresync_enabled {
                let list = removed_uids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                write_line(stream, &format!("* VANISHED {list}")).await?;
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
                            let refs = self.mailbox_repo.list_references(user, folder).await?;
                            last_watermark = (refs.len(), refs.last().map_or(0u32, |r| r.uid.get()));
                            write_line(stream, &format!("* {} EXISTS", refs.len())).await?;
                        }
                        Err(meghaduta_events::EventError::Closed) => {
                            write_line(stream, &format!("{tag} OK IDLE terminated")).await?;
                            return Ok(());
                        }
                        Err(meghaduta_events::EventError::HandlerFailed(_)) => {}
                    }
                }
                _ = poll_interval.tick() => {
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

fn special_use_attr(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "sent" => Some("\\Sent"),
        "drafts" => Some("\\Drafts"),
        "trash" => Some("\\Trash"),
        "junk" | "spam" => Some("\\Junk"),
        "archive" => Some("\\Archive"),
        _ => None,
    }
}

/// Matches IMAP `LIST` wildcards (`*` matches any chars including `/`, `%` stops at `/`).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    wildcard_match_inner(&p, &t)
}

fn wildcard_match_inner(p: &[char], t: &[char]) -> bool {
    match (p.first(), t.first()) {
        (None, None) => true,
        (Some('*'), _) => {
            wildcard_match_inner(&p[1..], t) || (!t.is_empty() && wildcard_match_inner(p, &t[1..]))
        }
        (Some('%'), _) => {
            wildcard_match_inner(&p[1..], t)
                || (t.first().is_some_and(|&c| c != '/') && wildcard_match_inner(p, &t[1..]))
        }
        (Some(pc), Some(tc)) if pc == tc => wildcard_match_inner(&p[1..], &t[1..]),
        _ => false,
    }
}

fn parse_body_section(items: &str) -> Option<String> {
    let marker = if let Some(idx) = items.find("BODY.PEEK[") {
        idx + "BODY.PEEK[".len()
    } else {
        let idx = items.find("BODY[")?;
        idx + "BODY[".len()
    };
    let rest = &items[marker..];
    let end = rest.find(']')?;
    Some(rest[..end].to_string())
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
