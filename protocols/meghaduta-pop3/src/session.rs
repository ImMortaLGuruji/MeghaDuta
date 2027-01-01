//! RFC 1939 POP3 session state machine (`Authorization` -> `Transaction` -> `Update`).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use meghaduta_domain::{
    Flag, FolderId, MailRepository, MailboxLockRepository, MailboxRepository, MessageReference,
};
use meghaduta_networking::TlsConfig;
use meghaduta_security::{AuthVerifier, CryptoPolicy, LoginThrottle, SecurityError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Decoder;

use crate::codec::Pop3Codec;
use crate::command::{ParsePop3Error, Pop3Command};
use crate::lock::{Pop3LockGuard, Pop3LockManager};
use crate::Pop3Error;

/// Configuration for [`Pop3Session`] and [`crate::Pop3Server`].
#[derive(Clone)]
pub struct Pop3Config {
    /// Server hostname announced in `+OK` banner.
    pub hostname: String,
    /// Inactivity timeout per read operation.
    pub inactivity_timeout: Duration,
    /// Optional TLS configuration for implicit TLS (port 995).
    pub tls: Option<TlsConfig>,
    /// Platform cryptographic policy enforcing TLS before `PASS`.
    pub crypto_policy: CryptoPolicy,
}

impl std::fmt::Debug for Pop3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pop3Config")
            .field("hostname", &self.hostname)
            .field("inactivity_timeout", &self.inactivity_timeout)
            .finish()
    }
}

struct SnapshotItem {
    reference: MessageReference,
    size: usize,
}

/// Per-connection RFC 1939 POP3 session state machine.
pub struct Pop3Session {
    config: Pop3Config,
    is_tls: bool,
    pending_user: Option<String>,
    authenticated_user: Option<String>,
    lock_guard: Option<Pop3LockGuard>,
    distributed_lock: Option<Arc<dyn MailboxLockRepository>>,
    distributed_lock_owner: String,
    distributed_lock_ttl: Duration,
    distributed_lock_held: Option<String>,
    snapshot: Vec<SnapshotItem>,
    deleted: BTreeSet<usize>,
    mail_repo: Arc<dyn MailRepository>,
    mailbox_repo: Arc<dyn MailboxRepository>,
    auth_verifier: Arc<dyn AuthVerifier>,
    login_throttle: LoginThrottle,
    peer_ip: Option<std::net::IpAddr>,
    failed_logins: u32,
    lock_manager: Pop3LockManager,
}

impl Pop3Session {
    /// Creates a new [`Pop3Session`].
    #[must_use]
    pub fn new(
        config: Pop3Config,
        is_tls: bool,
        mail_repo: Arc<dyn MailRepository>,
        mailbox_repo: Arc<dyn MailboxRepository>,
        auth_verifier: Arc<dyn AuthVerifier>,
        lock_manager: Pop3LockManager,
    ) -> Self {
        Self {
            config,
            is_tls,
            pending_user: None,
            authenticated_user: None,
            lock_guard: None,
            distributed_lock: None,
            distributed_lock_owner: uuid::Uuid::now_v7().to_string(),
            distributed_lock_ttl: Duration::from_secs(300),
            distributed_lock_held: None,
            snapshot: Vec::new(),
            deleted: BTreeSet::new(),
            mail_repo,
            mailbox_repo,
            auth_verifier,
            login_throttle: LoginThrottle::default(),
            peer_ip: None,
            failed_logins: 0,
            lock_manager,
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

    /// Attaches an optional cross-process [`MailboxLockRepository`] (e.g., SQLite WAL leases).
    #[must_use]
    pub fn with_distributed_lock(mut self, lock: Arc<dyn MailboxLockRepository>) -> Self {
        self.distributed_lock = Some(lock);
        self
    }

    /// Drives the POP3 session over `stream` until `QUIT` or EOF.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error`] on framing or I/O failures.
    pub async fn run<S>(&mut self, stream: &mut S) -> Result<(), Pop3Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let _ = self.drive(stream, true).await?;
        Ok(())
    }

    /// Drives the POP3 session, returning `Ok(true)` if the client requested `STLS` upgrade.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error`] on framing or I/O failures.
    pub async fn run_until_stls<S>(&mut self, stream: &mut S) -> Result<bool, Pop3Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.drive(stream, true).await
    }

    /// Resumes a POP3 session after a `STLS` TLS handshake completes, resetting
    /// pending auth state per RFC 2595 §4.
    ///
    /// # Errors
    ///
    /// Returns [`Pop3Error`] on framing or I/O failures.
    pub async fn run_after_stls<S>(&mut self, stream: &mut S) -> Result<(), Pop3Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.is_tls = true;
        self.pending_user = None;
        let _ = self.drive(stream, false).await?;
        Ok(())
    }

    async fn drive<S>(&mut self, stream: &mut S, send_greeting: bool) -> Result<bool, Pop3Error>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut codec = Pop3Codec::new();
        let mut read_buf = BytesMut::with_capacity(2048);

        if send_greeting {
            write_line(
                stream,
                &format!("+OK {} MeghaDuta POP3 server ready", self.config.hostname),
            )
            .await?;
        }

        loop {
            let Some(line) = read_line(
                stream,
                &mut codec,
                &mut read_buf,
                self.config.inactivity_timeout,
            )
            .await?
            else {
                self.release_distributed_lock().await;
                return Ok(false);
            };

            let cmd = match Pop3Command::parse(&line) {
                Ok(cmd) => cmd,
                Err(ParsePop3Error::Syntax(msg)) => {
                    write_line(stream, &format!("-ERR {msg}")).await?;
                    continue;
                }
            };

            match cmd {
                Pop3Command::Capa => {
                    write_line(stream, "+OK Capability list follows").await?;
                    write_line(stream, "USER").await?;
                    write_line(stream, "TOP").await?;
                    write_line(stream, "UIDL").await?;
                    if !self.is_tls && self.config.tls.is_some() {
                        write_line(stream, "STLS").await?;
                    }
                    write_line(stream, ".").await?;
                }
                Pop3Command::Stls => {
                    if self.is_tls || self.authenticated_user.is_some() || self.config.tls.is_none()
                    {
                        write_line(stream, "-ERR STLS not available").await?;
                        continue;
                    }
                    write_line(stream, "+OK Begin TLS negotiation").await?;
                    return Ok(true);
                }
                Pop3Command::User(user) => {
                    if self.authenticated_user.is_some() {
                        write_line(stream, "-ERR Already authenticated").await?;
                        continue;
                    }
                    if let Err(SecurityError::TlsRequired) =
                        self.config.crypto_policy.check_auth_transport(self.is_tls)
                    {
                        write_line(
                            stream,
                            "-ERR [PRIVACYREQUIRED] TLS required before authentication",
                        )
                        .await?;
                        continue;
                    }
                    self.pending_user = Some(user.to_ascii_lowercase());
                    write_line(stream, "+OK User accepted").await?;
                }
                Pop3Command::Pass(password) => {
                    if self.authenticated_user.is_some() {
                        write_line(stream, "-ERR Already authenticated").await?;
                        continue;
                    }
                    if let Err(SecurityError::TlsRequired) =
                        self.config.crypto_policy.check_auth_transport(self.is_tls)
                    {
                        write_line(stream, "-ERR TLS required before authentication").await?;
                        continue;
                    }
                    let Some(user) = self.pending_user.clone() else {
                        write_line(stream, "-ERR Send USER first").await?;
                        continue;
                    };
                    if self
                        .login_throttle
                        .is_locked(&LoginThrottle::key(self.peer_ip, &user))
                    {
                        write_line(
                            stream,
                            "-ERR [AUTH] Too many failed attempts; try again later",
                        )
                        .await?;
                        continue;
                    }
                    if self
                        .auth_verifier
                        .verify(&user, &password, self.is_tls)
                        .await
                        .is_err()
                    {
                        let _ = self
                            .login_throttle
                            .record_failure(&LoginThrottle::key(self.peer_ip, &user));
                        self.failed_logins = self.failed_logins.saturating_add(1);
                        write_line(stream, "-ERR [AUTH] Invalid credentials").await?;
                        if self.failed_logins >= 5 {
                            self.release_distributed_lock().await;
                            return Ok(false);
                        }
                        continue;
                    }
                    self.login_throttle
                        .record_success(&LoginThrottle::key(self.peer_ip, &user));
                    self.failed_logins = 0;
                    if let Some(ref dist_lock) = self.distributed_lock {
                        let acquired = dist_lock
                            .try_acquire(
                                &user,
                                &self.distributed_lock_owner,
                                self.distributed_lock_ttl,
                            )
                            .await?;
                        if !acquired {
                            write_line(
                                stream,
                                "-ERR [IN-USE] Mailbox locked by another POP3 session",
                            )
                            .await?;
                            continue;
                        }
                        self.distributed_lock_held = Some(user.clone());
                    }
                    let guard = match self.lock_manager.try_lock(&user) {
                        Ok(g) => g,
                        Err(Pop3Error::MailboxLocked { .. }) => {
                            self.release_distributed_lock().await;
                            write_line(
                                stream,
                                "-ERR [IN-USE] Mailbox locked by another POP3 session",
                            )
                            .await?;
                            continue;
                        }
                        Err(err) => {
                            self.release_distributed_lock().await;
                            return Err(err);
                        }
                    };

                    if let Err(err) = self.load_snapshot(&user).await {
                        self.release_distributed_lock().await;
                        return Err(err);
                    }
                    self.lock_guard = Some(guard);
                    self.authenticated_user = Some(user);
                    write_line(
                        stream,
                        &format!("+OK Mailbox locked ({} messages)", self.snapshot.len()),
                    )
                    .await?;
                }
                Pop3Command::Stat => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    let (count, octets) = self.active_stats();
                    write_line(stream, &format!("+OK {count} {octets}")).await?;
                }
                Pop3Command::List(opt_num) => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    match opt_num {
                        Some(num) => {
                            if let Some(item) = self.get_active(num) {
                                write_line(stream, &format!("+OK {num} {}", item.size)).await?;
                            } else {
                                write_line(stream, "-ERR No such message").await?;
                            }
                        }
                        None => {
                            let (count, octets) = self.active_stats();
                            write_line(stream, &format!("+OK {count} messages ({octets} octets)"))
                                .await?;
                            for (idx, item) in self.snapshot.iter().enumerate() {
                                let num = idx + 1;
                                if !self.deleted.contains(&num) {
                                    write_line(stream, &format!("{num} {}", item.size)).await?;
                                }
                            }
                            write_line(stream, ".").await?;
                        }
                    }
                }
                Pop3Command::Retr(num) => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    let Some(item) = self.get_active(num) else {
                        write_line(stream, "-ERR No such message").await?;
                        continue;
                    };
                    let mail = self.mail_repo.load(&item.reference.mail_id).await?;
                    write_line(stream, &format!("+OK {} octets", item.size)).await?;
                    write_dot_stuffed_body(stream, mail.message.as_slice()).await?;
                }
                Pop3Command::Top(num, body_lines) => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    let Some(item) = self.get_active(num) else {
                        write_line(stream, "-ERR No such message").await?;
                        continue;
                    };
                    let mail = self.mail_repo.load(&item.reference.mail_id).await?;
                    let top_bytes = extract_top_bytes(mail.message.as_slice(), body_lines);
                    write_line(stream, "+OK top of message follows").await?;
                    write_dot_stuffed_body(stream, &top_bytes).await?;
                }
                Pop3Command::Dele(num) => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    if self.get_active(num).is_none() {
                        write_line(stream, "-ERR No such message").await?;
                        continue;
                    }
                    self.deleted.insert(num);
                    write_line(stream, &format!("+OK Message {num} marked for deletion")).await?;
                }
                Pop3Command::Rset => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    self.deleted.clear();
                    write_line(stream, "+OK Reset complete").await?;
                }
                Pop3Command::Uidl(opt_num) => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    match opt_num {
                        Some(num) => {
                            if let Some(item) = self.get_active(num) {
                                write_line(
                                    stream,
                                    &format!("+OK {num} {}", item.reference.uid.get()),
                                )
                                .await?;
                            } else {
                                write_line(stream, "-ERR No such message").await?;
                            }
                        }
                        None => {
                            write_line(stream, "+OK Unique-ID listing follows").await?;
                            for (idx, item) in self.snapshot.iter().enumerate() {
                                let num = idx + 1;
                                if !self.deleted.contains(&num) {
                                    write_line(
                                        stream,
                                        &format!("{num} {}", item.reference.uid.get()),
                                    )
                                    .await?;
                                }
                            }
                            write_line(stream, ".").await?;
                        }
                    }
                }
                Pop3Command::Noop => {
                    if self.authenticated_user.is_none() {
                        write_line(stream, "-ERR Not authenticated").await?;
                        continue;
                    }
                    write_line(stream, "+OK").await?;
                }
                Pop3Command::Quit => {
                    self.commit_deletions().await?;
                    self.lock_guard.take();
                    self.release_distributed_lock().await;
                    write_line(
                        stream,
                        &format!("+OK {} POP3 server signing off", self.config.hostname),
                    )
                    .await?;
                    return Ok(false);
                }
            }
        }
    }

    async fn load_snapshot(&mut self, user: &str) -> Result<(), Pop3Error> {
        let inbox = FolderId::inbox();
        let _ = self.mailbox_repo.ensure_folder(user, &inbox).await?;
        let refs = self.mailbox_repo.list_references(user, &inbox).await?;
        let mut items = Vec::with_capacity(refs.len());
        for reference in refs {
            let mail = self.mail_repo.load(&reference.mail_id).await?;
            items.push(SnapshotItem {
                reference,
                size: mail.message.size_bytes(),
            });
        }
        self.snapshot = items;
        self.deleted.clear();
        Ok(())
    }

    fn active_stats(&self) -> (usize, usize) {
        let mut count = 0usize;
        let mut octets = 0usize;
        for (idx, item) in self.snapshot.iter().enumerate() {
            if !self.deleted.contains(&(idx + 1)) {
                count += 1;
                octets = octets.saturating_add(item.size);
            }
        }
        (count, octets)
    }

    fn get_active(&self, num: usize) -> Option<&SnapshotItem> {
        if num == 0 || self.deleted.contains(&num) {
            return None;
        }
        self.snapshot.get(num - 1)
    }

    async fn commit_deletions(&self) -> Result<(), Pop3Error> {
        let Some(user) = &self.authenticated_user else {
            return Ok(());
        };
        if self.deleted.is_empty() {
            return Ok(());
        }
        let inbox = FolderId::inbox();
        for &num in &self.deleted {
            if let Some(item) = self.snapshot.get(num - 1) {
                let mut flags = item.reference.flags.clone();
                flags.insert(Flag::Deleted);
                self.mailbox_repo
                    .update_flags(user, &inbox, item.reference.uid, flags)
                    .await?;
            }
        }
        let _ = self.mailbox_repo.expunge(user, &inbox).await?;
        Ok(())
    }

    async fn release_distributed_lock(&mut self) {
        if let (Some(ref dist_lock), Some(user)) =
            (&self.distributed_lock, self.distributed_lock_held.take())
        {
            let _ = dist_lock.release(&user, &self.distributed_lock_owner).await;
        }
    }
}

async fn write_dot_stuffed_body<S: AsyncWrite + Unpin>(
    stream: &mut S,
    raw: &[u8],
) -> Result<(), Pop3Error> {
    let mut buf = Vec::with_capacity(raw.len() + 32);
    let mut at_line_start = true;
    for &b in raw {
        if at_line_start && b == b'.' {
            buf.push(b'.');
        }
        buf.push(b);
        at_line_start = b == b'\n';
    }
    if !raw.ends_with(b"\r\n") {
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b".\r\n");
    stream.write_all(&buf).await?;
    stream.flush().await?;
    Ok(())
}

fn extract_top_bytes(raw: &[u8], max_body_lines: usize) -> Vec<u8> {
    let (hdr, body) = if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (&raw[..pos + 4], &raw[pos + 4..])
    } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        (&raw[..pos + 2], &raw[pos + 2..])
    } else {
        (raw, b"".as_slice())
    };
    let mut out = hdr.to_vec();
    if max_body_lines == 0 || body.is_empty() {
        return out;
    }
    let mut taken = 0usize;
    let mut start = 0usize;
    for (idx, &b) in body.iter().enumerate() {
        if b == b'\n' {
            out.extend_from_slice(&body[start..=idx]);
            start = idx + 1;
            taken += 1;
            if taken >= max_body_lines {
                break;
            }
        }
    }
    if taken < max_body_lines && start < body.len() {
        out.extend_from_slice(&body[start..]);
    }
    out
}

async fn read_line<S: AsyncRead + Unpin>(
    stream: &mut S,
    codec: &mut Pop3Codec,
    read_buf: &mut BytesMut,
    inactivity_timeout: Duration,
) -> Result<Option<String>, Pop3Error> {
    loop {
        if let Some(line) = codec.decode(read_buf)? {
            return Ok(Some(line));
        }
        match timeout(inactivity_timeout, stream.read_buf(read_buf)).await {
            Ok(Ok(0)) | Err(_) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(Pop3Error::Io(err)),
        }
    }
}

async fn write_line<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> Result<(), Pop3Error> {
    stream.write_all(line.as_bytes()).await?;
    if !line.ends_with("\r\n") {
        stream.write_all(b"\r\n").await?;
    }
    stream.flush().await?;
    Ok(())
}
