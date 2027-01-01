//! RFC 5321 / 6409 SMTP session state machine and Two-Phase Ingress driver.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use meghaduta_domain::{
    prepend_auth_results, AuthenticationResults, EmailAddress, Envelope, ForwardPath, Hostname,
    Mail, MailId, MailProcessor, MailRepository, Message, ProcessingContext, ProcessorOutcome,
    ProcessorOutput, ReversePath,
};
use meghaduta_networking::TlsConfig;
use meghaduta_security::{AuthVerifier, CryptoPolicy, LoginThrottle, SecurityError};
use secrecy::SecretString;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Decoder;
use uuid::Uuid;

use crate::codec::{SmtpCodec, SmtpFrame};
use crate::command::{ParseCommandError, SmtpCommand};
use crate::SmtpError;

/// Default maximum consecutive `5xx` errors before disconnecting a client.
pub const MAX_CONSECUTIVE_ERRORS: u32 = 5;

/// Listener operating mode for an SMTP endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpListenerMode {
    /// Port 25 MX relay (`STARTTLS` optional, no auth required for inbound, `VRFY`/`EXPN` disabled).
    Relay,
    /// Port 587 submission (`STARTTLS` + SASL authentication required).
    SubmissionStartTls,
    /// Port 465 implicit TLS submission (TLS active from connect + SASL authentication required).
    SubmissionImplicitTls,
}

/// Phase 2 asynchronous hand-off hook invoked after Phase 1 `MailRepository::store` succeeds.
#[async_trait]
pub trait IngressNotifier: Send + Sync {
    /// Enqueues or notifies downstream processors of a newly accepted [`MailId`].
    async fn on_mail_accepted(&self, mail_id: MailId) -> Result<(), SmtpError>;

    /// Enqueues a quarantined [`MailId`] (e.g., DMARC `p=quarantine`) with `reason`.
    async fn on_mail_quarantined(&self, mail_id: MailId, _reason: &str) -> Result<(), SmtpError> {
        self.on_mail_accepted(mail_id).await
    }
}

/// No-op [`IngressNotifier`] useful for standalone tests.
#[derive(Debug, Default)]
pub struct NoopIngressNotifier;

#[async_trait]
impl IngressNotifier for NoopIngressNotifier {
    async fn on_mail_accepted(&self, _mail_id: MailId) -> Result<(), SmtpError> {
        Ok(())
    }
}

/// Configuration for [`SmtpSession`] and [`crate::SmtpServer`].
#[derive(Clone)]
pub struct SmtpConfig {
    /// Local server hostname announced in `220` greeting and `250` `EHLO` response.
    pub hostname: String,
    /// Domains accepted for local delivery on Port 25 (prevents open relay).
    pub local_domains: Vec<String>,
    /// Maximum accepted message `SIZE` in octets.
    pub max_message_bytes: usize,
    /// Maximum recipients (`RCPT TO`) per transaction.
    pub max_recipients: usize,
    /// Inactivity timeout per read operation.
    pub inactivity_timeout: Duration,
    /// Optional TLS configuration for `STARTTLS` or implicit TLS.
    pub tls: Option<TlsConfig>,
    /// Listener mode (Relay vs Submission).
    pub mode: SmtpListenerMode,
    /// Platform cryptographic policy (enforcing TLS before SASL AUTH).
    pub crypto_policy: CryptoPolicy,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("hostname", &self.hostname)
            .field("max_message_bytes", &self.max_message_bytes)
            .field("max_recipients", &self.max_recipients)
            .field("inactivity_timeout", &self.inactivity_timeout)
            .field("mode", &self.mode)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionPhase {
    NeedHelo,
    Ready,
    InMail,
    HaveRcpt,
}

/// Maximum `Received` headers accepted before a message is treated as looping.
const MAX_HOPS: usize = 100;

fn count_received_headers(raw: &[u8]) -> usize {
    raw.split(|b| *b == b'\n')
        .take_while(|line| !line.is_empty() && *line != b"\r")
        .filter(|line| {
            line.get(..9)
                .is_some_and(|name| name.eq_ignore_ascii_case(b"received:"))
        })
        .count()
}

/// Per-connection RFC 5321 SMTP session state machine.
pub struct SmtpSession {
    config: SmtpConfig,
    peer_ip: IpAddr,
    is_tls: bool,
    authenticated_user: Option<String>,
    phase: SessionPhase,
    ehlo_domain: Option<Hostname>,
    reverse_path: Option<ReversePath>,
    smtp_utf8: bool,
    forward_paths: Vec<ForwardPath>,
    consecutive_errors: u32,
    mail_repo: Arc<dyn MailRepository>,
    auth_verifier: Option<Arc<dyn AuthVerifier>>,
    inband_processors: Vec<Arc<dyn MailProcessor>>,
    notifier: Arc<dyn IngressNotifier>,
    login_throttle: LoginThrottle,
}

impl SmtpSession {
    /// Creates a new [`SmtpSession`] for an accepted connection.
    #[must_use]
    pub fn new(
        config: SmtpConfig,
        peer_ip: IpAddr,
        is_tls: bool,
        mail_repo: Arc<dyn MailRepository>,
        auth_verifier: Option<Arc<dyn AuthVerifier>>,
        inband_processors: Vec<Arc<dyn MailProcessor>>,
        notifier: Arc<dyn IngressNotifier>,
    ) -> Self {
        Self {
            config,
            peer_ip,
            is_tls,
            authenticated_user: None,
            phase: SessionPhase::NeedHelo,
            ehlo_domain: None,
            reverse_path: None,
            smtp_utf8: false,
            forward_paths: Vec::new(),
            consecutive_errors: 0,
            mail_repo,
            auth_verifier,
            inband_processors,
            notifier,
            login_throttle: LoginThrottle::default(),
        }
    }

    /// Shares a failed-`AUTH` throttle across connections.
    #[must_use]
    pub fn with_login_throttle(mut self, throttle: LoginThrottle) -> Self {
        self.login_throttle = throttle;
        self
    }

    /// Drives the SMTP session over an arbitrary async stream (`TcpStream`, `TlsStream`, or `DuplexStream`).
    ///
    /// Returns `Ok(true)` if the client requested `STARTTLS` upgrade (caller upgrades the
    /// underlying stream and calls [`Self::run_after_starttls`]), or `Ok(false)` when
    /// the session terminated cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`SmtpError`] on unrecoverable I/O or framing failures.
    pub async fn run<S>(&mut self, stream: &mut S) -> Result<bool, SmtpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.drive(stream, true).await
    }

    /// Continues an existing session after a `STARTTLS` TLS handshake completes.
    ///
    /// Resets protocol state per RFC 3207 §4.2 (requires fresh `EHLO`).
    ///
    /// # Errors
    ///
    /// Returns [`SmtpError`] on unrecoverable I/O or framing failures.
    pub async fn run_after_starttls<S>(&mut self, stream: &mut S) -> Result<(), SmtpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.is_tls = true;
        self.phase = SessionPhase::NeedHelo;
        self.ehlo_domain = None;
        self.reset_transaction();
        let _ = self.drive(stream, false).await?;
        Ok(())
    }

    async fn drive<S>(&mut self, stream: &mut S, send_greeting: bool) -> Result<bool, SmtpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut codec = SmtpCodec::new(self.config.max_message_bytes);
        let mut read_buf = BytesMut::with_capacity(4096);

        if send_greeting {
            write_line(
                stream,
                &format!("220 {} ESMTP MeghaDuta", self.config.hostname),
            )
            .await?;
        }

        loop {
            let Some(frame) = read_next_frame(
                stream,
                &mut codec,
                &mut read_buf,
                self.config.inactivity_timeout,
            )
            .await?
            else {
                return Ok(false);
            };

            let SmtpFrame::CommandLine(line) = frame else {
                continue;
            };

            let cmd = match SmtpCommand::parse_with_utf8(&line, self.smtp_utf8) {
                Ok(cmd) => {
                    self.consecutive_errors = 0;
                    cmd
                }
                Err(ParseCommandError::UnknownCommand) => {
                    if self
                        .record_error(stream, "500 5.5.2 Syntax error, command unrecognized")
                        .await?
                    {
                        return Ok(false);
                    }
                    continue;
                }
                Err(ParseCommandError::SyntaxError(msg)) => {
                    if self
                        .record_error(stream, &format!("501 5.5.4 {msg}"))
                        .await?
                    {
                        return Ok(false);
                    }
                    continue;
                }
            };

            let cmd = match cmd {
                SmtpCommand::RcptPostmaster => {
                    let domain = self
                        .config
                        .local_domains
                        .first()
                        .map_or(self.config.hostname.as_str(), String::as_str);
                    match EmailAddress::parse(&format!("postmaster@{domain}")) {
                        Ok(addr) => SmtpCommand::RcptTo(ForwardPath::new(addr)),
                        Err(_) => SmtpCommand::RcptPostmaster,
                    }
                }
                other => other,
            };

            match cmd {
                SmtpCommand::Ehlo(domain) => {
                    self.ehlo_domain = Some(domain);
                    self.phase = SessionPhase::Ready;
                    self.reset_transaction();
                    let mut lines = vec![
                        format!("250-{} greets you", self.config.hostname),
                        format!("250-SIZE {}", self.config.max_message_bytes),
                        "250-8BITMIME".to_string(),
                    ];
                    if !self.is_tls && self.config.tls.is_some() {
                        lines.push("250-STARTTLS".to_string());
                    }
                    if self.is_tls {
                        lines.push("250-AUTH PLAIN LOGIN".to_string());
                    }
                    lines.push("250 SMTPUTF8".to_string());
                    for resp in lines {
                        write_line(stream, &resp).await?;
                    }
                }
                SmtpCommand::Helo(domain) => {
                    self.ehlo_domain = Some(domain);
                    self.phase = SessionPhase::Ready;
                    self.reset_transaction();
                    write_line(stream, &format!("250 {}", self.config.hostname)).await?;
                }
                SmtpCommand::StartTls => {
                    if self.is_tls || self.config.tls.is_none() {
                        write_line(stream, "503 5.5.1 STARTTLS not available").await?;
                        continue;
                    }
                    write_line(stream, "220 2.0.0 Ready to start TLS").await?;
                    return Ok(true);
                }
                SmtpCommand::Auth {
                    mechanism,
                    initial_response,
                } => {
                    self.handle_auth(
                        &mechanism,
                        initial_response,
                        stream,
                        &mut codec,
                        &mut read_buf,
                    )
                    .await?;
                }
                SmtpCommand::MailFrom {
                    reverse_path: rev,
                    smtp_utf8,
                } => {
                    if self.phase == SessionPhase::NeedHelo {
                        write_line(stream, "503 5.5.1 Send EHLO/HELO first").await?;
                        continue;
                    }
                    if self.requires_auth() && self.authenticated_user.is_none() {
                        write_line(stream, "530 5.7.0 Authentication required").await?;
                        continue;
                    }
                    if let (Some(auth_user), ReversePath::Address(sender)) =
                        (&self.authenticated_user, &rev)
                    {
                        if !sender_authorized(
                            auth_user,
                            sender.local_part(),
                            sender.domain(),
                            &sender.to_string(),
                            &self.config.local_domains,
                        ) {
                            write_line(
                                stream,
                                "553 5.7.1 Sender address rejected: not owned by authenticated user",
                            )
                            .await?;
                            continue;
                        }
                    } else if self.requires_auth() && matches!(rev, ReversePath::Null) {
                        write_line(
                            stream,
                            "553 5.7.1 Null reverse-path is not permitted on submission ports",
                        )
                        .await?;
                        continue;
                    }
                    if let ReversePath::Address(ref sender) = rev {
                        if sender.is_mixed_script_homograph() {
                            tracing::warn!(
                                sender = %sender,
                                peer_ip = %self.peer_ip,
                                "SMTPUTF8 sender local-part mixes Latin with Cyrillic/Greek (homograph risk)"
                            );
                        }
                    }
                    // Reject declared SIZE parameter exceeding max_message_bytes (RFC 1870).
                    if let Some(declared_size) = parse_declared_size(&line) {
                        if declared_size > self.config.max_message_bytes {
                            write_line(stream, "552 5.3.4 Declared message size exceeds maximum")
                                .await?;
                            continue;
                        }
                    }
                    self.reverse_path = Some(rev);
                    self.smtp_utf8 = smtp_utf8;
                    self.forward_paths.clear();
                    self.phase = SessionPhase::InMail;
                    write_line(stream, "250 2.1.0 Originator OK").await?;
                }
                SmtpCommand::RcptTo(fwd) => {
                    if !matches!(self.phase, SessionPhase::InMail | SessionPhase::HaveRcpt) {
                        write_line(stream, "503 5.5.1 Need MAIL FROM before RCPT TO").await?;
                        continue;
                    }
                    if self.forward_paths.len() >= self.config.max_recipients {
                        write_line(stream, "452 4.5.3 Too many recipients").await?;
                        continue;
                    }
                    // Anti-open-relay invariant: unauthenticated Port 25 relay ONLY accepts local domains.
                    if !self.requires_auth()
                        && self.authenticated_user.is_none()
                        && !self.is_local_domain(fwd.address().domain())
                    {
                        write_line(stream, "550 5.7.1 Relaying denied").await?;
                        continue;
                    }
                    // Reject unknown local recipients before accepting into queue.
                    if self.is_local_domain(fwd.address().domain()) {
                        if let Some(ref verifier) = self.auth_verifier {
                            let local = fwd.address().local_part();
                            // RFC 5321 4.5.1: `postmaster` must always be accepted.
                            if !local.eq_ignore_ascii_case("postmaster")
                                && !verifier.user_exists(local)
                            {
                                write_line(stream, "550 5.1.1 User unknown").await?;
                                continue;
                            }
                        }
                    }
                    self.forward_paths.push(fwd);
                    self.phase = SessionPhase::HaveRcpt;
                    write_line(stream, "250 2.1.5 Recipient OK").await?;
                }
                SmtpCommand::RcptPostmaster => {
                    write_line(stream, "451 4.3.5 No postmaster address configured").await?;
                }
                SmtpCommand::Data => {
                    if self.phase != SessionPhase::HaveRcpt {
                        write_line(stream, "503 5.5.1 Need valid RCPT TO before DATA").await?;
                        continue;
                    }
                    write_line(stream, "354 End data with <CR><LF>.<CR><LF>").await?;

                    codec.enter_data_mode();
                    let data_deadline = tokio::time::Instant::now() + Duration::from_secs(300);
                    let mut body_buf = BytesMut::new();
                    loop {
                        if tokio::time::Instant::now() >= data_deadline {
                            write_line(stream, "421 4.4.2 DATA session duration exceeded").await?;
                            return Ok(false);
                        }
                        let Some(data_frame) = read_next_frame(
                            stream,
                            &mut codec,
                            &mut read_buf,
                            self.config.inactivity_timeout,
                        )
                        .await?
                        else {
                            return Ok(false);
                        };
                        match data_frame {
                            SmtpFrame::DataLine(chunk) => body_buf.put_slice(&chunk),
                            SmtpFrame::EndOfData => break,
                            SmtpFrame::CommandLine(_) => {}
                        }
                    }

                    let reply = self.commit_two_phase_ingress(body_buf.freeze()).await;
                    self.reset_transaction();
                    self.phase = SessionPhase::Ready;
                    write_line(stream, &reply).await?;
                }
                SmtpCommand::Rset => {
                    self.reset_transaction();
                    if self.phase != SessionPhase::NeedHelo {
                        self.phase = SessionPhase::Ready;
                    }
                    write_line(stream, "250 2.0.0 Reset OK").await?;
                }
                SmtpCommand::Noop => {
                    write_line(stream, "250 2.0.0 OK").await?;
                }
                SmtpCommand::Quit => {
                    write_line(
                        stream,
                        &format!("221 2.0.0 {} closing connection", self.config.hostname),
                    )
                    .await?;
                    return Ok(false);
                }
                SmtpCommand::DisabledPolicy(verb) => {
                    write_line(
                        stream,
                        &format!("502 5.5.1 {verb} command disabled by policy"),
                    )
                    .await?;
                }
                SmtpCommand::UnsupportedChunking => {
                    write_line(stream, "502 5.5.1 BDAT/CHUNKING not supported").await?;
                }
            }
        }
    }

    async fn handle_auth<S>(
        &mut self,
        mechanism: &str,
        initial_response: Option<String>,
        stream: &mut S,
        codec: &mut SmtpCodec,
        read_buf: &mut BytesMut,
    ) -> Result<(), SmtpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if let Err(SecurityError::TlsRequired) =
            self.config.crypto_policy.check_auth_transport(self.is_tls)
        {
            write_line(
                stream,
                "538 5.7.11 Encryption required for requested authentication mechanism",
            )
            .await?;
            return Ok(());
        }

        let Some(verifier) = &self.auth_verifier else {
            write_line(stream, "504 5.5.4 Authentication not configured").await?;
            return Ok(());
        };

        let (username, password) = match mechanism {
            "PLAIN" => {
                let b64 = match initial_response {
                    Some(resp) => resp,
                    None => {
                        write_line(stream, "334 ").await?;
                        match read_next_frame(
                            stream,
                            codec,
                            read_buf,
                            self.config.inactivity_timeout,
                        )
                        .await?
                        {
                            Some(SmtpFrame::CommandLine(l)) => l,
                            _ => return Ok(()),
                        }
                    }
                };
                match decode_sasl_plain(&b64) {
                    Some(creds) => creds,
                    None => {
                        write_line(stream, "501 5.5.2 Invalid SASL PLAIN payload").await?;
                        return Ok(());
                    }
                }
            }
            "LOGIN" => {
                write_line(stream, "334 VXNlcm5hbWU6").await?;
                let user_b64 =
                    match read_next_frame(stream, codec, read_buf, self.config.inactivity_timeout)
                        .await?
                    {
                        Some(SmtpFrame::CommandLine(l)) => l,
                        _ => return Ok(()),
                    };
                write_line(stream, "334 UGFzc3dvcmQ6").await?;
                let pass_b64 =
                    match read_next_frame(stream, codec, read_buf, self.config.inactivity_timeout)
                        .await?
                    {
                        Some(SmtpFrame::CommandLine(l)) => l,
                        _ => return Ok(()),
                    };
                let (Some(u), Some(p)) = (decode_b64_utf8(&user_b64), decode_b64_utf8(&pass_b64))
                else {
                    write_line(stream, "501 5.5.2 Invalid SASL LOGIN payload").await?;
                    return Ok(());
                };
                (u, SecretString::from(p))
            }
            _ => {
                write_line(stream, "504 5.5.4 Unrecognized authentication mechanism").await?;
                return Ok(());
            }
        };

        let throttle_key = LoginThrottle::key(Some(self.peer_ip), &username);
        if self.login_throttle.is_locked(&throttle_key) {
            write_line(
                stream,
                "454 4.7.0 Too many failed attempts; try again later",
            )
            .await?;
            return Ok(());
        }

        match verifier.verify(&username, &password, self.is_tls).await {
            Ok(()) => {
                self.login_throttle.record_success(&throttle_key);
                self.consecutive_errors = 0;
                self.authenticated_user = Some(username.to_ascii_lowercase());
                write_line(stream, "235 2.7.0 Authentication successful").await?;
            }
            Err(_) => {
                let _ = self.login_throttle.record_failure(&throttle_key);
                let should_close = self
                    .record_error(stream, "535 5.7.8 Authentication credentials invalid")
                    .await?;
                if should_close {
                    return Err(SmtpError::Security(SecurityError::AuthenticationFailed));
                }
            }
        }
        Ok(())
    }

    /// Prepends the RFC 5321 4.4 trace header. Submission clients' IPs are not disclosed.
    fn prepend_received(&self, raw: &[u8], mail: &Mail) -> Vec<u8> {
        let from = mail.envelope.ehlo_domain.as_str();
        let client = if self.config.mode == SmtpListenerMode::Relay {
            format!(" ([{}])", self.peer_ip)
        } else {
            String::new()
        };
        let protocol = match (self.is_tls, self.authenticated_user.is_some()) {
            (true, true) => "ESMTPSA",
            (true, false) => "ESMTPS",
            (false, true) => "ESMTPA",
            (false, false) => "ESMTP",
        };
        let date = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc2822)
            .unwrap_or_default();
        let mut out = format!(
            "Received: from {from}{client}\r\n\tby {} with {protocol} id {};\r\n\t{date}\r\n",
            self.config.hostname.as_str(),
            mail.id,
        )
        .into_bytes();
        out.extend_from_slice(raw);
        out
    }

    async fn commit_two_phase_ingress(&self, raw_bytes: bytes::Bytes) -> String {
        let Some(ehlo) = self.ehlo_domain.clone() else {
            return "503 5.5.1 Missing EHLO".to_string();
        };
        let Some(rev) = self.reverse_path.clone() else {
            return "503 5.5.1 Missing MAIL FROM".to_string();
        };
        let envelope = match Envelope::new(
            rev,
            self.forward_paths.clone(),
            ehlo,
            self.config.max_recipients,
        ) {
            Ok(env) => env,
            Err(err) => return format!("554 5.5.0 {err}"),
        };

        // RFC 5321 6.3: bound forwarding loops by counting trace headers.
        if count_received_headers(&raw_bytes) >= MAX_HOPS {
            return "554 5.4.6 Too many hops; mail loop detected".to_string();
        }

        // In-band duplicate From: header defense against spoofing/smuggling.
        if count_from_headers(&raw_bytes) > 1 {
            return "550 5.7.1 Duplicate From: header is prohibited".to_string();
        }

        // On submission ports, verify the RFC 5322 From: header belongs to the authenticated user.
        if let Some(auth_user) = &self.authenticated_user {
            if self.requires_auth() {
                if let Some(from_hdr) =
                    meghaduta_domain::auth_processors::extract_header(&raw_bytes, "From")
                {
                    let addr_token = if let Some((_, after)) = from_hdr.split_once('<') {
                        after.split('>').next().unwrap_or("")
                    } else {
                        from_hdr.trim()
                    };
                    if let Ok(from_addr) = meghaduta_domain::EmailAddress::parse(addr_token) {
                        if !sender_authorized(
                            auth_user,
                            from_addr.local_part(),
                            from_addr.domain(),
                            &from_addr.to_string(),
                            &self.config.local_domains,
                        ) {
                            return "550 5.7.1 From: header address not owned by authenticated user"
                                .to_string();
                        }
                    }
                }
            }
        }

        let mail = Arc::new(Mail::new(envelope, Message::from_bytes(raw_bytes)));
        let ctx = ProcessingContext {
            trace_id: Uuid::now_v7(),
            correlation_id: Uuid::now_v7(),
            client_ip: Some(self.peer_ip),
        };

        // Phase 1a: In-band synchronous policy processors (e.g. SPF/DKIM/DMARC).
        let mut quarantine_reason: Option<String> = None;
        let mut auth_results = Hostname::parse(&self.config.hostname)
            .ok()
            .map(AuthenticationResults::new);
        let mailfrom_domain = match &mail.envelope.reverse_path {
            ReversePath::Address(a) => Some(a.domain().to_string()),
            ReversePath::Null => Some(mail.envelope.ehlo_domain.as_str().to_string()),
        };
        for proc_item in &self.inband_processors {
            match proc_item.execute(Arc::clone(&mail), &ctx).await {
                Ok((ProcessorOutcome::Continue | ProcessorOutcome::Skip { .. }, output)) => {
                    record_auth_output(&mut auth_results, &output, &mailfrom_domain);
                }
                Ok((
                    ProcessorOutcome::Reject {
                        smtp_code,
                        enhanced_code,
                        message,
                    },
                    _,
                )) => {
                    return format!("{smtp_code} {enhanced_code} {message}");
                }
                Ok((ProcessorOutcome::Retry { reason, .. }, _)) => {
                    return format!("451 4.7.1 Temporary policy deferral: {reason}");
                }
                Ok((ProcessorOutcome::Quarantine { reason }, output)) => {
                    record_auth_output(&mut auth_results, &output, &mailfrom_domain);
                    tracing::warn!(mail_id = %mail.id, reason = %reason, "in-band policy quarantine");
                    quarantine_reason = Some(reason);
                }
                Ok((ProcessorOutcome::Stop { .. }, output)) => {
                    record_auth_output(&mut auth_results, &output, &mailfrom_domain);
                    break;
                }
                Err(err) => {
                    tracing::warn!(processor = proc_item.id(), error = %err, "in-band processor error");
                    return "451 4.3.0 Temporary processing error".to_string();
                }
            }
        }

        // At the Port 25 MX boundary, strip forged Authentication-Results headers
        // claiming our own authserv-id and prepend our authoritative header (RFC 8601).
        let final_mail = if self.config.mode == SmtpListenerMode::Relay {
            if let Some(ar) = auth_results {
                let stamped = prepend_auth_results(mail.message.as_slice(), &ar);
                Arc::new(Mail {
                    id: mail.id,
                    envelope: mail.envelope.clone(),
                    message: Message::from_bytes(bytes::Bytes::from(stamped)),
                })
            } else {
                Arc::clone(&mail)
            }
        } else {
            Arc::clone(&mail)
        };

        let final_mail = Arc::new(Mail {
            id: final_mail.id,
            envelope: final_mail.envelope.clone(),
            message: Message::from_bytes(bytes::Bytes::from(
                self.prepend_received(final_mail.message.as_slice(), &final_mail),
            )),
        });

        // Phase 1b: Durable MailRepository persistence before 250 OK.
        if let Err(err) = self.mail_repo.store(&final_mail).await {
            tracing::error!(mail_id = %mail.id, error = %err, "failed to store inbound mail");
            return "451 4.3.0 Temporary storage failure".to_string();
        }

        // Phase 2: Durable queue enqueue MUST succeed before returning 250 OK (ADR-004).
        let enqueue_res = match &quarantine_reason {
            Some(reason) => self.notifier.on_mail_quarantined(mail.id, reason).await,
            None => self.notifier.on_mail_accepted(mail.id).await,
        };
        if let Err(err) = enqueue_res {
            tracing::error!(mail_id = %mail.id, error = %err, "phase 2 queue enqueue failed; refusing 250 OK");
            // Best-effort cleanup of orphaned payload; reconciliation sweep handles crashes.
            let _ = self.mail_repo.delete(&mail.id).await;
            return "451 4.3.0 Temporary queue failure".to_string();
        }

        format!("250 2.0.0 OK: queued as {}", mail.id)
    }

    async fn record_error<S: AsyncWrite + Unpin>(
        &mut self,
        stream: &mut S,
        msg: &str,
    ) -> Result<bool, SmtpError> {
        self.consecutive_errors += 1;
        write_line(stream, msg).await?;
        if self.consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
            write_line(
                stream,
                "421 4.7.0 Too many syntax or policy errors; closing",
            )
            .await?;
            return Ok(true);
        }
        Ok(false)
    }

    fn reset_transaction(&mut self) {
        self.reverse_path = None;
        self.smtp_utf8 = false;
        self.forward_paths.clear();
    }

    fn is_local_domain(&self, domain: &str) -> bool {
        self.config
            .local_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
            || domain.eq_ignore_ascii_case(&self.config.hostname)
    }

    const fn requires_auth(&self) -> bool {
        matches!(
            self.config.mode,
            SmtpListenerMode::SubmissionStartTls | SmtpListenerMode::SubmissionImplicitTls
        )
    }
}

async fn read_next_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    codec: &mut SmtpCodec,
    read_buf: &mut BytesMut,
    inactivity_timeout: Duration,
) -> Result<Option<SmtpFrame>, SmtpError> {
    loop {
        match codec.decode(read_buf) {
            Ok(Some(frame)) => return Ok(Some(frame)),
            Ok(None) => {}
            Err(err) => {
                let reply = match &err {
                    SmtpError::LineTooLong => "500 5.5.2 Line too long",
                    SmtpError::SmugglingViolation => "500 5.5.2 Bare CR/LF or NUL not allowed",
                    SmtpError::MessageTooLarge { .. } => {
                        "552 5.3.4 Message size exceeds fixed maximum"
                    }
                    _ => "421 4.4.2 Connection error",
                };
                let _ = write_line(stream, reply).await;
                return Err(err);
            }
        }

        match timeout(inactivity_timeout, stream.read_buf(read_buf)).await {
            Ok(Ok(0)) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(SmtpError::Io(err)),
            Err(_) => {
                let _ = write_line(stream, "421 4.4.2 Connection inactivity timeout").await;
                return Ok(None);
            }
        }
    }
}

async fn write_line<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> Result<(), SmtpError> {
    stream.write_all(line.as_bytes()).await?;
    if !line.ends_with("\r\n") {
        stream.write_all(b"\r\n").await?;
    }
    stream.flush().await?;
    Ok(())
}

fn record_auth_output(
    auth_results: &mut Option<AuthenticationResults>,
    output: &ProcessorOutput,
    mailfrom_domain: &Option<String>,
) {
    let Some(ar) = auth_results.as_mut() else {
        return;
    };
    match output {
        ProcessorOutput::Spf(v) => ar.spf = Some((*v, mailfrom_domain.clone())),
        ProcessorOutput::Dkim(v) => ar.dkim = Some((*v, None)),
        ProcessorOutput::Dmarc(v) => ar.dmarc = Some((*v, None)),
        ProcessorOutput::Arc(status) => ar.arc = Some(*status),
        ProcessorOutput::AuthSummary {
            spf,
            spf_domain,
            dkim,
            dkim_domain,
            dmarc,
            dmarc_domain,
        } => {
            ar.spf = Some((*spf, spf_domain.clone()));
            ar.dkim = Some((*dkim, dkim_domain.clone()));
            ar.dmarc = Some((*dmarc, dmarc_domain.clone()));
        }
        _ => {}
    }
}

fn sender_authorized(
    auth_user: &str,
    local_part: &str,
    domain: &str,
    full_addr: &str,
    local_domains: &[String],
) -> bool {
    if auth_user.eq_ignore_ascii_case(full_addr) {
        return true;
    }
    auth_user.eq_ignore_ascii_case(local_part)
        && local_domains.iter().any(|d| d.eq_ignore_ascii_case(domain))
}

fn parse_declared_size(line: &str) -> Option<usize> {
    for tok in line.split_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k.eq_ignore_ascii_case("SIZE") {
                return v.parse::<usize>().ok();
            }
        }
    }
    None
}

fn count_from_headers(raw: &[u8]) -> usize {
    let split_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let header_bytes = split_pos.map_or(raw, |pos| &raw[..pos]);
    let header_text = String::from_utf8_lossy(header_bytes);
    let mut count = 0usize;
    for line in header_text.split("\r\n") {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("From") {
                count += 1;
            }
        }
    }
    count
}

fn decode_sasl_plain(b64: &str) -> Option<(String, SecretString)> {
    let raw = decode_b64_bytes(b64.trim().as_bytes())?;
    let mut parts = raw.split(|&b| b == 0);
    let _authzid = parts.next()?;
    let authcid = std::str::from_utf8(parts.next()?).ok()?.to_string();
    let passwd = std::str::from_utf8(parts.next()?).ok()?.to_string();
    if authcid.is_empty() || passwd.is_empty() {
        return None;
    }
    Some((authcid, SecretString::from(passwd)))
}

fn decode_b64_utf8(b64: &str) -> Option<String> {
    let bytes = decode_b64_bytes(b64.trim().as_bytes())?;
    String::from_utf8(bytes).ok()
}

fn decode_b64_bytes(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut buf = [0u8; 4];
    let mut count = 0usize;
    let mut pad = 0usize;

    for &b in input {
        if b == b'=' {
            buf[count] = 0;
            count += 1;
            pad += 1;
        } else {
            let v = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            buf[count] = v;
            count += 1;
        }
        if count == 4 {
            let n = ((u32::from(buf[0])) << 18)
                | ((u32::from(buf[1])) << 12)
                | ((u32::from(buf[2])) << 6)
                | u32::from(buf[3]);
            out.push(((n >> 16) & 0xff) as u8);
            if pad < 2 {
                out.push(((n >> 8) & 0xff) as u8);
            }
            if pad == 0 {
                out.push((n & 0xff) as u8);
            }
            count = 0;
            pad = 0;
        }
    }
    if count != 0 {
        return None;
    }
    Some(out)
}
