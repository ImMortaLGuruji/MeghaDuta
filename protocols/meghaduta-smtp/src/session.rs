//! RFC 5321 / 6409 SMTP session state machine and Two-Phase Ingress driver.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use meghaduta_domain::{
    Envelope, ForwardPath, Hostname, Mail, MailId, MailProcessor, MailRepository, Message,
    ProcessingContext, ProcessorOutcome, ReversePath,
};
use meghaduta_networking::TlsConfig;
use meghaduta_security::{AuthVerifier, CryptoPolicy, SecurityError};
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
    /// Maximum accepted message `SIZE` in octets.
    pub max_message_bytes: usize,
    /// Maximum recipients (`RCPT TO`) per transaction.
    pub max_recipients: usize,
    /// Inactivity timeout per read operation.
    pub inactivity_timeout: Duration,
    /// Listener mode (Relay vs Submission).
    pub mode: SmtpListenerMode,
    /// Optional TLS configuration for `STARTTLS` or implicit TLS.
    pub tls: Option<TlsConfig>,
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

/// Per-connection RFC 5321 SMTP session state machine.
pub struct SmtpSession {
    config: SmtpConfig,
    peer_ip: IpAddr,
    is_tls: bool,
    authenticated_user: Option<String>,
    phase: SessionPhase,
    ehlo_domain: Option<Hostname>,
    reverse_path: Option<ReversePath>,
    forward_paths: Vec<ForwardPath>,
    consecutive_errors: u32,
    mail_repo: Arc<dyn MailRepository>,
    auth_verifier: Option<Arc<dyn AuthVerifier>>,
    inband_processors: Vec<Arc<dyn MailProcessor>>,
    notifier: Arc<dyn IngressNotifier>,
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
            forward_paths: Vec::new(),
            consecutive_errors: 0,
            mail_repo,
            auth_verifier,
            inband_processors,
            notifier,
        }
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

            let cmd = match SmtpCommand::parse(&line) {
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
                SmtpCommand::MailFrom(rev) => {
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
                        if !sender_authorized(auth_user, sender.local_part(), &sender.to_string()) {
                            write_line(
                                stream,
                                "553 5.7.1 Sender address rejected: not owned by authenticated user",
                            )
                            .await?;
                            continue;
                        }
                    }
                    self.reverse_path = Some(rev);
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
                    self.forward_paths.push(fwd);
                    self.phase = SessionPhase::HaveRcpt;
                    write_line(stream, "250 2.1.5 Recipient OK").await?;
                }
                SmtpCommand::Data => {
                    if self.phase != SessionPhase::HaveRcpt {
                        write_line(stream, "503 5.5.1 Need valid RCPT TO before DATA").await?;
                        continue;
                    }
                    write_line(stream, "354 End data with <CR><LF>.<CR><LF>").await?;

                    codec.enter_data_mode();
                    let mut body_buf = BytesMut::new();
                    loop {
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

        match verifier.verify(&username, &password, self.is_tls).await {
            Ok(()) => {
                self.authenticated_user = Some(username);
                write_line(stream, "235 2.7.0 Authentication successful").await?;
            }
            Err(_) => {
                write_line(stream, "535 5.7.8 Authentication credentials invalid").await?;
            }
        }
        Ok(())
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

        let mail = Arc::new(Mail::new(envelope, Message::from_bytes(raw_bytes)));
        let ctx = ProcessingContext {
            trace_id: Uuid::now_v7(),
            correlation_id: Uuid::now_v7(),
            client_ip: Some(self.peer_ip),
        };

        // Phase 1a: In-band synchronous policy processors (e.g. SPF/DKIM/DMARC).
        for proc_item in &self.inband_processors {
            match proc_item.execute(Arc::clone(&mail), &ctx).await {
                Ok((ProcessorOutcome::Continue | ProcessorOutcome::Skip { .. }, _)) => {}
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
                Ok((ProcessorOutcome::Quarantine { .. } | ProcessorOutcome::Stop { .. }, _)) => {
                    break;
                }
                Err(err) => {
                    tracing::warn!(processor = proc_item.id(), error = %err, "in-band processor error");
                    return "451 4.3.0 Temporary processing error".to_string();
                }
            }
        }

        // Phase 1b: Durable MailRepository persistence before 250 OK.
        if let Err(err) = self.mail_repo.store(&mail).await {
            tracing::error!(mail_id = %mail.id, error = %err, "failed to store inbound mail");
            return "451 4.3.0 Temporary storage failure".to_string();
        }

        // Phase 2: Asynchronous hand-off notification.
        if let Err(err) = self.notifier.on_mail_accepted(mail.id).await {
            tracing::warn!(mail_id = %mail.id, error = %err, "phase 2 ingress notifier warning");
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
        self.forward_paths.clear();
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

fn sender_authorized(auth_user: &str, local_part: &str, full_addr: &str) -> bool {
    auth_user.eq_ignore_ascii_case(full_addr) || auth_user.eq_ignore_ascii_case(local_part)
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
