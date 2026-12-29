//! Outbound RFC 5321 SMTP client relay engine with opportunistic/required `STARTTLS`
//! (RFC 3207), TLS session telemetry, and RFC 5321 dot-stuffing.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use meghaduta_domain::{EmailAddress, Hostname, Mail};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::DeliveryError;

/// TLS session telemetry captured after a successful outbound `STARTTLS` upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSessionInfo {
    /// Negotiated TLS protocol version (for example `"TLSv1.3"` or `"TLSv1.2"`).
    pub protocol_version: String,
    /// Negotiated TLS cipher suite name.
    pub cipher_suite: String,
    /// DNS server name (SNI) verified during the handshake.
    pub server_name: String,
    /// Hex-encoded SHA-256 fingerprint of the leaf peer certificate, if presented.
    pub peer_cert_sha256: Option<String>,
}

/// Outbound `STARTTLS` negotiation policy (RFC 3207).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundTlsPolicy {
    /// Whether to advertise/attempt `STARTTLS` when offered by the peer MX.
    pub enabled: bool,
    /// If `true`, refuse plaintext delivery when `STARTTLS` is absent or fails.
    /// If `false` (opportunistic mode), fall back to plaintext only when `STARTTLS`
    /// is not advertised; a failed TLS handshake after `220 Ready` triggers a
    /// transient failure so downgrade attacks cannot silently strip TLS.
    pub require_tls: bool,
    /// Optional per-domain TLS enforcement list (exact match or `.suffix` subdomain match).
    /// Messages delivered to domains in this list fail closed if `STARTTLS` is unavailable.
    pub require_tls_domains: Vec<String>,
}

impl OutboundTlsPolicy {
    /// Returns `true` if TLS is strictly mandatory for `domain`.
    #[must_use]
    pub fn requires_tls_for(&self, domain: &str) -> bool {
        if self.require_tls {
            return true;
        }
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        self.require_tls_domains.iter().any(|entry| {
            let pat = entry.trim().trim_end_matches('.').to_ascii_lowercase();
            if pat.is_empty() {
                return false;
            }
            if let Some(suffix) = pat.strip_prefix('.') {
                d == suffix || d.ends_with(&pat)
            } else {
                d == pat || d.ends_with(&format!(".{pat}"))
            }
        })
    }
}

impl Default for OutboundTlsPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            require_tls: false,
            require_tls_domains: Vec::new(),
        }
    }
}

/// Outcome of a single outbound SMTP relay attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayOutcome {
    /// Accepted by remote MTA (`2xx`).
    Delivered {
        /// Final `250 ...` response line.
        smtp_response: String,
        /// TLS telemetry if the session upgraded via `STARTTLS`, or `None` for plaintext.
        tls_info: Option<TlsSessionInfo>,
    },
    /// Deferred by remote MTA (`4xx`); eligible for retry.
    TransientFailure {
        /// Remote `4xx` response line.
        smtp_response: String,
    },
    /// Permanently rejected by remote MTA (`5xx`); triggers DSN.
    PermanentFailure {
        /// Remote `5xx` response line.
        smtp_response: String,
    },
}

/// Outbound SMTP client engine transmitting [`Mail`] to remote MTAs.
#[derive(Clone)]
pub struct OutboundRelayEngine {
    local_hostname: Hostname,
    io_timeout: Duration,
    tls_policy: OutboundTlsPolicy,
    client_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for OutboundRelayEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutboundRelayEngine")
            .field("local_hostname", &self.local_hostname)
            .field("io_timeout", &self.io_timeout)
            .field("tls_policy", &self.tls_policy)
            .finish()
    }
}

impl OutboundRelayEngine {
    /// Creates a new [`OutboundRelayEngine`] with opportunistic `STARTTLS`
    /// backed by the embedded Mozilla root certificate store (`webpki-roots`).
    #[must_use]
    pub fn new(local_hostname: Hostname, io_timeout: Duration) -> Self {
        Self {
            local_hostname,
            io_timeout,
            tls_policy: OutboundTlsPolicy::default(),
            client_config: default_client_config(),
        }
    }

    /// Overrides the outbound TLS policy (for example to enable `require_tls`).
    #[must_use]
    pub fn with_tls_policy(mut self, policy: OutboundTlsPolicy) -> Self {
        self.tls_policy = policy;
        self
    }

    /// Overrides the `rustls` client configuration (useful for private CAs and tests).
    #[must_use]
    pub fn with_tls_config(
        mut self,
        client_config: Arc<rustls::ClientConfig>,
        policy: OutboundTlsPolicy,
    ) -> Self {
        self.client_config = client_config;
        self.tls_policy = policy;
        self
    }

    /// Connects to `addr` and transmits `mail` to `recipient`, using
    /// `recipient.domain()` as the TLS SNI hostname.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError::Io`] or [`DeliveryError::TransientFailure`] on socket/timeout failure.
    pub async fn send_to_addr(
        &self,
        addr: SocketAddr,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<RelayOutcome, DeliveryError> {
        self.send_to_addr_with_host(addr, recipient.domain(), mail, recipient)
            .await
    }

    /// Connects to `addr` and transmits `mail` to `recipient`, verifying the
    /// remote TLS certificate against `mx_host`.
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError::Io`] or [`DeliveryError::TransientFailure`] on socket/timeout failure.
    pub async fn send_to_addr_with_host(
        &self,
        addr: SocketAddr,
        mx_host: &str,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<RelayOutcome, DeliveryError> {
        let stream = timeout(self.io_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| DeliveryError::TransientFailure(format!("connect timeout to {addr}")))??;
        self.send_over_owned_stream(stream, mx_host, mail, recipient)
            .await
    }

    /// Executes the RFC 5321 + RFC 3207 (`STARTTLS`) client transaction over an
    /// owned async stream (supports both `TcpStream` and in-memory `tokio::io::duplex`).
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] on transport I/O or TLS handshake failures.
    pub async fn send_over_owned_stream<S>(
        &self,
        stream: S,
        server_name: &str,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<RelayOutcome, DeliveryError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut buf_stream = BufReader::new(stream);

        let (code, msg, _) = read_smtp_reply(&mut buf_stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // Initial EHLO
        write_cmd(&mut buf_stream, &format!("EHLO {}", self.local_hostname)).await?;
        let (code, msg, ehlo_lines) = read_smtp_reply(&mut buf_stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        let supports_starttls = ehlo_supports_capability(&ehlo_lines, "STARTTLS");
        let supports_smtputf8 = ehlo_supports_capability(&ehlo_lines, "SMTPUTF8");
        let strict_tls = self.tls_policy.requires_tls_for(recipient.domain())
            || self.tls_policy.requires_tls_for(server_name);

        if self.tls_policy.enabled && supports_starttls {
            write_cmd(&mut buf_stream, "STARTTLS").await?;
            let (tls_code, tls_msg, _) = read_smtp_reply(&mut buf_stream, self.io_timeout).await?;
            if tls_code == 220 {
                // Recover raw stream (note: SMTP server waits for ClientHello, so buffer is empty).
                let raw_stream = buf_stream.into_inner();
                let sni = ServerName::try_from(server_name.to_string()).map_err(|_| {
                    DeliveryError::TransientFailure(format!(
                        "invalid TLS server name '{server_name}'"
                    ))
                })?;
                let connector = TlsConnector::from(Arc::clone(&self.client_config));
                let tls_stream = timeout(self.io_timeout, connector.connect(sni, raw_stream))
                    .await
                    .map_err(|_| {
                        DeliveryError::TransientFailure(format!(
                            "STARTTLS handshake timeout with {server_name}"
                        ))
                    })?
                    .map_err(|err| {
                        DeliveryError::TransientFailure(format!(
                            "STARTTLS handshake failed with {server_name}: {err}"
                        ))
                    })?;

                let tls_info = extract_tls_info(&tls_stream, server_name);
                let mut tls_buf = BufReader::new(tls_stream);

                // Re-issue EHLO after TLS upgrade per RFC 3207 section 4.2.
                write_cmd(&mut tls_buf, &format!("EHLO {}", self.local_hostname)).await?;
                let (post_code, post_msg, post_lines) =
                    read_smtp_reply(&mut tls_buf, self.io_timeout).await?;
                if let Some(outcome) = classify_non_2xx(post_code, &post_msg) {
                    return Ok(outcome);
                }
                let post_smtputf8 = ehlo_supports_capability(&post_lines, "SMTPUTF8");
                return self
                    .finish_transaction(
                        &mut tls_buf,
                        mail,
                        recipient,
                        post_smtputf8,
                        Some(tls_info),
                    )
                    .await;
            }
            if strict_tls {
                return Ok(RelayOutcome::TransientFailure {
                    smtp_response: format!("STARTTLS rejected: {tls_msg}"),
                });
            }
            tracing::warn!(
                server = %server_name,
                response = %tls_msg,
                "remote advertised STARTTLS but declined; falling back to plaintext"
            );
        } else if strict_tls {
            return Ok(RelayOutcome::TransientFailure {
                smtp_response: format!(
                    "STARTTLS required by policy but not offered by {server_name}"
                ),
            });
        }

        self.finish_transaction(&mut buf_stream, mail, recipient, supports_smtputf8, None)
            .await
    }

    /// Executes a plaintext RFC 5321 client transaction over a borrowed async stream
    /// (retained for callers holding `&mut S` such as simple duplex tests).
    ///
    /// # Errors
    ///
    /// Returns [`DeliveryError`] on transport I/O errors.
    pub async fn send_over_stream<S>(
        &self,
        stream: &mut S,
        mail: &Mail,
        recipient: &EmailAddress,
    ) -> Result<RelayOutcome, DeliveryError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if self.tls_policy.requires_tls_for(recipient.domain()) {
            return Ok(RelayOutcome::TransientFailure {
                smtp_response: "STARTTLS required by policy; use send_over_owned_stream"
                    .to_string(),
            });
        }
        let mut buf_stream = BufReader::new(stream);
        let (code, msg, _) = read_smtp_reply(&mut buf_stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        write_cmd(&mut buf_stream, &format!("EHLO {}", self.local_hostname)).await?;
        let (code, msg, ehlo_lines) = read_smtp_reply(&mut buf_stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }
        let supports_smtputf8 = ehlo_supports_capability(&ehlo_lines, "SMTPUTF8");
        self.finish_transaction(&mut buf_stream, mail, recipient, supports_smtputf8, None)
            .await
    }

    async fn finish_transaction<S>(
        &self,
        stream: &mut BufReader<S>,
        mail: &Mail,
        recipient: &EmailAddress,
        supports_smtputf8: bool,
        tls_info: Option<TlsSessionInfo>,
    ) -> Result<RelayOutcome, DeliveryError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let needs_utf8 = !recipient.local_part().is_ascii()
            || matches!(
                &mail.envelope.reverse_path,
                meghaduta_domain::ReversePath::Address(a) if !a.local_part().is_ascii()
            );
        let mail_from_cmd = if needs_utf8 && supports_smtputf8 {
            format!("MAIL FROM:{} SMTPUTF8", mail.envelope.reverse_path)
        } else {
            format!("MAIL FROM:{}", mail.envelope.reverse_path)
        };

        // MAIL FROM
        write_cmd(stream, &mail_from_cmd).await?;
        let (code, msg, _) = read_smtp_reply(stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // RCPT TO
        write_cmd(stream, &format!("RCPT TO:<{recipient}>")).await?;
        let (code, msg, _) = read_smtp_reply(stream, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // DATA
        write_cmd(stream, "DATA").await?;
        let (code, msg, _) = read_smtp_reply(stream, self.io_timeout).await?;
        if code != 354 {
            return Ok(classify_non_2xx(code, &msg)
                .unwrap_or(RelayOutcome::TransientFailure { smtp_response: msg }));
        }

        // Dot-stuffed payload + <CRLF>.<CRLF>
        let stuffed = dot_stuff(mail.message.as_slice());
        stream.get_mut().write_all(&stuffed).await?;
        if !stuffed.ends_with(b"\r\n") {
            stream.get_mut().write_all(b"\r\n").await?;
        }
        stream.get_mut().write_all(b".\r\n").await?;
        stream.get_mut().flush().await?;

        let (code, msg, _) = read_smtp_reply(stream, self.io_timeout).await?;
        let _ = write_cmd(stream, "QUIT").await;

        if (200..300).contains(&code) {
            Ok(RelayOutcome::Delivered {
                smtp_response: msg,
                tls_info,
            })
        } else {
            Ok(classify_non_2xx(code, &msg)
                .unwrap_or(RelayOutcome::TransientFailure { smtp_response: msg }))
        }
    }
}

/// Checks whether a parsed `EHLO` response advertises `capability` (case-insensitive).
#[must_use]
pub fn ehlo_supports_capability(lines: &[String], capability: &str) -> bool {
    lines.iter().any(|line| {
        let rest = if line.len() >= 4 && (line.as_bytes()[3] == b'-' || line.as_bytes()[3] == b' ')
        {
            line[4..].trim()
        } else {
            line.trim()
        };
        rest.split_whitespace()
            .next()
            .is_some_and(|verb| verb.eq_ignore_ascii_case(capability))
    })
}

/// Performs RFC 5321 §4.5.2 byte-level dot-stuffing (`.` at line start -> `..`).
#[must_use]
pub fn dot_stuff(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 16);
    let mut at_line_start = true;
    for &b in raw {
        if at_line_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_line_start = b == b'\n';
    }
    out
}

fn default_client_config() -> Arc<rustls::ClientConfig> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_protocol_versions(&[
        &rustls::version::TLS13,
        &rustls::version::TLS12,
    ])
    .with_root_certificates(root_store)
    .with_no_client_auth();
    Arc::new(cfg)
}

fn extract_tls_info<S>(
    tls_stream: &tokio_rustls::client::TlsStream<S>,
    server_name: &str,
) -> TlsSessionInfo {
    let (_, conn) = tls_stream.get_ref();
    let protocol_version = conn
        .protocol_version()
        .map_or_else(|| "unknown".to_string(), |v| format!("{v:?}"));
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map_or_else(|| "unknown".to_string(), |c| format!("{:?}", c.suite()));
    let peer_cert_sha256 = conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| {
            let digest = ring::digest::digest(&ring::digest::SHA256, cert.as_ref());
            let mut hex = String::with_capacity(digest.as_ref().len() * 2);
            for b in digest.as_ref() {
                hex.push_str(&format!("{b:02x}"));
            }
            hex
        });
    TlsSessionInfo {
        protocol_version,
        cipher_suite,
        server_name: server_name.to_string(),
        peer_cert_sha256,
    }
}

fn classify_non_2xx(code: u16, msg: &str) -> Option<RelayOutcome> {
    if (200..300).contains(&code) {
        None
    } else if (500..600).contains(&code) {
        Some(RelayOutcome::PermanentFailure {
            smtp_response: msg.to_string(),
        })
    } else {
        Some(RelayOutcome::TransientFailure {
            smtp_response: msg.to_string(),
        })
    }
}

async fn write_cmd<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    cmd: &str,
) -> Result<(), DeliveryError> {
    stream.get_mut().write_all(cmd.as_bytes()).await?;
    stream.get_mut().write_all(b"\r\n").await?;
    stream.get_mut().flush().await?;
    Ok(())
}

async fn read_smtp_reply<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    io_timeout: Duration,
) -> Result<(u16, String, Vec<String>), DeliveryError> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        let n = timeout(io_timeout, stream.read_line(&mut line))
            .await
            .map_err(|_| DeliveryError::TransientFailure("SMTP reply timeout".to_string()))??;
        if n == 0 {
            return Err(DeliveryError::TransientFailure(
                "remote MTA closed connection".to_string(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        let is_cont = trimmed.len() >= 4 && trimmed.as_bytes()[3] == b'-';
        lines.push(trimmed.clone());
        if !is_cont {
            let code = trimmed
                .get(0..3)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(421);
            return Ok((code, trimmed, lines));
        }
    }
}
