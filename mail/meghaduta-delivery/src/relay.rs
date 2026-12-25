//! Outbound RFC 5321 SMTP client relay engine with dot-stuffing.

use std::net::SocketAddr;
use std::time::Duration;

use meghaduta_domain::{EmailAddress, Hostname, Mail};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::DeliveryError;

/// Outcome of a single outbound SMTP relay attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayOutcome {
    /// Accepted by remote MTA (`2xx`).
    Delivered {
        /// Final `250 ...` response line.
        smtp_response: String,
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
#[derive(Debug, Clone)]
pub struct OutboundRelayEngine {
    local_hostname: Hostname,
    io_timeout: Duration,
}

impl OutboundRelayEngine {
    /// Creates a new [`OutboundRelayEngine`].
    #[must_use]
    pub const fn new(local_hostname: Hostname, io_timeout: Duration) -> Self {
        Self {
            local_hostname,
            io_timeout,
        }
    }

    /// Connects to `addr` and transmits `mail` to `recipient`.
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
        let mut stream = timeout(self.io_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| DeliveryError::TransientFailure(format!("connect timeout to {addr}")))??;
        self.send_over_stream(&mut stream, mail, recipient).await
    }

    /// Executes the RFC 5321 client transaction over an arbitrary async stream
    /// (useful for both `TcpStream` and in-memory `tokio::io::duplex` tests).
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
        let (reader, mut writer) = tokio::io::split(stream);
        let mut lines = BufReader::new(reader).lines();

        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // EHLO
        write_cmd(&mut writer, &format!("EHLO {}", self.local_hostname)).await?;
        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // MAIL FROM
        write_cmd(
            &mut writer,
            &format!("MAIL FROM:{}", mail.envelope.reverse_path),
        )
        .await?;
        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // RCPT TO
        write_cmd(&mut writer, &format!("RCPT TO:<{recipient}>")).await?;
        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        if let Some(outcome) = classify_non_2xx(code, &msg) {
            return Ok(outcome);
        }

        // DATA
        write_cmd(&mut writer, "DATA").await?;
        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        if code != 354 {
            return Ok(classify_non_2xx(code, &msg)
                .unwrap_or(RelayOutcome::TransientFailure { smtp_response: msg }));
        }

        // Dot-stuffed payload + <CRLF>.<CRLF>
        let stuffed = dot_stuff(mail.message.as_slice());
        writer.write_all(&stuffed).await?;
        if !stuffed.ends_with(b"\r\n") {
            writer.write_all(b"\r\n").await?;
        }
        writer.write_all(b".\r\n").await?;
        writer.flush().await?;

        let (code, msg) = read_smtp_reply(&mut lines, self.io_timeout).await?;
        let _ = write_cmd(&mut writer, "QUIT").await;

        if (200..300).contains(&code) {
            Ok(RelayOutcome::Delivered { smtp_response: msg })
        } else {
            Ok(classify_non_2xx(code, &msg)
                .unwrap_or(RelayOutcome::TransientFailure { smtp_response: msg }))
        }
    }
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

async fn write_cmd<W: AsyncWrite + Unpin>(writer: &mut W, cmd: &str) -> Result<(), DeliveryError> {
    writer.write_all(cmd.as_bytes()).await?;
    writer.write_all(b"\r\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn read_smtp_reply<R: AsyncBufReadExt + Unpin>(
    lines: &mut tokio::io::Lines<R>,
    io_timeout: Duration,
) -> Result<(u16, String), DeliveryError> {
    loop {
        let last_line = timeout(io_timeout, lines.next_line())
            .await
            .map_err(|_| DeliveryError::TransientFailure("SMTP reply timeout".to_string()))??
            .ok_or_else(|| {
                DeliveryError::TransientFailure("remote MTA closed connection".to_string())
            })?;
        if last_line.len() >= 4 && last_line.as_bytes()[3] == b'-' {
            continue;
        }
        let code = last_line
            .get(0..3)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(421);
        return Ok((code, last_line));
    }
}
