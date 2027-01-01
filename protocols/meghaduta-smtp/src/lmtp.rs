//! Optional RFC 2033 Local Mail Transfer Protocol (LMTP) session handler.
//!
//! LMTP replaces `HELO`/`EHLO` with `LHLO` and returns **one final status line per
//! accepted `RCPT TO`** after the terminating `<CRLF>.<CRLF>` in `DATA`, enabling
//! clean separation between edge MTAs and internal MDAs.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, BytesMut};
use meghaduta_domain::{EmailAddress, ForwardPath, Hostname, ReversePath};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use tokio_util::codec::Decoder;

use crate::codec::{SmtpCodec, SmtpFrame};
use crate::SmtpError;

/// Per-recipient delivery verdict returned by an [`LmtpDeliverer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LmtpRecipientStatus {
    /// SMTP/LMTP 3-digit reply code (`250`, `451`, `550`).
    pub code: u16,
    /// RFC 3463 enhanced status code (e.g., `"2.1.5"`).
    pub enhanced_code: &'static str,
    /// Human-readable status text.
    pub message: String,
}

/// Sink trait invoked by [`LmtpSession`] for each accepted recipient upon `DATA` completion.
#[async_trait]
pub trait LmtpDeliverer: Send + Sync {
    /// Returns `true` if `recipient` is a valid local mailbox accepted during `RCPT TO`.
    async fn accept_recipient(&self, recipient: &EmailAddress) -> bool;

    /// Delivers `raw_message` to a single `recipient`, returning its individual status.
    async fn deliver_recipient(
        &self,
        sender: &ReversePath,
        recipient: &EmailAddress,
        raw_message: &[u8],
    ) -> LmtpRecipientStatus;
}

/// Per-connection RFC 2033 LMTP server session.
pub struct LmtpSession {
    hostname: String,
    max_message_bytes: usize,
    inactivity_timeout: Duration,
    deliverer: Arc<dyn LmtpDeliverer>,
}

impl LmtpSession {
    /// Creates a new [`LmtpSession`].
    #[must_use]
    pub fn new(
        hostname: impl Into<String>,
        max_message_bytes: usize,
        inactivity_timeout: Duration,
        deliverer: Arc<dyn LmtpDeliverer>,
    ) -> Self {
        Self {
            hostname: hostname.into(),
            max_message_bytes,
            inactivity_timeout,
            deliverer,
        }
    }

    /// Drives the LMTP session over `stream` until `QUIT` or EOF.
    ///
    /// # Errors
    ///
    /// Returns [`SmtpError`] on framing or I/O failures.
    pub async fn run<S>(&self, stream: &mut S) -> Result<(), SmtpError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut codec = SmtpCodec::new(self.max_message_bytes);
        let mut read_buf = BytesMut::with_capacity(4096);
        let mut greeted = false;
        let mut reverse_path: Option<ReversePath> = None;
        let mut recipients: Vec<ForwardPath> = Vec::new();

        write_line(stream, &format!("220 {} LMTP MeghaDuta", self.hostname)).await?;

        loop {
            let Some(frame) =
                read_frame(stream, &mut codec, &mut read_buf, self.inactivity_timeout).await?
            else {
                return Ok(());
            };
            let SmtpFrame::CommandLine(line) = frame else {
                continue;
            };
            let trimmed = line.trim();
            let (verb_raw, arg_raw) = match trimmed.split_once(' ') {
                Some((v, a)) => (v, a.trim()),
                None => (trimmed, ""),
            };
            match verb_raw.to_ascii_uppercase().as_str() {
                "LHLO" => {
                    if Hostname::parse(arg_raw).is_err() {
                        write_line(stream, "501 5.5.4 invalid LHLO domain").await?;
                        continue;
                    }
                    greeted = true;
                    reverse_path = None;
                    recipients.clear();
                    write_line(stream, &format!("250-{} LMTP", self.hostname)).await?;
                    write_line(stream, "250-PIPELINING").await?;
                    write_line(stream, &format!("250-SIZE {}", self.max_message_bytes)).await?;
                    write_line(stream, "250 8BITMIME").await?;
                }
                "HELO" | "EHLO" => {
                    write_line(stream, "500 5.5.2 LMTP requires LHLO").await?;
                }
                "MAIL" => {
                    if !greeted {
                        write_line(stream, "503 5.5.1 Send LHLO first").await?;
                        continue;
                    }
                    let Some(addr_str) = extract_angle_arg(arg_raw, "FROM:") else {
                        write_line(stream, "501 5.5.4 expected MAIL FROM:<addr>").await?;
                        continue;
                    };
                    if addr_str.is_empty() {
                        reverse_path = Some(ReversePath::Null);
                    } else if let Ok(addr) = EmailAddress::parse(addr_str) {
                        reverse_path = Some(ReversePath::Address(addr));
                    } else {
                        write_line(stream, "501 5.5.4 invalid MAIL FROM address").await?;
                        continue;
                    }
                    recipients.clear();
                    write_line(stream, "250 2.1.0 OK").await?;
                }
                "RCPT" => {
                    if reverse_path.is_none() {
                        write_line(stream, "503 5.5.1 Need MAIL FROM first").await?;
                        continue;
                    }
                    let Some(addr_str) = extract_angle_arg(arg_raw, "TO:") else {
                        write_line(stream, "501 5.5.4 expected RCPT TO:<addr>").await?;
                        continue;
                    };
                    let Ok(addr) = EmailAddress::parse(addr_str) else {
                        write_line(stream, "501 5.5.4 invalid RCPT TO address").await?;
                        continue;
                    };
                    if !self.deliverer.accept_recipient(&addr).await {
                        write_line(stream, "550 5.1.1 Unknown local recipient").await?;
                        continue;
                    }
                    recipients.push(ForwardPath::new(addr));
                    write_line(stream, "250 2.1.5 Recipient OK").await?;
                }
                "DATA" => {
                    if recipients.is_empty() {
                        write_line(stream, "503 5.5.1 Need valid RCPT TO before DATA").await?;
                        continue;
                    }
                    write_line(stream, "354 End data with <CR><LF>.<CR><LF>").await?;
                    codec.enter_data_mode();
                    let mut body = BytesMut::new();
                    loop {
                        let Some(df) =
                            read_frame(stream, &mut codec, &mut read_buf, self.inactivity_timeout)
                                .await?
                        else {
                            return Ok(());
                        };
                        match df {
                            SmtpFrame::DataLine(chunk) => body.put_slice(&chunk),
                            SmtpFrame::EndOfData => break,
                            SmtpFrame::CommandLine(_) => {}
                        }
                    }
                    let raw = body.freeze();
                    let sender = reverse_path.clone().unwrap_or(ReversePath::Null);
                    // RFC 2033 §4.2: emit exactly one status reply per accepted RCPT TO.
                    for rcpt in &recipients {
                        let st = self
                            .deliverer
                            .deliver_recipient(&sender, rcpt.address(), &raw)
                            .await;
                        write_line(
                            stream,
                            &format!("{} {} {}", st.code, st.enhanced_code, st.message),
                        )
                        .await?;
                    }
                    reverse_path = None;
                    recipients.clear();
                }
                "RSET" => {
                    reverse_path = None;
                    recipients.clear();
                    write_line(stream, "250 2.0.0 Reset OK").await?;
                }
                "NOOP" => {
                    write_line(stream, "250 2.0.0 OK").await?;
                }
                "QUIT" => {
                    write_line(stream, &format!("221 2.0.0 {} Bye", self.hostname)).await?;
                    return Ok(());
                }
                _ => {
                    write_line(stream, "500 5.5.2 Command unrecognized").await?;
                }
            }
        }
    }
}

fn extract_angle_arg<'a>(arg: &'a str, prefix: &str) -> Option<&'a str> {
    if arg.len() < prefix.len() || !arg[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    let tok = arg[prefix.len()..].split_whitespace().next()?;
    tok.strip_prefix('<')?.strip_suffix('>')
}

async fn read_frame<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    codec: &mut SmtpCodec,
    read_buf: &mut BytesMut,
    inactivity_timeout: Duration,
) -> Result<Option<SmtpFrame>, SmtpError> {
    loop {
        if let Some(frame) = codec.decode(read_buf)? {
            return Ok(Some(frame));
        }
        match timeout(inactivity_timeout, stream.read_buf(read_buf)).await {
            Ok(Ok(0)) | Err(_) => return Ok(None),
            Ok(Ok(_)) => {}
            Ok(Err(err)) => return Err(SmtpError::Io(err)),
        }
    }
}

async fn write_line<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> Result<(), SmtpError> {
    stream.write_all(line.as_bytes()).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    struct TestDeliverer;

    #[async_trait]
    impl LmtpDeliverer for TestDeliverer {
        async fn accept_recipient(&self, _recipient: &EmailAddress) -> bool {
            true
        }
        async fn deliver_recipient(
            &self,
            _sender: &ReversePath,
            recipient: &EmailAddress,
            _raw_message: &[u8],
        ) -> LmtpRecipientStatus {
            if recipient.local_part() == "full" {
                LmtpRecipientStatus {
                    code: 452,
                    enhanced_code: "4.2.2",
                    message: "Mailbox over quota".to_string(),
                }
            } else {
                LmtpRecipientStatus {
                    code: 250,
                    enhanced_code: "2.1.5",
                    message: format!("Delivered to {}", recipient.local_part()),
                }
            }
        }
    }

    #[tokio::test]
    async fn lmtp_returns_per_recipient_status_after_data() -> Result<(), SmtpError> {
        let session = LmtpSession::new(
            "mda.local",
            1024 * 1024,
            Duration::from_secs(5),
            Arc::new(TestDeliverer),
        );
        let (mut client, mut server) = tokio::io::duplex(4096);
        let task = tokio::spawn(async move { session.run(&mut server).await });

        let (r, mut w) = tokio::io::split(&mut client);
        let mut lines = BufReader::new(r).lines();
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("220 "));

        // EHLO must be rejected on LMTP
        w.write_all(b"EHLO mta.local\r\n").await?;
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("500 "));

        w.write_all(b"LHLO mta.local\r\n").await?;
        loop {
            if lines
                .next_line()
                .await?
                .unwrap_or_default()
                .starts_with("250 ")
            {
                break;
            }
        }
        w.write_all(b"MAIL FROM:<sender@example.org>\r\n").await?;
        let _ = lines.next_line().await?;
        w.write_all(b"RCPT TO:<alice@local.test>\r\n").await?;
        let _ = lines.next_line().await?;
        w.write_all(b"RCPT TO:<full@local.test>\r\n").await?;
        let _ = lines.next_line().await?;
        w.write_all(b"DATA\r\n").await?;
        let _ = lines.next_line().await?;
        w.write_all(b"Subject: LMTP\r\n\r\nhello\r\n.\r\n").await?;

        // Two distinct replies: 250 for alice, 452 for full!
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("250 2.1.5 Delivered to alice"));
        assert!(lines
            .next_line()
            .await?
            .unwrap_or_default()
            .starts_with("452 4.2.2 Mailbox over quota"));

        w.write_all(b"QUIT\r\n").await?;
        let _ = task.await;
        Ok(())
    }
}
