//! RFC 5321 wire framing codec (`SmtpCodec`) with strict anti-smuggling invariants.
//!
//! Enforces:
//! - 1,000-octet line length ceiling (RFC 5321 §4.5.3.1.6).
//! - Strict `<CRLF>` line endings (rejecting bare `<LF>`, bare `<CR>`, and `NUL`).
//! - Byte-level dot-unstuffing (`..` -> `.`) and `<CRLF>.<CRLF>` termination in `DATA` mode.

use bytes::{Buf, Bytes, BytesMut};
use tokio_util::codec::{Decoder, Encoder};

use crate::SmtpError;

/// Maximum SMTP line length in octets including `<CRLF>` (RFC 5321 §4.5.3.1.6).
pub const MAX_SMTP_LINE_LEN: usize = 1000;

/// Framing mode for [`SmtpCodec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecMode {
    /// Reading single-line SMTP commands.
    Command,
    /// Reading dot-stuffed `DATA` payload until `<CRLF>.<CRLF>`.
    Data,
}

/// Decoded frame produced by [`SmtpCodec`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmtpFrame {
    /// A single command line (without trailing `<CRLF>`).
    CommandLine(String),
    /// A single unstuffed `DATA` line (with `<CRLF>` preserved).
    DataLine(Bytes),
    /// End-of-DATA marker (`<CRLF>.<CRLF>` or leading `.<CRLF>`).
    EndOfData,
}

/// `tokio_util::codec` implementation for RFC 5321 SMTP streams.
#[derive(Debug)]
pub struct SmtpCodec {
    mode: CodecMode,
    max_line_len: usize,
    max_message_bytes: usize,
    accumulated_data_bytes: usize,
}

impl SmtpCodec {
    /// Creates a new [`SmtpCodec`] in [`CodecMode::Command`] mode.
    #[must_use]
    pub const fn new(max_message_bytes: usize) -> Self {
        Self {
            mode: CodecMode::Command,
            max_line_len: MAX_SMTP_LINE_LEN,
            max_message_bytes,
            accumulated_data_bytes: 0,
        }
    }

    /// Switches the codec into [`CodecMode::Data`] mode and resets the message byte counter.
    pub fn enter_data_mode(&mut self) {
        self.mode = CodecMode::Data;
        self.accumulated_data_bytes = 0;
    }

    /// Switches the codec back into [`CodecMode::Command`] mode.
    pub fn enter_command_mode(&mut self) {
        self.mode = CodecMode::Command;
        self.accumulated_data_bytes = 0;
    }

    /// Returns the current [`CodecMode`].
    #[must_use]
    pub const fn mode(&self) -> CodecMode {
        self.mode
    }
}

impl Decoder for SmtpCodec {
    type Item = SmtpFrame;
    type Error = SmtpError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        // Scan up to max_line_len bytes for strict <CRLF>, rejecting NUL, bare LF, bare CR.
        let scan_limit = src.len().min(self.max_line_len);
        let mut crlf_pos: Option<usize> = None;

        let mut i = 0usize;
        while i < scan_limit {
            match src[i] {
                0x00 => {
                    return Err(SmtpError::SmugglingViolation);
                }
                b'\n' => {
                    return Err(SmtpError::SmugglingViolation);
                }
                b'\r' => {
                    if i + 1 < src.len() {
                        if src[i + 1] != b'\n' {
                            return Err(SmtpError::SmugglingViolation);
                        }
                        crlf_pos = Some(i);
                        break;
                    }
                    // Wait for the `\n` byte to arrive.
                    return Ok(None);
                }
                _ => {
                    i += 1;
                }
            }
        }

        let Some(pos) = crlf_pos else {
            if src.len() >= self.max_line_len {
                return Err(SmtpError::LineTooLong);
            }
            return Ok(None);
        };

        let line_len_with_crlf = pos + 2;
        if line_len_with_crlf > self.max_line_len {
            return Err(SmtpError::LineTooLong);
        }

        let line_bytes = src.split_to(line_len_with_crlf);
        let without_crlf = &line_bytes[..pos];

        match self.mode {
            CodecMode::Command => {
                let text = std::str::from_utf8(without_crlf)
                    .map_err(|_| SmtpError::SmugglingViolation)?
                    .to_string();
                Ok(Some(SmtpFrame::CommandLine(text)))
            }
            CodecMode::Data => {
                if without_crlf == b"." {
                    self.enter_command_mode();
                    return Ok(Some(SmtpFrame::EndOfData));
                }

                // Dot-unstuffing: leading `..` -> `.`
                let unstuffed = if without_crlf.starts_with(b"..") {
                    &line_bytes[1..]
                } else {
                    &line_bytes[..]
                };

                self.accumulated_data_bytes =
                    self.accumulated_data_bytes.saturating_add(unstuffed.len());
                if self.accumulated_data_bytes > self.max_message_bytes {
                    return Err(SmtpError::MessageTooLarge {
                        max_bytes: self.max_message_bytes,
                    });
                }

                Ok(Some(SmtpFrame::DataLine(Bytes::copy_from_slice(unstuffed))))
            }
        }
    }
}

impl Encoder<String> for SmtpCodec {
    type Error = SmtpError;

    fn encode(&mut self, item: String, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.extend_from_slice(item.as_bytes());
        if !item.ends_with("\r\n") {
            dst.extend_from_slice(b"\r\n");
        }
        Ok(())
    }
}

/// Helper to consume remaining buffered bytes cleanly if needed.
#[allow(dead_code)]
pub(crate) fn clear_buffer(buf: &mut BytesMut) {
    buf.advance(buf.len());
}
