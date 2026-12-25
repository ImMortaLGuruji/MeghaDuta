//! RFC 9051 IMAP4rev2 line-framing codec.

use bytes::BytesMut;
use tokio_util::codec::Decoder;

use crate::ImapError;

/// Maximum IMAP command line length in octets (8 KB).
pub const MAX_IMAP_LINE_LEN: usize = 8192;

/// Line-oriented `tokio_util::codec::Decoder` for IMAP4rev2 commands.
#[derive(Debug, Default)]
pub struct ImapCodec {
    max_line_len: usize,
}

impl ImapCodec {
    /// Creates a new [`ImapCodec`] with [`MAX_IMAP_LINE_LEN`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_line_len: MAX_IMAP_LINE_LEN,
        }
    }
}

impl Decoder for ImapCodec {
    type Item = String;
    type Error = ImapError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let limit = src.len().min(self.max_line_len);
        for i in 0..limit {
            if src[i] == b'\0' {
                return Err(ImapError::Framing("NUL byte not permitted".to_string()));
            }
            if src[i] == b'\n' {
                let line_end = if i > 0 && src[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                let raw = src.split_to(i + 1);
                let text = std::str::from_utf8(&raw[..line_end])
                    .map_err(|_| ImapError::Framing("invalid UTF-8 in command".to_string()))?
                    .to_string();
                return Ok(Some(text));
            }
        }
        if src.len() >= self.max_line_len {
            return Err(ImapError::Framing("command line too long".to_string()));
        }
        Ok(None)
    }
}
