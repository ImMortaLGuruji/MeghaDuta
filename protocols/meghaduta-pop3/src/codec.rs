//! RFC 1939 POP3 line-framing codec.

use bytes::BytesMut;
use tokio_util::codec::Decoder;

use crate::Pop3Error;

/// Maximum POP3 command line length in octets (512 bytes per RFC 2449).
pub const MAX_POP3_LINE_LEN: usize = 512;

/// Line-oriented `tokio_util::codec::Decoder` for POP3 commands.
#[derive(Debug, Default)]
pub struct Pop3Codec {
    max_line_len: usize,
}

impl Pop3Codec {
    /// Creates a new [`Pop3Codec`] with [`MAX_POP3_LINE_LEN`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_line_len: MAX_POP3_LINE_LEN,
        }
    }
}

impl Decoder for Pop3Codec {
    type Item = String;
    type Error = Pop3Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        let limit = src.len().min(self.max_line_len);
        for i in 0..limit {
            if src[i] == b'\0' {
                return Err(Pop3Error::Framing("NUL byte not permitted".to_string()));
            }
            if src[i] == b'\n' {
                let line_end = if i > 0 && src[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                let raw = src.split_to(i + 1);
                let text = std::str::from_utf8(&raw[..line_end])
                    .map_err(|_| Pop3Error::Framing("invalid UTF-8 in command".to_string()))?
                    .to_string();
                return Ok(Some(text));
            }
        }
        if src.len() >= self.max_line_len {
            return Err(Pop3Error::Framing("command line too long".to_string()));
        }
        Ok(None)
    }
}
