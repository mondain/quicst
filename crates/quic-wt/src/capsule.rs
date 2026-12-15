//! Capsules on the CONNECT stream (RFC 9297 section 3.2).

use crate::H3Error;
use crate::code::{H3_EXCESSIVE_LOAD, H3_MESSAGE_ERROR};
use crate::wire::{get_varint, put_varint};

const CLOSE: u64 = 0x2843;
const DRAIN: u64 = 0x78ae;
const MAX_REASON: usize = 1024;
/// Largest capsule we buffer.
const MAX_CAPSULE: u64 = 16 * 1024;

/// A capsule read from, or written to, the CONNECT stream.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Capsule {
    /// The session is closed.
    Close {
        /// The application close code.
        code: u32,
        /// The reason, for logs.
        reason: String,
    },
    /// The sender is about to close the session.
    Drain,
    /// A capsule type we do not know; it is ignored.
    Unknown,
}

impl Capsule {
    /// Append the capsule. A close reason is cut to 1024 bytes on a character boundary.
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Capsule::Close { code, reason } => {
                let mut n = reason.len().min(MAX_REASON);
                while !reason.is_char_boundary(n) {
                    n -= 1;
                }
                put_varint(out, CLOSE);
                put_varint(out, 4 + n as u64);
                out.extend_from_slice(&code.to_be_bytes());
                out.extend_from_slice(&reason.as_bytes()[..n]);
            }
            Capsule::Drain => {
                put_varint(out, DRAIN);
                put_varint(out, 0);
            }
            Capsule::Unknown => {}
        }
    }

    /// The capsule at the start of `buf` and its length; `None` if more bytes are needed.
    pub fn decode(buf: &[u8]) -> Result<Option<(Self, usize)>, H3Error> {
        let Some((kind, a)) = get_varint(buf) else {
            return Ok(None);
        };
        let Some((len, b)) = get_varint(&buf[a..]) else {
            return Ok(None);
        };
        if len > MAX_CAPSULE {
            return Err(H3Error::new(H3_EXCESSIVE_LOAD, "capsule too large"));
        }
        let end = a + b + len as usize;
        let Some(body) = buf.get(a + b..end) else {
            return Ok(None);
        };
        let capsule = match kind {
            CLOSE => {
                let bad = H3Error::new(H3_MESSAGE_ERROR, "bad close capsule");
                let (code, reason) = body.split_first_chunk::<4>().ok_or(bad)?;
                if reason.len() > MAX_REASON {
                    return Err(bad);
                }
                Capsule::Close {
                    code: u32::from_be_bytes(*code),
                    reason: String::from_utf8_lossy(reason).into_owned(),
                }
            }
            DRAIN => Capsule::Drain,
            _ => Capsule::Unknown,
        };
        Ok(Some((capsule, end)))
    }
}
