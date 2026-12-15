//! The HTTP/3 SETTINGS that matter to WebTransport (RFC 9114 section 7.2.4).

use crate::code::H3_SETTINGS_ERROR;
use crate::wire::{get_varint, put_varint};
use crate::{Draft, H3Error};

const QPACK_MAX_TABLE_CAPACITY: u64 = 0x1;
const ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const H3_DATAGRAM: u64 = 0x33;
const H3_DATAGRAM_DRAFT04: u64 = 0xff_d277;
const WT_D02: u64 = 0x2b60_3742;
const WT_D16: u64 = 0x2c7c_f000;
const WT_D17: u64 = 0x20b8_933b;
/// More settings than any real peer sends; bounds the duplicate check.
const MAX_SETTINGS: usize = 64;

/// What one side's SETTINGS frame says.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Settings {
    /// Extended CONNECT is allowed.
    pub connect_protocol: bool,
    /// HTTP datagrams are supported.
    pub h3_datagram: bool,
    /// WebTransport draft-02 is offered.
    pub wt_d02: bool,
    /// WebTransport draft-16 is offered.
    pub wt_d16: bool,
    /// WebTransport draft-17 is offered.
    pub wt_d17: bool,
}

impl Settings {
    /// A server offers every draft we speak.
    pub fn server() -> Self {
        Self {
            connect_protocol: true,
            h3_datagram: true,
            wt_d02: true,
            wt_d16: true,
            wt_d17: true,
        }
    }

    /// Our client speaks drafts 16 and 17 only.
    pub fn client() -> Self {
        Self {
            connect_protocol: true,
            h3_datagram: true,
            wt_d02: false,
            wt_d16: true,
            wt_d17: true,
        }
    }

    /// The bytes that open our control stream: stream type 0x00, then a SETTINGS frame.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut body = Vec::new();
        let flags = [
            (ENABLE_CONNECT_PROTOCOL, self.connect_protocol),
            (H3_DATAGRAM, self.h3_datagram),
            (H3_DATAGRAM_DRAFT04, self.h3_datagram),
            (WT_D02, self.wt_d02),
            (WT_D16, self.wt_d16),
            (WT_D17, self.wt_d17),
        ];
        put_varint(&mut body, QPACK_MAX_TABLE_CAPACITY);
        put_varint(&mut body, 0);
        for (id, on) in flags {
            if on {
                put_varint(&mut body, id);
                put_varint(&mut body, 1);
            }
        }
        put_varint(out, 0x00); // control stream
        put_varint(out, 0x04); // SETTINGS
        put_varint(out, body.len() as u64);
        out.extend_from_slice(&body);
    }

    /// Parse the payload of a SETTINGS frame. Unknown settings are ignored.
    pub fn decode(mut payload: &[u8]) -> Result<Self, H3Error> {
        let bad = |why| H3Error::new(H3_SETTINGS_ERROR, why);
        let mut s = Self::default();
        let mut seen = [0u64; MAX_SETTINGS];
        let mut n = 0;
        while !payload.is_empty() {
            let (id, a) = get_varint(payload).ok_or(bad("truncated setting id"))?;
            let (value, b) = get_varint(&payload[a..]).ok_or(bad("truncated setting value"))?;
            payload = &payload[a + b..];
            if seen[..n].contains(&id) {
                return Err(bad("duplicate setting"));
            }
            *seen.get_mut(n).ok_or(bad("too many settings"))? = id;
            n += 1;
            let boolean = || match value {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err(bad("setting must be 0 or 1")),
            };
            match id {
                0x2..=0x5 => return Err(bad("HTTP/2 setting")),
                ENABLE_CONNECT_PROTOCOL => s.connect_protocol = boolean()?,
                H3_DATAGRAM | H3_DATAGRAM_DRAFT04 => s.h3_datagram |= boolean()?,
                WT_D02 => s.wt_d02 = boolean()?,
                WT_D16 => s.wt_d16 = value > 0,
                WT_D17 => s.wt_d17 = value > 0,
                _ => {}
            }
        }
        Ok(s)
    }

    /// Server side: the draft a request with `:protocol = protocol` speaks, given that these
    /// are the client's settings.
    pub fn select(&self, protocol: &str) -> Result<Draft, H3Error> {
        let none = !(self.wt_d02 || self.wt_d16 || self.wt_d17);
        match protocol {
            // A 17-only client need not send the setting (draft-17 section 7.1).
            "webtransport-h3" if self.wt_d17 || none => Ok(Draft::D17),
            "webtransport-h3" if self.wt_d16 => Ok(Draft::D16),
            "webtransport" if self.wt_d02 || none => Ok(Draft::D02),
            _ => Err(H3Error::new(
                crate::code::H3_MESSAGE_ERROR,
                ":protocol does not fit the client's settings",
            )),
        }
    }
}
