//! Transport parameters (RFC 9000 section 18, RFC 9221 section 3).

use crate::{ConnectionId, Error, Reader, Result, VarInt, Writer};

const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const MAX_IDLE_TIMEOUT: u64 = 0x01;
const STATELESS_RESET_TOKEN: u64 = 0x02;
const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const INITIAL_MAX_DATA: u64 = 0x04;
const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const ACK_DELAY_EXPONENT: u64 = 0x0a;
const MAX_ACK_DELAY: u64 = 0x0b;
const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const PREFERRED_ADDRESS: u64 = 0x0d;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const INITIAL_MAX_PATH_ID: u64 = 0x3e;
/// draft-ietf-quic-reliable-stream-reset: the sender understands RESET_STREAM_AT. The id from
/// -09 on, and the one -07 used; deployed peers send either, so we send both and accept either.
const RESET_STREAM_AT: u64 = 0x1d;
const RESET_STREAM_AT_DRAFT07: u64 = 0x0017_f758_6d2c_b571;

/// The server's preferred address (RFC 9000 section 18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreferredAddress {
    /// IPv4 address (all zero if absent).
    pub ipv4: [u8; 4],
    /// IPv4 port.
    pub ipv4_port: u16,
    /// IPv6 address (all zero if absent).
    pub ipv6: [u8; 16],
    /// IPv6 port.
    pub ipv6_port: u16,
    /// Connection ID to use at the preferred address (1 to 20 bytes).
    pub cid: ConnectionId,
    /// Stateless reset token for that ID.
    pub reset_token: [u8; 16],
}

/// Transport parameters. `None` means the parameter was absent, so its default applies; the
/// accessor methods return the effective values. Unknown parameters are skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct TransportParams {
    /// Server only: the DCID of the client's first Initial.
    pub original_destination_connection_id: Option<ConnectionId>,
    /// Idle timeout in milliseconds; 0 or absent disables it.
    pub max_idle_timeout: Option<VarInt>,
    /// Server only.
    pub stateless_reset_token: Option<[u8; 16]>,
    /// Largest UDP payload the sender accepts (at least 1200).
    pub max_udp_payload_size: Option<VarInt>,
    /// Connection-level flow control limit.
    pub initial_max_data: Option<VarInt>,
    /// Stream limit for bidirectional streams the sender opened.
    pub initial_max_stream_data_bidi_local: Option<VarInt>,
    /// Stream limit for bidirectional streams the peer opened.
    pub initial_max_stream_data_bidi_remote: Option<VarInt>,
    /// Stream limit for unidirectional streams.
    pub initial_max_stream_data_uni: Option<VarInt>,
    /// Number of bidirectional streams the peer may open (at most 2^60).
    pub initial_max_streams_bidi: Option<VarInt>,
    /// Number of unidirectional streams the peer may open (at most 2^60).
    pub initial_max_streams_uni: Option<VarInt>,
    /// ACK delay exponent (at most 20).
    pub ack_delay_exponent: Option<u8>,
    /// Maximum ACK delay in milliseconds (below 2^14).
    pub max_ack_delay: Option<VarInt>,
    /// The sender will not migrate.
    pub disable_active_migration: bool,
    /// Server only.
    pub preferred_address: Option<PreferredAddress>,
    /// Connection IDs the sender will store (at least 2).
    pub active_connection_id_limit: Option<VarInt>,
    /// The sender's first source connection ID.
    pub initial_source_connection_id: Option<ConnectionId>,
    /// Server only: the SCID of a Retry it sent.
    pub retry_source_connection_id: Option<ConnectionId>,
    /// DATAGRAM support: the largest frame the sender accepts (RFC 9221).
    pub max_datagram_frame_size: Option<VarInt>,
    /// The sender accepts RESET_STREAM_AT frames (reliable stream reset).
    pub reset_stream_at: bool,
    /// Multipath support: the highest path ID the sender accepts to begin with, at most
    /// [`MAX_PATH_ID`] (RFC 10069).
    pub initial_max_path_id: Option<VarInt>,
}

/// Largest path ID there can be: 32 bits of it go into the packet nonce (RFC 10069 section 2.4).
pub const MAX_PATH_ID: u64 = (1 << 32) - 1;

impl TransportParams {
    /// Effective max UDP payload size (default 65527).
    pub fn effective_max_udp_payload_size(&self) -> u64 {
        self.max_udp_payload_size.map_or(65527, VarInt::get)
    }
    /// Effective ACK delay exponent (default 3).
    pub fn effective_ack_delay_exponent(&self) -> u8 {
        self.ack_delay_exponent.unwrap_or(3)
    }
    /// Effective max ACK delay in milliseconds (default 25).
    pub fn effective_max_ack_delay(&self) -> u64 {
        self.max_ack_delay.map_or(25, VarInt::get)
    }
    /// Effective connection ID limit (default 2).
    pub fn effective_active_connection_id_limit(&self) -> u64 {
        self.active_connection_id_limit.map_or(2, VarInt::get)
    }

    /// Parse the parameter list in a `quic_transport_parameters` extension.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let mut r = Reader::new(buf);
        let mut p = Self::default();
        let mut seen = SeenSet::default();
        while !r.is_empty() {
            let id = r.varint()?.get();
            let len = r.varint_len()?;
            let value = r.bytes(len)?;
            if !seen.insert(id) {
                return Err(Error::Invalid("duplicate transport parameter"));
            }
            let mut v = Reader::new(value);
            match id {
                ORIGINAL_DESTINATION_CONNECTION_ID => {
                    p.original_destination_connection_id = Some(ConnectionId::new(value)?)
                }
                MAX_IDLE_TIMEOUT => p.max_idle_timeout = Some(whole(&mut v)?),
                STATELESS_RESET_TOKEN => p.stateless_reset_token = Some(token(value)?),
                MAX_UDP_PAYLOAD_SIZE => {
                    let n = whole(&mut v)?;
                    if n.get() < 1200 {
                        return Err(Error::Invalid("max_udp_payload_size below 1200"));
                    }
                    p.max_udp_payload_size = Some(n);
                }
                INITIAL_MAX_DATA => p.initial_max_data = Some(whole(&mut v)?),
                INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                    p.initial_max_stream_data_bidi_local = Some(whole(&mut v)?)
                }
                INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                    p.initial_max_stream_data_bidi_remote = Some(whole(&mut v)?)
                }
                INITIAL_MAX_STREAM_DATA_UNI => p.initial_max_stream_data_uni = Some(whole(&mut v)?),
                INITIAL_MAX_STREAMS_BIDI => p.initial_max_streams_bidi = Some(streams(&mut v)?),
                INITIAL_MAX_STREAMS_UNI => p.initial_max_streams_uni = Some(streams(&mut v)?),
                ACK_DELAY_EXPONENT => {
                    let n = whole(&mut v)?.get();
                    if n > 20 {
                        return Err(Error::Invalid("ack_delay_exponent above 20"));
                    }
                    p.ack_delay_exponent = Some(n as u8);
                }
                MAX_ACK_DELAY => {
                    let n = whole(&mut v)?;
                    if n.get() >= 1 << 14 {
                        return Err(Error::Invalid("max_ack_delay at or above 2^14"));
                    }
                    p.max_ack_delay = Some(n);
                }
                DISABLE_ACTIVE_MIGRATION => {
                    if !value.is_empty() {
                        return Err(Error::Invalid("disable_active_migration has a value"));
                    }
                    p.disable_active_migration = true;
                }
                PREFERRED_ADDRESS => p.preferred_address = Some(preferred(value)?),
                ACTIVE_CONNECTION_ID_LIMIT => {
                    let n = whole(&mut v)?;
                    if n.get() < 2 {
                        return Err(Error::Invalid("active_connection_id_limit below 2"));
                    }
                    p.active_connection_id_limit = Some(n);
                }
                INITIAL_SOURCE_CONNECTION_ID => {
                    p.initial_source_connection_id = Some(ConnectionId::new(value)?)
                }
                RETRY_SOURCE_CONNECTION_ID => {
                    p.retry_source_connection_id = Some(ConnectionId::new(value)?)
                }
                MAX_DATAGRAM_FRAME_SIZE => p.max_datagram_frame_size = Some(whole(&mut v)?),
                RESET_STREAM_AT | RESET_STREAM_AT_DRAFT07 => {
                    if !value.is_empty() {
                        return Err(Error::Invalid("reset_stream_at has a value"));
                    }
                    p.reset_stream_at = true;
                }
                INITIAL_MAX_PATH_ID => {
                    let n = whole(&mut v)?;
                    if n.get() > MAX_PATH_ID {
                        return Err(Error::Invalid("initial_max_path_id above 2^32 - 1"));
                    }
                    p.initial_max_path_id = Some(n);
                }
                _ => {} // unknown and reserved (grease) parameters are ignored
            }
        }
        Ok(p)
    }

    /// Write every parameter that is set.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<()> {
        if let Some(c) = &self.original_destination_connection_id {
            raw(w, ORIGINAL_DESTINATION_CONNECTION_ID, c.as_slice())?;
        }
        int(w, MAX_IDLE_TIMEOUT, self.max_idle_timeout)?;
        if let Some(t) = &self.stateless_reset_token {
            raw(w, STATELESS_RESET_TOKEN, t)?;
        }
        int(w, MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size)?;
        int(w, INITIAL_MAX_DATA, self.initial_max_data)?;
        int(
            w,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        )?;
        int(
            w,
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        )?;
        int(
            w,
            INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        )?;
        int(w, INITIAL_MAX_STREAMS_BIDI, self.initial_max_streams_bidi)?;
        int(w, INITIAL_MAX_STREAMS_UNI, self.initial_max_streams_uni)?;
        int(
            w,
            ACK_DELAY_EXPONENT,
            self.ack_delay_exponent
                .map(|e| VarInt::from_u32(u32::from(e))),
        )?;
        int(w, MAX_ACK_DELAY, self.max_ack_delay)?;
        if self.disable_active_migration {
            raw(w, DISABLE_ACTIVE_MIGRATION, &[])?;
        }
        if let Some(a) = &self.preferred_address {
            let mut tmp = [0u8; 4 + 2 + 16 + 2 + 1 + crate::MAX_CID_LEN + 16];
            let mut t = Writer::new(&mut tmp);
            t.bytes(&a.ipv4)?;
            t.u16(a.ipv4_port)?;
            t.bytes(&a.ipv6)?;
            t.u16(a.ipv6_port)?;
            t.u8(a.cid.len() as u8)?;
            t.bytes(a.cid.as_slice())?;
            t.bytes(&a.reset_token)?;
            raw(w, PREFERRED_ADDRESS, t.written())?;
        }
        int(
            w,
            ACTIVE_CONNECTION_ID_LIMIT,
            self.active_connection_id_limit,
        )?;
        if let Some(c) = &self.initial_source_connection_id {
            raw(w, INITIAL_SOURCE_CONNECTION_ID, c.as_slice())?;
        }
        if let Some(c) = &self.retry_source_connection_id {
            raw(w, RETRY_SOURCE_CONNECTION_ID, c.as_slice())?;
        }
        int(w, MAX_DATAGRAM_FRAME_SIZE, self.max_datagram_frame_size)?;
        if self.reset_stream_at {
            raw(w, RESET_STREAM_AT, &[])?;
            raw(w, RESET_STREAM_AT_DRAFT07, &[])?;
        }
        int(w, INITIAL_MAX_PATH_ID, self.initial_max_path_id)?;
        Ok(())
    }
}

fn raw(w: &mut Writer<'_>, id: u64, value: &[u8]) -> Result<()> {
    w.varint_u64(id)?;
    w.varint_u64(value.len() as u64)?;
    w.bytes(value)
}

fn int(w: &mut Writer<'_>, id: u64, value: Option<VarInt>) -> Result<()> {
    let Some(v) = value else { return Ok(()) };
    w.varint_u64(id)?;
    w.varint_u64(v.size() as u64)?;
    w.varint(v)
}

/// A value that is exactly one varint filling the whole parameter.
fn whole(v: &mut Reader<'_>) -> Result<VarInt> {
    let n = v.varint()?;
    if !v.is_empty() {
        return Err(Error::Invalid("trailing bytes in transport parameter"));
    }
    Ok(n)
}

fn streams(v: &mut Reader<'_>) -> Result<VarInt> {
    let n = whole(v)?;
    if n.get() > 1 << 60 {
        return Err(Error::Invalid("stream limit above 2^60"));
    }
    Ok(n)
}

fn token(value: &[u8]) -> Result<[u8; 16]> {
    value
        .try_into()
        .map_err(|_| Error::Invalid("stateless_reset_token must be 16 bytes"))
}

fn preferred(value: &[u8]) -> Result<PreferredAddress> {
    let mut r = Reader::new(value);
    let mut ipv4 = [0u8; 4];
    ipv4.copy_from_slice(r.bytes(4)?);
    let ipv4_port = r.u16()?;
    let mut ipv6 = [0u8; 16];
    ipv6.copy_from_slice(r.bytes(16)?);
    let ipv6_port = r.u16()?;
    let len = usize::from(r.u8()?);
    if !(1..=crate::MAX_CID_LEN).contains(&len) {
        return Err(Error::Invalid("preferred_address connection ID length"));
    }
    let cid = ConnectionId::new(r.bytes(len)?)?;
    let reset_token = token(r.bytes(16)?)?;
    if !r.is_empty() {
        return Err(Error::Invalid("trailing bytes in preferred_address"));
    }
    Ok(PreferredAddress {
        ipv4,
        ipv4_port,
        ipv6,
        ipv6_port,
        cid,
        reset_token,
    })
}

/// Duplicate detection for the parameters we know, without allocation. Ids of 64 and up are
/// tracked in a small fixed table; a peer sending more distinct unknown ids than fit is
/// still checked for duplicates among the first ones, which is all RFC 9000 asks of known
/// parameters.
#[derive(Default)]
struct SeenSet {
    known: u64,
    unknown: [u64; 8],
    unknown_len: usize,
}

impl SeenSet {
    fn insert(&mut self, id: u64) -> bool {
        if id < u64::from(u64::BITS) {
            let bit = 1u64 << id;
            let fresh = self.known & bit == 0;
            self.known |= bit;
            return fresh;
        }
        if self.unknown[..self.unknown_len].contains(&id) {
            return false;
        }
        if self.unknown_len < self.unknown.len() {
            self.unknown[self.unknown_len] = id;
            self.unknown_len += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn v(x: u64) -> VarInt {
        VarInt::new(x).unwrap()
    }

    fn all_set() -> TransportParams {
        TransportParams {
            original_destination_connection_id: Some(
                ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap(),
            ),
            max_idle_timeout: Some(v(30_000)),
            stateless_reset_token: Some([9; 16]),
            max_udp_payload_size: Some(v(1452)),
            initial_max_data: Some(v(10 << 20)),
            initial_max_stream_data_bidi_local: Some(v(1 << 20)),
            initial_max_stream_data_bidi_remote: Some(v(1 << 20)),
            initial_max_stream_data_uni: Some(v(1 << 18)),
            initial_max_streams_bidi: Some(v(100)),
            initial_max_streams_uni: Some(v(1 << 60)),
            ack_delay_exponent: Some(5),
            max_ack_delay: Some(v(25)),
            disable_active_migration: true,
            preferred_address: Some(PreferredAddress {
                ipv4: [127, 0, 0, 1],
                ipv4_port: 4433,
                ipv6: [0; 16],
                ipv6_port: 0,
                cid: ConnectionId::new(&[0xaa; 8]).unwrap(),
                reset_token: [3; 16],
            }),
            active_connection_id_limit: Some(v(8)),
            initial_source_connection_id: Some(ConnectionId::new(&[0xbb; 4]).unwrap()),
            retry_source_connection_id: Some(ConnectionId::new(&[0xcc; 4]).unwrap()),
            max_datagram_frame_size: Some(v(65_535)),
            reset_stream_at: true,
            initial_max_path_id: Some(v(3)),
        }
    }

    #[test]
    fn full_set_round_trips() {
        let p = all_set();
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf);
        p.encode(&mut w).unwrap();
        let n = w.position();
        assert_eq!(TransportParams::parse(&buf[..n]).unwrap(), p);
    }

    #[test]
    fn reset_stream_at_is_accepted_under_either_codepoint() {
        // 0x1d, then the draft-07 id 0x17f7586d2cb571; each with an empty value.
        let current = [0x1d, 0x00];
        let draft07 = [0xc0, 0x17, 0xf7, 0x58, 0x6d, 0x2c, 0xb5, 0x71, 0x00];
        for bytes in [&current[..], &draft07[..]] {
            assert!(TransportParams::parse(bytes).unwrap().reset_stream_at);
        }
        // A value is an error under either id.
        assert!(TransportParams::parse(&[0x1d, 0x01, 0x00]).is_err());
        let mut bad = draft07.to_vec();
        *bad.last_mut().unwrap() = 1;
        bad.push(0);
        assert!(TransportParams::parse(&bad).is_err());
    }

    #[test]
    fn reset_stream_at_is_sent_under_both() {
        let p = TransportParams {
            reset_stream_at: true,
            ..TransportParams::default()
        };
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        p.encode(&mut w).unwrap();
        let n = w.position();
        assert_eq!(
            &buf[..n],
            &[
                0x1d, 0x00, 0xc0, 0x17, 0xf7, 0x58, 0x6d, 0x2c, 0xb5, 0x71, 0x00
            ]
        );
    }

    #[test]
    fn defaults_apply_when_absent() {
        let p = TransportParams::parse(&[]).unwrap();
        assert_eq!(p, TransportParams::default());
        assert_eq!(p.effective_max_udp_payload_size(), 65527);
        assert_eq!(p.effective_ack_delay_exponent(), 3);
        assert_eq!(p.effective_max_ack_delay(), 25);
        assert_eq!(p.effective_active_connection_id_limit(), 2);
    }

    #[test]
    fn unknown_and_grease_parameters_are_skipped() {
        // id 0x2a0a (grease-like), length 3, then initial_max_data = 7.
        let bytes = [0x6a, 0x0a, 0x03, 1, 2, 3, 0x04, 0x01, 0x07];
        let p = TransportParams::parse(&bytes).unwrap();
        assert_eq!(p.initial_max_data, Some(v(7)));
    }

    #[test]
    fn invalid_values_are_rejected() {
        let enc = |id: u8, value: &[u8]| {
            let mut out: Vec<u8> = std::vec![id, value.len() as u8];
            out.extend_from_slice(value);
            out
        };
        // max_udp_payload_size 1199
        assert!(TransportParams::parse(&enc(0x03, &[0x44, 0xaf])).is_err());
        // ack_delay_exponent 21
        assert!(TransportParams::parse(&enc(0x0a, &[21])).is_err());
        // max_ack_delay 2^14
        assert!(TransportParams::parse(&enc(0x0b, &[0x80, 0, 0x40, 0])).is_err());
        // active_connection_id_limit 1
        assert!(TransportParams::parse(&enc(0x0e, &[1])).is_err());
        // disable_active_migration with a value
        assert!(TransportParams::parse(&enc(0x0c, &[0])).is_err());
        // short stateless reset token
        assert!(TransportParams::parse(&enc(0x02, &[0; 15])).is_err());
        // too many streams
        let mut big = [0u8; 8];
        big.copy_from_slice(&(((1u64 << 60) + 1) | 0xc000_0000_0000_0000).to_be_bytes());
        assert!(TransportParams::parse(&enc(0x08, &big)).is_err());
        // value with trailing bytes
        assert!(TransportParams::parse(&enc(0x04, &[1, 2])).is_err());
        // CID longer than 20 bytes
        assert!(TransportParams::parse(&enc(0x0f, &[0; 21])).is_err());
    }

    #[test]
    fn duplicates_and_truncation_are_rejected() {
        assert_eq!(
            TransportParams::parse(&[0x04, 0x01, 0x01, 0x04, 0x01, 0x02]).unwrap_err(),
            Error::Invalid("duplicate transport parameter")
        );
        // duplicate unknown id as well
        assert!(TransportParams::parse(&[0x50, 0x00, 0x00, 0x50, 0x00, 0x00]).is_err());
        // declared length runs past the end
        assert_eq!(
            TransportParams::parse(&[0x04, 0x05, 0x01]).unwrap_err(),
            Error::Truncated
        );
        assert_eq!(
            TransportParams::parse(&[0x04]).unwrap_err(),
            Error::Truncated
        );
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut x: u64 = 0xdead_beef_cafe_f00d;
        let mut buf = [0u8; 64];
        for _ in 0..50_000 {
            for b in buf.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x >> 32) as u8;
            }
            let _ = TransportParams::parse(&buf[..(x % 64) as usize]);
        }
    }

    /// RFC 10069 section 2.1.
    #[test]
    fn initial_max_path_id_is_bounded() {
        let parse = |value: &[u8]| {
            let mut b = std::vec![0x3e, value.len() as u8];
            b.extend(value);
            TransportParams::parse(&b).map(|p| p.initial_max_path_id)
        };
        assert_eq!(
            TransportParams::parse(&[]).unwrap().initial_max_path_id,
            None
        );
        assert_eq!(parse(&[0]).unwrap(), Some(v(0)));
        assert_eq!(
            parse(&[0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]).unwrap(),
            Some(v(crate::MAX_PATH_ID))
        );
        assert!(parse(&[0xc0, 0, 0, 1, 0, 0, 0, 0]).is_err(), "2^32");
        assert!(parse(&[1, 1]).is_err(), "trailing bytes");
        assert!(parse(&[]).is_err(), "no value");
        // Sent twice, behind enough unknown parameters to fill the table of those.
        let mut b: Vec<u8> = (0..10u8).flat_map(|i| [0x40, 0x50 + i, 0]).collect();
        b.extend([0x3e, 1, 1, 0x3e, 1, 1]);
        assert!(TransportParams::parse(&b).is_err(), "duplicate");
    }
}
