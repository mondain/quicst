//! Packet headers (RFC 8999 invariants, RFC 9000 section 17), before header protection is
//! removed: only the fields that are never protected are interpreted.

use crate::{ConnectionId, Error, Reader, Result, VarInt, Writer};

/// QUIC version 1.
pub const VERSION_1: u32 = 1;

/// The kind of a QUIC packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// Long header, carries CRYPTO and ACK frames to start a connection.
    Initial,
    /// Long header, early application data.
    ZeroRtt,
    /// Long header, the rest of the handshake.
    Handshake,
    /// Long header, stateless retry (no packet number, no protection).
    Retry,
    /// Long header with version 0.
    VersionNegotiation,
    /// Short header, 1-RTT application data.
    Short,
}

impl PacketType {
    const fn long_bits(self) -> u8 {
        match self {
            Self::Initial => 0,
            Self::ZeroRtt => 1,
            Self::Handshake => 2,
            _ => 3,
        }
    }
}

/// The fields every QUIC version agrees on (RFC 8999): usable even for versions we do not
/// speak, for example to answer with Version Negotiation.
#[derive(Debug, Clone, Copy)]
pub struct Invariants<'a> {
    /// First byte as received.
    pub first: u8,
    /// Version (0 means Version Negotiation).
    pub version: u32,
    /// Destination connection ID, up to 255 bytes in a non-v1 packet.
    pub dcid: &'a [u8],
    /// Source connection ID.
    pub scid: &'a [u8],
    /// Offset of the first byte after the connection IDs.
    pub rest: usize,
}

/// Parse the version-independent part of a long header. `buf[0]` must have the long form bit.
pub fn parse_invariants(buf: &[u8]) -> Result<Invariants<'_>> {
    let mut r = Reader::new(buf);
    let first = r.u8()?;
    if first & 0x80 == 0 {
        return Err(Error::Invalid("not a long header"));
    }
    let version = r.u32()?;
    let dl = usize::from(r.u8()?);
    let dcid = r.bytes(dl)?;
    let sl = usize::from(r.u8()?);
    let scid = r.bytes(sl)?;
    Ok(Invariants {
        first,
        version,
        dcid,
        scid,
        rest: r.position(),
    })
}

/// A parsed QUIC version 1 header.
#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    /// Packet type.
    pub packet_type: PacketType,
    /// Version (0 for short headers).
    pub version: u32,
    /// Destination connection ID.
    pub dcid: ConnectionId,
    /// Source connection ID (empty for short headers).
    pub scid: ConnectionId,
    /// Token of an Initial, or the retry token of a Retry. Empty otherwise.
    pub token: &'a [u8],
    /// Version Negotiation: the supported-version list (4 bytes each). Retry: the 16-byte
    /// integrity tag. Empty otherwise.
    pub trailer: &'a [u8],
    /// Offset of the (still protected) packet number, for packets that have one.
    pub pn_offset: usize,
    /// Bytes from `pn_offset` to the end of this packet (packet number, payload and AEAD tag).
    pub payload_len: usize,
    /// Total bytes this packet occupies in the datagram. Long header packets may be
    /// coalesced, so the next packet starts here.
    pub packet_len: usize,
}

impl<'a> Header<'a> {
    /// Parse the header at the start of `buf`. `local_cid_len` is the length of the connection
    /// IDs this endpoint issues, needed to find the end of a short header's destination ID.
    pub fn parse(buf: &'a [u8], local_cid_len: usize) -> Result<Self> {
        let first = *buf.first().ok_or(Error::Truncated)?;
        if first & 0x80 == 0 {
            return Self::parse_short(buf, first, local_cid_len);
        }
        let inv = parse_invariants(buf)?;
        if inv.version == 0 {
            if inv.rest + 4 > buf.len() && inv.rest != buf.len() {
                return Err(Error::Truncated);
            }
            let list = &buf[inv.rest..];
            if list.is_empty() || !list.len().is_multiple_of(4) {
                return Err(Error::Invalid("version negotiation list"));
            }
            return Ok(Self {
                packet_type: PacketType::VersionNegotiation,
                version: 0,
                dcid: ConnectionId::new(inv.dcid)?,
                scid: ConnectionId::new(inv.scid)?,
                token: &[],
                trailer: list,
                pn_offset: buf.len(),
                payload_len: 0,
                packet_len: buf.len(),
            });
        }
        if inv.version != VERSION_1 {
            return Err(Error::Invalid("unsupported version"));
        }
        if first & 0x40 == 0 {
            return Err(Error::Invalid("fixed bit not set"));
        }
        let dcid = ConnectionId::new(inv.dcid)?;
        let scid = ConnectionId::new(inv.scid)?;
        let packet_type = match (first >> 4) & 3 {
            0 => PacketType::Initial,
            1 => PacketType::ZeroRtt,
            2 => PacketType::Handshake,
            _ => PacketType::Retry,
        };
        let mut r = Reader::new(buf);
        r.bytes(inv.rest)?;
        if packet_type == PacketType::Retry {
            let rest = r.rest();
            if rest.len() < 16 {
                return Err(Error::Truncated);
            }
            let (token, tag) = rest.split_at(rest.len() - 16);
            return Ok(Self {
                packet_type,
                version: inv.version,
                dcid,
                scid,
                token,
                trailer: tag,
                pn_offset: buf.len(),
                payload_len: 0,
                packet_len: buf.len(),
            });
        }
        let token = if packet_type == PacketType::Initial {
            let n = r.varint_len()?;
            r.bytes(n)?
        } else {
            &[]
        };
        let length = r.varint_len()?;
        let pn_offset = r.position();
        if r.remaining() < length {
            return Err(Error::Truncated);
        }
        // A packet number is 1 to 4 bytes and the AEAD sample needs 4 more plus a 16-byte tag.
        if length < 4 + 16 {
            return Err(Error::Invalid("packet too short"));
        }
        Ok(Self {
            packet_type,
            version: inv.version,
            dcid,
            scid,
            token,
            trailer: &[],
            pn_offset,
            payload_len: length,
            packet_len: pn_offset + length,
        })
    }

    fn parse_short(buf: &'a [u8], first: u8, cid_len: usize) -> Result<Self> {
        if first & 0x40 == 0 {
            return Err(Error::Invalid("fixed bit not set"));
        }
        if cid_len > crate::MAX_CID_LEN {
            return Err(Error::CidTooLong);
        }
        let mut r = Reader::new(buf);
        r.u8()?;
        let dcid = ConnectionId::new(r.bytes(cid_len)?)?;
        let pn_offset = r.position();
        if r.remaining() < 4 + 16 {
            return Err(Error::Invalid("packet too short"));
        }
        Ok(Self {
            packet_type: PacketType::Short,
            version: 0,
            dcid,
            scid: ConnectionId::EMPTY,
            token: &[],
            trailer: &[],
            pn_offset,
            payload_len: r.remaining(),
            packet_len: buf.len(),
        })
    }

    /// Short header only: the spin bit (not protected).
    pub fn spin_bit(first: u8) -> bool {
        first & 0x20 != 0
    }
}

/// Where the patchable and caller-filled parts of a written header are.
#[derive(Debug, Clone, Copy)]
pub struct Layout {
    /// Offset of the 2-byte Length field to patch once the payload size is known
    /// (`None` for short headers).
    pub length_offset: Option<usize>,
    /// Offset at which the caller writes the packet number.
    pub pn_offset: usize,
}

impl Layout {
    /// Fill in the Length field: packet number bytes plus payload plus AEAD tag.
    pub fn patch_length(&self, w: &mut Writer<'_>, length: usize) -> Result<()> {
        let at = self
            .length_offset
            .ok_or(Error::Invalid("short header has no length"))?;
        let mut tmp = [0u8; 2];
        VarInt::try_from(length as u64)?.encode_with_len(2, &mut tmp)?;
        w.patch(at, &tmp)
    }
}

/// Write an Initial, 0-RTT or Handshake header with a 2-byte Length placeholder, up to but
/// not including the packet number. `pn_len` is 1 to 4. `token` is used for Initial only.
pub fn write_long(
    w: &mut Writer<'_>,
    packet_type: PacketType,
    version: u32,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    pn_len: usize,
) -> Result<Layout> {
    if !matches!(
        packet_type,
        PacketType::Initial | PacketType::ZeroRtt | PacketType::Handshake
    ) {
        return Err(Error::Invalid("not a packet with a packet number"));
    }
    if !(1..=4).contains(&pn_len) {
        return Err(Error::Invalid("packet number length"));
    }
    w.u8(0xc0 | (packet_type.long_bits() << 4) | (pn_len as u8 - 1))?;
    w.u32(version)?;
    w.u8(dcid.len() as u8)?;
    w.bytes(dcid.as_slice())?;
    w.u8(scid.len() as u8)?;
    w.bytes(scid.as_slice())?;
    if packet_type == PacketType::Initial {
        w.varint_u64(token.len() as u64)?;
        w.bytes(token)?;
    }
    let length_offset = w.position();
    w.varint_with_len(VarInt::ZERO, 2)?;
    Ok(Layout {
        length_offset: Some(length_offset),
        pn_offset: w.position(),
    })
}

/// Write a short header up to but not including the packet number.
pub fn write_short(
    w: &mut Writer<'_>,
    dcid: &ConnectionId,
    spin: bool,
    key_phase: bool,
    pn_len: usize,
) -> Result<Layout> {
    if !(1..=4).contains(&pn_len) {
        return Err(Error::Invalid("packet number length"));
    }
    w.u8(0x40 | (u8::from(spin) << 5) | (u8::from(key_phase) << 2) | (pn_len as u8 - 1))?;
    w.bytes(dcid.as_slice())?;
    Ok(Layout {
        length_offset: None,
        pn_offset: w.position(),
    })
}

/// Write a Retry packet without its 16-byte integrity tag (RFC 9001 section 5.8 computes it
/// over this prefix, so the crypto layer appends it). `unused` fills the 4 low bits of the
/// first byte, which are unused.
pub fn write_retry(
    w: &mut Writer<'_>,
    version: u32,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    unused: u8,
) -> Result<()> {
    w.u8(0xc0 | (3 << 4) | (unused & 0x0f))?;
    w.u32(version)?;
    w.u8(dcid.len() as u8)?;
    w.bytes(dcid.as_slice())?;
    w.u8(scid.len() as u8)?;
    w.bytes(scid.as_slice())?;
    w.bytes(token)
}

/// Write a Version Negotiation packet. `dcid` and `scid` are the client's SCID and DCID
/// swapped by the caller. `unused` supplies the 7 arbitrary low bits of the first byte.
pub fn write_version_negotiation(
    w: &mut Writer<'_>,
    dcid: &[u8],
    scid: &[u8],
    versions: &[u32],
    unused: u8,
) -> Result<()> {
    if dcid.len() > 255 || scid.len() > 255 {
        return Err(Error::CidTooLong);
    }
    w.u8(0x80 | (unused & 0x7f))?;
    w.u32(0)?;
    w.u8(dcid.len() as u8)?;
    w.bytes(dcid)?;
    w.u8(scid.len() as u8)?;
    w.bytes(scid)?;
    for v in versions {
        w.u32(*v)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    // RFC 9001 appendix A.2: the unprotected client Initial header, packet number 2.
    const A2_HEADER: [u8; 22] = [
        0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
    ];
    const A2_DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    #[test]
    fn parses_rfc9001_a2_initial() {
        let mut datagram = vec![0u8; 1200];
        datagram[..A2_HEADER.len()].copy_from_slice(&A2_HEADER);
        let h = Header::parse(&datagram, 0).unwrap();
        assert_eq!(h.packet_type, PacketType::Initial);
        assert_eq!(h.version, VERSION_1);
        assert_eq!(h.dcid.as_slice(), &A2_DCID);
        assert!(h.scid.is_empty() && h.token.is_empty());
        assert_eq!(h.pn_offset, 18);
        assert_eq!(h.payload_len, 1182);
        assert_eq!(h.packet_len, 1200);
        // The packet number length (4) is in the protected low bits; callers read it after
        // removing header protection.
        assert_eq!(A2_HEADER[0] & 3, 3);
    }

    #[test]
    fn writes_rfc9001_a2_initial_header_byte_for_byte() {
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        let dcid = ConnectionId::new(&A2_DCID).unwrap();
        let layout = write_long(
            &mut w,
            PacketType::Initial,
            VERSION_1,
            &dcid,
            &ConnectionId::EMPTY,
            &[],
            4,
        )
        .unwrap();
        assert_eq!(layout.pn_offset, 18);
        w.bytes(&2u32.to_be_bytes()).unwrap();
        layout.patch_length(&mut w, 1182).unwrap();
        assert_eq!(w.written(), &A2_HEADER);
    }

    #[test]
    fn coalesced_packets_report_where_the_next_starts() {
        let mut datagram = vec![0u8; 300];
        let cid = ConnectionId::new(&[9, 9, 9, 9]).unwrap();
        let mut w = Writer::new(&mut datagram);
        let l = write_long(&mut w, PacketType::Handshake, VERSION_1, &cid, &cid, &[], 2).unwrap();
        w.zeros(98).unwrap();
        l.patch_length(&mut w, 98).unwrap();
        let first_len = w.position();
        let h = Header::parse(&datagram, 4).unwrap();
        assert_eq!(h.packet_type, PacketType::Handshake);
        assert_eq!(h.packet_len, first_len);
        assert!(h.packet_len < datagram.len());
    }

    #[test]
    fn short_header_round_trip() {
        let cid = ConnectionId::new(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        let l = write_short(&mut w, &cid, true, true, 3).unwrap();
        w.zeros(24).unwrap();
        let used = w.position();
        let h = Header::parse(&buf[..used], 8).unwrap();
        assert_eq!(h.packet_type, PacketType::Short);
        assert_eq!(h.dcid, cid);
        assert_eq!(h.pn_offset, l.pn_offset);
        assert!(Header::spin_bit(buf[0]));
        assert_eq!(buf[0], 0x40 | 0x20 | 0x04 | 2);
    }

    #[test]
    fn retry_and_version_negotiation() {
        let a = ConnectionId::new(&[1, 2]).unwrap();
        let b = ConnectionId::new(&[3, 4, 5]).unwrap();
        let mut buf = [0u8; 128];
        let mut w = Writer::new(&mut buf);
        write_retry(&mut w, VERSION_1, &a, &b, b"tok", 0x5).unwrap();
        w.zeros(16).unwrap();
        let n = w.position();
        let h = Header::parse(&buf[..n], 0).unwrap();
        assert_eq!(
            (h.packet_type, h.token, h.trailer.len()),
            (PacketType::Retry, &b"tok"[..], 16)
        );

        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_version_negotiation(&mut w, &[3, 4, 5], &[1, 2], &[VERSION_1, 0xff00_001d], 0x2a)
            .unwrap();
        let n = w.position();
        let h = Header::parse(&buf[..n], 0).unwrap();
        assert_eq!(h.packet_type, PacketType::VersionNegotiation);
        assert_eq!(h.trailer, &[0, 0, 0, 1, 0xff, 0, 0, 0x1d]);
        assert_eq!(h.dcid.as_slice(), &[3, 4, 5]);
    }

    #[test]
    fn malformed_input_is_an_error_never_a_panic() {
        assert_eq!(Header::parse(&[], 8).unwrap_err(), Error::Truncated);
        // Unknown version: invariants still parse, full parse refuses.
        let unknown = [0xc0, 0xde, 0xad, 0xbe, 0xef, 1, 7, 2, 8, 9, 0];
        let inv = parse_invariants(&unknown).unwrap();
        assert_eq!(
            (inv.version, inv.dcid, inv.scid),
            (0xdead_beef, &[7][..], &[8, 9][..])
        );
        assert!(Header::parse(&unknown, 0).is_err());
        // Length field larger than the datagram.
        let mut d = vec![0u8; 40];
        d[..A2_HEADER.len()].copy_from_slice(&A2_HEADER);
        assert!(Header::parse(&d, 0).is_err());
        // Fixed bit clear.
        let mut d = vec![0u8; 1200];
        d[..A2_HEADER.len()].copy_from_slice(&A2_HEADER);
        d[0] &= !0x40;
        assert_eq!(
            Header::parse(&d, 0).unwrap_err(),
            Error::Invalid("fixed bit not set")
        );
        // Every prefix of a valid packet must fail cleanly or parse, never panic.
        let mut d = vec![0u8; 1200];
        d[..A2_HEADER.len()].copy_from_slice(&A2_HEADER);
        for n in 0..d.len().min(60) {
            let _ = Header::parse(&d[..n], 8);
        }
        // Over-long CID in a short header request.
        assert_eq!(
            Header::parse(&[0x40; 40], 21).unwrap_err(),
            Error::CidTooLong
        );
    }
}
