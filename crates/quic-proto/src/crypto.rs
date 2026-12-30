//! One seam over two key sources: our own `quicst-crypto` (used for Initial packets) and the
//! TLS library's keys (Handshake and 1-RTT, whose secrets stay inside the TLS stack).

use rustls::quic as tls;

/// Packet protection failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoError;

pub enum PacketKey {
    Own(Box<quicst_crypto::PacketKey>),
    Tls(Box<dyn tls::PacketKey>),
}

pub enum HeaderKey {
    Own(Box<quicst_crypto::HeaderKey>),
    Tls(Box<dyn tls::HeaderProtectionKey>),
}

/// Keys for one direction at one encryption level.
pub struct DirKeys {
    pub packet: PacketKey,
    pub header: HeaderKey,
}

pub const TAG_LEN: usize = 16;

impl PacketKey {
    /// How many packets may be protected with this key before it must be replaced (RFC 9001
    /// section 6.6, "confidentiality limit").
    pub fn confidentiality_limit(&self) -> u64 {
        match self {
            PacketKey::Own(_) => 1 << 23,
            PacketKey::Tls(k) => k.confidentiality_limit(),
        }
    }

    /// How many packets may fail authentication under this key before the connection must
    /// close ("integrity limit").
    pub fn integrity_limit(&self) -> u64 {
        match self {
            PacketKey::Own(_) => 1 << 36,
            PacketKey::Tls(k) => k.integrity_limit(),
        }
    }

    /// Verify and decrypt `buf[header_len..]` in place; returns the plaintext length. The path
    /// is part of the nonce (RFC 10069 section 2.4); path 0 gives the plain RFC 9001 nonce.
    pub fn open(
        &self,
        path: u32,
        pn: u64,
        buf: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError> {
        match self {
            // Our own keys protect Initial packets, which exist on path 0 only.
            PacketKey::Own(_) if path != 0 => Err(CryptoError),
            PacketKey::Own(k) => k
                .open_in_place(pn, buf, header_len)
                .map_err(|_| CryptoError),
            PacketKey::Tls(k) => {
                if buf.len() < header_len + TAG_LEN {
                    return Err(CryptoError);
                }
                let (header, rest) = buf.split_at_mut(header_len);
                open_tls(k.as_ref(), path, pn, header, rest)
            }
        }
    }
}

/// [`PacketKey::open`] for a key of the TLS library that is not installed yet.
pub fn open_tls(
    k: &dyn tls::PacketKey,
    path: u32,
    pn: u64,
    header: &[u8],
    rest: &mut [u8],
) -> Result<usize, CryptoError> {
    match path {
        0 => k.decrypt_in_place(pn, header, rest),
        _ => k.decrypt_in_place_for_path(path, pn, header, rest),
    }
    .map(|p| p.len())
    .map_err(|_| CryptoError)
}

impl DirKeys {
    pub fn from_tls(k: tls::DirectionalKeys) -> Self {
        Self {
            packet: PacketKey::Tls(k.packet),
            header: HeaderKey::Tls(k.header),
        }
    }

    pub fn from_own(k: quicst_crypto::Keys) -> Self {
        let quicst_crypto::Keys { packet, header, .. } = k;
        Self {
            packet: PacketKey::Own(Box::new(packet)),
            header: HeaderKey::Own(Box::new(header)),
        }
    }

    /// Encrypt `buf[header_len..header_len + payload_len]` in place and append the tag.
    /// `buf[..header_len]` is the unprotected header. Returns the packet length.
    pub fn seal(
        &self,
        path: u32,
        pn: u64,
        buf: &mut [u8],
        header_len: usize,
        payload_len: usize,
    ) -> Result<usize, CryptoError> {
        match &self.packet {
            PacketKey::Own(_) if path != 0 => Err(CryptoError),
            PacketKey::Own(k) => k
                .seal_in_place(pn, buf, header_len, payload_len)
                .map_err(|_| CryptoError),
            PacketKey::Tls(k) => {
                let total = header_len + payload_len + TAG_LEN;
                if buf.len() < total {
                    return Err(CryptoError);
                }
                let (header, rest) = buf.split_at_mut(header_len);
                let body = &mut rest[..payload_len];
                let tag = match path {
                    0 => k.encrypt_in_place(pn, header, body),
                    _ => k.encrypt_in_place_for_path(path, pn, header, body),
                }
                .map_err(|_| CryptoError)?;
                rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());
                Ok(total)
            }
        }
    }

    /// Verify and decrypt `buf[header_len..]` in place; returns the plaintext length.
    pub fn open(
        &self,
        path: u32,
        pn: u64,
        buf: &mut [u8],
        header_len: usize,
    ) -> Result<usize, CryptoError> {
        self.packet.open(path, pn, buf, header_len)
    }

    /// Apply header protection to a sealed packet.
    pub fn protect_header(&self, pkt: &mut [u8], pn_offset: usize) -> Result<(), CryptoError> {
        match &self.header {
            HeaderKey::Own(k) => k.protect(pkt, pn_offset).map_err(|_| CryptoError),
            HeaderKey::Tls(k) => {
                let sample = sample(pkt, pn_offset)?;
                let (head, tail) = pkt.split_at_mut(pn_offset);
                k.encrypt_in_place(&sample, &mut head[0], &mut tail[..4])
                    .map_err(|_| CryptoError)
            }
        }
    }

    /// Remove header protection; returns the packet number length.
    pub fn unprotect_header(&self, pkt: &mut [u8], pn_offset: usize) -> Result<usize, CryptoError> {
        match &self.header {
            HeaderKey::Own(k) => k.unprotect(pkt, pn_offset).map_err(|_| CryptoError),
            HeaderKey::Tls(k) => {
                let sample = sample(pkt, pn_offset)?;
                let (head, tail) = pkt.split_at_mut(pn_offset);
                k.decrypt_in_place(&sample, &mut head[0], &mut tail[..4])
                    .map_err(|_| CryptoError)?;
                Ok(usize::from(head[0] & 3) + 1)
            }
        }
    }
}

fn sample(pkt: &[u8], pn_offset: usize) -> Result<[u8; 16], CryptoError> {
    let s = pkt.get(pn_offset + 4..pn_offset + 20).ok_or(CryptoError)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(s);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::crypto::cipher::{Iv, Nonce};

    const HEADER: usize = 5;
    const PAYLOAD: &[u8] = b"some frames of a packet";

    /// RFC 10069 section 2.4.
    #[test]
    fn path_nonce_matches_the_rfc_example() {
        let iv = Iv::new([
            0x6b, 0x26, 0x11, 0x4b, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0xdd, 0x4f,
        ]);
        assert_eq!(
            Nonce::for_path(3, &iv, 54321).0,
            [
                0x6b, 0x26, 0x11, 0x48, 0x9c, 0xba, 0x2b, 0x63, 0xa9, 0xe8, 0x09, 0x7e
            ]
        );
    }

    /// Both ends of one direction, for every TLS 1.3 cipher suite we offer.
    fn key_pairs() -> Vec<(DirKeys, DirKeys)> {
        let pairs: Vec<_> = crate::default_provider()
            .cipher_suites
            .iter()
            .filter_map(|s| s.tls13()?.quic_suite())
            .map(|s| {
                let keys = |side| s.keys(&[7; 8], side, tls::Version::V1);
                (
                    DirKeys::from_tls(keys(rustls::Side::Client).local),
                    DirKeys::from_tls(keys(rustls::Side::Server).remote),
                )
            })
            .collect();
        assert_eq!(pairs.len(), 3);
        pairs
    }

    fn packet() -> Vec<u8> {
        let mut p = vec![0x40, 1, 2, 3, 4];
        p.extend_from_slice(PAYLOAD);
        p.resize(p.len() + TAG_LEN, 0);
        p
    }

    #[test]
    fn a_packet_opens_only_on_its_own_path() {
        for (tx, rx) in key_pairs() {
            let mut sealed = packet();
            let n = tx.seal(2, 9, &mut sealed, HEADER, PAYLOAD.len()).unwrap();
            assert_eq!(n, sealed.len());
            for path in [0, 1, 2] {
                let mut p = sealed.clone();
                let got = rx.open(path, 9, &mut p, HEADER);
                if path == 2 {
                    assert_eq!(got, Ok(PAYLOAD.len()));
                    assert_eq!(&p[HEADER..HEADER + PAYLOAD.len()], PAYLOAD);
                } else {
                    assert_eq!(got, Err(CryptoError), "opened on path {path}");
                }
            }
        }
    }

    #[test]
    fn path_zero_equals_the_single_path_packet() {
        for (tx, _) in key_pairs() {
            let mut ours = packet();
            tx.seal(0, 9, &mut ours, HEADER, PAYLOAD.len()).unwrap();
            let PacketKey::Tls(k) = &tx.packet else {
                panic!("not a TLS key");
            };
            let mut plain = packet();
            let (header, rest) = plain.split_at_mut(HEADER);
            let (body, tail) = rest.split_at_mut(PAYLOAD.len());
            tail.copy_from_slice(k.encrypt_in_place(9, header, body).unwrap().as_ref());
            assert_eq!(ours, plain);
        }
    }

    #[test]
    fn our_own_initial_keys_refuse_other_paths() {
        let (send, _) = quicst_crypto::initial_keys(&[7; 8], quicst_crypto::Side::Client);
        let k = DirKeys::from_own(send);
        let mut p = packet();
        assert!(k.seal(0, 9, &mut p, HEADER, PAYLOAD.len()).is_ok());
        assert_eq!(
            k.seal(1, 9, &mut p, HEADER, PAYLOAD.len()),
            Err(CryptoError)
        );
        assert_eq!(k.open(1, 9, &mut p, HEADER), Err(CryptoError));
    }
}
