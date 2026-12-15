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

    /// Verify and decrypt `buf[header_len..]` in place; returns the plaintext length.
    pub fn open(&self, pn: u64, buf: &mut [u8], header_len: usize) -> Result<usize, CryptoError> {
        match self {
            PacketKey::Own(k) => k
                .open_in_place(pn, buf, header_len)
                .map_err(|_| CryptoError),
            PacketKey::Tls(k) => {
                if buf.len() < header_len + TAG_LEN {
                    return Err(CryptoError);
                }
                let (header, rest) = buf.split_at_mut(header_len);
                k.decrypt_in_place(pn, header, rest)
                    .map(<[u8]>::len)
                    .map_err(|_| CryptoError)
            }
        }
    }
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
        pn: u64,
        buf: &mut [u8],
        header_len: usize,
        payload_len: usize,
    ) -> Result<usize, CryptoError> {
        match &self.packet {
            PacketKey::Own(k) => k
                .seal_in_place(pn, buf, header_len, payload_len)
                .map_err(|_| CryptoError),
            PacketKey::Tls(k) => {
                let total = header_len + payload_len + TAG_LEN;
                if buf.len() < total {
                    return Err(CryptoError);
                }
                let (header, rest) = buf.split_at_mut(header_len);
                let tag = k
                    .encrypt_in_place(pn, header, &mut rest[..payload_len])
                    .map_err(|_| CryptoError)?;
                rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());
                Ok(total)
            }
        }
    }

    /// Verify and decrypt `buf[header_len..]` in place; returns the plaintext length.
    pub fn open(&self, pn: u64, buf: &mut [u8], header_len: usize) -> Result<usize, CryptoError> {
        self.packet.open(pn, buf, header_len)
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
