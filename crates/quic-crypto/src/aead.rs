use crate::{Error, Result, Suite};
use aws_lc_rs::{aead, aead::quic};

/// AEAD tag length for every suite QUIC uses.
pub const TAG_LEN: usize = 16;

/// A packet protection key and its IV (RFC 9001 section 5.1).
pub struct PacketKey {
    key: aead::LessSafeKey,
    iv: [u8; 12],
    suite: Suite,
}

impl core::fmt::Debug for PacketKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PacketKey({:?})", self.suite)
    }
}

impl PacketKey {
    pub(crate) fn new(suite: Suite, key: &[u8], iv: [u8; 12]) -> Self {
        let unbound = aead::UnboundKey::new(suite.aead(), key).expect("key length matches suite");
        Self {
            key: aead::LessSafeKey::new(unbound),
            iv,
            suite,
        }
    }

    /// The suite this key belongs to.
    pub const fn suite(&self) -> Suite {
        self.suite
    }

    fn nonce(&self, pn: u64) -> aead::Nonce {
        let mut n = self.iv;
        for (b, p) in n[4..].iter_mut().zip(pn.to_be_bytes()) {
            *b ^= p;
        }
        aead::Nonce::assume_unique_for_key(n)
    }

    /// Encrypt `buf[header_len..header_len + payload_len]` in place and write the tag right
    /// after it. `buf[..header_len]` is the unprotected header (the AAD). Returns the total
    /// packet length, `header_len + payload_len + TAG_LEN`.
    pub fn seal_in_place(
        &self,
        pn: u64,
        buf: &mut [u8],
        header_len: usize,
        payload_len: usize,
    ) -> Result<usize> {
        let end = header_len.checked_add(payload_len).ok_or(Error::Length)?;
        let total = end.checked_add(TAG_LEN).ok_or(Error::Length)?;
        if buf.len() < total {
            return Err(Error::Length);
        }
        let (aad, rest) = buf.split_at_mut(header_len);
        let tag = self
            .key
            .seal_in_place_separate_tag(
                self.nonce(pn),
                aead::Aad::from(&*aad),
                &mut rest[..payload_len],
            )
            .map_err(|_| Error::Length)?;
        rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());
        Ok(total)
    }

    /// Verify and decrypt `buf[header_len..]` (ciphertext plus tag) in place. Returns the
    /// plaintext length; the plaintext starts at `header_len`.
    pub fn open_in_place(&self, pn: u64, buf: &mut [u8], header_len: usize) -> Result<usize> {
        if buf.len() < header_len + TAG_LEN {
            return Err(Error::Decrypt);
        }
        let (aad, rest) = buf.split_at_mut(header_len);
        let plain = self
            .key
            .open_in_place(self.nonce(pn), aead::Aad::from(&*aad), rest)
            .map_err(|_| Error::Decrypt)?;
        Ok(plain.len())
    }
}

/// A header protection key (RFC 9001 section 5.4).
pub struct HeaderKey {
    key: quic::HeaderProtectionKey,
    // Kept so the key can be carried across key updates, which do not change it.
    raw: [u8; 32],
    suite: Suite,
}

impl Clone for HeaderKey {
    fn clone(&self) -> Self {
        Self::new(self.suite, &self.raw[..self.suite.key_len()])
    }
}

impl core::fmt::Debug for HeaderKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HeaderKey(..)")
    }
}

impl HeaderKey {
    pub(crate) fn new(suite: Suite, key: &[u8]) -> Self {
        let mut raw = [0u8; 32];
        raw[..key.len()].copy_from_slice(key);
        Self {
            key: quic::HeaderProtectionKey::new(suite.hp(), key).expect("key length matches suite"),
            raw,
            suite,
        }
    }

    /// The 5-byte mask for a 16-byte ciphertext sample.
    pub fn mask(&self, sample: &[u8]) -> Result<[u8; 5]> {
        self.key.new_mask(sample).map_err(|_| Error::Length)
    }

    /// Add header protection to a packet whose AEAD sealing is complete. `pn_offset` is where
    /// the packet number starts; its length is read from the first byte.
    pub fn protect(&self, packet: &mut [u8], pn_offset: usize) -> Result<()> {
        let pn_len = usize::from(*packet.first().ok_or(Error::Length)? & 3) + 1;
        let mask = self.sample_mask(packet, pn_offset)?;
        self.apply(packet, pn_offset, pn_len, &mask);
        Ok(())
    }

    /// Remove header protection. Returns the packet number length (1 to 4). The truncated
    /// packet number is then at `packet[pn_offset..pn_offset + len]`.
    pub fn unprotect(&self, packet: &mut [u8], pn_offset: usize) -> Result<usize> {
        let mask = self.sample_mask(packet, pn_offset)?;
        let long = *packet.first().ok_or(Error::Length)? & 0x80 != 0;
        let first = packet[0] ^ (mask[0] & if long { 0x0f } else { 0x1f });
        let pn_len = usize::from(first & 3) + 1;
        self.apply(packet, pn_offset, pn_len, &mask);
        Ok(pn_len)
    }

    fn sample_mask(&self, packet: &[u8], pn_offset: usize) -> Result<[u8; 5]> {
        // The sample starts 4 bytes after the start of the packet number, as if it were 4 long.
        let start = pn_offset.checked_add(4).ok_or(Error::Length)?;
        let sample = packet.get(start..start + 16).ok_or(Error::Length)?;
        self.mask(sample)
    }

    fn apply(&self, packet: &mut [u8], pn_offset: usize, pn_len: usize, mask: &[u8; 5]) {
        let long = packet[0] & 0x80 != 0;
        packet[0] ^= mask[0] & if long { 0x0f } else { 0x1f };
        for (b, m) in packet[pn_offset..pn_offset + pn_len]
            .iter_mut()
            .zip(&mask[1..])
        {
            *b ^= m;
        }
    }
}
