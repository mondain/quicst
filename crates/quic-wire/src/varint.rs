use crate::{Error, Result};

/// A QUIC variable-length integer (RFC 9000 section 16): 0 to 2^62 - 1, encoded in 1, 2, 4
/// or 8 bytes, the top two bits of the first byte giving the length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VarInt(u64);

impl VarInt {
    /// The largest value, 2^62 - 1.
    pub const MAX: Self = Self((1 << 62) - 1);
    /// Zero.
    pub const ZERO: Self = Self(0);

    /// `Some` if `v` fits.
    pub const fn new(v: u64) -> Option<Self> {
        if v <= Self::MAX.0 {
            Some(Self(v))
        } else {
            None
        }
    }

    /// Any `u32` fits.
    pub const fn from_u32(v: u32) -> Self {
        Self(v as u64)
    }

    /// The value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Bytes in the shortest encoding: 1, 2, 4 or 8.
    pub const fn size(self) -> usize {
        match self.0 {
            0..=63 => 1,
            64..=16_383 => 2,
            16_384..=1_073_741_823 => 4,
            _ => 8,
        }
    }

    /// Write the shortest encoding at the start of `out`; returns the bytes written.
    pub fn encode(self, out: &mut [u8]) -> Result<usize> {
        let n = self.size();
        if out.len() < n {
            return Err(Error::BufferTooSmall);
        }
        match n {
            1 => out[0] = self.0 as u8,
            2 => out[..2].copy_from_slice(&((self.0 as u16) | 0x4000).to_be_bytes()),
            4 => out[..4].copy_from_slice(&((self.0 as u32) | 0x8000_0000).to_be_bytes()),
            _ => out[..8].copy_from_slice(&(self.0 | 0xc000_0000_0000_0000).to_be_bytes()),
        }
        Ok(n)
    }

    /// Write exactly `len` bytes (1, 2, 4 or 8), which may be longer than the shortest
    /// encoding. Used for length fields that are patched after the payload is known.
    pub fn encode_with_len(self, len: usize, out: &mut [u8]) -> Result<usize> {
        if !matches!(len, 1 | 2 | 4 | 8) || self.size() > len {
            return Err(Error::VarIntRange);
        }
        if out.len() < len {
            return Err(Error::BufferTooSmall);
        }
        match len {
            1 => out[0] = self.0 as u8,
            2 => out[..2].copy_from_slice(&((self.0 as u16) | 0x4000).to_be_bytes()),
            4 => out[..4].copy_from_slice(&((self.0 as u32) | 0x8000_0000).to_be_bytes()),
            _ => out[..8].copy_from_slice(&(self.0 | 0xc000_0000_0000_0000).to_be_bytes()),
        }
        Ok(len)
    }

    /// Read one value from the start of `input`; returns it and the bytes consumed.
    /// Non-minimal encodings are accepted, as RFC 9000 requires.
    pub fn decode(input: &[u8]) -> Result<(Self, usize)> {
        let first = *input.first().ok_or(Error::Truncated)?;
        let len = 1usize << (first >> 6);
        if input.len() < len {
            return Err(Error::Truncated);
        }
        let mut v = u64::from(first & 0x3f);
        for b in &input[1..len] {
            v = (v << 8) | u64::from(*b);
        }
        Ok((Self(v), len))
    }
}

impl TryFrom<u64> for VarInt {
    type Error = Error;
    fn try_from(v: u64) -> Result<Self> {
        Self::new(v).ok_or(Error::VarIntRange)
    }
}

impl From<VarInt> for u64 {
    fn from(v: VarInt) -> u64 {
        v.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> std::vec::Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // RFC 9000 Appendix A.1.
    #[test]
    fn rfc9000_appendix_a1_examples() {
        for (value, encoded) in [
            (151_288_809_941_952_652u64, "c2197c5eff14e88c"),
            (494_878_333, "9d7f3e7d"),
            (15_293, "7bbd"),
            (37, "25"),
        ] {
            let bytes = hex(encoded);
            assert_eq!(
                VarInt::decode(&bytes).unwrap(),
                (VarInt::new(value).unwrap(), bytes.len())
            );
            let mut out = [0u8; 8];
            let n = VarInt::new(value).unwrap().encode(&mut out).unwrap();
            assert_eq!(&out[..n], &bytes[..]);
        }
        // The two-byte encoding 0x4025 also decodes to 37.
        assert_eq!(
            VarInt::decode(&[0x40, 0x25]).unwrap(),
            (VarInt::new(37).unwrap(), 2)
        );
    }

    #[test]
    fn size_boundaries() {
        for (v, size) in [
            (0, 1),
            (63, 1),
            (64, 2),
            (16_383, 2),
            (16_384, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            ((1 << 62) - 1, 8),
        ] {
            assert_eq!(VarInt::new(v).unwrap().size(), size, "{v}");
        }
        assert_eq!(VarInt::new(1 << 62), None);
        assert_eq!(VarInt::try_from(u64::MAX), Err(Error::VarIntRange));
    }

    #[test]
    fn truncated_and_short_buffers() {
        assert_eq!(VarInt::decode(&[]), Err(Error::Truncated));
        assert_eq!(VarInt::decode(&[0x40]), Err(Error::Truncated));
        assert_eq!(
            VarInt::decode(&[0xc0, 0, 0, 0, 0, 0, 0]),
            Err(Error::Truncated)
        );
        let mut one = [0u8; 1];
        assert_eq!(
            VarInt::new(64).unwrap().encode(&mut one),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn fixed_length_encoding_for_patched_fields() {
        let mut out = [0u8; 8];
        assert_eq!(VarInt::new(5).unwrap().encode_with_len(2, &mut out), Ok(2));
        assert_eq!(&out[..2], &[0x40, 0x05]);
        assert_eq!(VarInt::decode(&out[..2]).unwrap().0.get(), 5);
        assert_eq!(
            VarInt::new(70_000).unwrap().encode_with_len(2, &mut out),
            Err(Error::VarIntRange)
        );
        assert_eq!(
            VarInt::new(1).unwrap().encode_with_len(3, &mut out),
            Err(Error::VarIntRange)
        );
    }

    #[test]
    fn round_trips_across_the_range() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        for _ in 0..20_000 {
            // xorshift64: deterministic, no dependencies
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let v = VarInt::new(x >> (x % 64).max(2)).unwrap();
            let mut buf = [0u8; 8];
            let n = v.encode(&mut buf).unwrap();
            assert_eq!(n, v.size());
            assert_eq!(VarInt::decode(&buf[..n]).unwrap(), (v, n));
        }
    }
}
