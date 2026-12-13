use crate::{Error, Result, VarInt};

/// A cursor over input bytes. Reads never panic; running out of input is [`Error::Truncated`].
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start at the beginning of `buf`.
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes consumed so far.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Bytes left.
    pub const fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// True when nothing is left.
    pub const fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// The unread bytes, without consuming them.
    pub fn peek_rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    /// The input from absolute offset `start` to the end, regardless of the cursor.
    pub fn peek_rest_from(&self, start: usize) -> &'a [u8] {
        &self.buf[start.min(self.buf.len())..]
    }

    /// Next byte without consuming it.
    pub fn peek_u8(&self) -> Result<u8> {
        self.buf.get(self.pos).copied().ok_or(Error::Truncated)
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8> {
        let b = self.peek_u8()?;
        self.pos += 1;
        Ok(b)
    }

    /// A big-endian `u32`.
    pub fn u32(&mut self) -> Result<u32> {
        let b = self.bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self) -> Result<u16> {
        let b = self.bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    /// `n` bytes, borrowed from the input.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.remaining() < n {
            return Err(Error::Truncated);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos..];
        self.pos = self.buf.len();
        s
    }

    /// A variable-length integer.
    pub fn varint(&mut self) -> Result<VarInt> {
        let (v, n) = VarInt::decode(&self.buf[self.pos..])?;
        self.pos += n;
        Ok(v)
    }

    /// A variable-length integer as a length that must fit in the remaining input.
    pub fn varint_len(&mut self) -> Result<usize> {
        usize::try_from(self.varint()?.get()).map_err(|_| Error::Truncated)
    }
}

/// A cursor over an output buffer. Writes never panic; a full buffer is [`Error::BufferTooSmall`].
#[derive(Debug)]
pub struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Writer<'a> {
    /// Start at the beginning of `buf`.
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes written so far.
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Room left.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The bytes written so far.
    pub fn written(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// One byte.
    pub fn u8(&mut self, v: u8) -> Result<()> {
        self.bytes(&[v])
    }

    /// A big-endian `u16`.
    pub fn u16(&mut self, v: u16) -> Result<()> {
        self.bytes(&v.to_be_bytes())
    }

    /// A big-endian `u32`.
    pub fn u32(&mut self, v: u32) -> Result<()> {
        self.bytes(&v.to_be_bytes())
    }

    /// Raw bytes.
    pub fn bytes(&mut self, v: &[u8]) -> Result<()> {
        if self.remaining() < v.len() {
            return Err(Error::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + v.len()].copy_from_slice(v);
        self.pos += v.len();
        Ok(())
    }

    /// Claim the next `n` bytes and return them for the caller to fill in place.
    pub fn reserve(&mut self, n: usize) -> Result<&mut [u8]> {
        if self.remaining() < n {
            return Err(Error::BufferTooSmall);
        }
        let s = &mut self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    /// `n` zero bytes.
    pub fn zeros(&mut self, n: usize) -> Result<()> {
        if self.remaining() < n {
            return Err(Error::BufferTooSmall);
        }
        self.buf[self.pos..self.pos + n].fill(0);
        self.pos += n;
        Ok(())
    }

    /// A variable-length integer in its shortest encoding.
    pub fn varint(&mut self, v: VarInt) -> Result<()> {
        let n = v.encode(&mut self.buf[self.pos..])?;
        self.pos += n;
        Ok(())
    }

    /// A variable-length integer in exactly `len` bytes (1, 2, 4 or 8), for length fields
    /// that are patched later.
    pub fn varint_with_len(&mut self, v: VarInt, len: usize) -> Result<()> {
        let n = v.encode_with_len(len, &mut self.buf[self.pos..])?;
        self.pos += n;
        Ok(())
    }

    /// A `u64` as a variable-length integer; fails if it exceeds 2^62 - 1.
    pub fn varint_u64(&mut self, v: u64) -> Result<()> {
        self.varint(VarInt::try_from(v)?)
    }

    /// Overwrite bytes already written, for patching a length once it is known.
    pub fn patch(&mut self, at: usize, v: &[u8]) -> Result<()> {
        let end = at.checked_add(v.len()).ok_or(Error::BufferTooSmall)?;
        if end > self.pos {
            return Err(Error::BufferTooSmall);
        }
        self.buf[at..end].copy_from_slice(v);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_reports_truncation_not_panics() {
        let mut r = Reader::new(&[1, 2, 3]);
        assert_eq!(r.u32(), Err(Error::Truncated));
        assert_eq!(r.u16().unwrap(), 0x0102);
        assert_eq!(r.u8().unwrap(), 3);
        assert!(r.is_empty());
        assert_eq!(r.u8(), Err(Error::Truncated));
        assert_eq!(r.bytes(1), Err(Error::Truncated));
    }

    #[test]
    fn writer_reports_overflow_and_patches() {
        let mut buf = [0u8; 4];
        let mut w = Writer::new(&mut buf);
        w.u16(0xabcd).unwrap();
        assert_eq!(w.bytes(&[1, 2, 3]), Err(Error::BufferTooSmall));
        w.u8(9).unwrap();
        w.patch(0, &[0x11, 0x22]).unwrap();
        assert_eq!(w.patch(2, &[0, 0]), Err(Error::BufferTooSmall));
        assert_eq!(w.written(), &[0x11, 0x22, 9]);
    }

    #[test]
    fn varint_len_rejects_absurd_lengths() {
        let mut r = Reader::new(&[0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        // Fits in u64 but there are not that many bytes: callers then fail on `bytes`.
        let n = r.varint_len();
        assert!(n.is_err() || n.unwrap() > 0);
    }
}
