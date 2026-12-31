use std::collections::{BTreeMap, VecDeque};

/// Why an incoming STREAM or CRYPTO frame was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvError {
    /// Data beyond the final size, or a final size that contradicts earlier data.
    FinalSize,
    /// Too many separate out-of-order pieces held at once (a memory-exhaustion pattern).
    TooFragmented,
}

/// Out-of-order pieces one buffer may hold. Each costs an allocation and a map node, so a peer
/// sending sparse one-byte chunks could otherwise turn a small window into a large heap.
const MAX_AHEAD_CHUNKS: usize = 256;
/// Beyond the base allowance a buffer may hold one more chunk per this many bytes already held,
/// so large chunks (normal loss recovery) are fine and sparse tiny ones are not.
const AHEAD_BYTES_PER_EXTRA_CHUNK: u64 = 256;

/// Out-of-order chunks plus the bytes they hold (kept together so an empty buffer stays small).
#[derive(Debug, Default)]
struct Ahead {
    map: BTreeMap<u64, Vec<u8>>,
    bytes: u64,
}

/// Receive side of one byte stream: reassembles out-of-order chunks and hands out contiguous
/// bytes in order.
///
/// The common case, data arriving in order, lives in one byte queue and costs no allocation
/// while the stream is idle. Chunks that arrive ahead of a gap go to a map that exists only
/// while there is such a gap (a one-entry `BTreeMap` still costs a full node).
#[derive(Debug, Default)]
pub struct RecvBuf {
    /// Offset the application has consumed up to; `ready[0]` is at this offset.
    read: u64,
    /// Contiguous bytes from `read` that the application has not consumed yet.
    ready: VecDeque<u8>,
    /// Chunks beyond a gap after `ready`, keyed by start offset, non-overlapping.
    // Boxed on purpose: an empty map is 24 bytes inline in every stream, a box is 8.
    #[allow(clippy::box_collection)]
    ahead: Option<Box<Ahead>>,
    /// One past the highest byte received.
    highest: u64,
    final_size: Option<u64>,
    /// Reliable reset: bytes at and beyond this offset are never handed out.
    limit: Option<u64>,
}

/// A drained queue that grew past this is given back instead of kept for reuse.
const KEEP_CAPACITY: usize = 64 * 1024;

impl RecvBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read_offset(&self) -> u64 {
        self.read
    }

    fn ready_end(&self) -> u64 {
        self.read + self.ready.len() as u64
    }

    /// Insert a frame. Returns how far the highest received offset advanced (the new bytes
    /// that count against flow control).
    pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, RecvError> {
        let end = offset + data.len() as u64;
        if let Some(f) = self.final_size {
            if end > f || (fin && end != f) {
                return Err(RecvError::FinalSize);
            }
        } else if fin {
            if end < self.highest {
                return Err(RecvError::FinalSize);
            }
            self.final_size = Some(end);
        }
        let advance = end.saturating_sub(self.highest);
        self.highest = self.highest.max(end);

        let ready_end = self.ready_end();
        if data.is_empty() || end <= ready_end {
            return Ok(advance); // nothing new: empty, consumed or already queued
        }
        if offset <= ready_end {
            // Extends the in-order data; then pull in chunks the new bytes made contiguous.
            self.ready.extend(&data[(ready_end - offset) as usize..]);
            self.absorb_ahead();
            return Ok(advance);
        }
        if self.ahead.as_ref().is_some_and(|a| {
            a.map.len() as u64 >= MAX_AHEAD_CHUNKS as u64 + a.bytes / AHEAD_BYTES_PER_EXTRA_CHUNK
        }) {
            return Err(RecvError::TooFragmented);
        }
        self.insert_ahead(offset, data, end);
        Ok(advance)
    }

    /// Move chunks that now touch the in-order data into it.
    fn absorb_ahead(&mut self) {
        let Some(ahead) = self.ahead.as_mut() else {
            return;
        };
        loop {
            let ready_end = self.read + self.ready.len() as u64;
            let Some(entry) = ahead.map.first_entry() else {
                break;
            };
            if *entry.key() > ready_end {
                break;
            }
            let (start, chunk) = entry.remove_entry();
            ahead.bytes -= chunk.len() as u64;
            let chunk_end = start + chunk.len() as u64;
            if chunk_end > ready_end {
                self.ready.extend(&chunk[(ready_end - start) as usize..]);
            }
        }
        if ahead.map.is_empty() {
            self.ahead = None;
        }
    }

    /// Store the parts of `data` not already held, beyond a gap after the in-order data.
    fn insert_ahead(&mut self, offset: u64, data: &[u8], end: u64) {
        let ahead = self.ahead.get_or_insert_with(Default::default);
        let mut start = offset;
        // A chunk starting before `start` may cover its beginning.
        if let Some((&cs, c)) = ahead.map.range(..=start).next_back() {
            start = start.max(cs + c.len() as u64);
        }
        if start >= end {
            return; // all of it is inside that chunk
        }
        let mut pieces: Vec<(u64, u64)> = Vec::new();
        let mut cursor = start;
        for (&cs, c) in ahead.map.range(start..end) {
            if cs > cursor {
                pieces.push((cursor, cs));
            }
            cursor = cursor.max(cs + c.len() as u64);
        }
        if cursor < end {
            pieces.push((cursor, end));
        }
        for (s, e) in pieces {
            ahead.bytes += e - s;
            ahead.map.insert(
                s,
                data[(s - offset) as usize..(e - offset) as usize].to_vec(),
            );
        }
    }

    /// Bytes available in order right now.
    pub fn readable(&self) -> u64 {
        let n = self.ready.len() as u64;
        self.limit.map_or(n, |l| n.min(l.saturating_sub(self.read)))
    }

    /// Stop handing out bytes at `limit` (the smaller of any earlier limit and this one).
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = Some(self.limit.map_or(limit, |l| l.min(limit)));
    }

    /// Copy contiguous bytes into `out`; returns the count.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let n = out.len().min(self.readable() as usize);
        let (a, b) = self.ready.as_slices();
        let first = n.min(a.len());
        out[..first].copy_from_slice(&a[..first]);
        out[first..n].copy_from_slice(&b[..n - first]);
        self.ready.drain(..n);
        self.read += n as u64;
        if self.ready.is_empty() && self.ready.capacity() > KEEP_CAPACITY {
            self.ready = VecDeque::new();
        }
        n
    }

    /// All data up to the final size was received (it may not all be read yet).
    pub fn is_complete(&self) -> bool {
        self.final_size.is_some_and(|f| self.ready_end() == f)
    }

    /// Everything was delivered to the application.
    pub fn is_finished(&self) -> bool {
        self.final_size == Some(self.read)
    }

    /// Bytes received, in order or not, that the application has not read.
    pub fn unread(&self) -> u64 {
        self.highest - self.read
    }

    /// Discard buffered data (stream reset by the peer or abandoned locally).
    pub fn discard(&mut self) {
        self.ready = VecDeque::new();
        self.ahead = None;
        if let Some(f) = self.final_size {
            self.read = f;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn many_large_chunks_behind_one_lost_packet_are_accepted() {
        // A real loss: the first packet is missing and everything after it arrives.
        let mut b = RecvBuf::new();
        for k in 1..3000u64 {
            assert!(
                b.insert(k * 1200, &[7u8; 1200], false).is_ok(),
                "chunk {k} refused"
            );
        }
        assert!(b.insert(0, &[0u8; 1200], false).is_ok());
        assert_eq!(b.readable(), 3000 * 1200);
    }

    #[test]
    fn sparse_out_of_order_chunks_are_capped() {
        let mut b = RecvBuf::new();
        let mut refused = false;
        // One byte every other offset past a gap: each would cost a heap block.
        for k in 0..2000u64 {
            if b.insert(10 + 2 * k, b"x", false) == Err(RecvError::TooFragmented) {
                refused = true;
                break;
            }
        }
        assert!(refused, "chunk count was not capped");
        // Filling the gap still works for what was kept.
        assert!(b.insert(0, &[0u8; 10], false).is_ok());
    }

    use super::*;

    fn read_all(b: &mut RecvBuf) -> Vec<u8> {
        let mut all = vec![];
        loop {
            let mut out = [0u8; 1024];
            let n = b.read(&mut out);
            if n == 0 {
                return all;
            }
            all.extend_from_slice(&out[..n]);
        }
    }

    #[test]
    fn reassembles_out_of_order_and_overlapping_data() {
        let mut b = RecvBuf::new();
        assert_eq!(b.insert(5, b"56789", false), Ok(10));
        assert_eq!(b.readable(), 0);
        assert_eq!(b.insert(0, b"01234", false), Ok(0));
        assert_eq!(b.insert(3, b"34567", false), Ok(0), "pure overlap");
        assert_eq!(b.readable(), 10);
        assert_eq!(read_all(&mut b), b"0123456789");
        assert_eq!(b.insert(8, b"89AB", true), Ok(2));
        assert_eq!(read_all(&mut b), b"AB");
        assert!(b.is_finished());
    }

    #[test]
    fn partial_reads_keep_the_rest() {
        let mut b = RecvBuf::new();
        b.insert(0, b"abcdef", false).unwrap();
        let mut out = [0u8; 4];
        assert_eq!(b.read(&mut out), 4);
        assert_eq!(&out, b"abcd");
        assert_eq!(b.readable(), 2);
        assert_eq!(read_all(&mut b), b"ef");
    }

    #[test]
    fn final_size_is_enforced() {
        let mut b = RecvBuf::new();
        b.insert(0, b"abc", true).unwrap();
        assert_eq!(b.insert(3, b"d", false), Err(RecvError::FinalSize));
        assert_eq!(b.insert(0, b"ab", true), Err(RecvError::FinalSize));
        assert!(
            b.insert(0, b"abc", true).is_ok(),
            "an identical retransmission is fine"
        );
        let mut b = RecvBuf::new();
        b.insert(0, b"abcdef", false).unwrap();
        assert_eq!(
            b.insert(0, b"abc", true),
            Err(RecvError::FinalSize),
            "fin below data already seen"
        );
    }

    #[test]
    fn a_piece_inside_a_held_chunk_adds_nothing() {
        // A retransmission may be split differently from the original.
        let mut b = RecvBuf::new();
        b.insert(10, b"0123456789", false).unwrap();
        for (at, piece) in [
            (12, &b"234"[..]),
            (10, b"01"),
            (19, b"9"),
            (15, b""),
            (20, b""),
        ] {
            assert_eq!(b.insert(at, piece, false), Ok(0), "piece at {at}");
        }
        b.insert(0, b"abcdefghij", false).unwrap();
        assert_eq!(read_all(&mut b), b"abcdefghij0123456789");
    }

    #[test]
    fn random_overlaps_reassemble_exactly() {
        let data: Vec<u8> = (0..600u32).map(|i| (i * 11 + 5) as u8).collect();
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for round in 0..500 {
            let mut b = RecvBuf::new();
            let mut got = vec![];
            // Any range, any order, empty ones included.
            for _ in 0..200 {
                let s = next(data.len() + 1);
                let e = (s + next(60)).min(data.len());
                b.insert(s as u64, &data[s..e], false).unwrap();
                got.extend(read_all(&mut b));
            }
            b.insert(0, &data, true).unwrap();
            got.extend(read_all(&mut b));
            assert_eq!(got, data, "round {round}");
        }
    }

    #[test]
    fn random_chunking_reassembles_exactly() {
        let data: Vec<u8> = (0..5000u32).map(|i| (i * 7 + 3) as u8).collect();
        let mut x: u64 = 0xdead_beef_1234_5678;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut b = RecvBuf::new();
        let mut frames = vec![];
        let mut at = 0;
        while at < data.len() {
            let len = (next() % 300 + 1) as usize;
            let end = (at + len).min(data.len());
            frames.push((at, end));
            // overlapping duplicate copies
            if next() % 4 == 0 {
                frames.push((at.saturating_sub(40), end));
            }
            at = end;
        }
        // shuffle
        for i in (1..frames.len()).rev() {
            frames.swap(i, (next() % (i as u64 + 1)) as usize);
        }
        let mut got = vec![];
        for (s, e) in frames {
            b.insert(s as u64, &data[s..e], e == data.len()).unwrap();
            got.extend(read_all(&mut b));
        }
        assert_eq!(got, data);
        assert!(b.is_finished());
    }
}
