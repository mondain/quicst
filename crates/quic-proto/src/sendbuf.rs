use crate::ranges::RangeSet;
use std::collections::VecDeque;
use std::sync::Arc;

/// Immutable bytes that streams can reference without copying, for example
/// `Arc::new(vec) as SharedBytes`. The content must not change while any reference is held.
pub type SharedBytes = Arc<dyn AsRef<[u8]> + Send + Sync>;

/// Small writes are appended to the last copied segment until it holds this much.
const OWN_SEGMENT: usize = 16 * 1024;

/// A run of stream bytes, starting at stream offset `off`: copied from the application, or a
/// slice of a buffer the application shares (see [`SendBuf::write_shared`]).
#[derive(Debug)]
struct Seg {
    off: u64,
    bytes: Bytes,
}

enum Bytes {
    Own(Vec<u8>),
    /// A shared slice that was let go because nothing will be sent any more: only its length.
    Gone(usize),
    Shared {
        buf: SharedBytes,
        start: usize,
        end: usize,
    },
}

impl std::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Bytes::Own(v) => write!(f, "Own({} bytes)", v.len()),
            Bytes::Shared { start, end, .. } => write!(f, "Shared({start}..{end})"),
            Bytes::Gone(n) => write!(f, "Gone({n} bytes)"),
        }
    }
}

impl Seg {
    fn len(&self) -> usize {
        match &self.bytes {
            Bytes::Own(v) => v.len(),
            Bytes::Gone(n) => *n,
            Bytes::Shared { start, end, .. } => end - start,
        }
    }
    fn end(&self) -> u64 {
        self.off + self.len() as u64
    }
    fn slice(&self) -> &[u8] {
        match &self.bytes {
            Bytes::Own(v) => v,
            Bytes::Gone(_) => &[],
            Bytes::Shared { buf, start, end } => &(**buf).as_ref()[*start..*end],
        }
    }
}

/// Send side of one byte stream (application streams and the CRYPTO streams): buffered data,
/// what has been sent, what must be retransmitted and what is acknowledged.
#[derive(Debug, Default)]
pub struct SendBuf {
    /// Buffered bytes from `base` (the usual case: nothing else is allocated for a stream).
    data: VecDeque<u8>,
    /// Set once the application first writes shared bytes: from then on the stream's bytes live
    /// here instead of in `data` (which stays empty).
    segs: Option<Box<SegList>>,
    /// Every byte below this is acknowledged and released.
    base: u64,
    /// One past the last byte written by the application.
    written: u64,
    /// One past the highest byte sent at least once.
    sent: u64,
    retransmit: RangeSet,
    acked: RangeSet,
    fin_written: bool,
    fin_sent: bool,
    fin_lost: bool,
    fin_acked: bool,
    /// Reliable reset: bytes below this are still delivered; nothing above it is resent.
    /// 0: no reliable reset.
    reliable: u64,
}

/// One chunk chosen for transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk {
    pub offset: u64,
    pub len: usize,
    pub fin: bool,
}

/// Segments in stream order, contiguous, from at or before `base` up to `written`. A segment
/// stays until every byte of it is acknowledged.
#[derive(Debug, Default)]
struct SegList(VecDeque<Seg>);

impl SegList {
    fn write(&mut self, at: u64, bytes: &[u8]) {
        if let Some(Seg {
            bytes: Bytes::Own(v),
            ..
        }) = self.0.back_mut()
            && v.len() + bytes.len() <= OWN_SEGMENT
        {
            v.extend_from_slice(bytes);
        } else {
            self.0.push_back(Seg {
                off: at,
                bytes: Bytes::Own(bytes.to_vec()),
            });
        }
    }

    fn copy(&self, offset: u64, out: &mut [u8]) {
        let mut i = self.0.partition_point(|g| g.end() <= offset);
        let mut at = offset;
        let mut done = 0;
        while done < out.len() {
            let g = &self.0[i];
            let from = (at - g.off) as usize;
            let n = (g.len() - from).min(out.len() - done);
            match g.slice().get(from..from + n) {
                Some(src) => out[done..done + n].copy_from_slice(src),
                None => out[done..done + n].fill(0), // released: never sent on a closed connection
            }
            done += n;
            at += n as u64;
            i += 1;
        }
    }

    /// Forget segments entirely below `upto`.
    fn release(&mut self, upto: u64) {
        while self.0.front().is_some_and(|g| g.end() <= upto) {
            self.0.pop_front();
        }
    }

    fn forget_shared(&mut self) {
        for g in &mut self.0 {
            if let Bytes::Shared { start, end, .. } = g.bytes {
                g.bytes = Bytes::Gone(end - start);
            }
        }
    }

    /// Cut everything at and above `end`.
    fn truncate(&mut self, end: u64) {
        while self.0.back().is_some_and(|g| g.off >= end) {
            self.0.pop_back();
        }
        if let Some(g) = self.0.back_mut()
            && g.end() > end
        {
            let keep = (end - g.off) as usize;
            match &mut g.bytes {
                Bytes::Own(v) => v.truncate(keep),
                Bytes::Gone(n) => *n = keep,
                Bytes::Shared { start, end: e, .. } => *e = *start + keep,
            }
        }
    }
}

impl SendBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Bytes buffered but not yet acknowledged (the memory the buffer holds).
    pub fn buffered(&self) -> usize {
        (self.written - self.base) as usize
    }

    pub fn write(&mut self, bytes: &[u8]) {
        debug_assert!(!self.fin_written);
        match &mut self.segs {
            Some(l) => l.write(self.written, bytes),
            None => self.data.extend(bytes),
        }
        self.written += bytes.len() as u64;
    }

    /// Queue `buf[start..end]` without copying it: the stream keeps a reference to `buf` until the
    /// bytes are acknowledged, so one buffer can feed many streams and connections. `end` is at
    /// most `buf.len()`. A stream that uses this keeps its bytes in segments from then on.
    pub fn write_shared(&mut self, buf: &SharedBytes, start: usize, end: usize) {
        debug_assert!(!self.fin_written && start <= end && end <= (**buf).as_ref().len());
        if start == end {
            return;
        }
        let list = self.segs.get_or_insert_with(|| {
            let mut l = SegList::default();
            let old = std::mem::take(&mut self.data);
            if !old.is_empty() {
                l.0.push_back(Seg {
                    off: self.base,
                    bytes: Bytes::Own(Vec::from(old)),
                });
            }
            Box::new(l)
        });
        list.0.push_back(Seg {
            off: self.written,
            bytes: Bytes::Shared {
                buf: Arc::clone(buf),
                start,
                end,
            },
        });
        self.written += (end - start) as u64;
    }

    /// Let go of every shared buffer, keeping the offsets: for a stream of a connection that is
    /// closing, which will send no more stream data.
    pub fn forget_shared(&mut self) {
        if let Some(l) = &mut self.segs {
            l.forget_shared();
        }
    }

    pub fn finish(&mut self) {
        self.fin_written = true;
    }

    pub fn fin_written(&self) -> bool {
        self.fin_written
    }

    /// Everything written is acknowledged, including the FIN if there is one.
    pub fn is_done(&self) -> bool {
        self.fin_written && self.fin_acked && self.base == self.written
    }

    /// Unsent bytes beyond what was already transmitted.
    pub fn unsent(&self) -> u64 {
        self.written - self.sent
    }

    /// True if there is anything to send, given `credit` bytes of new-data flow control.
    pub fn has_pending(&self, credit: u64) -> bool {
        !self.retransmit.is_empty()
            || self.fin_lost
            || (self.unsent() > 0 && credit > 0)
            || (self.fin_written && !self.fin_sent && self.unsent() == 0)
    }

    /// Every written byte is acknowledged and so is the FIN if one was written.
    pub fn flushed(&self) -> bool {
        self.base == self.written && (!self.fin_written || self.fin_acked)
    }

    /// Nothing is left to transmit: every written byte went out at least once, none waits for a
    /// retransmission, and a written FIN has gone out. Says nothing about acknowledgment.
    pub fn drained(&self) -> bool {
        self.unsent() == 0
            && self.retransmit.is_empty()
            && !self.fin_lost
            && (!self.fin_written || self.fin_sent)
    }

    /// Choose the next chunk of at most `max_len` bytes. Retransmissions come first and do
    /// not use `credit`; new bytes are limited by it. Returns the chunk, which the caller then
    /// copies out with [`Self::copy`]. Marks it sent.
    pub fn next_chunk(&mut self, max_len: usize, credit: u64) -> Option<Chunk> {
        if let Some((s, e)) = self.retransmit.pop_front(max_len as u64) {
            let len = (e - s) as usize;
            let fin = self.fin_written && e == self.written && self.fin_lost;
            if fin {
                self.fin_lost = false;
            }
            return Some(Chunk {
                offset: s,
                len,
                fin,
            });
        }
        if self.fin_lost && self.written == self.sent {
            self.fin_lost = false;
            return Some(Chunk {
                offset: self.written,
                len: 0,
                fin: true,
            });
        }
        let new = self.unsent().min(credit).min(max_len as u64);
        if new > 0 {
            let offset = self.sent;
            self.sent += new;
            let fin = self.fin_written && self.sent == self.written && !self.fin_sent;
            self.fin_sent |= fin;
            return Some(Chunk {
                offset,
                len: new as usize,
                fin,
            });
        }
        if self.fin_written && !self.fin_sent && self.unsent() == 0 {
            self.fin_sent = true;
            return Some(Chunk {
                offset: self.written,
                len: 0,
                fin: true,
            });
        }
        None
    }

    /// Copy the bytes of `[offset, offset + out.len())` into `out`.
    pub fn copy(&self, offset: u64, out: &mut [u8]) {
        if let Some(l) = &self.segs {
            return l.copy(offset, out);
        }
        let start = (offset - self.base) as usize;
        let (a, b) = self.data.as_slices();
        let mut copied = 0;
        if start < a.len() {
            let n = (a.len() - start).min(out.len());
            out[..n].copy_from_slice(&a[start..start + n]);
            copied = n;
        }
        if copied < out.len() {
            let from = start + copied - a.len();
            let rest = out.len() - copied;
            out[copied..].copy_from_slice(&b[from..from + rest]);
        }
    }

    pub fn on_acked(&mut self, offset: u64, len: usize, fin: bool) {
        let end = offset + len as u64;
        if !fin && offset <= self.base && self.acked.is_empty() && self.retransmit.is_empty() {
            // The usual case: the acknowledged prefix grows and nothing else is recorded.
            self.release_to(end);
            return;
        }
        // Bytes below `base` are released already. Recording them again would leave a range at the
        // front that never reaches `base`, and nothing after it would be released.
        self.acked.insert(offset.max(self.base), end);
        self.retransmit.remove(offset, end);
        if fin {
            self.fin_acked = true;
            self.fin_lost = false;
        }
        if let Some(&(s, e)) = self.acked.as_slice().first()
            && s <= self.base
        {
            self.release_to(e);
            self.acked.remove(0, e);
        }
    }

    /// Let go of the acknowledged bytes below `end`.
    fn release_to(&mut self, end: u64) {
        if end <= self.base {
            return;
        }
        match &mut self.segs {
            Some(l) => l.release(end),
            None => {
                self.data.drain(..(end - self.base) as usize);
            }
        }
        self.base = end;
    }

    pub fn on_lost(&mut self, offset: u64, len: usize, fin: bool) {
        let end = offset + len as u64;
        if end > self.base && len > 0 {
            let start = offset.max(self.base);
            self.retransmit.insert(start, end);
            // Do not resend what was acknowledged in the meantime.
            for &(s, e) in self.acked.as_slice() {
                self.retransmit.remove(s, e);
            }
        }
        if fin && !self.fin_acked {
            self.fin_lost = true;
        }
        if self.reliable > 0 {
            self.retransmit.remove(self.reliable, u64::MAX);
            self.fin_lost = false;
        }
    }

    /// Mark every byte sent but not yet acknowledged for retransmission (used for probes).
    pub fn requeue_unacked(&mut self) {
        if self.sent > self.base {
            self.retransmit.insert(self.base, self.sent);
            for &(s, e) in self.acked.as_slice() {
                self.retransmit.remove(s, e);
            }
        }
        if self.fin_sent && !self.fin_acked {
            self.fin_lost = true;
        }
    }

    /// Reliable reset: keep delivering the bytes below `size`, drop the rest. No FIN will be sent.
    /// `size` is at most what was written.
    pub fn limit_reliable(&mut self, size: u64) {
        let end = size.max(self.sent).min(self.written);
        match &mut self.segs {
            Some(l) => l.truncate(end),
            None => self.data.truncate((end.saturating_sub(self.base)) as usize),
        }
        self.written = end;
        self.retransmit.remove(size, u64::MAX);
        self.fin_written = true;
        self.fin_sent = true;
        self.fin_lost = false;
        self.reliable = size;
    }

    /// One past the last byte this stream will send.
    pub fn end(&self) -> u64 {
        self.written
    }

    /// Reliable size of a reliable reset, 0 if none.
    pub fn reliable(&self) -> u64 {
        self.reliable
    }

    /// After a reliable reset: everything below the reliable size is acknowledged.
    pub fn reliable_done(&self) -> bool {
        self.reliable > 0 && self.base >= self.reliable
    }

    /// Abandon everything (stream reset): nothing more will be sent or retransmitted.
    pub fn abandon(&mut self) {
        self.data.clear();
        self.segs = None;
        self.base = self.written;
        self.sent = self.written;
        self.retransmit.clear();
        self.acked.clear();
        self.fin_lost = false;
        self.fin_sent = true;
        self.fin_acked = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn take(b: &mut SendBuf, max: usize, credit: u64) -> Option<(Chunk, Vec<u8>)> {
        let c = b.next_chunk(max, credit)?;
        let mut v = vec![0; c.len];
        b.copy(c.offset, &mut v);
        Some((c, v))
    }

    #[test]
    fn sends_in_order_respecting_credit_and_fin() {
        let mut b = SendBuf::new();
        b.write(b"hello world");
        b.finish();
        let (c, d) = take(&mut b, 5, 100).unwrap();
        assert_eq!((c.offset, c.fin, &d[..]), (0, false, &b"hello"[..]));
        let (c, d) = take(&mut b, 100, 3).unwrap();
        assert_eq!((c.offset, c.fin, &d[..]), (5, false, &b" wo"[..]));
        assert!(take(&mut b, 100, 0).is_none(), "no credit, no new data");
        let (c, d) = take(&mut b, 100, 100).unwrap();
        assert_eq!((c.offset, c.fin, &d[..]), (8, true, &b"rld"[..]));
        assert!(take(&mut b, 100, 100).is_none());
        assert!(!b.has_pending(100));
    }

    #[test]
    fn shared_and_copied_writes_read_back_across_segments_and_release_on_ack() {
        let mut b = SendBuf::new();
        let big: SharedBytes = Arc::new((0..200u8).collect::<Vec<_>>());
        b.write(b"abc");
        b.write_shared(&big, 10, 60);
        b.write(b"xyz");
        b.write_shared(&big, 0, 5);
        assert_eq!(b.buffered(), 3 + 50 + 3 + 5);
        let mut out = vec![0; 61];
        b.copy(0, &mut out);
        let mut want = b"abc".to_vec();
        want.extend(10..60u8);
        want.extend(b"xyz");
        want.extend(0..5u8);
        assert_eq!(out, want);
        // A read that starts inside a shared segment and ends inside the next copied one.
        let mut mid = vec![0; 8];
        b.copy(50, &mut mid);
        assert_eq!(mid, want[50..58].to_vec());
        assert_eq!(Arc::strong_count(&big), 3);
        b.next_chunk(1000, 1000).unwrap();
        b.on_acked(0, 56, false);
        assert_eq!(b.buffered(), 5);
        assert_eq!(
            Arc::strong_count(&big),
            2,
            "the acknowledged segment let go of the buffer"
        );
        b.on_acked(56, 5, false);
        assert_eq!(Arc::strong_count(&big), 1);
    }

    #[test]
    fn plain_writes_stay_plain_and_a_reliable_limit_cuts_a_shared_segment() {
        let mut b = SendBuf::new();
        for i in 0..100u8 {
            b.write(&[i; 7]);
        }
        assert!(b.segs.is_none(), "plain writes do not switch to segments");
        let shared: SharedBytes = Arc::new(vec![9u8; 100]);
        b.write_shared(&shared, 0, 100);
        b.next_chunk(750, 10_000).unwrap();
        b.limit_reliable(720);
        // 750 bytes were already sent, so they stay; the rest of the 800 written is cut.
        assert_eq!(b.end(), 750);
        let mut out = vec![0; 50];
        b.copy(700, &mut out);
        assert!(out.iter().all(|x| *x == 9));
    }

    #[test]
    fn forgetting_shared_buffers_drops_the_references_and_keeps_the_offsets() {
        let mut b = SendBuf::new();
        let shared: SharedBytes = Arc::new(vec![5u8; 40]);
        b.write(b"ab");
        b.write_shared(&shared, 0, 40);
        b.next_chunk(20, 100).unwrap();
        b.forget_shared();
        assert_eq!(Arc::strong_count(&shared), 1);
        assert_eq!(b.buffered(), 42);
        b.on_acked(0, 20, false);
        assert_eq!(b.buffered(), 22);
    }

    #[test]
    fn lone_fin_after_data_was_sent() {
        let mut b = SendBuf::new();
        b.write(b"abc");
        take(&mut b, 100, 100).unwrap();
        b.finish();
        assert!(b.has_pending(0));
        let (c, d) = take(&mut b, 100, 0).unwrap();
        assert_eq!((c.offset, c.len, c.fin, d.len()), (3, 0, true, 0));
    }

    #[test]
    fn loss_retransmits_exactly_the_missing_bytes_and_ack_frees_memory() {
        let mut b = SendBuf::new();
        let payload: Vec<u8> = (0..100u8).collect();
        b.write(&payload);
        b.finish();
        let mut sent = vec![];
        while let Some((c, d)) = take(&mut b, 30, u64::MAX) {
            sent.push((c, d));
        }
        assert_eq!(sent.len(), 4);
        assert!(sent[3].0.fin);
        // chunk 0 acked, chunk 1 lost, chunk 2 acked, chunk 3 (with fin) lost
        b.on_acked(0, 30, false);
        assert_eq!(b.buffered(), 70, "acked prefix released");
        b.on_lost(30, 30, false);
        b.on_acked(60, 30, false);
        b.on_lost(90, 10, true);
        let (c, d) = take(&mut b, 1000, 0).unwrap();
        assert_eq!((c.offset, &d[..]), (30, &payload[30..60]));
        let (c, d) = take(&mut b, 1000, 0).unwrap();
        assert_eq!((c.offset, c.fin, &d[..]), (90, true, &payload[90..]));
        assert!(take(&mut b, 1000, 0).is_none());
        b.on_acked(30, 30, false);
        b.on_acked(90, 10, true);
        assert!(b.is_done());
        assert_eq!(b.buffered(), 0);
    }

    #[test]
    fn loss_of_data_acked_by_another_copy_is_not_resent() {
        let mut b = SendBuf::new();
        b.write(&[7; 50]);
        take(&mut b, 100, 100).unwrap();
        b.on_acked(0, 50, false);
        b.on_lost(0, 50, false);
        assert!(!b.has_pending(0));
    }

    #[test]
    fn fin_only_loss_resends_an_empty_stream_frame() {
        let mut b = SendBuf::new();
        b.write(b"x");
        b.finish();
        let (c, _) = take(&mut b, 10, 10).unwrap();
        assert!(c.fin);
        b.on_acked(0, 1, false);
        b.on_lost(1, 0, true);
        let (c, _) = take(&mut b, 10, 0).unwrap();
        assert_eq!((c.offset, c.len, c.fin), (1, 0, true));
    }

    /// Two copies of the same bytes can both be acknowledged. The later acknowledgement, for
    /// bytes already released, must not keep the buffer from releasing what follows.
    #[test]
    fn a_repeated_ack_does_not_stop_the_release() {
        let mut b = SendBuf::default();
        b.write(&[1; 5000]);
        while b.next_chunk(1000, u64::MAX).is_some() {}
        b.on_acked(0, 3000, false);
        b.on_acked(0, 1000, false);
        b.on_acked(3000, 1000, false);
        b.on_acked(4000, 1000, false);
        assert_eq!(b.base, 5000, "acked: {:?}", b.acked);
    }
}
