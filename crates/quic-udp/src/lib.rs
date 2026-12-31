//! Batched UDP I/O for QUIC drivers.
//!
//! On Linux a send can carry many equal-size datagrams in one `sendmsg` (UDP generic
//! segmentation offload, GSO) and a receive can return many coalesced datagrams from one
//! `recvmsg` (generic receive offload, GRO), so a bulk transfer needs one syscall per burst
//! instead of one per packet. Elsewhere the same API works one datagram at a time.
//!
//! This is the only crate in the workspace that contains `unsafe`; it is confined to the
//! `sys` module's `libc` calls, each with the invariant it relies on.

#![warn(missing_docs)]
use std::io;
use std::net::SocketAddr;

#[cfg(target_os = "linux")]
mod sys;
#[cfg(target_os = "linux")]
use sys as imp;

#[cfg(not(target_os = "linux"))]
mod fallback;
#[cfg(not(target_os = "linux"))]
use fallback as imp;

/// Most datagrams the kernel accepts in one GSO send (`UDP_MAX_SEGMENTS`).
pub const MAX_GSO_SEGMENTS: usize = 64;
/// Largest payload of one GSO send or GRO receive.
pub const MAX_BATCH_BYTES: usize = 65_000;

/// One receive: `len` bytes from `from`. If `segment` is non-zero the bytes are several
/// datagrams of `segment` bytes each, except that the last may be shorter.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct Received {
    /// Bytes received.
    pub len: usize,
    /// The sender.
    pub from: SocketAddr,
    /// Size of each datagram inside the bytes, or 0 if they are one datagram.
    pub segment: usize,
    /// ECN codepoint of the datagram(s): the low two bits of the TOS or traffic class byte.
    /// Zero where the platform does not report it. GRO only merges datagrams with equal TOS, so
    /// one value covers a whole burst.
    pub ecn: u8,
}

impl Received {
    /// The datagram boundaries inside the received bytes.
    pub fn datagrams(&self) -> impl Iterator<Item = std::ops::Range<usize>> + use<> {
        let (len, seg) = (
            self.len,
            if self.segment == 0 {
                self.len
            } else {
                self.segment
            },
        );
        (0..len.div_ceil(seg.max(1))).map(move |i| i * seg..((i + 1) * seg).min(len))
    }
}

/// One message for [`UdpSocket::send_many`]: `buf` to `to`, as separate datagrams of `segment`
/// bytes each if `segment` is non-zero (the last may be shorter), marked with ECN codepoint `ecn`.
#[derive(Debug, Clone, Copy)]
pub struct Outgoing<'a> {
    /// Where to send.
    pub to: SocketAddr,
    /// The bytes of one datagram, or of several back to back.
    pub buf: &'a [u8],
    /// Size of each datagram inside `buf`, or 0 to send it as one.
    pub segment: usize,
    /// ECN codepoint for the datagrams; 0 marks nothing.
    pub ecn: u8,
}

/// Ends another thread's [`UdpSocket::wait_readable`] early. Cheap to clone, usable from any
/// thread.
#[derive(Clone)]
pub struct Waker(std::sync::Arc<imp::EventFd>);

impl Waker {
    /// Make the current or next `wait_readable` on the socket return at once.
    pub fn wake(&self) {
        self.0.signal();
    }
}

/// Bind `n` sockets that share one address (`SO_REUSEPORT`) for `n` worker threads, ordered:
/// socket `i` is worker `i`. The group is steered by connection ID, so give worker `i`'s endpoint
/// `Config::cid_shard = Some(i)`: every packet of a connection, including after the client
/// migrates to a new address, then reaches the worker that owns it. Initial and other long
/// header packets (and any connection ID whose first byte is not a worker index) go by the
/// kernel's four-tuple hash, which is stable for one client address and lands on a worker that
/// then issues IDs carrying its own index. With port 0 the first socket's port is used for the
/// rest. Linux only. `n` must be 1 to 256.
///
/// Bind the group before any datagram may arrive that matters, and do not close or rebind a
/// member while the others run: the kernel's table is ordered by arrival and a closed socket
/// shifts later ones down, which would break the index match.
pub fn bind_group(addr: SocketAddr, n: usize) -> io::Result<Vec<UdpSocket>> {
    if n == 0 || n > 256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a worker group has 1 to 256 sockets",
        ));
    }
    let first = UdpSocket::bind_reuseport(addr)?;
    first.attach_cid_steering()?;
    let bound = first.local_addr()?;
    let mut out = vec![first];
    for _ in 1..n {
        out.push(UdpSocket::bind_reuseport(bound)?);
    }
    Ok(out)
}

/// Bind member `index` of a `count`-socket `SO_REUSEPORT` group, for callers that create their
/// workers one at a time (see [`bind_group`] for the rules). Call for `index` 0, 1, 2, ... in
/// that order, each only after the previous returned, all with the same concrete `addr` (use the
/// port the member 0 socket reports if you started from port 0). Member 0 installs the steering.
pub fn bind_member(addr: SocketAddr, index: usize, count: usize) -> io::Result<UdpSocket> {
    if count == 0 || count > 256 || index >= count {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "index must be below count, and count at most 256",
        ));
    }
    let s = UdpSocket::bind_reuseport(addr)?;
    if index == 0 {
        s.attach_cid_steering()?;
    }
    Ok(s)
}

/// Block until one of `socks` is readable, or writable if its entry in `writable` is true, a
/// [`Waker`] of any of them fires or `timeout` passes. Returns true if something happened. Both
/// slices have the same length, at least 1.
pub fn wait_any(
    socks: &[&UdpSocket],
    writable: &[bool],
    timeout: Option<std::time::Duration>,
) -> io::Result<bool> {
    if socks.is_empty() || socks.len() != writable.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "one `writable` entry per socket, and at least one socket",
        ));
    }
    let inner: Vec<&imp::Socket> = socks.iter().map(|s| &s.inner).collect();
    imp::Socket::wait_any(&inner, writable, timeout)
}

/// A non-blocking UDP socket with batching.
pub struct UdpSocket {
    inner: imp::Socket,
}

impl UdpSocket {
    /// Bind a non-blocking socket. Receive and send buffers are enlarged as far as the system
    /// allows, because a GSO burst arrives all at once.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: imp::Socket::bind(addr)?,
        })
    }

    /// Like [`UdpSocket::bind`], and with an `interface` such as `wlan0`, send and receive through
    /// that one only, whatever the routing table says (Linux, `SO_BINDTODEVICE`; elsewhere
    /// `ErrorKind::Unsupported`). An address alone does not decide which interface traffic takes.
    pub fn bind_on(addr: SocketAddr, interface: Option<&str>) -> io::Result<Self> {
        let Some(name) = interface else {
            return Self::bind(addr);
        };
        if name.is_empty() || name.contains('\0') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not an interface name",
            ));
        }
        Ok(Self {
            inner: imp::Socket::bind_interface(addr, name)?,
        })
    }

    /// Bind with `SO_REUSEPORT` so several sockets (one per worker thread) share `addr`. Linux
    /// only; elsewhere `ErrorKind::Unsupported`. Use [`bind_group`] for the common case.
    pub fn bind_reuseport(addr: SocketAddr) -> io::Result<Self> {
        Ok(Self {
            inner: imp::Socket::bind_reuseport(addr)?,
        })
    }

    /// Steer this socket's `SO_REUSEPORT` group by connection ID (see [`bind_group`]).
    pub fn attach_cid_steering(&self) -> io::Result<()> {
        self.inner.attach_cid_steering()
    }

    /// The address the socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// Whether sends with a segment size are currently offloaded to the kernel.
    pub fn gso_enabled(&self) -> bool {
        self.inner.gso_enabled()
    }

    /// Receive one datagram or one coalesced burst. `WouldBlock` when nothing is queued.
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Received> {
        self.inner.recv(buf)
    }

    /// Receive up to 32 messages with one `recvmmsg` (Linux; one `recv` each elsewhere): message
    /// `i` lands in `buf[i * slot..(i + 1) * slot]` and its `Received` is appended to `out`
    /// (`len` bytes at the start of its slot). Use a `slot` of 65536 while GRO is on, since a
    /// coalesced burst must fit. Returns the number received; `WouldBlock` when none.
    pub fn recv_many(
        &self,
        buf: &mut [u8],
        slot: usize,
        out: &mut Vec<Received>,
    ) -> io::Result<usize> {
        self.inner.recv_many(buf, slot, out)
    }

    /// Send `buf` to `to`. If `segment` is non-zero, `buf` holds datagrams of `segment` bytes
    /// each (the last may be shorter) and they are sent as separate datagrams, using GSO if the
    /// kernel offers it and one send per datagram otherwise.
    pub fn send(&self, to: SocketAddr, buf: &[u8], segment: usize) -> io::Result<()> {
        self.inner.send(to, buf, segment, 0)
    }

    /// Like [`UdpSocket::send`], marking the datagrams with ECN codepoint `ecn` (0 leaves the
    /// socket's default; 2 is ECT(0)).
    pub fn send_ecn(&self, to: SocketAddr, buf: &[u8], segment: usize, ecn: u8) -> io::Result<()> {
        self.inner.send(to, buf, segment, ecn)
    }

    /// Like [`UdpSocket::send_ecn`], for callers that keep what did not fit. Returns how many bytes
    /// from the start of `buf` were handed to the kernel (a whole number of datagrams); fewer
    /// than `buf.len()` means the send buffer filled part way. `WouldBlock` if nothing was sent.
    pub fn send_burst(
        &self,
        to: SocketAddr,
        buf: &[u8],
        segment: usize,
        ecn: u8,
    ) -> io::Result<usize> {
        self.inner.send_burst(to, buf, segment, ecn)
    }

    /// Send several messages, each possibly a GSO burst and each to its own peer, with one
    /// `sendmmsg` per 32 of them on Linux (one send each elsewhere). Returns how many leading
    /// messages were handed over; fewer than `msgs.len()` means the send buffer is full. A
    /// message the path refuses as too large counts as sent (it is a drop, as in
    /// [`UdpSocket::send`]). An error is returned only if nothing was sent.
    pub fn send_many(&self, msgs: &[Outgoing<'_>]) -> io::Result<usize> {
        self.inner.send_many(msgs)
    }

    /// A handle other threads use to interrupt `wait_readable`.
    pub fn waker(&self) -> Waker {
        Waker(self.inner.waker())
    }

    /// Block until the socket is readable, a [`Waker`] fires or `timeout` passes. Returns true
    /// if something happened (the caller then checks; `recv` may still say `WouldBlock`).
    pub fn wait_readable(&self, timeout: Option<std::time::Duration>) -> io::Result<bool> {
        self.inner.wait(timeout, false)
    }

    /// Like [`UdpSocket::wait_readable`], and also return when the socket can take more to send:
    /// for a caller holding datagrams that a send refused with `WouldBlock`.
    pub fn wait_readable_or_writable(
        &self,
        timeout: Option<std::time::Duration>,
    ) -> io::Result<bool> {
        self.inner.wait(timeout, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn pair() -> (UdpSocket, UdpSocket) {
        let a = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let b = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        (a, b)
    }

    fn drain(rx: &UdpSocket, want: usize) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let mut buf = vec![0u8; 70_000];
        while out.len() < want {
            assert!(
                rx.wait_readable(Some(Duration::from_secs(2))).unwrap(),
                "timed out"
            );
            match rx.recv(&mut buf) {
                Ok(r) => out.extend(r.datagrams().map(|d| buf[d].to_vec())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("{e}"),
            }
        }
        out
    }

    #[test]
    fn a_batch_arrives_as_the_same_datagrams() {
        let (tx, rx) = pair();
        let to = rx.local_addr().unwrap();
        let mut batch = vec![];
        let mut expect = vec![];
        for i in 0..10u8 {
            let d = vec![i; 1200];
            batch.extend_from_slice(&d);
            expect.push(d);
        }
        let last = vec![99u8; 500];
        batch.extend_from_slice(&last);
        expect.push(last);
        tx.send(to, &batch, 1200).unwrap();
        assert_eq!(drain(&rx, expect.len()), expect);
    }

    #[test]
    fn a_single_datagram_without_segment_size() {
        let (tx, rx) = pair();
        tx.send(rx.local_addr().unwrap(), b"hello", 0).unwrap();
        assert_eq!(drain(&rx, 1), vec![b"hello".to_vec()]);
    }

    #[test]
    fn recv_reports_the_sender() {
        let (tx, rx) = pair();
        tx.send(rx.local_addr().unwrap(), b"x", 0).unwrap();
        assert!(rx.wait_readable(Some(Duration::from_secs(2))).unwrap());
        let mut buf = [0u8; 100];
        let r = rx.recv(&mut buf).unwrap();
        assert_eq!(r.from, tx.local_addr().unwrap());
        assert_eq!(r.datagrams().collect::<Vec<_>>(), vec![0..1]);
    }

    #[test]
    fn a_waker_ends_a_wait_from_another_thread() {
        let (_tx, rx) = pair();
        let w = rx.waker();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            w.wake();
        });
        let start = std::time::Instant::now();
        assert!(rx.wait_readable(Some(Duration::from_secs(5))).unwrap());
        assert!(start.elapsed() < Duration::from_secs(2));
        t.join().unwrap();
        // The signal was consumed: the next wait runs to its timeout.
        assert!(!rx.wait_readable(Some(Duration::from_millis(20))).unwrap());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_can_be_tied_to_an_interface() {
        let any = "0.0.0.0:0".parse().unwrap();
        let lo = UdpSocket::bind_on(any, Some("lo")).unwrap();
        let rx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        lo.send(rx.local_addr().unwrap(), b"x", 0).unwrap();
        assert_eq!(drain(&rx, 1), vec![b"x".to_vec()]);
        assert_eq!(lo.inner.interface().unwrap(), "lo");
        assert_eq!(rx.inner.interface().unwrap(), "");
        assert!(UdpSocket::bind_on(any, Some("no-such-if0")).is_err());
        for bad in ["", "lo\0"] {
            let e = UdpSocket::bind_on(any, Some(bad)).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn a_wait_on_several_sockets_sees_each() {
        let (a, b) = pair();
        let tx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (long, short) = (Duration::from_secs(5), Duration::from_millis(20));
        let wait = |w: [bool; 2], t| wait_any(&[&a, &b], &w, Some(t)).unwrap();
        assert!(!wait([false; 2], short));
        for s in [&a, &b] {
            tx.send(s.local_addr().unwrap(), b"x", 0).unwrap();
            assert!(wait([false; 2], long));
            assert_eq!(drain(s, 1).len(), 1);
            assert!(!wait([false; 2], short));
            s.waker().wake();
            assert!(wait([false; 2], long));
            assert!(!wait([false; 2], short), "one wake, one return");
        }
        assert!(wait([false, true], long), "the second has room to send");
        assert!(wait_any(&[&a], &[], None).is_err());
    }

    #[test]
    fn empty_socket_would_block() {
        let (_tx, rx) = pair();
        let mut buf = [0u8; 100];
        assert_eq!(
            rx.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!rx.wait_readable(Some(Duration::from_millis(10))).unwrap());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod ecn_tests {
    use super::*;

    /// A marked datagram arrives with its ECN codepoint, alone and in a GSO/GRO burst, and an
    /// unmarked one arrives as zero.
    #[test]
    fn ecn_marks_cross_a_loopback_socket() {
        let rx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = rx.local_addr().unwrap();
        let mut buf = vec![0u8; 70_000];
        for (mark, burst) in [(2u8, false), (0, false), (3, false), (2, true)] {
            if burst {
                tx.send_ecn(to, &[7u8; 1200 * 4], 1200, mark).unwrap();
            } else {
                tx.send_ecn(to, &[7u8; 100], 0, mark).unwrap();
            }
            let mut got = None;
            for _ in 0..200 {
                match rx.recv(&mut buf) {
                    Ok(r) => {
                        got = Some(r);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        let _ = rx.wait_readable(Some(std::time::Duration::from_millis(20)));
                    }
                    Err(e) => panic!("{e}"),
                }
            }
            let r = got.expect("nothing received");
            assert_eq!(r.ecn, mark, "burst={burst}");
        }
    }
}

#[cfg(test)]
mod many_tests {
    use super::*;
    use std::time::Duration;

    fn collect(rx: &UdpSocket, want: usize) -> Vec<Vec<u8>> {
        collect_for(rx, want, Duration::from_secs(3))
    }

    fn collect_for(rx: &UdpSocket, want: usize, wait: Duration) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let mut buf = vec![0u8; 70_000];
        let end = std::time::Instant::now() + wait;
        while out.len() < want && std::time::Instant::now() < end {
            match rx.recv(&mut buf) {
                Ok(r) => out.extend(r.datagrams().map(|d| buf[d].to_vec())),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let _ = rx.wait_readable(Some(Duration::from_millis(20)));
                }
                Err(e) => panic!("{e}"),
            }
        }
        out
    }

    #[test]
    fn many_messages_to_many_peers_in_one_call() {
        let tx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peers: Vec<UdpSocket> = (0..5)
            .map(|_| UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap())
            .collect();
        // Each peer gets a GSO burst of 3 datagrams plus a single short one; 40 messages in all,
        // more than one sendmmsg window.
        let bursts: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 1200 * 3]).collect();
        let singles: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i; 100]).collect();
        let mut msgs = vec![];
        for i in 0..40 {
            let to = peers[i % 5].local_addr().unwrap();
            msgs.push(Outgoing {
                to,
                buf: &bursts[i],
                segment: 1200,
                ecn: if i % 2 == 0 { 2 } else { 0 },
            });
            msgs.push(Outgoing {
                to,
                buf: &singles[i],
                segment: 0,
                ecn: 0,
            });
        }
        assert_eq!(tx.send_many(&msgs).unwrap(), msgs.len());
        for (k, p) in peers.iter().enumerate() {
            let got = collect(p, 8 * 4);
            assert_eq!(got.len(), 8 * 4, "peer {k}");
            // Per peer the order of what was sent is kept.
            let mut want = vec![];
            for i in (k..40).step_by(5) {
                for _ in 0..3 {
                    want.push(vec![i as u8; 1200]);
                }
                want.push(vec![i as u8; 100]);
            }
            assert_eq!(got, want, "peer {k}");
        }
    }

    #[test]
    fn send_many_with_nothing_is_ok_and_marks_survive() {
        let tx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        assert_eq!(tx.send_many(&[]).unwrap(), 0);
        let rx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = rx.local_addr().unwrap();
        tx.send_many(&[Outgoing {
            to,
            buf: &[9u8; 700],
            segment: 0,
            ecn: 2,
        }])
        .unwrap();
        let mut buf = vec![0u8; 2000];
        let r = loop {
            match rx.recv(&mut buf) {
                Ok(r) => break r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rx.wait_readable(Some(Duration::from_millis(50))).unwrap();
                }
                Err(e) => panic!("{e}"),
            }
        };
        assert_eq!((r.len, r.ecn), (700, 2));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_reuseport_group_delivers_by_connection_id_and_falls_back_to_the_hash() {
        let group = bind_group("127.0.0.1:0".parse().unwrap(), 4).unwrap();
        let addr = group[0].local_addr().unwrap();
        assert!(group.iter().all(|s| s.local_addr().unwrap() == addr));
        // Many client sockets (different source ports) each send short header packets that name
        // worker `k` in the first connection ID byte: they all land on socket `k`.
        let clients: Vec<UdpSocket> = (0..12)
            .map(|_| UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap())
            .collect();
        for (i, c) in clients.iter().enumerate() {
            let k = (i % 4) as u8;
            c.send(addr, &[0x40, k, 1, 2, 3, 4, 5, 6, 7, 8, i as u8], 0)
                .unwrap();
        }
        let mut seen = 0;
        for (k, s) in group.iter().enumerate() {
            for d in collect_for(s, 12, Duration::from_millis(150)) {
                assert_eq!(
                    usize::from(d[1]),
                    k,
                    "short header went to the wrong worker"
                );
                seen += 1;
            }
        }
        assert_eq!(seen, 12);
        // Long header packets from one client address always reach the same socket (the hash),
        // and an index beyond the group does too.
        for first in [0xc0u8, 0x40] {
            let c = &clients[0];
            for _ in 0..6 {
                c.send(addr, &[first, 200, 1, 2, 3, 4, 5, 6, 7, 8, 9], 0)
                    .unwrap();
            }
            let counts: Vec<usize> = group
                .iter()
                .map(|s| collect_for(s, 6, Duration::from_millis(150)).len())
                .collect();
            assert_eq!(counts.iter().sum::<usize>(), 6, "{counts:?}");
            assert_eq!(counts.iter().filter(|n| **n > 0).count(), 1, "{counts:?}");
        }
        assert!(bind_group(addr, 0).is_err());
    }
}

#[cfg(test)]
mod fanout_bench {
    use super::*;
    use std::time::Instant;

    /// `cargo test -p quicst-udp --release fanout -- --ignored --nocapture`
    /// One socket sends to many peers: per-message `send` against `send_many`, for GSO bursts
    /// of several sizes (1 = a plain datagram per peer, as in a relay fanning out small objects).
    #[test]
    #[ignore]
    fn fanout() {
        let tx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let peers: Vec<UdpSocket> = (0..64)
            .map(|_| UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap())
            .collect();
        let addrs: Vec<_> = peers.iter().map(|p| p.local_addr().unwrap()).collect();
        let mut sink = vec![0u8; 70_000];
        for burst in [1usize, 4, 16] {
            let buf = vec![7u8; 1200 * burst];
            let seg = if burst > 1 { 1200 } else { 0 };
            for mode in ["send", "send_many"] {
                let mut best = f64::MAX;
                for _ in 0..5 {
                    let t = Instant::now();
                    let mut datagrams = 0usize;
                    for _ in 0..4000 {
                        let msgs: Vec<Outgoing<'_>> = addrs
                            .iter()
                            .map(|a| Outgoing {
                                to: *a,
                                buf: &buf,
                                segment: seg,
                                ecn: 0,
                            })
                            .collect();
                        if mode == "send" {
                            for m in &msgs {
                                tx.send_ecn(m.to, m.buf, m.segment, m.ecn).unwrap();
                            }
                        } else {
                            tx.send_many(&msgs).unwrap();
                        }
                        datagrams += msgs.len() * burst;
                        // Keep receive queues from overflowing: drain every few rounds.
                        for p in &peers {
                            while p.recv(&mut sink).is_ok() {}
                        }
                    }
                    let s = t.elapsed().as_secs_f64();
                    best = best.min(s / datagrams as f64 * 1e9);
                }
                println!(
                    "burst {burst:>2} x 64 peers  {mode:<9} {best:>7.0} ns per datagram (best of 5)"
                );
            }
        }
    }
}

#[cfg(test)]
mod recv_many_tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn pair(n_senders: usize) -> (UdpSocket, Vec<UdpSocket>) {
        let rx = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let tx = (0..n_senders)
            .map(|_| UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap())
            .collect();
        (rx, tx)
    }

    #[test]
    fn recv_many_returns_several_senders_at_once_with_sources_and_marks() {
        let (rx, txs) = pair(5);
        let to = rx.local_addr().unwrap();
        for (i, t) in txs.iter().enumerate() {
            t.send_ecn(
                to,
                &vec![i as u8; 300 + i],
                0,
                if i % 2 == 0 { 2 } else { 0 },
            )
            .unwrap();
        }
        let mut buf = vec![0u8; 8 * 65536];
        let mut out = Vec::new();
        let end = Instant::now() + Duration::from_secs(3);
        let mut got = 0;
        while got < 5 && Instant::now() < end {
            match rx.recv_many(&mut buf, 65536, &mut out) {
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rx.wait_readable(Some(Duration::from_millis(20))).unwrap();
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(out.len(), 5);
        for (k, r) in out.iter().enumerate() {
            // Messages of different senders keep their own slot and source.
            let i = txs
                .iter()
                .position(|t| t.local_addr().unwrap() == r.from)
                .unwrap();
            assert_eq!(r.len, 300 + i);
            assert!(
                buf[k * 65536..k * 65536 + r.len]
                    .iter()
                    .all(|b| *b == i as u8)
            );
            assert_eq!(r.ecn, if i % 2 == 0 { 2 } else { 0 });
        }
        assert_eq!(
            rx.recv_many(&mut buf, 65536, &mut out).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(rx.recv_many(&mut buf[..100], 65536, &mut out).is_err());
    }

    /// `cargo test -p quicst-udp --release recv_fanin -- --ignored --nocapture`
    /// 64 senders, one datagram each per round, one receiver: `recv` per datagram against
    /// `recv_many`, ns per datagram (sender cost included; it is the same in both).
    #[test]
    #[ignore]
    fn recv_fanin() {
        let (rx, txs) = pair(64);
        let to = rx.local_addr().unwrap();
        let payload = [3u8; 200];
        let mut buf = vec![0u8; 8 * 65536];
        let mut out = Vec::new();
        for mode in ["recv", "recv_many"] {
            let mut best = f64::MAX;
            for _ in 0..5 {
                let mut recvd = 0usize;
                let mut spent = Duration::ZERO;
                for _ in 0..2000 {
                    for t in &txs {
                        t.send(to, &payload, 0).unwrap();
                    }
                    let t0 = Instant::now();
                    let mut left = 64;
                    while left > 0 {
                        let r = if mode == "recv" {
                            rx.recv(&mut buf[..65536]).map(|_| 1)
                        } else {
                            out.clear();
                            rx.recv_many(&mut buf, 65536, &mut out)
                        };
                        match r {
                            Ok(n) => {
                                left -= n;
                                recvd += n;
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("{e}"),
                        }
                    }
                    spent += t0.elapsed();
                }
                best = best.min(spent.as_secs_f64() / recvd as f64 * 1e9);
            }
            println!(
                "fan-in 64 senders  {mode:<9} {best:>6.0} ns per datagram, receive side only (best of 5)"
            );
        }
    }
}
