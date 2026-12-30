//! A small blocking I/O driver for [`quicst_proto::Endpoint`]: owns one UDP socket, moves
//! datagrams between it and the endpoint with batching (GSO on send, GRO on receive), and
//! sleeps until the next packet or timer. Applications that want their own event loop use
//! `quicst-proto` directly and skip this crate.
//!
//! The send batch size adapts: a burst of 64 datagrams lands in the receiver's socket buffer
//! at once, and a receiver with the default buffer drops part of it, while others take it and
//! run faster with big batches. The cap starts at the maximum, halves when packets are declared
//! lost and creeps back up while sending is loss free (measured against a picoquic client:
//! 3.5 Gbit/s at a fixed 64, 4.9 at 8).
//!
//! A client whose connections use several network paths has one socket for each: see
//! [`Driver::add_path_socket`].

#![warn(missing_docs)]
mod paths;

use paths::{Link, unspecific};
use quicst_proto::{Endpoint, Instant};
use quicst_udp::{MAX_BATCH_BYTES, MAX_GSO_SEGMENTS, UdpSocket};
use std::io;
use std::net::SocketAddr;
use std::time::{Duration, Instant as Wall};

/// Room the engine may need for one datagram (covers a 9000-byte jumbo-frame MTU).
pub const DGRAM_ROOM: usize = 9216;

const MIN_CAP: usize = 4;
/// Slots of 64 KiB (room for a whole GRO burst each) when receiving with `recvmmsg`.
const RX_SLOTS: usize = 8;
const RX_SLOT: usize = 65536;
/// Bytes to take off the socket before sending what they call for. A sender limited by its window
/// waits for these acknowledgements, so they cannot wait until the socket is empty. Counted in
/// bytes, not datagrams: a queue of small ones, such as acknowledgements from many peers, is
/// drained in one go so that the answer to it is not sent in small pieces.
const ACK_EVERY_BYTES: usize = 48 * 1024;
/// Messages (each a GSO burst to one peer) gathered before one `sendmmsg`.
const MAX_MSGS: usize = 32;
/// Transmit buffer when several bursts are gathered: room for a few full ones.
const MULTI_TX_BYTES: usize = 4 * MAX_BATCH_BYTES + DGRAM_ROOM;
/// Shortest wait for a full socket buffer to drain.
const BLOCKED_WAIT: Duration = Duration::from_millis(1);
/// Datagrams to send without loss before the batch cap grows by 2.
const GROW_AFTER: u64 = 4096;

/// The sockets of an endpoint, usually one, their buffers and the clock the endpoint runs on.
pub struct Driver {
    /// The first socket, then those of [`Driver::add_path_socket`].
    links: Vec<Link>,
    /// Sockets were added: every datagram has to leave through the one of its path.
    several: bool,
    /// The first socket is tied to an interface or a specific address.
    pinned: bool,
    start: Wall,
    rx: Vec<u8>,
    /// Receive with one `recvmmsg` into `RX_SLOTS` slots instead of one `recvmsg`.
    multi_rx: bool,
    rx_meta: Vec<quicst_udp::Received>,
    max_segs: usize,
    trace: bool,
    cap: usize,
    lost_seen: u64,
    clean_datagrams: u64,
    sent_seen: u64,
    /// Gather the bursts of one pass (to any peers) and send them with one `sendmmsg`.
    multi: bool,
    /// Position in a `SO_REUSEPORT` group, if this driver belongs to one.
    shard: Option<usize>,
}

impl Driver {
    /// Bind a UDP socket at `addr`.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::bind_on(addr, None)
    }

    /// Bind a UDP socket at `addr` and, with an `interface`, use only that one (Linux; see
    /// [`UdpSocket::bind_on`]). A client that will open more paths needs an interface or a
    /// specific address here: from a wildcard address, the system may send the first path through
    /// the interface of the second.
    pub fn bind_on(addr: SocketAddr, interface: Option<&str>) -> io::Result<Self> {
        let mut d = Self::from_socket(UdpSocket::bind_on(addr, interface)?)?;
        d.pinned = interface.is_some() || !unspecific(addr);
        Ok(d)
    }

    /// Bind `n` drivers that share `addr` for `n` worker threads (`SO_REUSEPORT`, steered by
    /// connection ID; see [`quicst_udp::bind_group`]). Driver `i` must serve an endpoint whose
    /// `Config::cid_shard` is `Some(i)`, or [`Endpoint::set_cid_shard`] called with it, so every
    /// packet of a connection, even after a migration, reaches the worker that owns it.
    /// Linux only.
    pub fn bind_group(addr: SocketAddr, n: usize) -> io::Result<Vec<Self>> {
        quicst_udp::bind_group(addr, n)?
            .into_iter()
            .enumerate()
            .map(|(i, sock)| {
                let mut d = Self::from_socket(sock)?;
                d.shard = Some(i);
                Ok(d)
            })
            .collect()
    }

    /// Bind member `index` of `count` for callers that start their workers one at a time; see
    /// [`quicst_udp::bind_member`] for the ordering rules. Give the endpoint
    /// `Endpoint::set_cid_shard(Some(index as u8))` (the C API does this).
    pub fn bind_member(addr: SocketAddr, index: usize, count: usize) -> io::Result<Self> {
        let mut d = Self::from_socket(quicst_udp::bind_member(addr, index, count)?)?;
        d.shard = Some(index);
        Ok(d)
    }

    /// This driver's index in its `SO_REUSEPORT` group (the value for `cid_shard`), if it has one.
    pub fn shard(&self) -> Option<usize> {
        self.shard
    }

    /// Send the datagram bursts of each pass to all their peers with one `sendmmsg` (up to 32
    /// bursts) instead of one `sendmsg` per burst. Helps when one endpoint talks to many peers
    /// at once, such as a relay fanning out; changes nothing for a single peer. Also set by
    /// `QUIC_SENDMMSG=0|1`. Off by default.
    pub fn set_send_many(&mut self, on: bool) {
        self.multi = on;
        for l in &mut self.links {
            l.tx.resize(tx_room(on), 0);
        }
    }

    /// Receive up to 8 reads (each possibly a GRO burst) per syscall with `recvmmsg` instead of
    /// one `recvmsg`. Helps when many peers each send a little; costs 512 KiB of receive buffer.
    /// Also set by `QUIC_RECVMMSG=0|1`. Off by default.
    pub fn set_recv_many(&mut self, on: bool) {
        self.multi_rx = on;
        self.rx
            .resize(if on { RX_SLOTS * RX_SLOT } else { RX_SLOT }, 0);
    }

    fn from_socket(sock: UdpSocket) -> io::Result<Self> {
        let max_segs = std::env::var("QUIC_PERF_MAX_SEGS")
            .ok()
            .and_then(|v| v.parse().ok())
            .map_or(MAX_GSO_SEGMENTS, |n: usize| n.clamp(1, MAX_GSO_SEGMENTS));
        let multi_rx = std::env::var("QUIC_RECVMMSG").is_ok_and(|v| v != "0");
        let multi = std::env::var("QUIC_SENDMMSG").is_ok_and(|v| v != "0");
        Ok(Self {
            links: vec![Link::new(sock, tx_room(multi))?],
            several: false,
            pinned: false,
            start: Wall::now(),
            rx: vec![
                0u8;
                if multi_rx {
                    RX_SLOTS * RX_SLOT
                } else {
                    RX_SLOT
                }
            ],
            multi_rx,
            rx_meta: Vec::new(),
            max_segs,
            trace: std::env::var_os("QUIC_PERF_TRACE").is_some(),
            cap: MAX_GSO_SEGMENTS,
            lost_seen: 0,
            clean_datagrams: 0,
            sent_seen: 0,
            multi,
            shard: None,
        })
    }

    /// Address the first socket is bound to.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.links[0].sock.local_addr()
    }

    /// A handle other threads use to cut a [`Driver::wait`] short.
    pub fn waker(&self) -> quicst_udp::Waker {
        self.links[0].sock.waker()
    }

    /// The driver's clock, the time base the endpoint must be used with.
    pub fn now(&self) -> Instant {
        Instant::from_micros(1_000_000 + self.start.elapsed().as_micros() as u64)
    }

    /// Wait for a datagram or for the endpoint's next timer, at most `max` (`None`: until
    /// something happens), and for room in the socket buffer if a send is waiting for it. Returns
    /// whether something happened.
    pub fn wait(&self, ep: &Endpoint, max: Option<Duration>) -> io::Result<bool> {
        let now = self.now();
        let until_timer = ep
            .poll_timeout()
            .map(|t| Duration::from_micros(t.as_micros().saturating_sub(now.as_micros())));
        let timeout = match (max, until_timer) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if self.several {
            return self.wait_several(timeout, max);
        }
        if self.links[0].pend.is_empty() {
            return self.links[0].sock.wait_readable(timeout);
        }
        // Timers that only call for sending stay due until the socket takes more: do not spin.
        let timeout = timeout.map(|t| t.max(BLOCKED_WAIT.min(max.unwrap_or(BLOCKED_WAIT))));
        self.links[0].sock.wait_readable_or_writable(timeout)
    }

    /// Move datagrams between the socket and the endpoint and run due timers. Returns true if
    /// anything moved.
    pub fn pump(&mut self, ep: &mut Endpoint) -> io::Result<bool> {
        let mut moved = false;
        for i in 0..self.links.len() {
            moved |= self.receive(i, ep)?;
        }
        let now = self.now();
        let timer = ep.poll_timeout().is_some_and(|t| t <= now);
        if timer {
            ep.handle_timeout(now);
        }
        self.adapt_batch(ep);
        moved |= self.transmit(ep)?;
        // A timer that asks for a send stays due while the socket buffer is full. Calling that
        // progress would keep the caller from waiting, and it would spin until there is room.
        Ok(moved || (timer && self.links.iter().all(|l| l.pend.is_empty())))
    }

    /// Take what has arrived on socket `i`.
    fn receive(&mut self, i: usize, ep: &mut Endpoint) -> io::Result<bool> {
        let mut moved = false;
        let local = Some(self.links[i].local);
        // Bytes received since the last transmit.
        let mut unanswered = 0;
        loop {
            if unanswered >= ACK_EVERY_BYTES {
                self.transmit(ep)?;
                unanswered = 0;
            }
            if self.multi_rx {
                self.rx_meta.clear();
                match self.links[i]
                    .sock
                    .recv_many(&mut self.rx, RX_SLOT, &mut self.rx_meta)
                {
                    Ok(_) => {
                        for (slot, r) in self.rx_meta.iter().enumerate() {
                            let base = slot * RX_SLOT;
                            for d in r.datagrams() {
                                unanswered += d.len();
                                let range = base + d.start..base + d.end;
                                if self.trace {
                                    eprintln!(
                                        "{:>8}us RX {} bytes from {} first={:#04x}",
                                        self.start.elapsed().as_micros(),
                                        d.len(),
                                        r.from,
                                        self.rx[range.start]
                                    );
                                }
                                let now = self.now();
                                ep.handle_datagram_on(
                                    now,
                                    local,
                                    r.from,
                                    r.ecn,
                                    &mut self.rx[range],
                                );
                            }
                        }
                        moved = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                    // Its path is in trouble, and sending on it will tell. The others go on.
                    Err(_) if self.several => break,
                    Err(e) => return Err(e),
                }
                continue;
            }
            match self.links[i].sock.recv(&mut self.rx) {
                Ok(r) => {
                    for d in r.datagrams() {
                        unanswered += d.len();
                        if self.trace {
                            eprintln!(
                                "{:>8}us RX {} bytes from {} first={:#04x}",
                                self.start.elapsed().as_micros(),
                                d.len(),
                                r.from,
                                self.rx[d.start]
                            );
                        }
                        let now = self.now();
                        ep.handle_datagram_on(now, local, r.from, r.ecn, &mut self.rx[d]);
                    }
                    moved = true;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                // Its path is in trouble, and sending on it will tell. The others go on.
                Err(_) if self.several => break,
                Err(e) => return Err(e),
            }
        }
        Ok(moved)
    }

    fn batch_cap(&self) -> usize {
        self.cap.min(self.max_segs)
    }

    /// Halve the batch cap on loss, grow it after a stretch without.
    fn adapt_batch(&mut self, ep: &mut Endpoint) {
        if ep.len() > 8 {
            return; // many connections: leave the cap alone
        }
        let (mut lost, mut sent) = (0u64, 0u64);
        for h in ep.handles() {
            if let Some(c) = ep.connection(h) {
                let st = c.stats();
                // A lost MTU probe says nothing about how large a burst the receiver takes.
                lost += st.packets_lost - st.mtu_probes_lost;
                sent += st.datagrams_sent;
            }
        }
        if lost > self.lost_seen {
            self.cap = (self.cap / 2).max(MIN_CAP);
            self.clean_datagrams = 0;
        } else {
            self.clean_datagrams += sent.saturating_sub(self.sent_seen);
            if self.clean_datagrams >= GROW_AFTER {
                self.cap = (self.cap + 2).min(MAX_GSO_SEGMENTS);
                self.clean_datagrams = 0;
            }
        }
        self.lost_seen = lost;
        self.sent_seen = sent;
    }

    /// Gather datagrams for one destination into a single buffer and hand them to the kernel
    /// together (GSO): equal-size datagrams back to back, the last one allowed to be shorter.
    /// With `multi`, the bursts of a whole pass for any peers wait in the buffer and go out in
    /// one `sendmmsg`.
    fn transmit(&mut self, ep: &mut Endpoint) -> io::Result<bool> {
        if self.several {
            return self.transmit_several(ep);
        }
        let mut moved = false;
        if !self.links[0].pend.is_empty() {
            if !self.flush(0, ep)? {
                return Ok(false);
            }
            moved = true;
        }
        let mut off = 0usize; // end of the data in the buffer
        let mut bstart = 0usize; // start of the open burst (closed ones are queued before it)
        let mut segs = 0usize; // datagrams in the open burst
        let mut seg_size = 0usize;
        let mut dest: Option<SocketAddr> = None;
        let mut batch_ecn = 0u8;
        let mut closed_batch = false;
        // One clock read serves several datagrams: a burst of 44 takes well under a millisecond.
        let mut now = self.now();
        let mut since_clock = 0u32;
        loop {
            // Does the open burst have to end before another datagram could join it? Never let a
            // burst exceed the UDP payload limit: leave room for one more segment.
            let burst_full = segs > 0
                && (off - bstart + seg_size > MAX_BATCH_BYTES
                    || segs >= self.batch_cap()
                    || closed_batch);
            let buffer_full = self.links[0].tx.len() - off < DGRAM_ROOM;
            if burst_full || buffer_full {
                self.links[0].queue(dest, bstart, off, seg_size, batch_ecn);
                bstart = off;
                segs = 0;
                dest = None;
                closed_batch = false;
                if !self.multi || self.links[0].pend.len() >= MAX_MSGS || buffer_full {
                    if !self.flush(0, ep)? {
                        break;
                    }
                    off = 0;
                    bstart = 0;
                }
                continue;
            }
            since_clock += 1;
            if since_clock >= 8 {
                now = self.now();
                since_clock = 0;
            }
            let Some((to, n)) = ep.poll_transmit(now, &mut self.links[0].tx[off..]) else {
                // The endpoint has nothing more: send what is gathered.
                self.links[0].queue(dest, bstart, off, seg_size, batch_ecn);
                self.flush(0, ep)?;
                break;
            };
            moved = true;
            let ecn = ep.tx_ecn();
            if self.trace {
                eprintln!(
                    "{:>8}us TX {} bytes to {to} first={:#04x}",
                    self.start.elapsed().as_micros(),
                    n,
                    self.links[0].tx[off]
                );
            }
            if segs == 0 {
                dest = Some(to);
                batch_ecn = ecn;
                seg_size = n;
                segs = 1;
                off += n;
            } else if Some(to) == dest && n <= seg_size && ecn == batch_ecn {
                segs += 1;
                off += n;
                if n < seg_size {
                    closed_batch = true; // a short datagram must be last
                }
            } else {
                // Different destination, mark or a larger datagram: the open burst ends where this
                // datagram starts, and this datagram opens the next burst.
                self.links[0].queue(dest, bstart, off, seg_size, batch_ecn);
                if !self.multi || self.links[0].pend.len() >= MAX_MSGS {
                    if !self.flush(0, ep)? {
                        // The datagram just taken waits behind the bursts before it.
                        self.links[0].queue(Some(to), off, off + n, n, ecn);
                        break;
                    }
                    self.links[0].tx.copy_within(off..off + n, 0);
                    off = 0;
                }
                bstart = off;
                dest = Some(to);
                batch_ecn = ecn;
                seg_size = n;
                segs = 1;
                closed_batch = false;
                off += n;
            }
        }
        Ok(moved)
    }

    /// Hand every queued burst of socket `i` to the kernel (one `sendmmsg` when `multi`). Returns
    /// false if the socket buffer filled first: the bursts that did not go stay queued, in order,
    /// for the next call. The engine has counted them as sent, so dropping them would be loss we
    /// inflict on ourselves.
    fn flush(&mut self, i: usize, ep: &mut Endpoint) -> io::Result<bool> {
        while !self.links[i].pend.is_empty() {
            match self.links[i].send(self.multi) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                // An unreachable peer is packet loss as far as QUIC is concerned.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    self.links[i].pend.remove(0);
                }
                // No route, an interface that is down, an address that is gone (`EINVAL`): a
                // connection with another path goes on there.
                Err(e) => {
                    let to = self.links[i].pend[0].to;
                    if ep.path_send_failed(self.now(), self.links[i].local, to) {
                        self.links[i].pend.retain(|p| p.to != to);
                    } else {
                        self.links[i].pend.clear();
                        return Err(e);
                    }
                }
            }
        }
        Ok(true)
    }
}

/// Bytes of transmit buffer a socket needs.
fn tx_room(multi: bool) -> usize {
    if multi {
        MULTI_TX_BYTES
    } else {
        MAX_BATCH_BYTES + DGRAM_ROOM
    }
}

#[cfg(test)]
mod tests;
