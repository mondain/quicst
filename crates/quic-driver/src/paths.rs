//! One socket, and what a driver with a socket for each network path does differently.

use crate::{BLOCKED_WAIT, DGRAM_ROOM, Driver, MAX_MSGS, tx_room};
use quicst_proto::{Endpoint, Instant};
use quicst_udp::{MAX_BATCH_BYTES, Outgoing, UdpSocket};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

/// A socket that takes nothing for this long belongs to a path that is down: a dead radio link
/// may fill the buffer and never report an error.
const STUCK_AFTER: Duration = Duration::from_millis(100);

/// Whether an address leaves the choice of interface to the system.
pub(crate) fn unspecific(a: SocketAddr) -> bool {
    a.ip().is_unspecified()
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// A burst waiting in the transmit buffer: `start..end` goes to `to` in `seg`-byte datagrams.
pub(crate) struct Pending {
    pub(crate) to: SocketAddr,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) seg: usize,
    pub(crate) ecn: u8,
}

/// The burst datagrams are being added to.
struct Open {
    to: SocketAddr,
    start: usize,
    seg: usize,
    segs: usize,
    ecn: u8,
    /// Its last datagram is short: nothing can follow.
    closed: bool,
}

/// One socket and what waits to leave through it.
pub(crate) struct Link {
    pub(crate) sock: UdpSocket,
    pub(crate) local: SocketAddr,
    pub(crate) tx: Vec<u8>,
    /// Bursts to hand to the kernel. Not empty between calls only when the socket buffer was full:
    /// then they hold their part of `tx`. With one socket nothing more is taken from the endpoint
    /// until they have gone.
    pub(crate) pend: Vec<Pending>,
    /// End of the data in `tx`, with several sockets.
    off: usize,
    open: Option<Open>,
    /// The socket has taken nothing since.
    stuck: Option<Instant>,
    /// Tests: behave as if the socket buffer were full.
    #[cfg(test)]
    pub(crate) refuse_sends: bool,
    /// Tests: every send fails like this.
    #[cfg(test)]
    pub(crate) fail_sends: Option<io::ErrorKind>,
}

impl Link {
    pub(crate) fn new(sock: UdpSocket, room: usize) -> io::Result<Self> {
        Ok(Self {
            local: sock.local_addr()?,
            sock,
            tx: vec![0; room],
            pend: Vec::new(),
            off: 0,
            open: None,
            stuck: None,
            #[cfg(test)]
            refuse_sends: false,
            #[cfg(test)]
            fail_sends: None,
        })
    }

    pub(crate) fn queue(
        &mut self,
        dest: Option<SocketAddr>,
        start: usize,
        end: usize,
        seg: usize,
        ecn: u8,
    ) {
        if let Some(to) = dest
            && end > start
        {
            self.pend.push(Pending {
                to,
                start,
                end,
                seg,
                ecn,
            });
        }
    }

    /// Hand the first queued burst, or with `multi` all of them, to the kernel. What went is no
    /// longer queued.
    pub(crate) fn send(&mut self, multi: bool) -> io::Result<()> {
        #[cfg(test)]
        if self.refuse_sends {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        #[cfg(test)]
        if let Some(kind) = self.fail_sends {
            return Err(kind.into());
        }
        // Without GSO each burst goes one datagram at a time, and only `send_burst` tells how
        // much of it went.
        if multi && self.pend.len() > 1 && self.sock.gso_enabled() {
            let msgs: Vec<Outgoing<'_>> = self
                .pend
                .iter()
                .map(|p| Outgoing {
                    to: p.to,
                    buf: &self.tx[p.start..p.end],
                    segment: p.seg,
                    ecn: p.ecn,
                })
                .collect();
            let n = self.sock.send_many(&msgs)?;
            self.pend.drain(..n);
        } else {
            let p = &mut self.pend[0];
            p.start += self
                .sock
                .send_burst(p.to, &self.tx[p.start..p.end], p.seg, p.ecn)?;
            if p.start >= p.end {
                self.pend.remove(0);
            }
        }
        Ok(())
    }

    /// Add the datagram at `off..off + n` to the open burst, or start another. Returns true if
    /// that completed a burst.
    fn add(&mut self, to: SocketAddr, n: usize, ecn: u8) -> bool {
        let start = self.off;
        self.off += n;
        if let Some(b) = &mut self.open
            && b.to == to
            && b.ecn == ecn
            && n <= b.seg
            && !b.closed
        {
            b.segs += 1;
            b.closed = n < b.seg;
            return false;
        }
        let done = self.close_burst(start);
        self.open = Some(Open {
            to,
            start,
            seg: n,
            segs: 1,
            ecn,
            closed: false,
        });
        done
    }

    /// Queue the open burst, which ends at `end`.
    fn close_burst(&mut self, end: usize) -> bool {
        let Some(b) = self.open.take() else {
            return false;
        };
        self.queue(Some(b.to), b.start, end, b.seg, b.ecn);
        true
    }

    /// Whether the open burst can take no other datagram.
    fn burst_full(&self, cap: usize) -> bool {
        self.open.as_ref().is_some_and(|b| {
            b.closed || b.segs >= cap || self.off - b.start + b.seg > MAX_BATCH_BYTES
        })
    }

    fn has_room(&self) -> bool {
        self.tx.len() - self.off >= DGRAM_ROOM
    }
}

impl Driver {
    /// Client: add a socket at `addr` for another path of the endpoint's connections, tied to
    /// `interface` if one is named (Linux; see [`UdpSocket::bind_on`]). Returns its local address,
    /// which is what [`quicst_proto::Connection::open_path`] takes.
    ///
    /// Both this socket and the first need a specific address or an interface, or the system could
    /// send both paths the same way; `InvalidInput` otherwise. Members of a worker group cannot
    /// add sockets. Nothing is opened or closed on the connections by this.
    pub fn add_path_socket(
        &mut self,
        addr: SocketAddr,
        interface: Option<&str>,
    ) -> io::Result<SocketAddr> {
        if self.shard.is_some() {
            return Err(invalid("a worker group has one socket per worker"));
        }
        if !self.pinned || interface.is_none() && unspecific(addr) {
            return Err(invalid(
                "with several sockets each needs a specific address or an interface",
            ));
        }
        let link = Link::new(UdpSocket::bind_on(addr, interface)?, tx_room(self.multi))?;
        let local = link.local;
        if self.links.iter().any(|l| l.local == local) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        self.links.push(link);
        if !self.several {
            // With one socket `off` was not kept. What still waits for room must not be
            // written over.
            let first = &mut self.links[0];
            first.off = first.pend.iter().map(|p| p.end).max().unwrap_or(0);
            self.several = true;
        }
        Ok(local)
    }

    /// Close a socket added with [`Driver::add_path_socket`], given the address that returned.
    /// Returns false if there is none; the first socket cannot be removed. Abandon its path before,
    /// or the path counts as failed.
    pub fn remove_path_socket(&mut self, local: SocketAddr) -> bool {
        let at = self.links.iter().skip(1).position(|l| l.local == local);
        at.map(|i| self.links.remove(i + 1)).is_some()
    }

    /// [`Driver::wait`] on every socket.
    pub(crate) fn wait_several(
        &self,
        timeout: Option<Duration>,
        max: Option<Duration>,
    ) -> io::Result<bool> {
        let socks: Vec<&UdpSocket> = self.links.iter().map(|l| &l.sock).collect();
        let held: Vec<bool> = self.links.iter().map(|l| !l.pend.is_empty()).collect();
        let timeout = if held.contains(&true) {
            // As with one socket, and come back to a socket that stays full.
            let least = BLOCKED_WAIT.min(max.unwrap_or(BLOCKED_WAIT));
            Some(timeout.unwrap_or(STUCK_AFTER).min(STUCK_AFTER).max(least))
        } else {
            timeout
        };
        quicst_udp::wait_any(&socks, &held, timeout)
    }

    /// [`Driver::transmit`] with a socket for each path. Every socket has its own bursts, so one
    /// that is full holds up the rest only once its transmit buffer is full too, and then not
    /// for long.
    pub(crate) fn transmit_several(&mut self, ep: &mut Endpoint) -> io::Result<bool> {
        let mut moved = false;
        for i in 0..self.links.len() {
            if !self.links[i].pend.is_empty() {
                moved |= self.flush_link(i, ep)?;
                self.give_up_if_stuck(i, ep);
            }
        }
        // The next datagram probably belongs to the same path as the last: write it in place.
        let mut guess = 0;
        loop {
            for i in 0..self.links.len() {
                let cap = self.batch_cap();
                let l = &mut self.links[i];
                if l.burst_full(cap) || !l.has_room() {
                    l.close_burst(l.off);
                    self.flush_link(i, ep)?;
                }
            }
            if !self.links.iter().all(Link::has_room) {
                break;
            }
            let now = self.now();
            let off = self.links[guess].off;
            let Some((to, n)) = ep.poll_transmit(now, &mut self.links[guess].tx[off..]) else {
                break;
            };
            moved = true;
            let i = match ep.tx_local() {
                None => 0,
                Some(local) => match self.links.iter().position(|l| l.local == local) {
                    Some(i) => i,
                    None => {
                        // Its socket was removed.
                        ep.path_send_failed(now, local, to);
                        continue;
                    }
                },
            };
            if i != guess {
                let [from, into] = self.links.get_disjoint_mut([guess, i]).expect("two links");
                let at = into.off;
                into.tx[at..at + n].copy_from_slice(&from.tx[off..off + n]);
                guess = i;
            }
            if self.links[i].add(to, n, ep.tx_ecn())
                && (!self.multi || self.links[i].pend.len() >= MAX_MSGS)
            {
                self.flush_link(i, ep)?;
            }
        }
        for i in 0..self.links.len() {
            let l = &mut self.links[i];
            l.close_burst(l.off);
            self.flush_link(i, ep)?;
        }
        Ok(moved)
    }

    /// Send what is queued on socket `i` and note whether it takes anything. Returns true if
    /// something went.
    fn flush_link(&mut self, i: usize, ep: &mut Endpoint) -> io::Result<bool> {
        let queued = |l: &Link| l.pend.iter().map(|p| p.end - p.start).sum::<usize>();
        let before = queued(&self.links[i]);
        let all = self.flush(i, ep)?;
        let now = self.now();
        let l = &mut self.links[i];
        let went = queued(l) < before;
        if all {
            l.stuck = None;
            if l.open.is_none() {
                l.off = 0;
            }
        } else if went || l.stuck.is_none() {
            l.stuck = Some(now);
        }
        Ok(went)
    }

    /// Socket `i` still has something queued. If that has been so for long, its paths are down;
    /// what waits is lost, and connections with nowhere else to go keep it.
    fn give_up_if_stuck(&mut self, i: usize, ep: &mut Endpoint) {
        let now = self.now();
        let l = &mut self.links[i];
        if l.stuck
            .is_none_or(|t| now.saturating_since(t) < STUCK_AFTER)
        {
            return;
        }
        let mut to: Vec<SocketAddr> = l.pend.iter().map(|p| p.to).collect();
        to.sort_unstable();
        to.dedup();
        for to in to {
            if ep.path_send_failed(now, l.local, to) {
                l.pend.retain(|p| p.to != to);
            }
        }
        if l.pend.is_empty() {
            l.stuck = None;
            l.off = 0;
        }
    }
}
