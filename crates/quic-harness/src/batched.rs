//! kuic on its own socket layer (`kuic-sock`): GSO on send, GRO and `recvmmsg` on receive, ECN,
//! enlarged socket buffers, and a blocking wait when idle. This is the driver to compare kuic
//! with; [`crate::UdpEndpoint`] is the one-datagram-per-syscall baseline.

use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use bytes::BytesMut;
use kio::clock::Instant;
use kuic::EcnCodepoint;
use kuic_sock::bind::{self, Udp};
use kuic_sock::udp::{self, RecvMeta, Transmit, UdpSocketState};

use crate::Node;

/// Messages per `recvmmsg` call.
const RECV_BATCH: usize = 32;
/// Room for one GRO-coalesced message.
const RECV_SLOT: usize = 65_536;
/// Largest GSO train in bytes, and the datagram size used to turn that into a segment count.
const MAX_TRAIN_BYTES: usize = 65_000;
const MTU_CEILING: usize = 1452;

/// What crossed the socket, to show that offload is or is not in use.
#[derive(Debug, Default, Clone, Copy)]
pub struct IoStats {
    pub send_calls: u64,
    pub datagrams_sent: u64,
    pub recv_calls: u64,
    pub datagrams_received: u64,
}

/// Send errors that mean this datagram did not go: a full buffer, a probe over the path MTU, or
/// no route just now. QUIC's loss recovery handles all three.
fn send_lost(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || udp::is_msg_size_err(e) || udp::is_unreachable_err(e)
}

/// A [`Node`] on a `kuic-sock` socket.
pub struct BatchedUdpEndpoint {
    pub node: Node,
    socket: UdpSocket,
    state: UdpSocketState,
    rx: Vec<u8>,
    max_segments: usize,
    stats: IoStats,
}

fn to_sock(e: EcnCodepoint) -> udp::EcnCodepoint {
    match e {
        EcnCodepoint::Ect0 => udp::EcnCodepoint::Ect0,
        EcnCodepoint::Ect1 => udp::EcnCodepoint::Ect1,
        EcnCodepoint::Ce => udp::EcnCodepoint::Ce,
    }
}

fn from_sock(e: udp::EcnCodepoint) -> EcnCodepoint {
    match e {
        udp::EcnCodepoint::Ect0 => EcnCodepoint::Ect0,
        udp::EcnCodepoint::Ect1 => EcnCodepoint::Ect1,
        udp::EcnCodepoint::Ce => EcnCodepoint::Ce,
    }
}

impl BatchedUdpEndpoint {
    /// `max_segments` caps the datagrams per send: 1 turns GSO off, `usize::MAX` leaves it at
    /// what the platform allows.
    pub fn bind(addr: SocketAddr, node: Node, max_segments: usize) -> io::Result<Self> {
        let socket = bind::udp(Udp::new(addr))?;
        let state = UdpSocketState::new((&socket).into())?;
        Ok(Self {
            node,
            socket,
            state,
            rx: vec![0; RECV_BATCH * RECV_SLOT],
            max_segments: max_segments.max(1),
            stats: IoStats::default(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn stats(&self) -> IoStats {
        self.stats
    }

    /// Read every waiting datagram, run the node, send what it produces. True when anything was
    /// received or sent.
    ///
    /// A datagram the socket refuses for now is dropped: QUIC treats it as loss and retransmits.
    pub fn poll(&mut self) -> io::Result<bool> {
        let now = Instant::now();
        let mut busy = false;
        loop {
            let mut meta = [RecvMeta::default(); RECV_BATCH];
            let mut slots = self.rx.chunks_mut(RECV_SLOT);
            let mut bufs: [IoSliceMut<'_>; RECV_BATCH] =
                std::array::from_fn(|_| IoSliceMut::new(slots.next().expect("sized")));
            let n = match self.state.recv((&self.socket).into(), &mut bufs, &mut meta) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            };
            busy = true;
            self.stats.recv_calls += 1;
            for (m, buf) in meta.iter().zip(bufs.iter()).take(n) {
                let mut data = BytesMut::from(&buf[..m.len]);
                while !data.is_empty() {
                    let len = m.stride.clamp(1, data.len());
                    self.stats.datagrams_received += 1;
                    self.node.handle_datagram_bytes(
                        now,
                        m.addr,
                        m.ecn.map(from_sock),
                        data.split_to(len),
                    );
                }
            }
        }
        let train = self
            .state
            .max_gso_segments()
            .min(self.max_segments)
            .min(MAX_TRAIN_BYTES / MTU_CEILING);
        for out in self.node.drive_trains(now, train) {
            busy = true;
            let transmit = Transmit {
                destination: out.remote,
                ecn: out.ecn.map(to_sock),
                contents: &out.data,
                segment_size: out.segment,
                src_ip: None,
            };
            let datagrams = out.segment.map_or(1, |s| out.data.len().div_ceil(s));
            match self.state.try_send((&self.socket).into(), &transmit) {
                Ok(()) => {
                    self.stats.send_calls += 1;
                    self.stats.datagrams_sent += datagrams as u64;
                }
                Err(e) if send_lost(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(busy)
    }

    /// Sleep until a datagram arrives, the next connection timer is due, or `max` passes.
    pub fn wait(&self, max: Duration) -> io::Result<()> {
        let now = Instant::now();
        let timeout = self
            .node
            .next_timeout()
            .map_or(max, |t| t.saturating_duration_since(now).min(max));
        crate::wait::readable(&self.socket, timeout)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_the_path_refuses_counts_as_lost_not_as_a_failure() {
        let os = io::Error::from_raw_os_error;
        for code in [libc::EAGAIN, libc::EMSGSIZE, libc::ENETUNREACH] {
            assert!(send_lost(&os(code)), "{}", os(code));
        }
        assert!(!send_lost(&os(libc::EBADF)));
    }
}
