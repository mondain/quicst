use std::io;
use std::net::{SocketAddr, UdpSocket};

use kio::clock::Instant;

use crate::Node;

/// A [`Node`] bound to a plain non-blocking `std` UDP socket.
///
/// This is the portable baseline driver: one `recv_from` and one `send_to` per datagram, no
/// GSO/GRO, no batching. It exists to prove the sans-I/O core on a real socket and to be the
/// baseline the batched drivers are measured against.
pub struct UdpEndpoint {
    pub node: Node,
    socket: UdpSocket,
    buf: Vec<u8>,
}

impl UdpEndpoint {
    pub fn bind(addr: SocketAddr, node: Node) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            node,
            socket,
            buf: vec![0; 65_536],
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Read every waiting datagram, run the node, send what it produces.
    ///
    /// A send that would block is dropped: QUIC treats it as loss and retransmits.
    pub fn poll(&mut self) -> io::Result<()> {
        let now = Instant::now();
        loop {
            match self.socket.recv_from(&mut self.buf) {
                Ok((len, from)) => self.node.handle_datagram(now, from, None, &self.buf[..len]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                // ICMP-induced errors on a connected-less socket (e.g. port unreachable) are not fatal.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(e) => return Err(e),
            }
        }
        for out in self.node.drive(now) {
            match self.socket.send_to(&out.data, out.remote) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}
