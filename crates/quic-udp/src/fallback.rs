//! Portable fallback: one datagram per call, no offload. Not exercised on the platforms the
//! project targets today (Linux); kept so the crate API compiles elsewhere.

use crate::Received;
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

/// No-op: the fallback wait is already a short sleep.
pub struct EventFd;

impl EventFd {
    pub fn signal(&self) {}
}

pub struct Socket {
    sock: std::net::UdpSocket,
}

impl Socket {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let sock = std::net::UdpSocket::bind(addr)?;
        sock.set_nonblocking(true)?;
        Ok(Self { sock })
    }
    pub fn bind_reuseport(_addr: SocketAddr) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "SO_REUSEPORT groups are Linux only",
        ))
    }
    pub fn bind_interface(_addr: SocketAddr, _interface: &str) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "binding to an interface is Linux only",
        ))
    }
    /// Waits on none of the sockets in particular: [`Self::wait`] sleeps for a millisecond at most
    /// and says "maybe", and the caller then tries every socket.
    pub fn wait_any(
        socks: &[&Self],
        writable: &[bool],
        timeout: Option<Duration>,
    ) -> io::Result<bool> {
        socks[0].wait(timeout, writable.contains(&true))
    }
    pub fn attach_cid_steering(&self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "connection ID steering is Linux only",
        ))
    }
    pub fn recv_many(
        &self,
        buf: &mut [u8],
        slot: usize,
        out: &mut Vec<Received>,
    ) -> io::Result<usize> {
        let mut n = 0;
        for chunk in buf.chunks_mut(slot.max(1)).take(32) {
            match self.recv(chunk) {
                Ok(r) => {
                    out.push(r);
                    n += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && n > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(n)
    }
    pub fn send_many(&self, msgs: &[crate::Outgoing<'_>]) -> io::Result<usize> {
        for (i, m) in msgs.iter().enumerate() {
            match self.send(m.to, m.buf, m.segment, m.ecn) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && i > 0 => return Ok(i),
                Err(e) => return Err(e),
            }
        }
        Ok(msgs.len())
    }
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }
    pub fn gso_enabled(&self) -> bool {
        false
    }
    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Received> {
        let (len, from) = self.sock.recv_from(buf)?;
        Ok(Received {
            len,
            from,
            segment: 0,
            ecn: 0,
        })
    }
    pub fn send(&self, to: SocketAddr, buf: &[u8], segment: usize, ecn: u8) -> io::Result<()> {
        if self.send_burst(to, buf, segment, ecn)? < buf.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }
    pub fn send_burst(
        &self,
        to: SocketAddr,
        buf: &[u8],
        segment: usize,
        _ecn: u8,
    ) -> io::Result<usize> {
        if segment == 0 {
            self.sock.send_to(buf, to)?;
            return Ok(buf.len());
        }
        let mut sent = 0;
        for d in buf.chunks(segment) {
            match self.sock.send_to(d, to) {
                Ok(_) => sent += d.len(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && sent > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }
    pub fn waker(&self) -> std::sync::Arc<EventFd> {
        std::sync::Arc::new(EventFd)
    }
    pub fn wait(&self, timeout: Option<Duration>, _writable: bool) -> io::Result<bool> {
        // Without poll in std, sleep briefly and report "maybe": callers re-check with recv.
        std::thread::sleep(
            timeout
                .unwrap_or(Duration::from_millis(1))
                .min(Duration::from_millis(1)),
        );
        Ok(true)
    }
}
