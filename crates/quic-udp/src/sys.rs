//! Linux implementation: `sendmsg` and `sendmmsg` with `UDP_SEGMENT` (GSO), `recvmsg` with
//! `UDP_GRO`, and `SO_REUSEPORT` groups steered by connection ID.
//!
//! Every `unsafe` block is a direct libc call on a file descriptor owned by the
//! `std::net::UdpSocket` inside `Socket` (so it stays open for the call) with buffers that
//! outlive the call; the message headers are zero-initialised before use.

use crate::Received;
use libc::{c_int, c_void, socklen_t};
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const SOL_UDP: c_int = 17;
const UDP_SEGMENT: c_int = 103;
const UDP_GRO: c_int = 104;
const WANT_BUF: c_int = 4 << 20;

/// An eventfd another thread can signal to end a wait early.
pub struct EventFd {
    fd: std::os::fd::OwnedFd,
}

impl EventFd {
    fn new() -> io::Result<Self> {
        // SAFETY: eventfd takes plain integers and returns a new descriptor or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor nobody else owns.
        Ok(Self {
            fd: unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) },
        })
    }

    pub fn signal(&self) {
        let one: u64 = 1;
        // SAFETY: writes 8 bytes from a live local to a descriptor `self` keeps open. A full
        // counter (EAGAIN) already means "signalled", so the result is ignored.
        let _ = unsafe { libc::write(self.fd.as_raw_fd(), (&raw const one).cast::<c_void>(), 8) };
    }

    fn clear(&self) {
        let mut v: u64 = 0;
        // SAFETY: reads at most 8 bytes into a live local from a descriptor `self` keeps open.
        let _ = unsafe { libc::read(self.fd.as_raw_fd(), (&raw mut v).cast::<c_void>(), 8) };
    }
}

/// The GRO segment size and ECN codepoint in a received message's control data.
fn parse_ctrl(msg: &libc::msghdr) -> (usize, u8) {
    let mut segment = 0usize;
    let mut ecn = 0u8;
    // SAFETY: the CMSG_* macros walk the control buffer the kernel just filled, bounded by
    // `msg_controllen`; each header is read only after the macro returned it non-null.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while !c.is_null() {
            let h = &*c;
            if h.cmsg_level == SOL_UDP && h.cmsg_type == UDP_GRO {
                let data = libc::CMSG_DATA(c);
                let dlen = h.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                segment = match dlen {
                    2 => usize::from(data.cast::<u16>().read_unaligned()),
                    4 => data.cast::<i32>().read_unaligned().max(0) as usize,
                    _ => 0,
                };
            }
            let dlen = h.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
            if (h.cmsg_level == libc::IPPROTO_IP && h.cmsg_type == libc::IP_TOS && dlen >= 1)
                || (h.cmsg_level == libc::IPPROTO_IPV6
                    && h.cmsg_type == libc::IPV6_TCLASS
                    && dlen >= 4)
            {
                // IPv4 delivers one byte, IPv6 an int; the codepoint is the low two bits.
                ecn = libc::CMSG_DATA(c).read_unaligned() & 3;
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    (segment, ecn)
}

pub struct Socket {
    sock: std::net::UdpSocket,
    gso: AtomicBool,
    wake: std::sync::Arc<EventFd>,
}

fn set_int(fd: c_int, level: c_int, name: c_int, val: c_int) -> io::Result<()> {
    // SAFETY: `val` lives for the call and the length matches its type.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const val).cast::<c_void>(),
            size_of::<c_int>() as socklen_t,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn get_int(fd: c_int, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>() as socklen_t;
    // SAFETY: `val` and `len` live for the call; `len` is its size.
    let r = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            (&raw mut val).cast::<c_void>(),
            &raw mut len,
        )
    };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(val)
    }
}

fn to_sockaddr(a: SocketAddr) -> (libc::sockaddr_storage, socklen_t) {
    // SAFETY: an all-zero sockaddr_storage is valid.
    let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
    match a {
        SocketAddr::V4(a) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(a.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is large and aligned enough for any sockaddr_*.
            unsafe { (&raw mut ss).cast::<libc::sockaddr_in>().write(sin) };
            (ss, size_of::<libc::sockaddr_in>() as socklen_t)
        }
        SocketAddr::V6(a) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: a.ip().octets(),
                },
                sin6_scope_id: a.scope_id(),
            };
            // SAFETY: as above.
            unsafe { (&raw mut ss).cast::<libc::sockaddr_in6>().write(sin6) };
            (ss, size_of::<libc::sockaddr_in6>() as socklen_t)
        }
    }
}

fn from_sockaddr(ss: &libc::sockaddr_storage) -> io::Result<SocketAddr> {
    match c_int::from(ss.ss_family) {
        libc::AF_INET => {
            // SAFETY: the family says the kernel wrote a sockaddr_in.
            let s = unsafe { (&raw const *ss).cast::<libc::sockaddr_in>().read() };
            Ok(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(s.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(s.sin_port),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: the family says the kernel wrote a sockaddr_in6.
            let s = unsafe { (&raw const *ss).cast::<libc::sockaddr_in6>().read() };
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(s.sin6_addr.s6_addr),
                u16::from_be(s.sin6_port),
                s.sin6_flowinfo,
                s.sin6_scope_id,
            )))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown address family",
        )),
    }
}

impl Socket {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        Self::from_std(std::net::UdpSocket::bind(addr)?)
    }

    /// Bind with `SO_REUSEPORT` set first, so several sockets can share one address.
    pub fn bind_reuseport(addr: SocketAddr) -> io::Result<Self> {
        Self::bind_after(addr, |fd| {
            set_int(fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, 1)
        })
    }

    /// Bind after tying the socket to a network interface.
    pub fn bind_interface(addr: SocketAddr, interface: &str) -> io::Result<Self> {
        Self::bind_after(addr, |fd| {
            // SAFETY: the name's bytes live for the call and the length is theirs; the kernel
            // does not need a terminating zero.
            let r = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    interface.as_ptr().cast::<c_void>(),
                    interface.len() as socklen_t,
                )
            };
            if r < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })
    }

    /// The interface the socket is tied to, or nothing.
    #[cfg(test)]
    pub fn interface(&self) -> io::Result<String> {
        let mut name = [0u8; libc::IFNAMSIZ];
        let mut len = name.len() as socklen_t;
        // SAFETY: `name` and `len` live for the call; `len` is the buffer's size.
        let r = unsafe {
            libc::getsockopt(
                self.sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_mut_ptr().cast::<c_void>(),
                &raw mut len,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        let text = name.split(|&b| b == 0).next().unwrap_or(&[]);
        Ok(String::from_utf8_lossy(text).into_owned())
    }

    /// Create a socket, let `prepare` set options on it, then bind it.
    fn bind_after(
        addr: SocketAddr,
        prepare: impl FnOnce(c_int) -> io::Result<()>,
    ) -> io::Result<Self> {
        let family = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        // SAFETY: socket() takes plain integers and returns a new descriptor or -1.
        let fd = unsafe { libc::socket(family, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a fresh descriptor nobody else owns; from here it closes on drop,
        // including on the error paths below.
        let owned: std::os::fd::OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
        prepare(fd)?;
        let (ss, len) = to_sockaddr(addr);
        // SAFETY: `ss` holds a sockaddr of `len` bytes for the call.
        if unsafe { libc::bind(fd, (&raw const ss).cast::<libc::sockaddr>(), len) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Self::from_std(std::net::UdpSocket::from(owned))
    }

    /// Steer datagrams arriving at this socket's `SO_REUSEPORT` group by connection ID: a short
    /// header packet goes to the socket whose position in the group equals the first byte of its
    /// destination connection ID (see `Config::cid_shard`); anything else, and an index beyond
    /// the group, falls back to the kernel's four-tuple hash. Sockets must join the group in
    /// worker order for positions to match indexes. Needs only one socket of the group.
    pub fn attach_cid_steering(&self) -> io::Result<()> {
        // Classic BPF; offset 0 is the first byte of the UDP payload.
        //   ldb [0]; jset #0x80 -> long; ldb [1]; ret a; long: ret #0xffffffff
        const fn op(code: u16, jt: u8, jf: u8, k: u32) -> libc::sock_filter {
            libc::sock_filter { code, jt, jf, k }
        }
        let prog = [
            op(0x30, 0, 0, 0),           // BPF_LD | BPF_B | BPF_ABS
            op(0x45, 2, 0, 0x80),        // BPF_JMP | BPF_JSET | BPF_K: long header -> last
            op(0x30, 0, 0, 1),           // short header: the first connection ID byte
            op(0x16, 0, 0, 0),           // BPF_RET | BPF_A
            op(0x06, 0, 0, 0xffff_ffff), // BPF_RET | BPF_K: out of range, so hash
        ];
        let fprog = libc::sock_fprog {
            len: prog.len() as u16,
            filter: prog.as_ptr().cast_mut(),
        };
        // SAFETY: `fprog` points at `prog`, which lives for the call; the kernel copies it.
        let r = unsafe {
            libc::setsockopt(
                self.sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_ATTACH_REUSEPORT_CBPF,
                (&raw const fprog).cast::<c_void>(),
                size_of::<libc::sock_fprog>() as socklen_t,
            )
        };
        if r < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn from_std(sock: std::net::UdpSocket) -> io::Result<Self> {
        sock.set_nonblocking(true)?;
        let fd = sock.as_raw_fd();
        // Best effort: the kernel clamps these to net.core.{r,w}mem_max.
        let _ = set_int(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, WANT_BUF);
        let _ = set_int(fd, libc::SOL_SOCKET, libc::SO_SNDBUF, WANT_BUF);
        let _ = set_int(fd, SOL_UDP, UDP_GRO, 1);
        // Ask for the TOS / traffic class byte of each received datagram (ECN). Either option may
        // be refused depending on the socket's family; neither is required.
        let _ = set_int(fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1);
        let _ = set_int(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1);
        let gso = get_int(fd, SOL_UDP, UDP_SEGMENT).is_ok();
        Ok(Self {
            sock,
            gso: AtomicBool::new(gso),
            wake: std::sync::Arc::new(EventFd::new()?),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub fn gso_enabled(&self) -> bool {
        self.gso.load(Ordering::Relaxed)
    }

    pub fn recv(&self, buf: &mut [u8]) -> io::Result<Received> {
        // SAFETY: all-zero values are valid for these C structs.
        let mut name: libc::sockaddr_storage = unsafe { zeroed() };
        let mut ctrl = [0u64; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_mut_ptr().cast::<c_void>(),
            iov_len: buf.len(),
        };
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&raw mut name).cast::<c_void>();
        msg.msg_namelen = size_of::<libc::sockaddr_storage>() as socklen_t;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = ctrl.as_mut_ptr().cast::<c_void>();
        msg.msg_controllen = size_of::<[u64; 8]>() as _;
        // SAFETY: `msg` points at live buffers of the stated sizes for the duration of the call.
        let n = unsafe { libc::recvmsg(self.sock.as_raw_fd(), &raw mut msg, 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let (segment, ecn) = parse_ctrl(&msg);
        Ok(Received {
            len: n as usize,
            from: from_sockaddr(&name)?,
            segment,
            ecn,
        })
    }

    /// Receive up to `buf.len() / slot` messages with one `recvmmsg`, message `i` into
    /// `buf[i * slot..(i + 1) * slot]`. `slot` must hold a whole GRO burst (65536) or a datagram
    /// that might arrive. Appends one `Received` per message to `out`; returns how many.
    pub fn recv_many(
        &self,
        buf: &mut [u8],
        slot: usize,
        out: &mut Vec<Received>,
    ) -> io::Result<usize> {
        const MAX: usize = 32;
        let n = (buf.len() / slot.max(1)).min(MAX);
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buffer smaller than one slot",
            ));
        }
        // SAFETY: all-zero values are valid for these C structs.
        let mut names: [libc::sockaddr_storage; MAX] = unsafe { zeroed() };
        let mut ctrls = [[0u64; 8]; MAX];
        let mut iovs: [libc::iovec; MAX] = unsafe { zeroed() };
        let mut hdrs: [libc::mmsghdr; MAX] = unsafe { zeroed() };
        for i in 0..n {
            iovs[i] = libc::iovec {
                // SAFETY: `i * slot + slot <= buf.len()` by the choice of `n`.
                iov_base: unsafe { buf.as_mut_ptr().add(i * slot) }.cast::<c_void>(),
                iov_len: slot,
            };
            let h = &mut hdrs[i].msg_hdr;
            h.msg_name = (&raw mut names[i]).cast::<c_void>();
            h.msg_namelen = size_of::<libc::sockaddr_storage>() as socklen_t;
            h.msg_iov = &raw mut iovs[i];
            h.msg_iovlen = 1;
            h.msg_control = ctrls[i].as_mut_ptr().cast::<c_void>();
            h.msg_controllen = size_of::<[u64; 8]>() as _;
        }
        // SAFETY: the first `n` headers point at `names`, `iovs` (over disjoint slots of `buf`)
        // and `ctrls`, all alive for the call; a null timeout means no timeout.
        let r = unsafe {
            libc::recvmmsg(
                self.sock.as_raw_fd(),
                hdrs.as_mut_ptr(),
                n as libc::c_uint,
                0,
                std::ptr::null_mut(),
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        for i in 0..r as usize {
            let (segment, ecn) = parse_ctrl(&hdrs[i].msg_hdr);
            out.push(Received {
                len: hdrs[i].msg_len as usize,
                from: from_sockaddr(&names[i])?,
                segment,
                ecn,
            });
        }
        Ok(r as usize)
    }

    /// Fill `msg`'s control data with UDP_SEGMENT and/or the TOS byte.
    fn set_ctrl(
        msg: &mut libc::msghdr,
        ctrl: &mut [u64; 8],
        to: SocketAddr,
        segment: usize,
        ecn: u8,
    ) {
        if segment == 0 && ecn == 0 {
            return;
        }
        msg.msg_control = ctrl.as_mut_ptr().cast::<c_void>();
        // Total length first: CMSG_NXTHDR bounds the next header by it.
        // SAFETY: CMSG_SPACE is arithmetic on a small constant.
        msg.msg_controllen = unsafe {
            (if segment > 0 { libc::CMSG_SPACE(2) } else { 0 })
                + (if ecn != 0 { libc::CMSG_SPACE(4) } else { 0 })
        } as _;
        // SAFETY: `ctrl` holds 64 bytes; the at most two headers written here (UDP_SEGMENT:
        // CMSG_SPACE(2), TOS: CMSG_SPACE(4), 24 bytes each) fit. Each header is reached
        // through CMSG_FIRSTHDR / CMSG_NXTHDR on `msg` whose controllen grows with each one,
        // and is fully written before the call.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&raw const *msg);
            if segment > 0 {
                (*c).cmsg_level = SOL_UDP;
                (*c).cmsg_type = UDP_SEGMENT;
                (*c).cmsg_len = libc::CMSG_LEN(2) as _;
                libc::CMSG_DATA(c)
                    .cast::<u16>()
                    .write_unaligned(segment as u16);
                c = libc::CMSG_NXTHDR(&raw const *msg, c);
            }
            if ecn != 0 {
                let (level, ty) = if to.is_ipv4() {
                    (libc::IPPROTO_IP, libc::IP_TOS)
                } else {
                    (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
                };
                (*c).cmsg_level = level;
                (*c).cmsg_type = ty;
                (*c).cmsg_len = libc::CMSG_LEN(4) as _;
                libc::CMSG_DATA(c)
                    .cast::<i32>()
                    .write_unaligned(i32::from(ecn & 3));
            }
        }
    }

    fn sendmsg(&self, to: SocketAddr, buf: &[u8], segment: usize, ecn: u8) -> io::Result<()> {
        let (mut name, name_len) = to_sockaddr(to);
        let mut ctrl = [0u64; 8];
        let mut iov = libc::iovec {
            iov_base: buf.as_ptr().cast_mut().cast::<c_void>(),
            iov_len: buf.len(),
        };
        // SAFETY: all-zero is a valid msghdr.
        let mut msg: libc::msghdr = unsafe { zeroed() };
        msg.msg_name = (&raw mut name).cast::<c_void>();
        msg.msg_namelen = name_len;
        msg.msg_iov = &raw mut iov;
        msg.msg_iovlen = 1;
        Self::set_ctrl(&mut msg, &mut ctrl, to, segment, ecn);
        // SAFETY: `msg` points at live buffers (name, iov over `buf`, ctrl) for the call; the
        // kernel does not write through `iov_base` on send.
        let n = unsafe { libc::sendmsg(self.sock.as_raw_fd(), &raw const msg, 0) };
        if n >= 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        // A datagram larger than the path allows is a drop, not a failure: this is how a path
        // MTU probe that is too big is told apart from one that was lost.
        if e.raw_os_error() == Some(libc::EMSGSIZE) {
            Ok(())
        } else {
            Err(e)
        }
    }

    /// Send several messages (each possibly a GSO burst, to different peers) with one
    /// `sendmmsg` per window of up to `WINDOW`. Returns how many leading messages were handed
    /// to the kernel; fewer than `msgs.len()` means the socket buffer filled (`WouldBlock`
    /// with none sent is an error). A message the path rejects as too large counts as sent.
    pub fn send_many(&self, msgs: &[crate::Outgoing<'_>]) -> io::Result<usize> {
        const WINDOW: usize = 32;
        let mut start = 0usize;
        while start < msgs.len() {
            // Without GSO a burst must go as separate datagrams: send it the plain way.
            let burst_without_gso = |m: &crate::Outgoing<'_>| {
                m.segment > 0 && m.buf.len() > m.segment && !self.gso.load(Ordering::Relaxed)
            };
            if burst_without_gso(&msgs[start]) {
                let m = &msgs[start];
                match self.send(m.to, m.buf, m.segment, m.ecn) {
                    Ok(()) => {
                        start += 1;
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock && start > 0 => {
                        return Ok(start);
                    }
                    Err(e) => return Err(e),
                }
            }
            let end = msgs[start..]
                .iter()
                .take(WINDOW)
                .position(burst_without_gso)
                .map_or((start + WINDOW).min(msgs.len()), |p| start + p);
            let window = &msgs[start..end];
            // SAFETY: all-zero values are valid for these C structs.
            let mut names: [libc::sockaddr_storage; WINDOW] = unsafe { zeroed() };
            let mut ctrls = [[0u64; 8]; WINDOW];
            let mut iovs: [libc::iovec; WINDOW] = unsafe { zeroed() };
            let mut hdrs: [libc::mmsghdr; WINDOW] = unsafe { zeroed() };
            for (i, m) in window.iter().enumerate() {
                let (name, name_len) = to_sockaddr(m.to);
                names[i] = name;
                iovs[i] = libc::iovec {
                    iov_base: m.buf.as_ptr().cast_mut().cast::<c_void>(),
                    iov_len: m.buf.len(),
                };
                let h = &mut hdrs[i].msg_hdr;
                h.msg_name = (&raw mut names[i]).cast::<c_void>();
                h.msg_namelen = name_len;
                h.msg_iov = &raw mut iovs[i];
                h.msg_iovlen = 1;
                let seg = if m.buf.len() > m.segment {
                    m.segment
                } else {
                    0
                };
                Self::set_ctrl(h, &mut ctrls[i], m.to, seg, m.ecn);
            }
            // SAFETY: the first `window.len()` headers point at `names`, `iovs` (over the
            // callers' buffers) and `ctrls`, all alive and unmoved for the call; the kernel does
            // not write through `iov_base` on send.
            let r = unsafe {
                libc::sendmmsg(
                    self.sock.as_raw_fd(),
                    hdrs.as_mut_ptr(),
                    window.len() as libc::c_uint,
                    0,
                )
            };
            if r > 0 {
                start += r as usize;
                continue;
            }
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                // The first message of the window is too large for the path: a drop.
                Some(libc::EMSGSIZE) => start += 1,
                Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::ENOPROTOOPT)
                    if window[0].segment > 0 && window[0].buf.len() > window[0].segment =>
                {
                    // The device or kernel cannot segment: stop trying; the next pass splits.
                    self.gso.store(false, Ordering::Relaxed);
                }
                _ if e.kind() == io::ErrorKind::WouldBlock && start > 0 => return Ok(start),
                _ => return Err(e),
            }
        }
        Ok(start)
    }

    pub fn send(&self, to: SocketAddr, buf: &[u8], segment: usize, ecn: u8) -> io::Result<()> {
        if self.send_burst(to, buf, segment, ecn)? < buf.len() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        Ok(())
    }

    /// Send a burst and report how many of its bytes went out: all of them, or a whole number of
    /// datagrams when the socket buffer filled part way through a burst sent one by one.
    pub fn send_burst(
        &self,
        to: SocketAddr,
        buf: &[u8],
        segment: usize,
        ecn: u8,
    ) -> io::Result<usize> {
        if segment == 0 || buf.len() <= segment {
            return self.sendmsg(to, buf, 0, ecn).map(|()| buf.len());
        }
        if self.gso.load(Ordering::Relaxed) {
            match self.sendmsg(to, buf, segment, ecn) {
                Ok(()) => return Ok(buf.len()),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EIO | libc::EINVAL | libc::EOPNOTSUPP | libc::ENOPROTOOPT)
                    ) =>
                {
                    // The device or kernel cannot segment: stop trying.
                    self.gso.store(false, Ordering::Relaxed);
                }
                Err(e) => return Err(e),
            }
        }
        let mut sent = 0;
        for d in buf.chunks(segment) {
            match self.sendmsg(to, d, 0, ecn) {
                Ok(()) => sent += d.len(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && sent > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(sent)
    }

    pub fn waker(&self) -> std::sync::Arc<EventFd> {
        self.wake.clone()
    }

    /// Wait until the socket is readable (or, with `writable`, can take more to send), the waker
    /// fires or `timeout` passes.
    pub fn wait(&self, timeout: Option<Duration>, writable: bool) -> io::Result<bool> {
        let mut p = [
            libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN | if writable { libc::POLLOUT } else { 0 },
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let r = poll(&mut p, timeout)?;
        if p[1].revents != 0 {
            self.wake.clear();
        }
        Ok(r)
    }

    /// [`Self::wait`] on several sockets at once; `writable[i]` belongs to `socks[i]`.
    pub fn wait_any(
        socks: &[&Self],
        writable: &[bool],
        timeout: Option<Duration>,
    ) -> io::Result<bool> {
        let entry = |fd, events| libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        let mut p = Vec::with_capacity(2 * socks.len());
        for (s, w) in socks.iter().zip(writable) {
            let events = libc::POLLIN | if *w { libc::POLLOUT } else { 0 };
            p.push(entry(s.sock.as_raw_fd(), events));
            p.push(entry(s.wake.fd.as_raw_fd(), libc::POLLIN));
        }
        let r = poll(&mut p, timeout)?;
        for (s, e) in socks.iter().zip(p.chunks(2)) {
            if e[1].revents != 0 {
                s.wake.clear();
            }
        }
        Ok(r)
    }
}

/// Whether one of the descriptors became ready before `timeout` passed.
fn poll(p: &mut [libc::pollfd], timeout: Option<Duration>) -> io::Result<bool> {
    let ts = timeout.map(|d| libc::timespec {
        tv_sec: d.as_secs().min(i64::MAX as u64) as libc::time_t,
        tv_nsec: libc::c_long::from(d.subsec_nanos() as i32),
    });
    // SAFETY: `p` and `ts` live for the call and the count is the slice's; a null timeout blocks.
    let r = unsafe {
        libc::ppoll(
            p.as_mut_ptr(),
            p.len() as libc::nfds_t,
            ts.as_ref().map_or(std::ptr::null(), |t| &raw const *t),
            std::ptr::null(),
        )
    };
    if r < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted {
            Ok(false)
        } else {
            Err(e)
        };
    }
    Ok(r > 0)
}
