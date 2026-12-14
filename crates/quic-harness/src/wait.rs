use std::io;
use std::net::UdpSocket;
use std::time::Duration;

/// Block until `socket` is readable or `timeout` passes.
#[cfg(unix)]
pub(crate) fn readable(socket: &UdpSocket, timeout: Duration) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let mut fd = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // Round up, so a timer a few microseconds away does not become a busy loop.
    let ms = timeout.as_micros().div_ceil(1000).min(1000) as libc::c_int;
    // SAFETY: one valid pollfd, and the count says one.
    if unsafe { libc::poll(&mut fd, 1, ms) } < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn readable(_: &UdpSocket, timeout: Duration) -> io::Result<()> {
    std::thread::sleep(timeout.min(Duration::from_micros(50)));
    Ok(())
}
