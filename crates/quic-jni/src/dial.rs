//! Dialling a peer whose name resolves to several addresses: each gets its own client endpoint,
//! started a little after the one before, and the first handshake to finish is kept. A dead
//! first address (a relay listening on IPv4 only, behind a name that resolves to `::1` or a
//! AAAA record first) then costs the stagger instead of the whole connection.

use std::ffi::{CStr, CString, c_char};
use std::net::SocketAddr;
use std::thread;
use std::time::{Duration, Instant};

use quicst_capi::*;

/// Most addresses tried for one connection.
const MAX_ADDRS: usize = 4;
/// Head start each address has over the next (RFC 8305 section 5 recommends 250 ms).
pub(crate) const STAGGER: Duration = Duration::from_millis(250);

/// The addresses to try: the resolver's order, alternating between families, at most
/// [`MAX_ADDRS`].
pub(crate) fn order(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let first_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (a, b): (Vec<_>, Vec<_>) = addrs.into_iter().partition(|x| x.is_ipv6() == first_v6);
    (0..a.len().max(b.len()))
        .flat_map(|i| [a.get(i), b.get(i)])
        .flatten()
        .copied()
        .take(MAX_ADDRS)
        .collect()
}

/// An endpoint bound for one address's family, not yet connected. Freed when dropped.
pub(crate) struct Attempt {
    ep: *mut QsEndpoint,
    target: CString,
    conn: u64,
    events: Vec<QsEvent>,
}

// The endpoint is used by one thread at a time: whichever holds the attempt.
unsafe impl Send for Attempt {}

impl Attempt {
    /// `cfg`'s strings only need to live for this call.
    pub(crate) fn new(cfg: &QsConfig, target: SocketAddr) -> Result<Self, String> {
        let mut err = [0 as c_char; 256];
        let ep = unsafe { qs_endpoint_new(cfg, 0, err.as_mut_ptr(), err.len()) };
        if ep.is_null() {
            return Err(unsafe { CStr::from_ptr(err.as_ptr()) }
                .to_string_lossy()
                .into_owned());
        }
        let attempt = Self {
            ep,
            target: CString::new(target.to_string()).map_err(|e| e.to_string())?,
            conn: 0,
            events: Vec::new(),
        };
        let local = if target.is_ipv6() {
            c"[::]:0"
        } else {
            c"0.0.0.0:0"
        };
        if unsafe { qs_bind(ep, local.as_ptr()) } != QS_OK {
            return Err(format!("cannot bind a socket for {target}"));
        }
        Ok(attempt)
    }

    /// Poll once; true when the handshake has finished, `Err` when the connection is over.
    fn poll(&mut self) -> Result<bool, (u64, String)> {
        if unsafe { qs_poll(self.ep, 5) } != QS_OK {
            thread::sleep(Duration::from_millis(5));
        }
        let mut connected = false;
        loop {
            let mut ev = QsEvent::default();
            if unsafe { qs_next_event(self.ep, &mut ev) } == 0 {
                return Ok(connected);
            }
            if ev.conn == self.conn && ev.kind == QS_EV_CLOSED {
                let mut r = [0 as c_char; 256];
                let n = unsafe { qs_conn_close_reason(self.ep, ev.conn, r.as_mut_ptr(), r.len()) };
                let reason = if n >= 0 {
                    unsafe { CStr::from_ptr(r.as_ptr()) }
                        .to_string_lossy()
                        .into_owned()
                } else {
                    String::new()
                };
                return Err((ev.code, reason));
            }
            connected |= ev.conn == self.conn && ev.kind == QS_EV_CONNECTED;
            self.events.push(ev);
        }
    }

    /// Say goodbye on a connection that lost the race.
    fn abandon(self) {
        if self.conn != 0 {
            unsafe {
                qs_conn_close(self.ep, self.conn, 0, c"superseded".as_ptr());
                qs_poll(self.ep, 0);
            }
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        if !self.ep.is_null() {
            unsafe { qs_endpoint_free(self.ep) };
        }
    }
}

/// The connection that won; the caller now owns the endpoint and the events it had raised.
pub(crate) struct Dialed {
    pub(crate) ep: *mut QsEndpoint,
    pub(crate) conn: u64,
    pub(crate) events: Vec<QsEvent>,
}

#[derive(Debug)]
pub(crate) enum DialError {
    Aborted,
    /// Every address failed; the last one's close code and reason.
    Failed {
        code: u64,
        reason: String,
    },
}

/// Connect to the first attempt, adding the next one every `stagger`, or at once when one
/// fails, until a handshake finishes, all have failed or `abort` returns true.
pub(crate) fn race(
    attempts: Vec<Attempt>,
    server_name: &CStr,
    stagger: Duration,
    mut abort: impl FnMut() -> bool,
) -> Result<Dialed, DialError> {
    let mut waiting = attempts.into_iter();
    let mut live: Vec<Attempt> = Vec::new();
    let mut next_start = Instant::now();
    let mut failure = (0, "no address could be dialled".to_string());
    loop {
        if abort() {
            live.drain(..).for_each(Attempt::abandon);
            return Err(DialError::Aborted);
        }
        if live.is_empty() || Instant::now() >= next_start {
            if let Some(mut a) = waiting.next() {
                a.conn = unsafe { qs_connect(a.ep, a.target.as_ptr(), server_name.as_ptr()) };
                next_start = Instant::now() + stagger;
                if a.conn != 0 {
                    live.push(a);
                }
                continue;
            }
            if live.is_empty() {
                let (code, reason) = failure;
                return Err(DialError::Failed { code, reason });
            }
        }
        let mut i = 0;
        while i < live.len() {
            match live[i].poll() {
                Ok(false) => i += 1,
                Ok(true) => {
                    let mut won = live.swap_remove(i);
                    live.drain(..).for_each(Attempt::abandon);
                    return Ok(Dialed {
                        ep: std::mem::replace(&mut won.ep, std::ptr::null_mut()),
                        conn: won.conn,
                        events: std::mem::take(&mut won.events),
                    });
                }
                Err(e) => {
                    failure = e;
                    live.remove(i);
                    next_start = Instant::now();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use quicst_harness::certs::Identity;
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn pem(label: &str, der: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = format!("-----BEGIN {label}-----\n");
        let mut col = 0;
        for c in der.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    A[(n >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                });
                col += 1;
                if col % 64 == 0 {
                    out.push('\n');
                }
            }
        }
        out + &format!("\n-----END {label}-----\n")
    }

    struct Ep(*mut QsEndpoint);
    unsafe impl Send for Ep {}

    /// A server on 127.0.0.1 only, polled by its own thread until dropped.
    struct Server {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl Server {
        fn start(name: &str) -> Self {
            let id = Identity::self_signed(&["localhost"]).unwrap();
            let dir =
                std::env::temp_dir().join(format!("quicst-jni-{}-{name}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = |n: &str, body: String| {
                let p = dir.join(n);
                std::fs::write(&p, body).unwrap();
                CString::new(p.to_str().unwrap()).unwrap()
            };
            let cert = file("cert.pem", pem("CERTIFICATE", &id.cert));
            let key = file("key.pem", pem("PRIVATE KEY", id.key.secret_der()));
            let addr = UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let mut cfg = QsConfig::default();
            cfg.alpn = c"moq-00".as_ptr();
            cfg.cert_path = cert.as_ptr();
            cfg.key_path = key.as_ptr();
            let mut err = [0 as c_char; 256];
            let ep = unsafe { qs_endpoint_new(&cfg, 1, err.as_mut_ptr(), err.len()) };
            assert!(!ep.is_null());
            let bind = CString::new(addr.to_string()).unwrap();
            assert_eq!(unsafe { qs_bind(ep, bind.as_ptr()) }, QS_OK);
            std::fs::remove_dir_all(&dir).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let (ep, stopped) = (Ep(ep), stop.clone());
            let thread = thread::spawn(move || {
                let ep = ep;
                while !stopped.load(Ordering::Acquire) {
                    unsafe { qs_poll(ep.0, 5) };
                    let mut ev = QsEvent::default();
                    while unsafe { qs_next_event(ep.0, &mut ev) } != 0 {}
                }
                unsafe { qs_endpoint_free(ep.0) };
            });
            Self {
                addr,
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.thread.take().unwrap().join().unwrap();
        }
    }

    fn attempts(targets: &[SocketAddr], idle_ms: u32) -> Vec<Attempt> {
        let mut cfg = QsConfig::default();
        cfg.alpn = c"moq-00".as_ptr();
        cfg.insecure_skip_verify = 1;
        cfg.idle_timeout_ms = idle_ms;
        targets
            .iter()
            .map(|t| Attempt::new(&cfg, *t).unwrap())
            .collect()
    }

    /// A bound socket that never answers.
    fn silent() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let a = s.local_addr().unwrap();
        (s, a)
    }

    #[test]
    fn a_later_address_is_reached_when_the_first_is_silent() {
        let server = Server::start("later");
        let (_hole, dead) = silent();
        let started = Instant::now();
        let won = race(
            attempts(&[dead, server.addr], 10_000),
            c"localhost",
            STAGGER,
            || started.elapsed() > Duration::from_secs(5),
        )
        .unwrap_or_else(|e| panic!("{e:?}"));
        assert!(won.events.iter().any(|e| e.kind == QS_EV_CONNECTED));
        assert!(started.elapsed() < Duration::from_secs(3));
        unsafe { qs_endpoint_free(won.ep) };
    }

    #[test]
    fn it_fails_when_no_address_answers() {
        let ((_a, a), (_b, b)) = (silent(), silent());
        let r = race(attempts(&[a, b], 500), c"localhost", STAGGER, || false);
        assert!(matches!(r, Err(DialError::Failed { .. })));
    }

    #[test]
    fn an_abort_ends_the_dial() {
        let (_hole, dead) = silent();
        let started = Instant::now();
        let r = race(attempts(&[dead], 10_000), c"localhost", STAGGER, || {
            started.elapsed() > Duration::from_millis(100)
        });
        assert!(matches!(r, Err(DialError::Aborted)));
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn families_alternate_from_the_resolvers_first() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let got = order(vec![
            a("[::1]:1"),
            a("[::2]:1"),
            a("[::3]:1"),
            a("127.0.0.1:1"),
            a("127.0.0.2:1"),
        ]);
        assert_eq!(
            got,
            [
                a("[::1]:1"),
                a("127.0.0.1:1"),
                a("[::2]:1"),
                a("127.0.0.2:1")
            ]
        );
    }
}
