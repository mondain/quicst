//! Dialling a peer whose name resolves to several addresses: each gets its own client endpoint,
//! started a little after the one before, and the first handshake to finish is kept. A dead
//! first address (a relay listening on IPv4 only, behind a name that resolves to `::1` or a
//! AAAA record first) then costs the stagger instead of the whole connection.

use std::ffi::{CStr, CString, c_char};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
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

/// Where a socket is bound: an address of ours, a network interface (Linux), both or neither.
#[derive(Clone, Debug, Default)]
pub(crate) struct Local {
    pub(crate) addr: Option<IpAddr>,
    pub(crate) interface: Option<CString>,
}

impl Local {
    /// From what Java passes; null and empty text mean any. `None` if it cannot be used.
    pub(crate) fn parse(addr: Option<String>, interface: Option<String>) -> Option<Self> {
        let given = |s: Option<String>| s.filter(|s| !s.is_empty());
        Some(Self {
            addr: given(addr).map(|a| a.parse()).transpose().ok()?,
            interface: given(interface).map(CString::new).transpose().ok()?,
        })
    }

    pub(crate) fn interface_ptr(&self) -> *const c_char {
        (self.interface.as_ref()).map_or(std::ptr::null(), |i| i.as_ptr())
    }

    /// The address to bind for reaching `target`. With an interface, an address of the other
    /// family is left out: the name may resolve to both.
    pub(crate) fn bind_address(&self, target: SocketAddr) -> Result<SocketAddr, String> {
        let any = if target.is_ipv6() {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        };
        let ip = match self.addr {
            Some(a) if a.is_ipv6() == target.is_ipv6() => a,
            Some(a) if self.interface.is_none() => {
                return Err(format!("{target} cannot be reached from {a}"));
            }
            _ => any,
        };
        Ok(SocketAddr::new(ip, 0))
    }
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
    pub(crate) fn new(cfg: &QsConfig, target: SocketAddr, local: &Local) -> Result<Self, String> {
        let bind = CString::new(local.bind_address(target)?.to_string());
        let bind = bind.map_err(|e| e.to_string())?;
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
        if unsafe { qs_bind_interface(ep, bind.as_ptr(), local.interface_ptr()) } != QS_OK {
            let mut m = [0 as c_char; 256];
            unsafe { qs_last_error(ep, m.as_mut_ptr(), m.len()) };
            let m = unsafe { CStr::from_ptr(m.as_ptr()) }.to_string_lossy();
            return Err(format!("cannot bind a socket for {target}: {m}"));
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

    /// An echo server on 127.0.0.1 only that allows two paths, polled by its own thread until
    /// dropped.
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
            cfg.max_paths = 2;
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
                    while unsafe { qs_next_event(ep.0, &mut ev) } != 0 {
                        if ev.kind != QS_EV_STREAM_READABLE {
                            continue;
                        }
                        let (mut b, mut fin) = ([0; 256], 0);
                        let n = unsafe {
                            qs_stream_read(ep.0, ev.conn, ev.stream, b.as_mut_ptr(), 256, &mut fin)
                        };
                        if n > 0 {
                            let w = unsafe {
                                qs_stream_write(ep.0, ev.conn, ev.stream, b.as_ptr(), n as usize)
                            };
                            assert_eq!(w, n);
                        }
                    }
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
            .map(|t| Attempt::new(&cfg, *t, &Local::default()).unwrap())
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

    fn on(addr: Option<&str>, interface: Option<&str>) -> Local {
        Local::parse(addr.map(Into::into), interface.map(Into::into)).unwrap()
    }

    #[test]
    fn empty_text_means_any_and_nonsense_is_refused() {
        let text = |s: &str| Some(s.to_string());
        let any = Local::parse(text(""), text("")).unwrap();
        assert!(any.addr.is_none() && any.interface.is_none());
        assert!(Local::parse(text("wlan0"), None).is_none());
        assert!(Local::parse(None, text("a\0b")).is_none());
    }

    #[test]
    fn the_first_socket_is_bound_where_configured() {
        let bound = |target: &str, l: &Local| {
            let target = target.parse().unwrap();
            l.bind_address(target).map(|a| a.to_string())
        };
        let (v4, v6) = ("192.0.2.1:1", "[2001:db8::1]:1");
        assert_eq!(bound(v4, &on(None, None)).unwrap(), "0.0.0.0:0");
        assert_eq!(bound(v6, &on(None, None)).unwrap(), "[::]:0");
        assert_eq!(
            bound(v4, &on(Some("10.0.0.2"), None)).unwrap(),
            "10.0.0.2:0"
        );
        assert_eq!(bound(v6, &on(None, Some("lo"))).unwrap(), "[::]:0");
        // An address cannot reach the other family; an interface can.
        assert!(bound(v6, &on(Some("10.0.0.2"), None)).is_err());
        let both = on(Some("10.0.0.2"), Some("lo"));
        assert_eq!(bound(v6, &both).unwrap(), "[::]:0");
    }

    /// What Java does: configure, connect, open a second path, lose the first, abandon it.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_outbound_client_carries_on_over_its_second_path() {
        use crate::{Cmd, Net, Session};
        let server = Server::start("paths");
        let mut cfg = QsConfig::default();
        cfg.alpn = c"moq-00".as_ptr();
        cfg.insecure_skip_verify = 1;
        cfg.max_paths = 2;
        let first = Attempt::new(&cfg, server.addr, &on(Some("127.0.0.1"), None)).unwrap();
        let won = race(vec![first], c"localhost", STAGGER, || false).unwrap();
        let ep = won.ep;
        let owner = crate::Server::outbound(1);
        let sid = 7_000_001;
        let session = Session::new(sid, won.conn, owner.clone());
        crate::sessions(|m| m.insert(sid, session.clone()));
        let mut net = Net::new(ep, owner, Some(session));
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut events = won.events;
        let poll = |events: &mut Vec<QsEvent>| {
            assert!(Instant::now() < deadline, "too slow: {}", events.len());
            assert_eq!(unsafe { qs_poll(ep, 5) }, QS_OK);
            let mut ev = QsEvent::default();
            while unsafe { qs_next_event(ep, &mut ev) } != 0 {
                events.push(ev);
            }
        };
        let open = |local: &str| Cmd::OpenPath {
            sid,
            local: on(Some(local), None),
            remote: None,
            backup: true,
            reply: None,
        };
        // Until the server has confirmed the handshake it is too early.
        let path = loop {
            match net.exec(open("127.0.0.2")) {
                -3 | -5 => poll(&mut events),
                id => break id,
            }
        };
        assert_eq!(path, 1);
        let has = |events: &[QsEvent], kind, path| {
            (events.iter()).any(|e| e.kind == kind && e.stream == path)
        };
        while !has(&events, QS_EV_PATH_USABLE, 1) {
            poll(&mut events);
        }

        let mut stream = 0;
        assert_eq!(
            unsafe { qs_stream_open(ep, won.conn, 1, &mut stream) },
            QS_OK
        );
        let echo = |events: &mut Vec<QsEvent>, text: &[u8]| {
            let n = unsafe { qs_stream_write(ep, won.conn, stream, text.as_ptr(), text.len()) };
            assert_eq!(n, text.len() as i64);
            let mut got = Vec::new();
            while got.len() < text.len() {
                poll(events);
                let (mut b, mut fin) = ([0; 256], 0);
                let n =
                    unsafe { qs_stream_read(ep, won.conn, stream, b.as_mut_ptr(), 256, &mut fin) };
                got.extend_from_slice(&b[..n.max(0) as usize]);
            }
            assert_eq!(got, text);
        };
        echo(&mut events, b"over the first");
        assert_eq!(unsafe { qs_path_down(ep, won.conn, 0) }, QS_OK);
        echo(&mut events, b"over the second");
        assert!(has(&events, QS_EV_PATH_FAILED, 0));

        let abandon = |path| Cmd::AbandonPath {
            sid,
            path,
            reply: None,
        };
        assert_eq!(net.exec(abandon(0)), i64::from(QS_OK));
        assert_eq!(net.exec(abandon(1)), i64::from(QS_ERR_STATE), "the last");
        assert_eq!(net.exec(abandon(9)), i64::from(QS_ERR_NOT_FOUND));
        while !has(&events, QS_EV_PATH_CLOSED, 0) {
            poll(&mut events);
        }
        echo(&mut events, b"still there");
        crate::sessions(|m| m.remove(&sid));
        unsafe { qs_endpoint_free(ep) };
    }
}
