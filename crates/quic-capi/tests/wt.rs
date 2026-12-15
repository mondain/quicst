//! The C API as a WebTransport server, driven through its sans-I/O functions by a `quicst-wt`
//! client in the same process.

use quicst::*;
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Connection, Dir, Instant};
use quicst_wt::{ConnectRequest, Session, WtEvent};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::ffi::{CStr, CString, c_char};
use std::sync::Arc;
use std::time::Duration;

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

/// The client: an engine connection and, for WebTransport, a session.
struct Client {
    conn: Connection,
    wt: Option<Session>,
    events: Vec<WtEvent>,
    raw: Vec<quicst_proto::Event>,
}

struct Net {
    server: *mut QsEndpoint,
    clients: Vec<(CString, Client)>,
    events: Vec<QsEvent>,
    roots: RootCertStore,
    start: std::time::Instant,
    _dir: Scratch,
}

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        unsafe { qs_endpoint_free(self.server) }
    }
}

impl Net {
    fn new(name: &str, webtransport: bool) -> Self {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let dir = Scratch(
            std::env::temp_dir().join(format!("quicst-capi-wt-{}-{name}", std::process::id())),
        );
        std::fs::create_dir_all(&dir.0).unwrap();
        let file = |n: &str, body: String| {
            let p = dir.0.join(n);
            std::fs::write(&p, body).unwrap();
            CString::new(p.to_str().unwrap()).unwrap()
        };
        let cert = file("cert.pem", pem("CERTIFICATE", &id.cert));
        let key = file("key.pem", pem("PRIVATE KEY", id.key.secret_der()));
        let mut roots = RootCertStore::empty();
        roots.add(id.cert.clone()).unwrap();
        let alpn = c"h3,moqt-18";
        let mut err = [0 as c_char; 256];
        let server = unsafe {
            let mut cfg = std::mem::zeroed::<QsConfig>();
            qs_config_default(&mut cfg);
            cfg.alpn = alpn.as_ptr();
            cfg.cert_path = cert.as_ptr();
            cfg.key_path = key.as_ptr();
            cfg.enable_webtransport = i32::from(webtransport);
            qs_endpoint_new(&cfg, 1, err.as_mut_ptr(), err.len())
        };
        assert!(!server.is_null(), "{:?}", unsafe {
            CStr::from_ptr(err.as_ptr())
        });
        Self {
            server,
            clients: Vec::new(),
            events: Vec::new(),
            roots,
            start: std::time::Instant::now(),
            _dir: dir,
        }
    }

    fn now(&self) -> Instant {
        Instant::from_micros(1_000_000 + self.start.elapsed().as_micros() as u64)
    }

    #[allow(deprecated)]
    fn connect(&mut self, alpn: &str, wt: Option<Session>) -> usize {
        let p = quicst_proto::default_provider();
        let mut tls = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(self.roots.clone())
            .with_no_client_auth();
        tls.alpn_protocols = vec![alpn.as_bytes().to_vec()];
        let name = ServerName::try_from("localhost").unwrap();
        let conn = Connection::client(Config::default(), Arc::new(tls), name, self.now()).unwrap();
        let addr = CString::new(format!("127.0.0.1:{}", 5000 + self.clients.len())).unwrap();
        let client = Client {
            conn,
            wt,
            events: Vec::new(),
            raw: Vec::new(),
        };
        self.clients.push((addr, client));
        self.clients.len() - 1
    }

    fn step(&mut self) {
        let now = self.now();
        let mut buf = vec![0u8; 2048];
        for (addr, c) in &mut self.clients {
            c.conn.handle_timeout(now);
            while let Some(e) = c.conn.poll_event() {
                match &mut c.wt {
                    Some(s) => s.on_event(&mut c.conn, now, e),
                    None => c.raw.push(e),
                }
            }
            if let Some(s) = &mut c.wt {
                s.drive(&mut c.conn, now);
                while let Some(e) = s.poll_event() {
                    c.events.push(e);
                }
            }
            while let Some(n) = c.conn.poll_transmit(now, &mut buf) {
                let rc = unsafe { qs_input(self.server, addr.as_ptr(), buf.as_mut_ptr(), n) };
                assert_eq!(rc, 0);
            }
        }
        unsafe { qs_on_timeout(self.server) };
        let mut to = [0 as c_char; 64];
        loop {
            let n = unsafe {
                qs_output(
                    self.server,
                    buf.as_mut_ptr(),
                    buf.len(),
                    to.as_mut_ptr(),
                    to.len(),
                )
            };
            assert!(n >= 0);
            if n == 0 {
                break;
            }
            let dest = unsafe { CStr::from_ptr(to.as_ptr()) };
            if let Some((_, c)) = self.clients.iter_mut().find(|(a, _)| a.as_c_str() == dest) {
                c.conn.handle_datagram(now, &mut buf[..n as usize]);
            }
        }
        let mut ev = QsEvent::default();
        while unsafe { qs_next_event(self.server, &mut ev) } == 1 {
            self.events.push(ev);
        }
    }

    fn until(&mut self, mut f: impl FnMut(&mut Self) -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            self.step();
            if f(self) {
                return true;
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        false
    }

    fn settle(&mut self) {
        for _ in 0..40 {
            self.step();
            std::thread::sleep(Duration::from_micros(500));
        }
    }

    fn find(&self, kind: u32) -> Option<QsEvent> {
        self.events.iter().copied().find(|e| e.kind == kind)
    }

    fn wait(&mut self, kind: u32) -> QsEvent {
        assert!(
            self.until(|n| n.find(kind).is_some()),
            "no event {kind} in {:?}",
            self.events.iter().map(|e| e.kind).collect::<Vec<_>>()
        );
        self.find(kind).unwrap()
    }

    fn wt(&mut self, i: usize) -> (&mut Session, &mut Connection) {
        let c = &mut self.clients[i].1;
        (c.wt.as_mut().unwrap(), &mut c.conn)
    }

    fn get(&self, conn: u64, field: i32) -> Result<String, i32> {
        let mut b = [0 as c_char; 256];
        let n = unsafe { qs_wt_get(self.server, conn, field, b.as_mut_ptr(), b.len()) };
        if n < 0 {
            return Err(n);
        }
        Ok(unsafe { CStr::from_ptr(b.as_ptr()) }
            .to_str()
            .unwrap()
            .into())
    }

    fn read(&self, conn: u64, stream: u64) -> (Vec<u8>, bool) {
        let mut out = Vec::new();
        let mut b = [0u8; 256];
        let mut fin = 0;
        loop {
            let n = unsafe {
                qs_stream_read(self.server, conn, stream, b.as_mut_ptr(), b.len(), &mut fin)
            };
            if n <= 0 {
                return (out, fin != 0);
            }
            out.extend_from_slice(&b[..n as usize]);
        }
    }

    fn write(&self, conn: u64, stream: u64, data: &[u8]) -> i64 {
        unsafe { qs_stream_write(self.server, conn, stream, data.as_ptr(), data.len()) }
    }
}

fn session_request() -> Session {
    Session::client({
        let mut c = ConnectRequest::default();
        c.authority = "localhost".into();
        c.path = "/live".into();
        c.origin = Some("https://example.test".into());
        c.protocols = vec!["moqt-18".into(), "moqt-17".into()];
        c
    })
}

/// A requested, not yet answered session.
fn requested(name: &str) -> (Net, usize, u64) {
    let mut net = Net::new(name, true);
    let i = net.connect("h3", Some(session_request()));
    let conn = net.wait(QS_EV_WT_REQUEST).conn;
    (net, i, conn)
}

#[test]
fn request_accept_streams_datagrams_and_close() {
    let (mut net, i, conn) = requested("full");
    // Nothing says "connected" before the application accepts.
    assert!(net.find(QS_EV_CONNECTED).is_none());
    assert_eq!(net.get(conn, QS_WT_PATH).unwrap(), "/live");
    assert_eq!(net.get(conn, QS_WT_AUTHORITY).unwrap(), "localhost");
    assert_eq!(net.get(conn, QS_WT_ORIGIN).unwrap(), "https://example.test");
    assert_eq!(net.get(conn, QS_WT_OFFERED).unwrap(), "moqt-18,moqt-17");
    assert_eq!(net.get(conn, 99), Err(QS_ERR_ARG));
    assert_eq!(unsafe { qs_wt_draft(net.server, conn) }, 17);
    let mut stream = 0;
    assert_eq!(
        unsafe { qs_stream_open(net.server, conn, 1, &mut stream) },
        QS_ERR_AGAIN
    );

    assert_eq!(
        unsafe { qs_wt_accept(net.server, conn, c"moqt-17".as_ptr()) },
        0
    );
    assert_eq!(net.wait(QS_EV_CONNECTED).conn, conn);
    assert_eq!(net.get(conn, QS_WT_PROTOCOL).unwrap(), "moqt-17");
    let mut alpn = [0 as c_char; 16];
    assert_eq!(
        unsafe { qs_conn_alpn(net.server, conn, alpn.as_mut_ptr(), alpn.len()) },
        2
    );
    assert!(net.until(|n| n.clients[i].1.events.contains(&WtEvent::Established)));

    // Client to server: a bidirectional stream, seen without its prefix.
    let (s, c) = net.wt(i);
    let up = s.open_stream(c, Dir::Bi).unwrap();
    s.stream_write(c, up, b"hello").unwrap();
    s.stream_finish(c, up).unwrap();
    assert_eq!(net.wait(QS_EV_STREAM_OPENED).stream, up);
    net.settle();
    assert_eq!(net.read(conn, up), (b"hello".to_vec(), true));
    assert_eq!(net.write(conn, up, b"world"), 5);
    assert_eq!(unsafe { qs_stream_finish(net.server, conn, up) }, 0);

    // Server to client.
    assert_eq!(
        unsafe { qs_stream_open(net.server, conn, 0, &mut stream) },
        0
    );
    assert_eq!(
        unsafe { qs_stream_set_priority(net.server, conn, stream, 1) },
        0
    );
    assert_eq!(net.write(conn, stream, b"push"), 4);
    assert!(net.until(|n| {
        n.clients[i]
            .1
            .events
            .contains(&WtEvent::StreamOpened(stream))
    }));
    net.settle();
    let mut b = [0u8; 16];
    let (s, c) = net.wt(i);
    let n = s.stream_read(c, stream, &mut b).unwrap().0;
    assert_eq!(&b[..n], b"push");
    let n = s.stream_read(c, up, &mut b).unwrap().0;
    assert_eq!(&b[..n], b"world");

    // Reliable reset counts the application's bytes.
    assert_eq!(
        unsafe { qs_stream_reset_at(net.server, conn, stream, 3, 2) },
        0
    );
    assert!(net.until(|n| {
        n.clients[i]
            .1
            .events
            .contains(&WtEvent::StreamReset(stream, 3))
    }));

    // Datagrams, both ways, sized without the session prefix.
    let mut info = QsConnInfo {
        struct_size: std::mem::size_of::<QsConnInfo>(),
        ..QsConnInfo::default()
    };
    assert_eq!(unsafe { qs_conn_get_stats(net.server, conn, &mut info) }, 0);
    let (s, c) = net.wt(i);
    assert!(info.max_datagram_payload > 1000);
    assert!(s.send_datagram(c, b"ping"));
    assert_eq!(net.wait(QS_EV_DATAGRAM).conn, conn);
    let n = unsafe { qs_datagram_recv(net.server, conn, b.as_mut_ptr(), b.len()) };
    assert_eq!(&b[..n as usize], b"ping");
    assert_eq!(
        unsafe { qs_datagram_send(net.server, conn, b"pong".as_ptr(), 4) },
        0
    );
    assert!(net.until(|n| n.clients[i].1.events.contains(&WtEvent::DatagramReceived)));
    assert_eq!(net.wt(i).0.recv_datagram().unwrap(), b"pong");

    // Close with an application code.
    assert_eq!(
        unsafe { qs_conn_close(net.server, conn, 7, c"bye".as_ptr()) },
        0
    );
    let closed = net.wait(QS_EV_CLOSED);
    assert_eq!((closed.code, closed.flags), (7, QS_FLAG_APP));
    assert!(net.until(|n| n.clients[i].1.events.iter().any(|e| matches!(
        e,
        WtEvent::Closed { code: 7, reason, app: true, remote: true } if reason == "bye"
    ))));
    let mut why = [0 as c_char; 16];
    assert_eq!(
        unsafe { qs_conn_close_reason(net.server, conn, why.as_mut_ptr(), why.len()) },
        3
    );
    assert_eq!(
        net.events.iter().filter(|e| e.kind == QS_EV_CLOSED).count(),
        1
    );
}

#[test]
fn the_peer_closing_reaches_the_application() {
    let (mut net, i, conn) = requested("peerclose");
    assert_eq!(
        unsafe { qs_wt_accept(net.server, conn, std::ptr::null()) },
        0
    );
    assert!(net.until(|n| n.clients[i].1.events.contains(&WtEvent::Established)));
    let now = net.now();
    let (s, c) = net.wt(i);
    s.close(c, now, 42, "gone");
    let closed = net.wait(QS_EV_CLOSED);
    assert_eq!(
        (closed.code, closed.flags),
        (42, QS_FLAG_APP | QS_FLAG_REMOTE)
    );
}

#[test]
fn rejecting_refuses_the_session() {
    let (mut net, i, conn) = requested("reject");
    assert_eq!(unsafe { qs_wt_reject(net.server, conn, 404) }, 0);
    assert!(net.until(|n| n.clients[i].1.conn.is_closed()));
    net.wait(QS_EV_CLOSED);
    assert!(net.find(QS_EV_CONNECTED).is_none());
}

#[test]
fn accept_after_the_client_has_gone_fails() {
    let (mut net, i, conn) = requested("gone");
    let now = net.now();
    net.clients[i].1.conn.close(now, 0, "left");
    net.wait(QS_EV_CLOSED);
    let rc = unsafe { qs_wt_accept(net.server, conn, std::ptr::null()) };
    assert!(rc == QS_ERR_NOT_FOUND || rc == QS_ERR_STATE, "{rc}");
}

#[test]
fn a_raw_protocol_on_the_same_endpoint_is_untouched() {
    let mut net = Net::new("raw", true);
    let i = net.connect("moqt-18", None);
    let conn = net.wait(QS_EV_CONNECTED).conn;
    assert_eq!(unsafe { qs_wt_draft(net.server, conn) }, 0);
    assert_eq!(net.get(conn, QS_WT_PATH), Err(QS_ERR_STATE));
    let id = net.clients[i].1.conn.open_stream(Dir::Bi).unwrap();
    net.clients[i].1.conn.stream_write(id, b"raw").unwrap();
    assert_eq!(net.wait(QS_EV_STREAM_OPENED).stream, id);
    net.settle();
    assert_eq!(net.read(conn, id).0, b"raw");
}

#[test]
fn without_webtransport_h3_stays_raw_quic() {
    let mut net = Net::new("off", false);
    let i = net.connect("h3", None);
    let conn = net.wait(QS_EV_CONNECTED).conn;
    assert_eq!(unsafe { qs_wt_draft(net.server, conn) }, 0);
    let id = net.clients[i].1.conn.open_stream(Dir::Bi).unwrap();
    net.clients[i].1.conn.stream_write(id, b"raw").unwrap();
    net.wait(QS_EV_STREAM_OPENED);
    net.settle();
    assert_eq!(net.read(conn, id).0, b"raw");
}

#[test]
fn a_config_from_an_older_header_has_webtransport_off() {
    // What a caller built before `enable_webtransport` passes: a shorter `struct_size`.
    let mut err = [0 as c_char; 128];
    let ep = unsafe {
        let mut cfg = std::mem::zeroed::<QsConfig>();
        qs_config_default(&mut cfg);
        cfg.alpn = c"moqt-18".as_ptr();
        cfg.enable_webtransport = 1;
        cfg.struct_size = std::mem::offset_of!(QsConfig, enable_webtransport);
        qs_endpoint_new(&cfg, 0, err.as_mut_ptr(), err.len())
    };
    assert!(!ep.is_null());
    unsafe { qs_endpoint_free(ep) };
}

#[test]
fn webtransport_needs_the_h3_protocol() {
    let mut err = [0 as c_char; 128];
    let ep = unsafe {
        let mut cfg = std::mem::zeroed::<QsConfig>();
        qs_config_default(&mut cfg);
        cfg.alpn = c"moqt-18".as_ptr();
        cfg.enable_webtransport = 1;
        qs_endpoint_new(&cfg, 1, err.as_mut_ptr(), err.len())
    };
    assert!(ep.is_null());
    let why = unsafe { CStr::from_ptr(err.as_ptr()) }.to_str().unwrap();
    assert!(why.contains("h3"), "{why}");
}
