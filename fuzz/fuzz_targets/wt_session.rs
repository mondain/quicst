#![no_main]
//! A WebTransport server session facing a hostile client: arbitrary bytes on its streams and in
//! its datagrams, resets, loss and reordering, while the application accepts, rejects, reads,
//! writes and closes.
use libfuzzer_sys::fuzz_target;
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Connection, Dir, Instant};
use quicst_wt::{Request, Session, Settings};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::sync::{Arc, OnceLock};

type Tls = (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>);

#[allow(deprecated)]
fn tls() -> Tls {
    static T: OnceLock<Tls> = OnceLock::new();
    T.get_or_init(|| {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(id.cert.clone()).unwrap();
        let p = quicst_proto::default_provider();
        let mut s = rustls::ServerConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![id.cert], id.key)
            .unwrap();
        s.alpn_protocols = vec![b"h3".to_vec()];
        let mut c = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"h3".to_vec()];
        c.resumption = rustls::client::Resumption::disabled();
        (Arc::new(c), Arc::new(s))
    })
    .clone()
}

/// The fuzzer's input, read a byte at a time.
struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }
    fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }
}

struct Pair {
    now: Instant,
    /// Client, server.
    conn: [Connection; 2],
    /// Datagrams in flight toward each side.
    wire: [Vec<Vec<u8>>; 2],
}

impl Pair {
    fn connect() -> Self {
        let (ctls, stls) = tls();
        let mut now = Instant::from_micros(1_000_000);
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = Connection::client(Config::default(), ctls, name, now).unwrap();
        let mut buf = vec![0u8; 2048];
        let n = client.poll_transmit(now, &mut buf).unwrap();
        let mut first = buf[..n].to_vec();
        let mut server = Connection::server(Config::default(), stls, &first, now).unwrap();
        server.handle_datagram(now, &mut first);
        let mut pair = Pair {
            now,
            conn: [client, server],
            wire: [Vec::new(), Vec::new()],
        };
        for _ in 0..8 {
            now = Instant::from_micros(now.as_micros() + 1_000);
            pair.now = now;
            pair.flush();
            pair.deliver_all();
        }
        assert!(!pair.conn[0].is_handshaking() && !pair.conn[1].is_handshaking());
        pair
    }

    fn flush(&mut self) {
        let mut buf = vec![0u8; 2048];
        for side in 0..2 {
            // Bounded: one call of the fuzzer must not turn into an unbounded transfer.
            for _ in 0..32 {
                let Some(n) = self.conn[side].poll_transmit(self.now, &mut buf) else {
                    break;
                };
                if self.wire[1 - side].len() < 64 {
                    self.wire[1 - side].push(buf[..n].to_vec());
                }
            }
        }
    }

    fn deliver(&mut self, side: usize, at: usize) {
        if at < self.wire[side].len() {
            let mut d = self.wire[side].remove(at);
            self.conn[side].handle_datagram(self.now, &mut d);
        }
    }

    fn deliver_all(&mut self) {
        for side in 0..2 {
            while !self.wire[side].is_empty() {
                self.deliver(side, 0);
            }
        }
    }
}

/// The server's session takes the server connection's events.
fn pump(pair: &mut Pair, session: &mut Session) {
    let now = pair.now;
    while let Some(e) = pair.conn[1].poll_event() {
        session.on_event(&mut pair.conn[1], now, e);
    }
    session.drive(&mut pair.conn[1], now);
    while pair.conn[0].poll_event().is_some() {}
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let mut pair = Pair::connect();
    let mut session = Session::server();
    // The handshake is over before the session sees the connection.
    session.on_event(&mut pair.conn[1], pair.now, quicst_proto::Event::Connected);
    let mut out = vec![0u8; 4096];
    // Start states: nothing sent; settings and a request sent.
    if input.byte().unwrap_or(0) & 1 == 1 {
        let mut settings = Vec::new();
        Settings::client().encode(&mut settings);
        let mut request = Vec::new();
        {
            let mut c = Request::default();
            c.protocol = "webtransport-h3".into();
            c.scheme = "https".into();
            c.authority = "localhost".into();
            c.path = "/".into();
            c.origin = None;
            c.protocols = vec!["a".into()];
            c
        }
        .encode(&mut request);
        for (dir, bytes) in [(Dir::Bi, request), (Dir::Uni, settings)] {
            let id = pair.conn[0].open_stream(dir).unwrap();
            pair.conn[0].stream_write(id, &bytes).unwrap();
        }
        pair.flush();
        pair.deliver_all();
    }
    for _ in 0..256 {
        let Some(op) = input.byte() else { break };
        let arg = input.byte().unwrap_or(0);
        // Client-initiated streams, both kinds, and the server's first few.
        let id = u64::from(arg & 0x0f);
        match op & 0x1f {
            0 => {
                let dir = if arg & 1 == 0 { Dir::Bi } else { Dir::Uni };
                let _ = pair.conn[0].open_stream(dir);
            }
            1..=5 => {
                let bytes = input.take(usize::from(input_len(arg)));
                let _ = pair.conn[0].stream_write(id, bytes);
            }
            6 => {
                let _ = pair.conn[0].stream_finish(id);
            }
            7 => {
                let _ = pair.conn[0].stream_reset(id, u64::from(arg));
            }
            8 => {
                let reliable = u64::from(input.byte().unwrap_or(0));
                let _ = pair.conn[0].stream_reset_at(id, 1, reliable);
            }
            9 => {
                let _ = pair.conn[0].stream_stop_sending(id, u64::from(arg));
            }
            10 => {
                let bytes = input.take(usize::from(input_len(arg)));
                let _ = pair.conn[0].send_datagram(bytes.to_vec());
            }
            11 => {
                let _ = session.accept(&mut pair.conn[1], (arg & 1 == 1).then_some("a"));
            }
            12 => {
                let _ = session.reject(&mut pair.conn[1], 400 + u16::from(arg));
            }
            13 => {
                let dir = if arg & 1 == 0 { Dir::Bi } else { Dir::Uni };
                let _ = session.open_stream(&mut pair.conn[1], dir);
            }
            14 => {
                let _ = session.stream_read(&mut pair.conn[1], id, &mut out);
            }
            15 => {
                let _ = session.stream_write(&mut pair.conn[1], id, &out[..usize::from(arg)]);
            }
            16 => {
                let _ = session.stream_reset(&mut pair.conn[1], id, u32::from(arg));
                let _ = session.stream_stop_sending(&mut pair.conn[1], id, u32::from(arg));
            }
            17 => {
                let _ = session.stream_finish(&mut pair.conn[1], id);
            }
            18 => {
                let _ = session.send_datagram(&mut pair.conn[1], &out[..usize::from(arg)]);
                let _ = session.recv_datagram();
            }
            19 => session.close(&mut pair.conn[1], pair.now, u32::from(arg), "bye"),
            20..=22 => pair.flush(),
            23..=25 => pair.deliver_all(),
            26 => pair.deliver(usize::from(arg & 1), usize::from(arg >> 1) % 16),
            27 => {
                let side = usize::from(arg & 1);
                if !pair.wire[side].is_empty() {
                    let at = usize::from(arg >> 1) % pair.wire[side].len();
                    pair.wire[side].remove(at);
                }
            }
            _ => {
                let step = 1_000 * (1 + u64::from(arg) * u64::from(arg) / 16);
                pair.now = Instant::from_micros(pair.now.as_micros() + step);
                for c in &mut pair.conn {
                    c.handle_timeout(pair.now);
                }
            }
        }
        pump(&mut pair, &mut session);
        while session.poll_event().is_some() {}
        if pair.conn.iter().all(Connection::is_closed) {
            break;
        }
    }
    pair.flush();
});

fn input_len(arg: u8) -> u8 {
    arg >> 2
}
