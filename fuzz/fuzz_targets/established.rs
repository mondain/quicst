#![no_main]
//! Two connected endpoints under a hostile schedule: arbitrary 1-RTT frames at either side,
//! application calls on a handful of streams, and datagrams between the two delivered out of
//! order, twice or not at all (which makes each side retransmit, split differently). Half of the
//! inputs negotiate multipath, and open and abandon paths.
use libfuzzer_sys::fuzz_target;
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Connection, Dir, Instant};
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
        s.alpn_protocols = vec![b"t".to_vec()];
        let mut c = rustls::ClientConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![b"t".to_vec()];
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
    fn connect(max_paths: u32) -> Self {
        let mut cfg = Config::default();
        cfg.max_paths = max_paths;
        let (ctls, stls) = tls();
        let mut now = Instant::from_micros(1_000_000);
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = Connection::client(cfg.clone(), ctls, name, now).unwrap();
        let mut buf = vec![0u8; 2048];
        let n = client.poll_transmit(now, &mut buf).unwrap();
        let mut first = buf[..n].to_vec();
        let mut server = Connection::server(cfg, stls, &first, now).unwrap();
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

    /// A timer that has run must not ask to run again at once: a driver would spin.
    fn check_timers(&mut self) {
        let mut buf = vec![0u8; 2048];
        for side in 0..2 {
            let mut due = true;
            for _ in 0..200 {
                while let Some(n) = self.conn[side].poll_transmit(self.now, &mut buf) {
                    if self.wire[1 - side].len() < 64 {
                        self.wire[1 - side].push(buf[..n].to_vec());
                    }
                }
                due = self.conn[side]
                    .poll_timeout()
                    .is_some_and(|t| t <= self.now);
                if !due {
                    break;
                }
                self.conn[side].handle_timeout(self.now);
            }
            assert!(!due, "the timer of side {side} is stuck");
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

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    let max_paths = if input.byte().unwrap_or(0) & 1 == 0 {
        1
    } else {
        3
    };
    let mut pair = Pair::connect(max_paths);
    let mut out = vec![0u8; 4096];
    let payload = [0x5au8; 8192];
    for _ in 0..256 {
        let Some(op) = input.byte() else { break };
        let side = usize::from(op >> 7);
        let arg = input.byte().unwrap_or(0);
        // The first streams of each kind, from either side.
        let id = u64::from(arg & 0x0f);
        match op & 0x1f {
            0..=5 => {
                let len = usize::from(arg);
                let frames = input.take(len);
                pair.conn[side].fuzz_receive_frames(pair.now, frames);
            }
            6 => {
                let dir = if arg & 1 == 0 { Dir::Bi } else { Dir::Uni };
                let _ = pair.conn[side].open_stream(dir);
            }
            7 => {
                let len = usize::from(input.byte().unwrap_or(0)) * 32;
                let _ = pair.conn[side].stream_write(id, &payload[..len]);
            }
            8 => {
                let _ = pair.conn[side].stream_finish(id);
            }
            9 => {
                let _ = pair.conn[side].stream_reset(id, u64::from(arg >> 4));
            }
            10 => {
                let reliable = u64::from(input.byte().unwrap_or(0)) * 16;
                let _ = pair.conn[side].stream_reset_at(id, 1, reliable);
            }
            11 => {
                let _ = pair.conn[side].stream_stop_sending(id, u64::from(arg >> 4));
            }
            12 => {
                let len = 1 + usize::from(arg);
                let _ = pair.conn[side].stream_read(id, &mut out[..len]);
            }
            13 => {
                let _ = pair.conn[side].send_datagram(payload[..usize::from(arg)].to_vec());
            }
            14 => {
                let _ = pair.conn[side].recv_datagram();
            }
            15 => {
                let _ = pair.conn[side].stream_set_priority(id, u32::from(arg >> 4));
            }
            16 => {
                let _ = pair.conn[side].initiate_key_update();
            }
            17 | 18 => pair.flush(),
            19 => pair.deliver_all(),
            20..=22 => pair.deliver(side, usize::from(arg) % 16),
            23 => {
                // lose one
                if !pair.wire[side].is_empty() {
                    let at = usize::from(arg) % pair.wire[side].len();
                    pair.wire[side].remove(at);
                }
            }
            24 => {
                // duplicate one
                if !pair.wire[side].is_empty() && pair.wire[side].len() < 64 {
                    let d = pair.wire[side][usize::from(arg) % pair.wire[side].len()].clone();
                    pair.wire[side].push(d);
                }
            }
            25 | 26 => {
                let step = 1_000 * (1 + u64::from(arg) * u64::from(arg) / 16);
                pair.now = Instant::from_micros(pair.now.as_micros() + step);
                for c in &mut pair.conn {
                    c.handle_timeout(pair.now);
                }
            }
            27 => {
                let _ = pair.conn[side].migrate(pair.now);
            }
            28 => {
                let _ = pair.conn[side].open_path(pair.now, None, None, arg & 1 == 0);
            }
            29 => {
                let id = u32::from(arg & 7);
                let _ = pair.conn[side].abandon_path(pair.now, id, u64::from(arg >> 3));
            }
            30 => {
                let id = u32::from(arg & 7);
                let _ = pair.conn[side].set_path_backup(id, arg & 8 == 0);
                let _ = pair.conn[side].ping_path(id);
                if arg & 16 != 0 {
                    let _ = pair.conn[side].path_down(pair.now, id);
                }
                pair.check_timers();
            }
            _ => while pair.conn[side].poll_event().is_some() {},
        }
        if pair.conn.iter().all(Connection::is_closed) {
            break;
        }
    }
    pair.flush();
});
