//! Connection IDs, path validation and migration.

use quicst_harness::certs::Identity;
use quicst_proto::{Config, Dir, Endpoint, Event, Handle, Instant};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;

#[allow(deprecated)]
fn tls() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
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
    (Arc::new(c), Arc::new(s))
}

struct Rig {
    client: Endpoint,
    server: Endpoint,
    now: Instant,
    ch: Handle,
    /// Where the client currently sends from.
    caddr: SocketAddr,
    saddr: SocketAddr,
    /// Destination and size of every datagram the server produced.
    server_tx: Vec<(SocketAddr, usize)>,
    next_stream: u64,
    /// Where the client sent each datagram.
    client_tx: Vec<SocketAddr>,
    /// Datagrams to this address vanish (a preferred address nobody listens on).
    dead: Option<SocketAddr>,
}

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

impl Rig {
    fn new() -> Self {
        Self::with(Config::default(), Config::default())
    }

    fn with(scfg: Config, ccfg: Config) -> Self {
        let (ctls, stls) = tls();
        let server = Endpoint::new(scfg, Some(stls));
        let mut client = Endpoint::new(ccfg, None);
        let now = Instant::from_micros(1_000_000);
        let saddr = addr(4433);
        let ch = client
            .connect(now, saddr, ctls, ServerName::try_from("localhost").unwrap())
            .unwrap();
        let mut r = Self {
            client,
            server,
            now,
            ch,
            caddr: addr(5000),
            saddr,
            server_tx: vec![],
            next_stream: 0,
            client_tx: vec![],
            dead: None,
        };
        r.run();
        assert!(r.client_events().contains(&Event::Connected));
        r
    }

    /// Shuttle datagrams until quiet. Datagrams the server addresses to somewhere other than
    /// the client's current address are lost, like on a real network.
    fn run(&mut self) {
        let mut buf = vec![0u8; 2048];
        for _ in 0..2000 {
            let mut any = false;
            while let Some((to, n)) = self.client.poll_transmit(self.now, &mut buf) {
                self.client_tx.push(to);
                if Some(to) != self.dead {
                    let mut d = buf[..n].to_vec();
                    self.server.handle_datagram(self.now, self.caddr, &mut d);
                }
                any = true;
            }
            while let Some((to, n)) = self.server.poll_transmit(self.now, &mut buf) {
                self.server_tx.push((to, n));
                if to == self.caddr {
                    let mut d = buf[..n].to_vec();
                    // The server answers from the address the client last wrote to.
                    let from = self.client_tx.last().copied().unwrap_or(self.saddr);
                    self.client.handle_datagram(self.now, from, &mut d);
                }
                any = true;
            }
            if !any {
                let next = [self.client.poll_timeout(), self.server.poll_timeout()]
                    .into_iter()
                    .flatten()
                    .min();
                // Only step through short timers (acks, path probes), not the idle timeout.
                match next {
                    Some(t) if t.as_micros() < self.now.as_micros() + 1_000_000 => {
                        self.now = Instant::from_micros(t.as_micros().max(self.now.as_micros()));
                        self.client.handle_timeout(self.now);
                        self.server.handle_timeout(self.now);
                    }
                    _ => return,
                }
            }
        }
    }

    fn client_events(&mut self) -> Vec<Event> {
        let c = self.client.connection(self.ch).unwrap();
        std::iter::from_fn(|| c.poll_event()).collect()
    }

    fn server_handle(&self) -> Handle {
        self.server.handles()[0]
    }

    /// One request and response over a new stream; true if the answer arrives intact.
    fn echo(&mut self) -> bool {
        let id = {
            let c = self.client.connection(self.ch).unwrap();
            let Some(id) = c.open_stream(Dir::Bi) else {
                return false;
            };
            c.stream_write(id, b"ping").unwrap();
            c.stream_finish(id).unwrap();
            id
        };
        self.next_stream += 1;
        self.run();
        let sh = self.server_handle();
        let c = self.server.connection(sh).unwrap();
        let mut b = [0u8; 16];
        if let Ok((n, true)) = c.stream_read(id, &mut b) {
            assert_eq!(&b[..n], b"ping");
            c.stream_write(id, b"pong").unwrap();
            c.stream_finish(id).unwrap();
        }
        self.run();
        let c = self.client.connection(self.ch).unwrap();
        let mut b = [0u8; 16];
        matches!(c.stream_read(id, &mut b), Ok((4, true))) && &b[..4] == b"pong"
    }

    fn server_peer(&mut self) -> Option<SocketAddr> {
        let sh = self.server_handle();
        self.server.connection(sh).unwrap().peer_addr()
    }
}

#[test]
fn a_nat_rebinding_is_followed_after_validation() {
    let mut r = Rig::new();
    assert!(r.echo());
    assert_eq!(r.server_peer(), Some(addr(5000)));
    // The client's source port changes (a NAT rebinding); it knows nothing about it.
    r.caddr = addr(5001);
    r.server_tx.clear();
    assert!(r.echo(), "traffic continues from the new address");
    assert_eq!(r.server_peer(), Some(addr(5001)));
    assert!(
        r.server_tx.iter().all(|(to, _)| *to == addr(5001)),
        "the server follows the client: {:?}",
        r.server_tx
    );
    // And the path is validated: more traffic keeps flowing.
    assert!(r.echo());
}

/// A small datagram from a new address leaves no budget for a full-size challenge. Once the
/// address is proven the path is challenged again at 1200 bytes (RFC 9000 section 8.2.3).
#[test]
fn a_small_challenge_is_followed_by_a_full_size_one() {
    let mut r = Rig::new();
    assert!(r.echo());
    r.caddr = addr(5001);
    r.server_tx.clear();
    assert!(r.echo());
    assert!(r.server_tx[0].1 < 1200, "{:?}", r.server_tx);
    let full = r.server_tx.iter().filter(|(_, n)| *n >= 1200).count();
    assert_eq!(full, 1, "one full-size challenge: {:?}", r.server_tx);
    // Settled: nothing more is validated.
    r.server_tx.clear();
    assert!(r.echo());
    assert!(
        r.server_tx.iter().all(|(_, n)| *n < 1200),
        "{:?}",
        r.server_tx
    );
}

/// Moving again during the second validation: the newest address is unproven and limited.
#[test]
fn a_move_during_the_size_check_is_limited_again() {
    let mut r = Rig::new();
    assert!(r.echo());
    let mut buf = vec![0u8; 2048];
    let ping = |r: &mut Rig, from: SocketAddr, buf: &mut [u8]| {
        let c = r.client.connection(r.ch).unwrap();
        let id = c.open_stream(Dir::Bi).unwrap();
        c.stream_write(id, b"x").unwrap();
        let (_, n) = r.client.poll_transmit(r.now, buf).unwrap();
        r.server.handle_datagram(r.now, from, &mut buf[..n]);
        n
    };
    ping(&mut r, addr(5001), &mut buf);
    // The small challenge reaches the client and its answer the server, no further.
    while let Some((_, n)) = r.server.poll_transmit(r.now, &mut buf) {
        r.client.handle_datagram(r.now, addr(4433), &mut buf[..n]);
    }
    while let Some((_, n)) = r.client.poll_transmit(r.now, &mut buf) {
        r.server.handle_datagram(r.now, addr(5001), &mut buf[..n]);
    }
    let sh = r.server_handle();
    let c = r.server.connection(sh).unwrap();
    let id = c.open_stream(Dir::Uni).unwrap();
    c.stream_write(id, &vec![7u8; 100_000]).unwrap();
    let n = ping(&mut r, addr(5002), &mut buf);
    let mut sent = 0;
    while let Some((to, m)) = r.server.poll_transmit(r.now, &mut buf) {
        assert_eq!(to, addr(5002));
        sent += m;
    }
    assert!(sent > 0 && sent <= 3 * n, "sent {sent} after receiving {n}");
}

/// Datagrams with a PATH_CHALLENGE or PATH_RESPONSE are 1200 bytes when the budget allows
/// (RFC 9000 sections 8.2.1 and 8.2.2).
#[test]
fn path_validation_datagrams_are_full_size() {
    let mut r = Rig::new();
    assert!(r.echo());
    let mut buf = vec![0u8; 2048];
    assert!(r.client.migrate(r.ch, r.now));
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    assert_eq!(n, 1200, "the client's challenge");
    r.caddr = addr(5001);
    r.server.handle_datagram(r.now, r.caddr, &mut buf[..n]);
    r.server_tx.clear();
    r.run();
    let full = r.server_tx.iter().filter(|(_, n)| *n >= 1200).count();
    assert_eq!(full, 2, "answer and own challenge: {:?}", r.server_tx);
    assert!(r.echo());
}

#[test]
fn a_client_can_migrate_many_times() {
    let mut r = Rig::new();
    assert!(r.echo());
    for k in 1..=8u16 {
        assert!(
            r.client.migrate(r.ch, r.now),
            "a spare connection ID exists (migration {k})"
        );
        r.caddr = addr(5000 + k);
        assert!(r.echo(), "traffic flows after migration {k}");
        assert_eq!(r.server_peer(), Some(addr(5000 + k)));
        // Let the challenge and the retirement frames settle so a replacement ID is issued.
        r.run();
    }
}

#[test]
fn migrating_needs_a_spare_connection_id() {
    let (ctls, _) = tls();
    let mut client = Endpoint::new(Config::default(), None);
    let now = Instant::from_micros(1);
    let h = client
        .connect(
            now,
            addr(4433),
            ctls,
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
    assert!(!client.migrate(h, now), "not before the handshake is done");
}

/// Until the new address answers the challenge the server may send it at most three times
/// what it received from there (RFC 9000 section 8.1), however much data is waiting.
#[test]
fn an_unvalidated_path_is_limited_to_three_times_what_it_sent() {
    let mut r = Rig::new();
    assert!(r.echo());
    // Give the server a lot to say.
    let id = {
        let c = r.client.connection(r.ch).unwrap();
        let id = c.open_stream(Dir::Bi).unwrap();
        c.stream_write(id, b"x").unwrap();
        c.stream_finish(id).unwrap();
        id
    };
    r.run();
    let sh = r.server_handle();
    r.server
        .connection(sh)
        .unwrap()
        .stream_write(id, &vec![7u8; 400_000])
        .unwrap();
    r.server_tx.clear();
    // One datagram from a new address, and the client never sees the reply.
    r.caddr = addr(6000);
    let c = r.client.connection(r.ch).unwrap();
    let id2 = c.open_stream(Dir::Bi).unwrap();
    c.stream_write(id2, b"y").unwrap();
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    let mut sent = 0;
    while let Some((to, m)) = r.server.poll_transmit(r.now, &mut buf) {
        assert_eq!(to, addr(6000));
        sent += m;
    }
    assert!(sent > 0, "the server does answer the new address");
    assert!(sent <= 3 * n, "sent {sent} bytes after receiving {n}");
}

#[test]
fn a_forged_or_replayed_packet_does_not_move_the_connection() {
    let mut r = Rig::new();
    assert!(r.echo());
    let mut buf = vec![0u8; 2048];
    // Capture a genuine client datagram.
    let c = r.client.connection(r.ch).unwrap();
    let id = c.open_stream(Dir::Bi).unwrap();
    c.stream_write(id, b"real").unwrap();
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let genuine = buf[..n].to_vec();
    let attacker = addr(6666);
    // Delivered from the right place, then replayed from elsewhere.
    let mut d = genuine.clone();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    let mut d = genuine.clone();
    r.server.handle_datagram(r.now, attacker, &mut d);
    // Same connection ID, garbage payload: fails authentication.
    let mut junk = genuine.clone();
    for b in junk[9..].iter_mut() {
        *b ^= 0x5a;
    }
    r.server.handle_datagram(r.now, attacker, &mut junk);
    assert_eq!(r.server_peer(), Some(addr(5000)), "still the real client");
    while let Some((to, _)) = r.server.poll_transmit(r.now, &mut buf) {
        assert_eq!(to, addr(5000), "nothing is sent to the attacker");
    }
}

#[test]
fn a_path_that_never_answers_is_abandoned() {
    let mut r = Rig::new();
    assert!(r.echo());
    let mut buf = vec![0u8; 2048];
    let c = r.client.connection(r.ch).unwrap();
    let id = c.open_stream(Dir::Bi).unwrap();
    c.stream_write(id, b"hello").unwrap();
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    // A genuine packet but relayed through a place that cannot hear the answer.
    r.server.handle_datagram(r.now, addr(7000), &mut d);
    assert_eq!(r.server_peer(), Some(addr(7000)));
    while r.server.poll_transmit(r.now, &mut buf).is_some() {}
    // Time passes; the challenge goes unanswered.
    for _ in 0..40 {
        r.now = Instant::from_micros(r.now.as_micros() + 100_000);
        r.server.handle_timeout(r.now);
        while r.server.poll_transmit(r.now, &mut buf).is_some() {}
    }
    assert_eq!(
        r.server_peer(),
        Some(addr(5000)),
        "back on the path that worked"
    );
}

fn addr_ip(ip: u8, port: u16) -> SocketAddr {
    format!("127.0.0.{ip}:{port}").parse().unwrap()
}

/// A new address is a new path: what was measured on the old one is forgotten (RFC 9000
/// section 9.4). A port change alone keeps it.
#[test]
fn a_new_address_resets_rtt_and_window_but_a_new_port_does_not() {
    let mut r = Rig::new();
    for _ in 0..5 {
        assert!(r.echo());
    }
    let sh = r.server_handle();
    let (rtt0, _cw0) = {
        let c = r.server.connection(sh).unwrap();
        (c.rtt(), c.congestion_window())
    };
    let initial_rtt = std::time::Duration::from_millis(333);
    assert_ne!(rtt0, initial_rtt, "an RTT was measured on the first path");
    // Same IP, new port: measurements stay.
    r.caddr = addr(5001);
    assert!(r.echo());
    assert_ne!(r.server.connection(sh).unwrap().rtt(), initial_rtt);
    // New IP address: back to the starting point, then relearned on the new path.
    r.caddr = addr_ip(2, 5002);
    let mut buf = vec![0u8; 2048];
    let c = r.client.connection(r.ch).unwrap();
    let id = c.open_stream(Dir::Bi).unwrap();
    c.stream_write(id, b"z").unwrap();
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    let c = r.server.connection(sh).unwrap();
    assert_eq!(c.rtt(), initial_rtt, "RTT estimate reset");

    assert_eq!(
        c.congestion_window(),
        10 * 1452,
        "initial window for the current datagram size"
    );
}

fn preferred_cfg() -> Config {
    {
        let mut c = Config::default();
        c.preferred_address = Some(addr(4434));
        c
    }
}

#[test]
fn a_client_moves_to_the_preferred_address_after_the_handshake() {
    let mut r = Rig::with(preferred_cfg(), Config::default());
    r.client_tx.clear();
    r.server_tx.clear();
    assert!(r.echo());
    // The client's last datagrams go to the preferred address, not the one it dialled.
    assert_eq!(r.client_tx.last(), Some(&addr(4434)), "{:?}", r.client_tx);
    let c = r.client.connection(r.ch).unwrap();
    assert_eq!(c.peer_addr(), Some(addr(4434)));
    assert!(r.echo(), "traffic keeps flowing on the new path");
}

#[test]
fn a_client_can_decline_the_preferred_address() {
    let ccfg = {
        let mut c = Config::default();
        c.use_preferred_address = false;
        c
    };
    let mut r = Rig::with(preferred_cfg(), ccfg);
    assert!(r.echo());
    assert!(r.client_tx.iter().all(|a| *a == addr(4433)));
}

#[test]
fn an_unreachable_preferred_address_falls_back() {
    let (ctls, stls) = tls();
    let server = Endpoint::new(preferred_cfg(), Some(stls));
    let mut client = Endpoint::new(Config::default(), None);
    let now = Instant::from_micros(1_000_000);
    let ch = client
        .connect(
            now,
            addr(4433),
            ctls,
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
    let mut r = Rig {
        client,
        server,
        now,
        ch,
        caddr: addr(5000),
        saddr: addr(4433),
        server_tx: vec![],
        next_stream: 0,
        client_tx: vec![],
        dead: Some(addr(4434)),
    };
    r.run();
    // Time passes for the probe to give up, then the connection works on the old address.
    for _ in 0..5 {
        r.now = Instant::from_micros(r.now.as_micros() + 500_000);
        r.client.handle_timeout(r.now);
        r.server.handle_timeout(r.now);
        r.run();
    }
    let c = r.client.connection(r.ch).unwrap();
    assert_eq!(c.peer_addr(), Some(addr(4433)));
    assert!(r.echo());
}
