//! Stateless responses: Retry, Version Negotiation and Stateless Reset.

use quicst_harness::certs::Identity;
use quicst_proto::{Config, Dir, Endpoint, Event, Handle, Instant};
use quicst_wire::{Header, PacketType, VERSION_1, Writer, write_version_negotiation};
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

const CADDR: &str = "127.0.0.1:5000";
const SADDR: &str = "127.0.0.1:4433";

struct Rig {
    client: Endpoint,
    server: Endpoint,
    now: Instant,
    ch: Handle,
    caddr: SocketAddr,
    saddr: SocketAddr,
    /// First byte of every datagram the server sent, in order.
    server_first_bytes: Vec<u8>,
}

impl Rig {
    fn new(retry: bool) -> Self {
        let (ctls, stls) = tls();
        let mut server = Endpoint::new(Config::default(), Some(stls));
        server.set_secret([7; 32]);
        server.set_retry(retry);
        let mut client = Endpoint::new(Config::default(), None);
        let now = Instant::from_micros(1_000_000);
        let saddr: SocketAddr = SADDR.parse().unwrap();
        let ch = client
            .connect(now, saddr, ctls, ServerName::try_from("localhost").unwrap())
            .unwrap();
        Self {
            client,
            server,
            now,
            ch,
            caddr: CADDR.parse().unwrap(),
            saddr,
            server_first_bytes: vec![],
        }
    }

    /// Shuttle datagrams both ways until quiet; returns how many moved.
    fn run(&mut self) -> usize {
        let mut moved = 0;
        let mut buf = vec![0u8; 2048];
        for _ in 0..500 {
            let mut any = false;
            while let Some((_, n)) = self.client.poll_transmit(self.now, &mut buf) {
                let mut d = buf[..n].to_vec();
                self.server.handle_datagram(self.now, self.caddr, &mut d);
                any = true;
                moved += 1;
            }
            while let Some((_, n)) = self.server.poll_transmit(self.now, &mut buf) {
                self.server_first_bytes.push(buf[0]);
                let mut d = buf[..n].to_vec();
                self.client.handle_datagram(self.now, self.saddr, &mut d);
                any = true;
                moved += 1;
            }
            if !any {
                // Let timers (acks) fire a little and try again.
                self.now = Instant::from_micros(self.now.as_micros() + 30_000);
                self.client.handle_timeout(self.now);
                self.server.handle_timeout(self.now);
                let idle = self.client.poll_transmit(self.now, &mut buf).is_none();
                if idle && self.server.poll_transmit(self.now, &mut buf).is_none() {
                    break;
                }
            }
        }
        moved
    }

    fn client_events(&mut self) -> Vec<Event> {
        let c = self.client.connection(self.ch).unwrap();
        std::iter::from_fn(|| c.poll_event()).collect()
    }

    fn echo_works(&mut self) -> bool {
        let id = {
            let c = self.client.connection(self.ch).unwrap();
            let Some(id) = c.open_stream(Dir::Bi) else {
                return false;
            };
            c.stream_write(id, b"ping").unwrap();
            c.stream_finish(id).unwrap();
            id
        };
        self.run();
        // Server side: read and answer.
        for h in self.server.handles() {
            let c = self.server.connection(h).unwrap();
            let mut b = [0u8; 16];
            if let Ok((n, true)) = c.stream_read(id, &mut b) {
                assert_eq!(&b[..n], b"ping");
                c.stream_write(id, b"pong").unwrap();
                c.stream_finish(id).unwrap();
            }
        }
        self.run();
        let c = self.client.connection(self.ch).unwrap();
        let mut b = [0u8; 16];
        matches!(c.stream_read(id, &mut b), Ok((4, true))) && &b[..4] == b"pong"
    }
}

fn is_retry(first: u8) -> bool {
    first & 0xb0 == 0xb0 && (first >> 4) & 3 == 3
}

#[test]
fn retry_is_answered_followed_and_the_connection_works() {
    let mut r = Rig::new(true);
    // First client datagram only.
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    assert!(
        r.server.handles().is_empty(),
        "no connection state before the address is proven"
    );
    let (_, n) = r.server.poll_transmit(r.now, &mut buf).unwrap();
    assert!(
        is_retry(buf[0]),
        "first reply is a Retry, got {:#04x}",
        buf[0]
    );
    assert!(n < 200, "a Retry is small ({n} bytes)");
    let mut d = buf[..n].to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut d);
    r.run();
    assert!(r.client_events().contains(&Event::Connected));
    assert_eq!(r.server.handles().len(), 1);
    assert!(r.echo_works());
}

#[test]
fn a_retry_token_is_only_good_for_the_address_it_was_issued_to() {
    let mut r = Rig::new(true);
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    let (_, n) = r.server.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut d);
    // The client's second Initial carries the token. Deliver it from someone else.
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    let thief: SocketAddr = "127.0.0.1:6666".parse().unwrap();
    r.server.handle_datagram(r.now, thief, &mut d);
    assert!(
        r.server.handles().is_empty(),
        "token must not validate another address"
    );
    let (to, n) = r.server.poll_transmit(r.now, &mut buf).unwrap();
    assert_eq!(to, thief);
    assert!(is_retry(buf[0]) && n < 200, "answered with a fresh Retry");
}

#[test]
fn an_expired_retry_token_is_refused() {
    let mut r = Rig::new(true);
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    let (_, n) = r.server.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut d);
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let mut d = buf[..n].to_vec();
    let later = Instant::from_micros(r.now.as_micros() + 11_000_000);
    r.server.handle_datagram(later, r.caddr, &mut d);
    assert!(r.server.handles().is_empty());
}

#[test]
fn a_forged_retry_is_ignored() {
    let mut r = Rig::new(false);
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let first = buf[..n].to_vec();
    let h = Header::parse(&first, 8).unwrap();
    // A Retry addressed to the client but with a garbage integrity tag.
    let mut out = [0u8; 128];
    let mut w = Writer::new(&mut out);
    quicst_wire::write_retry(&mut w, VERSION_1, &h.scid, &h.dcid, b"token", 0).unwrap();
    let mut pkt = w.written().to_vec();
    pkt.extend_from_slice(&[0xaa; 16]);
    r.client.handle_datagram(r.now, r.saddr, &mut pkt);
    // The client carries on with its original Initial and connects.
    let mut d = first;
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    r.run();
    assert!(r.client_events().contains(&Event::Connected));
    assert!(r.echo_works());
}

#[test]
fn unknown_versions_get_version_negotiation() {
    let (_, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let remote: SocketAddr = CADDR.parse().unwrap();
    let mut d = vec![0u8; 1200];
    d[0] = 0xc3;
    d[1..5].copy_from_slice(&0x1a2a_3a4au32.to_be_bytes());
    d[5] = 8;
    d[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    d[14] = 4;
    d[15..19].copy_from_slice(&[9, 9, 9, 9]);
    server.handle_datagram(Instant::from_micros(1), remote, &mut d);
    let mut buf = vec![0u8; 2048];
    let (to, n) = server
        .poll_transmit(Instant::from_micros(1), &mut buf)
        .unwrap();
    assert_eq!(to, remote);
    let h = Header::parse(&buf[..n], 8).unwrap();
    assert_eq!(h.packet_type, PacketType::VersionNegotiation);
    assert_eq!(
        h.dcid.as_slice(),
        &[9, 9, 9, 9],
        "client's source ID comes back as destination"
    );
    assert_eq!(h.scid.as_slice(), &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(h.trailer, &VERSION_1.to_be_bytes());
    assert!(server.handles().is_empty());
    // Too small to be a real Initial: no answer (it would amplify).
    let mut small = d[..100].to_vec();
    server.handle_datagram(Instant::from_micros(2), remote, &mut small);
    assert!(
        server
            .poll_transmit(Instant::from_micros(2), &mut buf)
            .is_none()
    );
}

#[test]
fn a_client_gives_up_when_the_server_speaks_no_common_version() {
    let mut r = Rig::new(false);
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let h = Header::parse(&buf[..n], 8).unwrap();
    let mut out = [0u8; 64];
    let mut w = Writer::new(&mut out);
    write_version_negotiation(
        &mut w,
        h.scid.as_slice(),
        h.dcid.as_slice(),
        &[0xdead_beef],
        1,
    )
    .unwrap();
    let mut vn = w.written().to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut vn);
    // Let the draining period pass.
    r.now = Instant::from_micros(r.now.as_micros() + 60_000_000);
    r.client.handle_timeout(r.now);
    let events = r.client_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Closed(c) if c.reason.contains("version"))),
        "{events:?}"
    );
    // A Version Negotiation that lists version 1 must be ignored (RFC 9000 section 6.2).
    let mut r = Rig::new(false);
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let h = Header::parse(&buf[..n], 8).unwrap();
    let mut w = Writer::new(&mut out);
    write_version_negotiation(
        &mut w,
        h.scid.as_slice(),
        h.dcid.as_slice(),
        &[VERSION_1],
        1,
    )
    .unwrap();
    let mut vn = w.written().to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut vn);
    r.run();
    assert!(
        !r.client_events()
            .iter()
            .any(|e| matches!(e, Event::Closed(_)))
    );
}

/// A server that restarts and forgets its connections answers the client's next packet with a
/// Stateless Reset; the client recognises the token it learned in the handshake and closes.
#[test]
fn a_restarted_server_resets_the_clients_connection() {
    let mut r = Rig::new(false);
    r.run();
    assert!(r.client_events().contains(&Event::Connected));
    assert!(r.echo_works());
    // "Restart": a new endpoint with the same secret and no connections.
    let (_, stls) = tls();
    let mut fresh = Endpoint::new(Config::default(), Some(stls));
    fresh.set_secret([7; 32]);
    r.server = fresh;
    let c = r.client.connection(r.ch).unwrap();
    let id = c.open_stream(Dir::Bi).unwrap();
    c.stream_write(id, &[0u8; 300]).unwrap();
    let mut buf = vec![0u8; 2048];
    let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
    let trigger = n;
    let mut d = buf[..n].to_vec();
    r.server.handle_datagram(r.now, r.caddr, &mut d);
    assert!(r.server.handles().is_empty());
    let (_, m) = r.server.poll_transmit(r.now, &mut buf).unwrap();
    assert!(
        m < trigger,
        "a reset must be smaller than what triggered it ({m} vs {trigger})"
    );
    assert!(m >= 22);
    assert_eq!(buf[0] & 0xc0, 0x40, "looks like a short header packet");
    let mut d = buf[..m].to_vec();
    r.client.handle_datagram(r.now, r.saddr, &mut d);
    r.now = Instant::from_micros(r.now.as_micros() + 60_000_000);
    r.client.handle_timeout(r.now);
    let events = r.client_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, Event::Closed(c) if c.reason.contains("reset"))),
        "{events:?}"
    );
}

/// RFC 9000 section 10.3.1: the token of a retired connection ID no longer resets anything. A
/// server that has forgotten an old ID, or lost a delayed packet to another instance, still
/// answers packets sent to it with that token.
#[test]
fn a_retired_reset_token_no_longer_closes_the_connection() {
    let mut r = Rig::new(false);
    r.run();
    let mut buf = vec![0u8; 2048];
    // One packet to the ID in use before moving to another, one to the ID after that.
    let packets = [false, true].map(|migrate| {
        if migrate {
            assert!(r.client.migrate(r.ch, r.now));
            r.run();
        }
        let c = r.client.connection(r.ch).unwrap();
        let id = c.open_stream(Dir::Bi).unwrap();
        c.stream_write(id, &[0u8; 300]).unwrap();
        let (_, n) = r.client.poll_transmit(r.now, &mut buf).unwrap();
        let packet = buf[..n].to_vec();
        r.run();
        packet
    });
    r.client_events();
    for (mut packet, closes) in packets.into_iter().zip([false, true]) {
        let mut other = Endpoint::new(Config::default(), Some(tls().1));
        other.set_secret([7; 32]);
        other.handle_datagram(r.now, r.caddr, &mut packet);
        let (_, m) = other.poll_transmit(r.now, &mut buf).unwrap();
        r.client.handle_datagram(r.now, r.saddr, &mut buf[..m]);
        let later = Instant::from_micros(r.now.as_micros() + 5_000_000);
        r.client.handle_timeout(later);
        let reset = |e: &Event| matches!(e, Event::Closed(c) if c.reason.contains("reset"));
        assert_eq!(r.client_events().iter().any(reset), closes);
    }
}

#[test]
fn tiny_packets_for_unknown_connections_get_no_reset() {
    let (_, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let remote: SocketAddr = CADDR.parse().unwrap();
    let mut d = vec![0x41u8; 22];
    server.handle_datagram(Instant::from_micros(1), remote, &mut d);
    let mut buf = vec![0u8; 2048];
    assert!(
        server
            .poll_transmit(Instant::from_micros(1), &mut buf)
            .is_none()
    );
}

/// A server that demands a Retry hands out NEW_TOKEN tokens; a client that presents one on its
/// next connection skips the Retry round trip. A token for another address does not help.
#[test]
fn a_new_token_lets_a_returning_client_skip_the_retry() {
    let mut first = Rig::new(true);
    first.run();
    assert!(first.echo_works(), "first connection");
    first.run();
    let mut token = None;
    let h = first.ch;
    for _ in 0..50 {
        if let Some(t) = first.client.connection(h).and_then(|c| c.poll_new_token()) {
            token = Some(t);
            break;
        }
        first.run();
    }
    let token = token.expect("the server offered no token");
    assert!(first.server_first_bytes.iter().any(|b| is_retry(*b)));

    // Second connection to the same server endpoint (same secret), presenting the token.
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    server.set_secret([7; 32]);
    server.set_retry(true);
    let mut client = Endpoint::new(Config::default(), None);
    let saddr: SocketAddr = SADDR.parse().unwrap();
    let now = Instant::from_micros(2_000_000);
    let h = client
        .connect_with_token(
            now,
            saddr,
            ctls,
            ServerName::try_from("localhost").unwrap(),
            token.clone(),
        )
        .unwrap();
    let caddr: SocketAddr = CADDR.parse().unwrap();
    let mut buf = vec![0u8; 2048];
    let mut server_first = Vec::new();
    for _ in 0..200 {
        let mut any = false;
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            server.handle_datagram(now, caddr, &mut d);
            any = true;
        }
        while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            server_first.push(buf[0]);
            let mut d = buf[..n].to_vec();
            client.handle_datagram(now, saddr, &mut d);
            any = true;
        }
        if !any {
            break;
        }
    }
    assert!(
        client.connection(h).is_some_and(|c| !c.is_handshaking()),
        "the token did not get the client connected"
    );
    assert!(
        !server_first.iter().any(|b| is_retry(*b)),
        "the server still sent a Retry"
    );

    // The same token from a different address is not accepted: the server falls back to Retry.
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    server.set_secret([7; 32]);
    server.set_retry(true);
    let mut client = Endpoint::new(Config::default(), None);
    client
        .connect_with_token(
            now,
            saddr,
            ctls,
            ServerName::try_from("localhost").unwrap(),
            token,
        )
        .unwrap();
    let elsewhere: SocketAddr = "127.0.0.9:5000".parse().unwrap();
    let mut saw_retry = false;
    while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
        let mut d = buf[..n].to_vec();
        server.handle_datagram(now, elsewhere, &mut d);
    }
    while let Some((_, _)) = server.poll_transmit(now, &mut buf) {
        saw_retry |= is_retry(buf[0]);
    }
    assert!(
        saw_retry,
        "a token for another address must not skip the Retry"
    );
}
