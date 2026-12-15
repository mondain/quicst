//! Hostile peer: validly protected Initial packets whose frames are random bytes.
//!
//! Initial keys derive from the destination connection ID, so any sender can produce packets that
//! pass decryption and reach the frame handlers. The endpoint must answer with errors or closes
//! and never panic, and it must keep serving honest clients afterwards.

use quicst_crypto::{Side, initial_keys};
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Endpoint, Event, Instant};
use quicst_wire::{ConnectionId, PacketType, VERSION_1, VarInt, Writer, write_long};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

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

/// One protected client Initial carrying `frames` (padded to 1200 bytes as RFC 9000 14.1 asks).
fn initial(dcid: &[u8], scid: &[u8], pn: u64, frames: &[u8]) -> Vec<u8> {
    let (send, _) = initial_keys(dcid, Side::Client);
    let mut buf = vec![0u8; 1400];
    let (dcid, scid) = (
        ConnectionId::new(dcid).unwrap(),
        ConnectionId::new(scid).unwrap(),
    );
    let mut w = Writer::new(&mut buf);
    let layout = write_long(&mut w, PacketType::Initial, VERSION_1, &dcid, &scid, &[], 4).unwrap();
    w.bytes(&(pn as u32).to_be_bytes()).unwrap();
    let header_len = w.position();
    let mut payload = frames.to_vec();
    payload.resize(1200 - header_len - 16, 0);
    w.bytes(&payload).unwrap();
    let total = header_len + payload.len() + 16;
    let length = total - layout.pn_offset;
    let mut tmp = [0u8; 2];
    VarInt::new(length as u64)
        .unwrap()
        .encode_with_len(2, &mut tmp)
        .unwrap();
    w.patch(layout.length_offset.unwrap(), &tmp).unwrap();
    let sealed = send
        .packet
        .seal_in_place(pn, &mut buf, header_len, payload.len())
        .unwrap();
    assert_eq!(sealed, total);
    send.header
        .protect(&mut buf[..total], layout.pn_offset)
        .unwrap();
    buf.truncate(total);
    buf
}

#[test]
fn random_frames_in_valid_initials_never_panic_and_the_server_stays_usable() {
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    server.set_secret([9; 32]);
    let mut rng = Rng(0x1234_5678_9ABC_DEF1);
    let attacker: SocketAddr = "127.0.0.1:6000".parse().unwrap();
    let mut now = Instant::from_micros(1_000_000);
    let mut out = vec![0u8; 2048];

    for i in 0..4000u64 {
        let dcid: Vec<u8> = (0..8).map(|_| rng.next() as u8).collect();
        let len = rng.below(120);
        let mut frames: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        // Half the time, start with a plausible frame type so the handler body is reached.
        if i % 2 == 0 && !frames.is_empty() {
            frames[0] = [
                0x02, 0x03, 0x06, 0x1c, 0x1d, 0x08, 0x0f, 0x10, 0x18, 0x1a, 0x30,
            ][rng.below(11)];
        }
        let mut pkt = initial(&dcid, &[1, 2, 3, 4], i, &frames);
        server.handle_datagram(now, attacker, &mut pkt);
        // A few follow-up packets on the same connection exercise state after the first frames.
        for k in 1..3u64 {
            let more: Vec<u8> = (0..rng.below(80)).map(|_| rng.next() as u8).collect();
            let mut p2 = initial(&dcid, &[1, 2, 3, 4], i * 10 + k, &more);
            server.handle_datagram(now, attacker, &mut p2);
        }
        while server.poll_transmit(now, &mut out).is_some() {}
        now = Instant::from_micros(now.as_micros() + 1_000);
        server.handle_timeout(now);
        while server.poll_event().is_some() {}
    }

    // Let every garbage connection time out, then check an honest client still gets through.
    for _ in 0..200 {
        now = Instant::from_micros(now.as_micros() + 500_000);
        server.handle_timeout(now);
        while server.poll_transmit(now, &mut out).is_some() {}
    }
    let mut client = Endpoint::new(Config::default(), None);
    let saddr: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let caddr: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let ch = client
        .connect(now, saddr, ctls, ServerName::try_from("localhost").unwrap())
        .unwrap();
    let mut connected = false;
    for _ in 0..200 {
        let mut buf = vec![0u8; 2048];
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            server.handle_datagram(now, caddr, &mut d);
        }
        while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            client.handle_datagram(now, saddr, &mut d);
        }
        while let Some((h, e)) = client.poll_event() {
            connected |= h == ch && matches!(e, Event::Connected);
        }
        if connected {
            break;
        }
        now = Instant::from_micros(now.as_micros() + 10_000);
        client.handle_timeout(now);
        server.handle_timeout(now);
    }
    assert!(
        connected,
        "an honest client could not connect after the flood"
    );
}

fn fresh_initial_from(rng: &mut Rng, i: u64) -> Vec<u8> {
    let dcid: Vec<u8> = (0..8).map(|_| rng.next() as u8).collect();
    initial(&dcid, &[9, 9, 9, 9], i, &[0x01])
}

#[test]
fn a_flood_of_initials_is_capped_and_then_asked_to_retry() {
    let (_, stls) = tls();
    let cfg = {
        let mut c = Config::default();
        c.max_pending_handshakes = 2;
        c
    };
    let mut server = Endpoint::new(cfg, Some(stls));
    let now = Instant::from_micros(1_000_000);
    let mut rng = Rng(77);
    for i in 0..5u64 {
        let from: SocketAddr = format!("127.0.0.1:{}", 7000 + i).parse().unwrap();
        let mut p = fresh_initial_from(&mut rng, i);
        server.handle_datagram(now, from, &mut p);
    }
    assert_eq!(
        server.len(),
        2,
        "state was committed past the pending-handshake cap"
    );
    // The excess Initials were answered statelessly with Retry (long header, type bits 11).
    let mut buf = vec![0u8; 2048];
    let mut retries = 0;
    while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
        if n > 0 && buf[0] & 0xb0 == 0xb0 && (buf[0] >> 4) & 3 == 3 {
            retries += 1;
        }
    }
    assert!(retries >= 1, "no Retry was sent");
}

#[test]
fn the_connection_cap_drops_new_initials() {
    let (_, stls) = tls();
    let cfg = {
        let mut c = Config::default();
        c.max_connections = 3;
        c
    };
    let mut server = Endpoint::new(cfg, Some(stls));
    let now = Instant::from_micros(1_000_000);
    let mut rng = Rng(5);
    for i in 0..10u64 {
        let from: SocketAddr = format!("127.0.0.1:{}", 7000 + i).parse().unwrap();
        let mut p = fresh_initial_from(&mut rng, i);
        server.handle_datagram(now, from, &mut p);
    }
    assert_eq!(server.len(), 3);
}

#[test]
fn an_initial_that_does_not_decrypt_creates_no_connection() {
    let (_, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let now = Instant::from_micros(1_000_000);
    let from: SocketAddr = "127.0.0.1:7000".parse().unwrap();
    let mut rng = Rng(11);
    let mut good = fresh_initial_from(&mut rng, 1);
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0xff; // corrupt the AEAD tag
    server.handle_datagram(now, from, &mut bad);
    assert_eq!(server.len(), 0, "a forged Initial pinned a connection");
    server.handle_datagram(now, from, &mut good);
    assert_eq!(server.len(), 1);
}
