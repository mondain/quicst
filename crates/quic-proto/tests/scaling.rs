//! Cost of the endpoint's polling calls as the number of connections grows.

use quic_harness::certs::Identity;
use quic_proto::{Config, Endpoint, Instant};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant as Wall;

#[allow(deprecated)]
fn tls() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let p = Arc::new(rustls::crypto::ring::default_provider());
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

/// A server endpoint holding `n` established, idle connections.
fn idle_server(n: usize) -> (Endpoint, Instant) {
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let mut client = Endpoint::new(Config::default(), None);
    let (caddr, saddr): (SocketAddr, SocketAddr) = (
        "127.0.0.1:5000".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );
    let mut now = Instant::from_micros(1_000_000);
    for _ in 0..n {
        client
            .connect(
                now,
                saddr,
                ctls.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
    }
    let mut buf = vec![0u8; 2048];
    for _ in 0..200 {
        let mut moved = false;
        while let Some((_, k)) = client.poll_transmit(now, &mut buf) {
            let mut d = buf[..k].to_vec();
            server.handle_datagram(now, caddr, &mut d);
            moved = true;
        }
        while let Some((_, k)) = server.poll_transmit(now, &mut buf) {
            let mut d = buf[..k].to_vec();
            client.handle_datagram(now, saddr, &mut d);
            moved = true;
        }
        if !moved {
            now = Instant::from_micros(now.as_micros() + 30_000);
            client.handle_timeout(now);
            server.handle_timeout(now);
            if client.poll_transmit(now, &mut buf).is_none()
                && server.poll_transmit(now, &mut buf).is_none()
            {
                break;
            }
        }
    }
    assert_eq!(server.len(), n);
    // Let every connection go quiet.
    while server.poll_transmit(now, &mut buf).is_some() {}
    (server, now)
}

fn idle_poll_cost(n: usize) -> f64 {
    let (mut server, now) = idle_server(n);
    let mut buf = vec![0u8; 2048];
    let calls = 20_000;
    let t = Wall::now();
    for _ in 0..calls {
        assert!(server.poll_transmit(now, &mut buf).is_none());
        let _ = server.poll_timeout();
    }
    t.elapsed().as_secs_f64() / calls as f64 * 1e9
}

/// With many idle connections, asking for the next datagram or timer must not cost more than
/// with few: the work follows the connections that have something to do.
#[test]
fn polling_cost_does_not_grow_with_idle_connections() {
    let small = idle_poll_cost(20);
    let large = idle_poll_cost(400);
    eprintln!("idle poll: {small:.0} ns with 20 connections, {large:.0} ns with 400");
    assert!(
        large < small * 4.0 + 2000.0,
        "{large:.0} ns with 400 connections against {small:.0} ns with 20"
    );
}
