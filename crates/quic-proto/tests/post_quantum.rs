//! Handshakes with the hybrid post-quantum group X25519MLKEM768 (aws-lc-rs provider).
//! Run with `cargo test -p quic-proto --features post-quantum --test post_quantum`.
#![cfg(feature = "post-quantum")]
#![allow(deprecated)]
mod common;
use common::{ALPN, Net};
use quic_harness::certs::Identity;
use quic_proto::{Config, Dir, Event};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs::default_provider;
use std::sync::Arc;
use std::time::Duration;

fn provider(only: Option<&str>) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = default_provider();
    if let Some(name) = only {
        // "MLKEM" matches the hybrid groups; anything else must match a group name exactly.
        p.kx_groups.retain(|g| {
            let n = format!("{:?}", g.name());
            if name == "MLKEM" {
                n.contains(name)
            } else {
                n == name
            }
        });
        assert!(!p.kx_groups.is_empty(), "no group named {name}");
    }
    Arc::new(p)
}

/// `client_kx` / `server_kx` restrict each side to the groups whose name contains the text.
fn pq_configs(
    client_kx: Option<&str>,
    server_kx: Option<&str>,
) -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(provider(server_kx))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .unwrap();
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(provider(client_kx))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    (Arc::new(client), Arc::new(server))
}

fn connected(n: &mut Net) -> bool {
    n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
}

fn handshake_and_echo(net: &mut Net) {
    assert!(
        net.run_until(Duration::from_secs(10), connected),
        "no handshake"
    );
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.client.stream_write(id, b"pq hello").unwrap();
    net.client.stream_finish(id).unwrap();
    let mut got = Vec::new();
    assert!(net.run_until(Duration::from_secs(10), |n| {
        let mut b = [0u8; 64];
        if let Some(Ok((k, _))) = n.server.as_mut().map(|s| s.stream_read(id, &mut b)) {
            got.extend_from_slice(&b[..k]);
        }
        got == b"pq hello"
    }));
}

#[test]
fn the_hybrid_group_is_negotiated_by_default() {
    let (c, s) = pq_configs(None, None);
    let mut net = Net::with_tls(Config::default(), Config::default(), c, s);
    handshake_and_echo(&mut net);
    assert_eq!(
        net.client.key_exchange_group().as_deref(),
        Some("X25519MLKEM768")
    );
}

#[test]
fn a_hybrid_handshake_survives_loss_of_its_large_flights() {
    // The ClientHello (ML-KEM key share) no longer fits one Initial; the server flight is large too.
    for pattern in [3u32, 4, 5] {
        let (c, s) = pq_configs(Some("MLKEM"), None);
        let mut net = Net::with_tls(Config::default(), Config::default(), c, s);
        let mut n = 0u32;
        net.loss = Box::new(move |_, _| {
            n += 1;
            n.is_multiple_of(pattern)
        });
        handshake_and_echo(&mut net);
        assert_eq!(
            net.client.key_exchange_group().as_deref(),
            Some("X25519MLKEM768")
        );
    }
}

#[test]
fn a_server_without_the_hybrid_group_falls_back_to_a_classical_one() {
    // The server only knows plain X25519: the client's hybrid share is not used.
    let (c, s) = pq_configs(None, Some("X25519"));
    let mut net = Net::with_tls(Config::default(), Config::default(), c, s);
    handshake_and_echo(&mut net);
    assert_eq!(net.client.key_exchange_group().as_deref(), Some("X25519"));
}

/// What the hybrid group costs: CPU for a full handshake (both ends, in process) and bytes on
/// the wire, against classical X25519 on aws-lc-rs and on ring.
/// `cargo test -p quic-proto --features post-quantum --release --test post_quantum -- --ignored --nocapture`
#[test]
#[ignore]
fn handshake_cost() {
    fn measure(label: &str, c: Arc<rustls::ClientConfig>, s: Arc<rustls::ServerConfig>) {
        const N: u32 = 200;
        let t = std::time::Instant::now();
        let (mut c2s, mut s2c) = (0, 0);
        for _ in 0..N {
            let mut net = Net::with_tls(Config::default(), Config::default(), c.clone(), s.clone());
            assert!(net.run_until(Duration::from_secs(10), connected));
            c2s = net.sent_c2s;
            s2c = net.sent_s2c;
        }
        let per = t.elapsed() / N;
        println!(
            "{label:<28} {:>7.0} us/handshake   datagrams client->server {c2s}, server->client {s2c}",
            per.as_secs_f64() * 1e6
        );
    }
    let (c, s) = pq_configs(None, None);
    measure("aws-lc-rs X25519MLKEM768", c, s);
    let (c, s) = pq_configs(Some("X25519"), Some("X25519"));
    measure("aws-lc-rs X25519", c, s);
    let (c, s) = common::configs();
    measure("ring X25519", c, s);
}
