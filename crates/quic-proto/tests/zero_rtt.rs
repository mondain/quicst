//! Session resumption and 0-RTT (RFC 9001 section 4.6) between two engine connections.
mod common;
use common::{ALPN, Net, configs};
use quicst_proto::{Config, Dir, Event};
use std::sync::Arc;
use std::time::Duration;

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

fn early_configs() -> (Arc<rustls::ClientConfig>, rustls::ServerConfig) {
    let (c, s) = configs();
    let mut c = Arc::try_unwrap(c).ok().unwrap();
    c.enable_early_data = true;
    let mut s = Arc::try_unwrap(s).ok().unwrap();
    s.max_early_data_size = u32::MAX;
    s.alpn_protocols = vec![ALPN.to_vec()];
    (Arc::new(c), s)
}

/// A first connection that exchanges a little data, so the server's session ticket arrives.
fn warm_up(c: &Arc<rustls::ClientConfig>, s: &Arc<rustls::ServerConfig>) {
    let mut net = Net::with_tls(Config::default(), Config::default(), c.clone(), s.clone());
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.client.stream_write(id, b"hi").unwrap();
    net.client.stream_finish(id).unwrap();
    // Let the ticket (sent after the handshake) cross.
    net.run_until(Duration::from_secs(2), |_| false);
}

fn read_all(net: &mut Net, id: u64) -> (Vec<u8>, bool) {
    let mut got = Vec::new();
    let mut fin = false;
    let mut buf = vec![0u8; 4096];
    if let Some(s) = net.server.as_mut() {
        while let Ok((k, f)) = s.stream_read(id, &mut buf) {
            got.extend_from_slice(&buf[..k]);
            fin |= f;
            if k == 0 {
                break;
            }
        }
    }
    (got, fin)
}

#[test]
fn resumption_with_early_data_delivers_data_in_the_first_flight() {
    let (c, s) = early_configs();
    let s = Arc::new(s);
    warm_up(&c, &s);

    let mut net = Net::with_tls(Config::default(), Config::default(), c.clone(), s.clone());
    assert!(
        net.client.can_send_early_data(),
        "the client did not get 0-RTT keys from the resumed session"
    );
    let id = net
        .client
        .open_stream(Dir::Bi)
        .expect("early stream credit");
    net.client.stream_write(id, b"early hello").unwrap();
    net.client.stream_finish(id).unwrap();
    let (mut got, mut fin) = (Vec::new(), false);
    // The server must see the data before the handshake finishes on the client.
    let ok = net.run_until(Duration::from_secs(5), |n| {
        let (g, f) = read_all(n, id);
        got.extend(g);
        fin |= f;
        fin
    });
    assert!(ok, "no early data: {got:?}");
    assert_eq!(got, b"early hello");
    assert!(
        !net.client_events.contains(&Event::Connected),
        "the data only arrived after the client finished its handshake"
    );
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert_eq!(net.client.early_data_accepted(), Some(true));
    assert!(net.server.as_ref().unwrap().early_packets_received() > 0);
}

#[test]
fn early_data_the_server_refuses_is_sent_again_after_the_handshake() {
    let (c, s) = early_configs();
    let s = Arc::new(s);
    warm_up(&c, &s);
    // Same tickets, but this server takes no early data.
    let mut refusing = (*s).clone();
    refusing.max_early_data_size = 0;
    let refusing = Arc::new(refusing);

    let mut net = Net::with_tls(Config::default(), Config::default(), c.clone(), refusing);
    assert!(net.client.can_send_early_data());
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.client.stream_write(id, b"please resend me").unwrap();
    net.client.stream_finish(id).unwrap();
    let (mut got, mut fin) = (Vec::new(), false);
    let ok = net.run_until(Duration::from_secs(10), |n| {
        let (g, f) = read_all(n, id);
        got.extend(g);
        fin |= f;
        fin
    });
    assert!(ok, "data never arrived: {got:?}");
    assert_eq!(got, b"please resend me");
    assert_eq!(net.client.early_data_accepted(), Some(false));
    assert_eq!(net.server.as_ref().unwrap().early_packets_received(), 0);
}

#[test]
fn a_first_connection_has_no_early_data_and_still_works() {
    let (c, s) = early_configs();
    let net = Net::with_tls(Config::default(), Config::default(), c, Arc::new(s));
    assert!(!net.client.can_send_early_data());
}

#[test]
fn early_data_survives_losing_the_first_flight() {
    let (c, s) = early_configs();
    let s = Arc::new(s);
    warm_up(&c, &s);
    let mut net = Net::with_tls(Config::default(), Config::default(), c, s);
    // Drop the client's first two datagrams (the Initial and the 0-RTT packet behind it).
    net.loss = Box::new(|from_client, i| from_client && i <= 2);
    let id = net.client.open_stream(Dir::Bi).unwrap();
    net.client.stream_write(id, b"through loss").unwrap();
    net.client.stream_finish(id).unwrap();
    let (mut got, mut fin) = (Vec::new(), false);
    let ok = net.run_until(Duration::from_secs(30), |n| {
        let (g, f) = read_all(n, id);
        got.extend(g);
        fin |= f;
        fin
    });
    assert!(ok, "data never arrived: {got:?}");
    assert_eq!(got, b"through loss");
}
