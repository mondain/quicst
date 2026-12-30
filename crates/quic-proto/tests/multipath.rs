//! Multipath (RFC 10069) between two engine connections.
mod common;
use common::{Net, configs};
use quicst_proto::{Config, Dir, Event};
use std::sync::Arc;
use std::time::Duration;

fn cfg(max_paths: u32) -> Config {
    let mut c = Config::default();
    c.max_paths = max_paths;
    c
}

fn connected(net: &Net) -> bool {
    net.client_events.contains(&Event::Connected) && net.server_events.contains(&Event::Connected)
}

fn connect(client: Config, server: Config) -> Net {
    let mut net = Net::with_config(client, server);
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    net
}

/// Send `data` from the client on a new stream and return what the server read, to the end.
fn upload(net: &mut Net, data: &[u8], limit: Duration) -> Vec<u8> {
    let id = net.client.open_stream(Dir::Bi).unwrap();
    let (mut written, mut got, mut fin) = (0, Vec::new(), false);
    let mut buf = vec![0u8; 65536];
    net.run_until(limit, |n| {
        if written < data.len() {
            written += n.client.stream_write(id, &data[written..]).unwrap_or(0);
            if written == data.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        while let Some(Ok((k, f))) = n.server.as_mut().map(|s| s.stream_read(id, &mut buf)) {
            got.extend_from_slice(&buf[..k]);
            fin |= f;
            if k == 0 {
                break;
            }
        }
        fin
    });
    assert!(fin, "the stream ended");
    got
}

#[test]
fn negotiated_only_when_both_offer() {
    for (c, s) in [(1, 1), (1, 2), (2, 1), (2, 2)] {
        let mut net = connect(cfg(c), cfg(s));
        let both = c == 2 && s == 2;
        assert_eq!(net.client.multipath_active(), both, "client {c} {s}");
        assert_eq!(
            net.server.as_ref().unwrap().multipath_active(),
            both,
            "server {c} {s}"
        );
        assert_eq!(upload(&mut net, b"hello", Duration::from_secs(5)), b"hello");
    }
}

/// The path limit of the earlier connection must not carry over (section 2.1).
#[test]
fn resumption_does_not_remember_the_path_limit() {
    let (c, s) = configs();
    let mut c = Arc::try_unwrap(c).ok().unwrap();
    c.enable_early_data = true;
    let mut s = Arc::try_unwrap(s).ok().unwrap();
    s.max_early_data_size = u32::MAX;
    let (c, s) = (Arc::new(c), Arc::new(s));

    let mut first = Net::with_tls(cfg(2), cfg(2), c.clone(), s.clone());
    assert!(first.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(first.client.multipath_active());
    first.run_until(Duration::from_secs(2), |_| false);

    let mut net = Net::with_tls(cfg(2), cfg(1), c, s);
    assert!(net.client.can_send_early_data());
    assert!(!net.client.multipath_active());
    assert_eq!(upload(&mut net, b"early", Duration::from_secs(5)), b"early");
    assert!(net.run_until(Duration::from_secs(5), |n| connected(n)));
    assert!(net.server.as_ref().unwrap().early_packets_received() > 0);
    assert!(!net.client.multipath_active());
    assert!(!net.server.as_ref().unwrap().multipath_active());
}

/// The peer's parameters count only once the handshake is complete, so a server must not act on
/// 1-RTT packets that overtake the client's last handshake message (RFC 9001 section 5.7).
#[test]
fn the_server_reads_no_1_rtt_packet_before_the_handshake_is_complete() {
    for lost in 2..6 {
        let mut net = Net::with_config(cfg(2), cfg(2));
        net.loss = Box::new(move |from_client, idx| from_client && idx == lost);
        assert!(net.run_until(Duration::from_secs(5), |n| {
            n.client_events.contains(&Event::Connected)
        }));
        assert_eq!(upload(&mut net, b"hello", Duration::from_secs(5)), b"hello");
        assert_eq!(net.server_events[0], Event::Connected, "datagram {lost}");
        assert!(net.server.as_ref().unwrap().multipath_active());
    }
}
