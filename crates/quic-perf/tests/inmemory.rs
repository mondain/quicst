use std::time::Duration;

use quicst_harness::certs::Identity;
use quicst_harness::tls::{self, Trust};
use quicst_harness::{Pair, SERVER_NAME};
use quicst_perf::{ALPN, Client, ClientConfig, Server};

fn run(streams: usize, up: u64, down: u64, count: u64) -> (quicst_perf::Report, u64, u64) {
    let identity = Identity::self_signed(&[SERVER_NAME]).unwrap();
    let server_cfg = tls::server_config(identity, &[ALPN]).unwrap();
    let client_cfg = tls::client_config(Trust::Insecure, &[ALPN]).unwrap();
    let mut pair = Pair::with_configs(client_cfg.clone(), server_cfg).unwrap();

    let mut server = Server::new();
    let mut client = Client::new(
        ClientConfig {
            remote: pair.server_addr,
            server_name: SERVER_NAME.into(),
            streams,
            up,
            down,
            count: Some(count),
            duration: None,
        },
        client_cfg,
    );
    let finished = pair.run_until(Duration::from_secs(30), |pair| {
        client.step(&mut pair.client);
        server.step(&mut pair.server);
        client.is_done()
    });
    assert!(finished, "run did not finish: {:?}", client.report());
    (
        client.report().clone(),
        server.completed,
        server.unsupported,
    )
}

#[test]
fn batch_requests_complete_with_exact_byte_counts() {
    let (report, served, unsupported) = run(8, 1000, 100_000, 50);
    assert_eq!(report.failed, None);
    assert_eq!(report.errors, 0);
    assert_eq!(report.completed, 50);
    assert_eq!(report.bytes_down, 50 * 100_000);
    assert_eq!(report.bytes_up, 50 * 1008);
    assert_eq!(served, 50);
    assert_eq!(unsupported, 0);
    assert_eq!(report.latencies.len(), 50);
}

#[test]
fn zero_byte_response_and_no_post_data() {
    let (report, served, _) = run(4, 0, 0, 20);
    assert_eq!(report.failed, None);
    assert_eq!((report.completed, report.errors), (20, 0));
    assert_eq!(served, 20);
}

#[test]
fn large_response_and_large_upload() {
    let (report, served, _) = run(2, 3 << 20, 5 << 20, 4);
    assert_eq!(report.failed, None);
    assert_eq!((report.completed, report.errors), (4, 0));
    assert_eq!(report.bytes_down, 4 * (5 << 20));
    assert_eq!(served, 4);
}

#[test]
fn client_refuses_wrong_alpn() {
    let identity = Identity::self_signed(&[SERVER_NAME]).unwrap();
    let server_cfg = tls::server_config(identity, &["not-perf"]).unwrap();
    let client_cfg = tls::client_config(Trust::Insecure, &[ALPN]).unwrap();
    let mut pair = Pair::with_configs(client_cfg.clone(), server_cfg).unwrap();
    let mut client = Client::new(
        ClientConfig {
            remote: pair.server_addr,
            server_name: SERVER_NAME.into(),
            streams: 1,
            up: 0,
            down: 1,
            count: Some(1),
            duration: None,
        },
        client_cfg,
    );
    pair.run_until(Duration::from_secs(5), |pair| {
        client.step(&mut pair.client);
        client.is_done()
    });
    assert!(
        client.report().failed.is_some(),
        "ALPN mismatch must fail the connection"
    );
}

#[test]
fn stream_finished_without_header_is_reset_not_hung() {
    use kuic::send::Options;
    use kuic::stream::Dir;
    use std::task::Poll;

    let identity = Identity::self_signed(&[SERVER_NAME]).unwrap();
    let server_cfg = tls::server_config(identity, &[ALPN]).unwrap();
    let client_cfg = tls::client_config(Trust::Insecure, &[ALPN]).unwrap();
    let mut pair = Pair::with_configs(client_cfg.clone(), server_cfg).unwrap();
    let (client, server_handle) = pair.connect().unwrap();
    let w = kio::Waiter::noop();

    // A stream carrying only a FIN: what picoquic's client sends for post_size = 0.
    let id = {
        let conn = pair.client.connection(client).unwrap();
        let Poll::Ready(Ok(id)) = conn.streams().poll_open(&w, Dir::Bi, Options::default()) else {
            panic!("no stream");
        };
        conn.send_stream(id).finish().unwrap();
        id
    };

    let mut server = Server::new();
    server.adopt(server_handle);
    let mut client_saw_end = false;
    let finished = pair.run_until(Duration::from_secs(5), |pair| {
        server.step(&mut pair.server);
        let conn = pair.client.connection(client).unwrap();
        // The client must see the stream end with an error (reset), not wait forever.
        if let Poll::Ready(Err(_)) = conn.recv_stream(id).poll_lease(&w, 1) {
            client_saw_end = true;
        }
        client_saw_end
    });
    assert!(finished, "client stream never ended");
    assert_eq!(server.malformed, 1);
    assert_eq!(server.completed, 0);
}
