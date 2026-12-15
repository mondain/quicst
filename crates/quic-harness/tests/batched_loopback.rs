//! The batched driver over real loopback sockets: the transfer arrives, and segmentation offload
//! is really used (or really off), judged by datagrams per send call.

use std::net::{Ipv4Addr, SocketAddr};
use std::task::Poll;
use std::time::{Duration, Instant as StdInstant};

use bytes::{Buf, Bytes};
use kuic::send::Options;
use kuic::stream::Dir;
use kuic::{client, server};
use quicst_harness::certs::Identity;
use quicst_harness::{BatchedUdpEndpoint, IoStats, Node, SERVER_NAME};

const TOTAL: usize = 4 << 20;

/// Upload `TOTAL` bytes from client to server; returns the client's I/O counters.
fn upload(max_segments: usize) -> IoStats {
    let identity = Identity::self_signed(&[SERVER_NAME]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.cert.clone()).unwrap();
    let client_config = client::Config::with_root_certificates(roots.into()).unwrap();
    let server_config =
        server::Config::with_single_cert(vec![identity.cert], identity.key).unwrap();

    let any = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    let node = Node::server(server_config).unwrap();
    let mut server = BatchedUdpEndpoint::bind(any, node, max_segments).unwrap();
    let mut client = BatchedUdpEndpoint::bind(any, Node::client().unwrap(), max_segments).unwrap();
    let server_addr = server.local_addr().unwrap();

    let waiter = kio::Waiter::noop();
    let now = kio::clock::Instant::now();
    let ch = client
        .node
        .connect(now, &client_config, server_addr, SERVER_NAME)
        .unwrap();

    let mut pending = Bytes::from(vec![7u8; TOTAL]);
    let (mut sid, mut server_ch, mut incoming) = (None, None, None);
    let (mut received, mut finished, mut fin) = (0, false, false);
    let deadline = StdInstant::now() + Duration::from_secs(30);
    while !fin {
        assert!(
            StdInstant::now() < deadline,
            "timed out at {received} bytes"
        );
        let mut busy = client.poll().unwrap();
        busy |= server.poll().unwrap();
        server_ch = server_ch.or_else(|| server.node.take_accepted().into_iter().next());

        let conn = client.node.connection(ch).unwrap();
        if sid.is_none()
            && let Poll::Ready(Ok(id)) =
                conn.streams()
                    .poll_open(&waiter, Dir::Uni, Options::default())
        {
            sid = Some(id);
        }
        if let Some(id) = sid
            && !finished
        {
            let mut send = conn.send_stream(id);
            while pending.has_remaining() {
                if !matches!(send.poll_write(&waiter, &mut pending), Poll::Ready(Ok(n)) if n > 0) {
                    break;
                }
            }
            if pending.is_empty() {
                send.finish().unwrap();
                finished = true;
            }
        }
        if let Some(h) = server_ch {
            let conn = server.node.connection(h).unwrap();
            if incoming.is_none()
                && let Poll::Ready(Ok(id)) = conn.streams().poll_accept(&waiter, Dir::Uni)
            {
                incoming = Some(id);
            }
            if let Some(id) = incoming {
                let mut recv = conn.recv_stream(id);
                while let Poll::Ready(Ok(mut lease)) = recv.poll_lease(&waiter, 1) {
                    while lease.has_remaining() {
                        let n = lease.chunk().len();
                        received += n;
                        lease.advance(n);
                    }
                    fin = lease.is_fin();
                    recv.release(lease);
                    if fin {
                        break;
                    }
                }
            }
        }
        if !busy {
            client.wait(Duration::from_millis(1)).unwrap();
        }
    }
    assert_eq!(received, TOTAL);
    client.stats()
}

#[test]
fn without_offload_each_send_call_carries_one_datagram() {
    let s = upload(1);
    assert!(s.datagrams_sent > 2000, "{s:?}");
    assert_eq!(s.send_calls, s.datagrams_sent, "{s:?}");
}

#[cfg(target_os = "linux")]
#[test]
fn with_offload_a_send_call_carries_many_datagrams() {
    let s = upload(usize::MAX);
    assert!(s.datagrams_sent > 3 * s.send_calls, "{s:?}");
}
