//! The same handshake and a stream transfer, over real UDP sockets on 127.0.0.1.

use std::net::{Ipv4Addr, SocketAddr};
use std::task::Poll;
use std::thread::sleep;
use std::time::{Duration, Instant as StdInstant};

use bytes::{Buf, Bytes};
use kuic::send::Options;
use kuic::stream::Dir;
use kuic::{client, server};
use quicst_harness::certs::Identity;
use quicst_harness::{Node, SERVER_NAME, UdpEndpoint};

#[test]
fn handshake_and_stream_over_udp_loopback() {
    let identity = Identity::self_signed(&[SERVER_NAME]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.cert.clone()).unwrap();
    let client_config = client::Config::with_root_certificates(roots.into()).unwrap();
    let server_config =
        server::Config::with_single_cert(vec![identity.cert], identity.key).unwrap();

    let any = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0);
    let mut server = UdpEndpoint::bind(any, Node::server(server_config).unwrap()).unwrap();
    let mut client = UdpEndpoint::bind(any, Node::client().unwrap()).unwrap();
    let server_addr = server.local_addr().unwrap();

    let waiter = kio::Waiter::noop();
    let client_ch = client
        .node
        .connect(
            kio::clock::Instant::now(),
            &client_config,
            server_addr,
            SERVER_NAME,
        )
        .unwrap();

    let message = Bytes::from_static(b"hello over real udp");
    let mut pending = message.clone();
    let mut sid = None;
    let mut sent_fin = false;
    let mut server_ch = None;
    let mut accepted = None;
    let mut received = Vec::new();
    let mut fin = false;

    let deadline = StdInstant::now() + Duration::from_secs(10);
    while !fin {
        assert!(
            StdInstant::now() < deadline,
            "timed out; received {received:?}"
        );
        client.poll().unwrap();
        server.poll().unwrap();
        if server_ch.is_none() {
            server_ch = server.node.take_accepted().into_iter().next();
        }

        let conn = client.node.connection(client_ch).unwrap();
        if sid.is_none()
            && let Poll::Ready(Ok(id)) =
                conn.streams()
                    .poll_open(&waiter, Dir::Uni, Options::default())
        {
            sid = Some(id);
        }
        if let Some(id) = sid {
            let mut send = conn.send_stream(id);
            if pending.has_remaining() {
                let _ = send.poll_write(&waiter, &mut pending);
            }
            if !pending.has_remaining() && !sent_fin {
                send.finish().unwrap();
                sent_fin = true;
            }
        }

        if let Some(ch) = server_ch {
            let conn = server.node.connection(ch).unwrap();
            if accepted.is_none()
                && let Poll::Ready(Ok(id)) = conn.streams().poll_accept(&waiter, Dir::Uni)
            {
                accepted = Some(id);
            }
            if let Some(id) = accepted {
                let mut recv = conn.recv_stream(id);
                while let Poll::Ready(Ok(mut lease)) = recv.poll_lease(&waiter, 1) {
                    while lease.has_remaining() {
                        let n = lease.chunk().len();
                        received.extend_from_slice(lease.chunk());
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
        sleep(Duration::from_micros(200));
    }
    assert_eq!(received, message.as_ref());
}
