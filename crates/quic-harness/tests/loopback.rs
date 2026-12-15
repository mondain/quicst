use std::task::Poll;

use kuic::connection::Connection;
use quicst_harness::Pair;

fn ready<T>(poll: impl FnOnce(&kio::Waiter) -> Poll<T>) -> Option<T> {
    match poll(&kio::Waiter::noop()) {
        Poll::Ready(value) => Some(value),
        Poll::Pending => None,
    }
}

fn is_connected(conn: &mut Connection) -> bool {
    matches!(ready(|w| conn.poll_connected(w)), Some(Ok(())))
}

fn has_handshake_data(conn: &mut Connection) -> bool {
    matches!(ready(|w| conn.poll_handshake_data(w)), Some(Ok(())))
}

#[test]
fn handshake_completes_in_memory() {
    let mut pair = Pair::new().unwrap();
    let (client, server) = pair.connect().unwrap();

    let c = pair.client.connection(client).unwrap();
    assert!(is_connected(c), "client not connected");
    assert!(has_handshake_data(c), "client has no handshake data");
    assert!(c.error().is_none());

    let s = pair.server.connection(server).unwrap();
    assert!(is_connected(s), "server not connected");
    assert!(has_handshake_data(s), "server has no handshake data");
    assert!(s.error().is_none());
}

mod transfer {
    use std::task::Poll;
    use std::time::Duration;

    use bytes::{Buf, Bytes};
    use kuic::send::Options;
    use kuic::stream::Dir;
    use quicst_harness::Pair;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn uni_stream_transfers_one_mebibyte_in_order() {
        let mut pair = Pair::new().unwrap();
        let (client, server) = pair.connect().unwrap();
        let waiter = kio::Waiter::noop();

        let payload = pattern(1 << 20);
        let stream = pair.client.connection(client).unwrap().streams().poll_open(
            &waiter,
            Dir::Uni,
            Options::default(),
        );
        let Poll::Ready(Ok(id)) = stream else {
            panic!("could not open uni stream: {stream:?}");
        };

        let mut pending = Bytes::from(payload.clone());
        let mut received: Vec<u8> = Vec::new();
        let mut accepted = None;
        let mut finished = false;
        let mut sent_fin = false;

        let done = pair.run_until(Duration::from_secs(20), |pair| {
            // Writer: push as much as flow control takes, then FIN.
            let conn = pair.client.connection(client).unwrap();
            let mut send = conn.send_stream(id);
            while pending.has_remaining() {
                match send.poll_write(&waiter, &mut pending) {
                    Poll::Ready(Ok(0)) | Poll::Pending => break,
                    Poll::Ready(Ok(_)) => {}
                    Poll::Ready(Err(e)) => panic!("write failed: {e:?}"),
                }
            }
            if !pending.has_remaining() && !sent_fin {
                send.finish().unwrap();
                sent_fin = true;
            }

            // Reader on the server.
            let conn = pair.server.connection(server).unwrap();
            if accepted.is_none()
                && let Poll::Ready(Ok(sid)) = conn.streams().poll_accept(&waiter, Dir::Uni)
            {
                accepted = Some(sid);
            }
            if let Some(sid) = accepted
                && !finished
            {
                let mut recv = conn.recv_stream(sid);
                while let Poll::Ready(Ok(mut lease)) = recv.poll_lease(&waiter, 1) {
                    while lease.has_remaining() {
                        let n = lease.chunk().len();
                        received.extend_from_slice(lease.chunk());
                        lease.advance(n);
                    }
                    finished = lease.is_fin();
                    recv.release(lease);
                    if finished {
                        break;
                    }
                }
            }
            finished
        });

        assert!(
            done,
            "transfer did not finish: got {} of {} bytes",
            received.len(),
            payload.len()
        );
        assert_eq!(received.len(), payload.len());
        assert!(received == payload, "payload corrupted or reordered");
    }

    #[test]
    fn datagram_is_delivered_unmodified() {
        let mut pair = Pair::new().unwrap();
        let (client, server) = pair.connect().unwrap();
        let waiter = kio::Waiter::noop();

        let message = Bytes::from_static(b"unreliable hello over loopback");
        pair.client
            .connection(client)
            .unwrap()
            .datagrams()
            .send(message.clone(), Options::default())
            .unwrap();

        let mut got = None;
        let done = pair.run_until(Duration::from_secs(5), |pair| {
            if let Poll::Ready(Ok(d)) = pair
                .server
                .connection(server)
                .unwrap()
                .datagrams()
                .poll_recv(&waiter)
            {
                got = Some(d);
            }
            got.is_some()
        });
        assert!(done, "datagram never arrived");
        assert_eq!(got.unwrap(), message);
    }
}

mod trust {
    use std::time::Duration;

    use kuic::{client, server};
    use quicst_harness::Pair;
    use quicst_harness::certs::Identity;

    #[test]
    fn handshake_fails_when_client_trusts_a_different_certificate() {
        let server_identity = Identity::self_signed(&["localhost"]).unwrap();
        let other = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(other.cert).unwrap();

        let client_config = client::Config::with_root_certificates(roots.into()).unwrap();
        let server_config =
            server::Config::with_single_cert(vec![server_identity.cert], server_identity.key)
                .unwrap();
        let mut pair = Pair::with_configs(client_config, server_config).unwrap();

        let (client, _server) = pair.connect().unwrap();
        pair.run_until(Duration::from_secs(1), |pair| {
            pair.client
                .connection(client)
                .is_none_or(|c| c.error().is_some())
        });
        let conn = pair.client.connection(client).unwrap();
        assert!(
            conn.error().is_some(),
            "client accepted an untrusted certificate"
        );
    }
}
