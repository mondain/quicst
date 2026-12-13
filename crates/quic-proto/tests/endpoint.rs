use quic_harness::certs::Identity;
use quic_proto::{Config, Dir, Endpoint, Instant};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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

/// Several clients on one client endpoint talk to one server endpoint: routing by connection
/// ID must keep their streams apart.
#[test]
fn one_server_endpoint_serves_many_connections() {
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let mut client = Endpoint::new(Config::default(), None);
    let (caddr, saddr): (SocketAddr, SocketAddr) = (
        "127.0.0.1:5000".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );
    let mut now = Instant::from_micros(1_000_000);
    let hs: Vec<_> = (0..5)
        .map(|_| {
            client
                .connect(
                    now,
                    saddr,
                    ctls.clone(),
                    ServerName::try_from("localhost").unwrap(),
                )
                .unwrap()
        })
        .collect();
    let mut streams = vec![None; hs.len()];
    let mut answers: Vec<Vec<u8>> = vec![vec![]; hs.len()];
    let mut buf = vec![0u8; 2048];
    let mut replied = std::collections::HashSet::new();
    for _ in 0..2000 {
        let mut moved = false;
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            server.handle_datagram(now, caddr, &mut d);
            moved = true;
        }
        while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            let mut d = buf[..n].to_vec();
            client.handle_datagram(now, saddr, &mut d);
            moved = true;
        }
        for (i, h) in hs.iter().enumerate() {
            let c = client.connection(*h).unwrap();
            if streams[i].is_none()
                && let Some(id) = c.open_stream(Dir::Bi)
            {
                c.stream_write(id, format!("hello from {i}").as_bytes())
                    .unwrap();
                c.stream_finish(id).unwrap();
                streams[i] = Some(id);
            }
            if let Some(id) = streams[i] {
                let mut b = [0u8; 64];
                while let Ok((n, _)) = c.stream_read(id, &mut b) {
                    answers[i].extend_from_slice(&b[..n]);
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        for h in server.handles() {
            let c = server.connection(h).unwrap();
            while let Some(
                quic_proto::Event::StreamReadable(id) | quic_proto::Event::StreamOpened(id),
            ) = c.poll_event()
            {
                if replied.contains(&(h, id)) {
                    continue;
                }
                let mut b = [0u8; 64];
                let mut got = vec![];
                while let Ok((n, fin)) = c.stream_read(id, &mut b) {
                    got.extend_from_slice(&b[..n]);
                    if fin {
                        let mut reply = b"echo: ".to_vec();
                        reply.extend_from_slice(&got);
                        c.stream_write(id, &reply).unwrap();
                        c.stream_finish(id).unwrap();
                        replied.insert((h, id));
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                }
            }
        }
        if !moved {
            let next = [client.poll_timeout(), server.poll_timeout()]
                .into_iter()
                .flatten()
                .min();
            now = match next {
                Some(t) if t > now => t,
                _ => now + Duration::from_millis(1),
            };
            client.handle_timeout(now);
            server.handle_timeout(now);
        }
        if answers
            .iter()
            .enumerate()
            .all(|(i, a)| a == format!("echo: hello from {i}").as_bytes())
        {
            break;
        }
    }
    for (i, a) in answers.iter().enumerate() {
        assert_eq!(
            a,
            format!("echo: hello from {i}").as_bytes(),
            "connection {i}"
        );
    }
    assert_eq!(server.handles().len(), 5);
    let mut n = 0;
    while server.accept().is_some() {
        n += 1;
    }
    assert_eq!(n, 5);
}

/// Connections that share one `ClientConfig` resume TLS sessions once the server has issued
/// tickets. A resumed client must still use the server's fresh transport parameters, not
/// whatever was remembered from the earlier connection.
#[test]
fn resumed_sessions_use_fresh_transport_parameters() {
    let (ctls, stls) = tls();
    let mut server = Endpoint::new(Config::default(), Some(stls));
    let mut client = Endpoint::new(Config::default(), None);
    let (caddr, saddr): (SocketAddr, SocketAddr) = (
        "127.0.0.1:5000".parse().unwrap(),
        "127.0.0.1:4433".parse().unwrap(),
    );
    let mut now = Instant::from_micros(1_000_000);
    let mut buf = vec![0u8; 2048];
    let mut established = 0;
    for round in 0..150 {
        let h = client
            .connect(
                now,
                saddr,
                ctls.clone(),
                ServerName::try_from("localhost").unwrap(),
            )
            .unwrap();
        let mut ok = false;
        for _ in 0..200 {
            let mut moved = false;
            while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
                moved = true;
                server.handle_datagram(now, caddr, &mut buf[..n]);
            }
            while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
                moved = true;
                client.handle_datagram(now, saddr, &mut buf[..n]);
            }
            while let Some(e) = client.connection(h).unwrap().poll_event() {
                match e {
                    quic_proto::Event::Connected => ok = true,
                    quic_proto::Event::Closed(r) => panic!("round {round}: closed: {r:?}"),
                    _ => {}
                }
            }
            if ok {
                break;
            }
            if !moved {
                now = Instant::from_micros(now.as_micros() + 1000);
            }
        }
        assert!(ok, "round {round}: handshake did not complete");
        established += 1;
    }
    assert_eq!(established, 150);
}
