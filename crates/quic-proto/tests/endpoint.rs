use quicst_harness::certs::Identity;
use quicst_proto::{Config, Dir, Endpoint, Instant};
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
                quicst_proto::Event::StreamReadable(id) | quicst_proto::Event::StreamOpened(id),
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
                    quicst_proto::Event::Connected => ok = true,
                    quicst_proto::Event::Closed(r) => panic!("round {round}: closed: {r:?}"),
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

/// Two endpoints and a client that can send from two addresses.
struct TwoPaths {
    client: Endpoint,
    server: Endpoint,
    h: quicst_proto::Handle,
    now: Instant,
    saddr: SocketAddr,
    /// Give the client endpoint its local addresses.
    tell_local: bool,
    /// Sources of the datagrams the client sent.
    sources: Vec<Option<SocketAddr>>,
}

const WIFI: &str = "10.0.0.1:5000";
const CELL: &str = "10.0.1.1:5000";

impl TwoPaths {
    fn new(max_paths: u32, tell_local: bool) -> Self {
        let (ctls, stls) = tls();
        let mut cfg = Config::default();
        cfg.max_paths = max_paths;
        let mut client = Endpoint::new(cfg.clone(), None);
        let now = Instant::from_micros(1_000_000);
        let saddr = "10.9.0.1:443".parse().unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let h = client.connect(now, saddr, ctls, name).unwrap();
        let mut r = Self {
            client,
            server: Endpoint::new(cfg, Some(stls)),
            h,
            now,
            saddr,
            tell_local,
            sources: vec![],
        };
        r.run();
        r
    }

    fn run(&mut self) {
        let mut buf = vec![0u8; 2048];
        for _ in 0..200 {
            let mut idle = true;
            while let Some((_, n)) = self.client.poll_transmit(self.now, &mut buf) {
                let local = self.client.tx_local();
                self.sources.push(local);
                let from = local.unwrap_or(WIFI.parse().unwrap());
                let to = Some(self.saddr);
                (self.server).handle_datagram_on(self.now, to, from, 0, &mut buf[..n]);
                idle = false;
            }
            while let Some((to, n)) = self.server.poll_transmit(self.now, &mut buf) {
                assert_eq!(self.server.tx_local(), Some(self.saddr));
                if self.tell_local {
                    let (now, from) = (self.now, self.saddr);
                    (self.client).handle_datagram_on(now, Some(to), from, 0, &mut buf[..n]);
                } else {
                    (self.client).handle_datagram(self.now, self.saddr, &mut buf[..n]);
                }
                idle = false;
            }
            if idle {
                self.now = self.now + std::time::Duration::from_millis(30);
                self.client.handle_timeout(self.now);
                self.server.handle_timeout(self.now);
            }
        }
    }

    fn conn(&mut self) -> &mut quicst_proto::Connection {
        self.client.connection(self.h).unwrap()
    }
}

#[test]
fn an_endpoint_says_which_address_to_send_from() {
    let mut r = TwoPaths::new(2, true);
    let now = r.now;
    let cell: SocketAddr = CELL.parse().unwrap();
    r.sources.clear();
    r.conn().open_path(now, Some(cell), None, true).unwrap();
    r.run();
    let paths = r.conn().paths();
    assert_eq!(paths[1].state, quicst_proto::PathState::Usable);
    assert!(r.sources.contains(&Some(cell)));
    let wifi: SocketAddr = WIFI.parse().unwrap();
    assert!(r.sources.contains(&Some(wifi)));
}

#[test]
fn existing_endpoint_calls_work_without_a_local_address() {
    let mut r = TwoPaths::new(1, false);
    assert!(r.sources.iter().all(Option::is_none));
    let id = r.conn().open_stream(Dir::Uni).unwrap();
    r.conn().stream_write(id, b"hello").unwrap();
    r.conn().stream_finish(id).unwrap();
    r.run();
    let h = r.server.handles()[0];
    let mut buf = [0u8; 16];
    let got = r.server.connection(h).unwrap().stream_read(id, &mut buf);
    assert_eq!(got.unwrap(), (5, true));
}

#[test]
fn a_send_error_takes_down_only_the_path_it_happened_on() {
    let (wifi, cell): (SocketAddr, SocketAddr) = (WIFI.parse().unwrap(), CELL.parse().unwrap());
    let mut r = TwoPaths::new(2, true);
    let (now, saddr) = (r.now, r.saddr);
    assert!(
        !r.client.path_send_failed(now, wifi, saddr),
        "nowhere to go"
    );
    r.conn().open_path(now, Some(cell), None, true).unwrap();
    r.run();
    let now = r.now;
    assert!(
        !r.client
            .path_send_failed(now, "10.0.9.9:1".parse().unwrap(), saddr)
    );
    assert_eq!(r.conn().selected_path(), 0);
    assert!(r.client.path_send_failed(now, wifi, saddr));
    assert_eq!(r.conn().selected_path(), 1);
}
