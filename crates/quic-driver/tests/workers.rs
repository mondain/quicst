//! Real sockets, several endpoints: one server sending to many clients in `sendmmsg` batches, and
//! a `SO_REUSEPORT` group of server workers steered by connection ID, including clients that
//! change their source port mid-connection.
#![allow(deprecated)]
use quicst_driver::Driver;
use quicst_harness::certs::Identity;
use quicst_proto::default_provider;
use quicst_proto::{Config, Dir, Endpoint, Event, Handle};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ALPN: &[u8] = b"test";

fn tls() -> (Arc<rustls::ClientConfig>, Arc<rustls::ServerConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let p = default_provider();
    let mut server = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .unwrap();
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    (Arc::new(client), Arc::new(server))
}

struct Server {
    d: Driver,
    ep: Endpoint,
    /// Connections this server owns.
    conns: Vec<Handle>,
}

impl Server {
    fn pump(&mut self) {
        self.d.pump(&mut self.ep).unwrap();
        while let Some(h) = self.ep.accept() {
            self.conns.push(h);
        }
        // Echo every readable stream back and finish it.
        while let Some((h, ev)) = self.ep.poll_event() {
            if let Event::StreamReadable(id) = ev {
                let c = self.ep.connection(h).unwrap();
                let mut buf = [0u8; 4096];
                while let Ok((n, fin)) = c.stream_read(id, &mut buf) {
                    if n > 0 {
                        c.stream_write(id, &buf[..n]).unwrap();
                    }
                    if fin {
                        c.stream_finish(id).unwrap();
                        break;
                    }
                    if n == 0 {
                        break;
                    }
                }
            }
        }
    }
}

struct Client {
    d: Driver,
    ep: Endpoint,
    h: Handle,
    want: Vec<u8>,
    got: Vec<u8>,
    stream: Option<u64>,
    connected: bool,
    done_rounds: usize,
}

impl Client {
    fn new(addr: SocketAddr, cfg: Arc<rustls::ClientConfig>, tag: u8) -> Self {
        let mut d = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut ep = Endpoint::new(Config::default(), None);
        d.set_send_many(false);
        let now = d.now();
        let h = ep
            .connect(now, addr, cfg, ServerName::try_from("localhost").unwrap())
            .unwrap();
        Self {
            d,
            ep,
            h,
            want: (0..3000u32).map(|i| (i as u8) ^ tag).collect(),
            got: vec![],
            stream: None,
            connected: false,
            done_rounds: 0,
        }
    }

    fn start_round(&mut self) {
        let c = self.ep.connection(self.h).unwrap();
        let id = c.open_stream(Dir::Bi).unwrap();
        c.stream_write(id, &self.want).unwrap();
        c.stream_finish(id).unwrap();
        self.stream = Some(id);
        self.got.clear();
    }

    fn pump(&mut self) {
        self.d.pump(&mut self.ep).unwrap();
        while let Some((h, ev)) = self.ep.poll_event() {
            match ev {
                Event::Connected => self.connected = true,
                Event::StreamReadable(id) if Some(id) == self.stream => {
                    let c = self.ep.connection(h).unwrap();
                    let mut buf = [0u8; 4096];
                    while let Ok((n, fin)) = c.stream_read(id, &mut buf) {
                        self.got.extend_from_slice(&buf[..n]);
                        if fin {
                            assert_eq!(self.got, self.want, "echo differs");
                            self.stream = None;
                            self.done_rounds += 1;
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
        if self.connected && self.stream.is_none() && self.done_rounds == 0 {
            self.start_round();
        }
    }

    /// Continue the connection from a new socket (new source port) after the first round.
    fn move_to_new_port(&mut self) {
        let mut d = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        d.set_send_many(false);
        self.d = d;
        let now = self.d.now();
        assert!(self.ep.migrate(self.h, now), "client could not migrate");
        self.start_round();
    }
}

fn run(
    servers: &mut [Server],
    clients: &mut [Client],
    limit: Duration,
    mut done: impl FnMut(&[Client]) -> bool,
) {
    let end = Instant::now() + limit;
    while !done(clients) {
        assert!(Instant::now() < end, "timed out");
        for s in servers.iter_mut() {
            s.pump();
        }
        for c in clients.iter_mut() {
            c.pump();
        }
        std::thread::sleep(Duration::from_micros(200));
    }
}

#[test]
fn one_server_answers_many_clients_with_sendmmsg() {
    let (ccfg, scfg) = tls();
    let mut d = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    d.set_send_many(true);
    d.set_recv_many(true);
    let addr = d.local_addr().unwrap();
    let mut servers = [Server {
        d,
        ep: Endpoint::new(Config::default(), Some(scfg)),
        conns: vec![],
    }];
    let mut clients: Vec<Client> = (0..24u8)
        .map(|i| Client::new(addr, ccfg.clone(), i))
        .collect();
    run(&mut servers, &mut clients, Duration::from_secs(20), |c| {
        c.iter().all(|c| c.done_rounds == 1)
    });
    assert_eq!(servers[0].conns.len(), 24);
}

#[cfg(target_os = "linux")]
#[test]
fn a_reuseport_group_keeps_each_connection_on_its_worker_across_a_port_change() {
    const WORKERS: usize = 4;
    let (ccfg, scfg) = tls();
    let drivers = Driver::bind_group("127.0.0.1:0".parse().unwrap(), WORKERS).unwrap();
    let addr = drivers[0].local_addr().unwrap();
    let mut servers: Vec<Server> = drivers
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            assert_eq!(d.shard(), Some(i));
            let cfg = {
                let mut c = Config::default();
                c.cid_shard = Some(i as u8);
                c
            };
            Server {
                d,
                ep: Endpoint::new(cfg, Some(scfg.clone())),
                conns: vec![],
            }
        })
        .collect();
    let mut clients: Vec<Client> = (0..24u8)
        .map(|i| Client::new(addr, ccfg.clone(), i))
        .collect();
    run(&mut servers, &mut clients, Duration::from_secs(20), |c| {
        c.iter().all(|c| c.done_rounds == 1)
    });
    let per: Vec<usize> = servers.iter().map(|s| s.conns.len()).collect();
    assert_eq!(per.iter().sum::<usize>(), 24, "{per:?}");
    assert!(
        per.iter().filter(|n| **n > 0).count() >= 2,
        "no spread: {per:?}"
    );
    // Every client now moves to a new source port. Its packets carry a connection ID that names
    // its worker, so they reach it even though the new four-tuple hashes elsewhere.
    for c in &mut clients {
        c.move_to_new_port();
    }
    run(&mut servers, &mut clients, Duration::from_secs(20), |c| {
        c.iter().all(|c| c.done_rounds == 2)
    });
    let after: Vec<usize> = servers.iter().map(|s| s.conns.len()).collect();
    assert_eq!(per, after, "a connection moved between workers");
}
