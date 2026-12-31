//! One socket per path, over loopback addresses.
#![allow(clippy::field_reassign_with_default)] // `Config` is non-exhaustive
#![cfg(target_os = "linux")] // elsewhere 127.0.0.2 may not exist

use quicst_driver::Driver;
use quicst_harness::certs::Identity;
use quicst_proto::{
    Config, Connection, Dir, Endpoint, Event, Handle, PathInfo, PathState, default_provider,
};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

struct Pair {
    client: Driver,
    server: Driver,
    cep: Endpoint,
    sep: Endpoint,
    h: Handle,
    /// Stream bytes the server read.
    got: Vec<u8>,
    /// Events of the client.
    events: Vec<Event>,
}

impl Pair {
    fn new() -> Self {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(id.cert.clone()).unwrap();
        let stls = rustls::ServerConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![id.cert], id.key)
            .unwrap();
        let ctls = rustls::ClientConfig::builder_with_provider(default_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut cfg = Config::default();
        cfg.max_paths = 2;
        let client = Driver::bind(addr("127.0.0.1:0")).unwrap();
        let server = Driver::bind(addr("127.0.0.1:0")).unwrap();
        let mut cep = Endpoint::new(cfg.clone(), None);
        let name = ServerName::try_from("localhost").unwrap();
        let to = server.local_addr().unwrap();
        let h = cep.connect(client.now(), to, Arc::new(ctls), name).unwrap();
        Self {
            client,
            server,
            cep,
            sep: Endpoint::new(cfg, Some(Arc::new(stls))),
            h,
            got: vec![],
            events: vec![],
        }
    }

    fn conn(&mut self) -> &mut Connection {
        self.cep.connection(self.h).unwrap()
    }

    fn turn(&mut self) {
        let c = self.client.pump(&mut self.cep).unwrap();
        let s = self.server.pump(&mut self.sep).unwrap();
        while let Some((_, ev)) = self.cep.poll_event() {
            self.events.push(ev);
        }
        while let Some((h, ev)) = self.sep.poll_event() {
            let (Event::StreamOpened(id) | Event::StreamReadable(id)) = ev else {
                continue;
            };
            let mut buf = [0u8; 65536];
            let conn = self.sep.connection(h).unwrap();
            while let Ok((n, _)) = conn.stream_read(id, &mut buf) {
                if n == 0 {
                    break;
                }
                self.got.extend_from_slice(&buf[..n]);
            }
        }
        if !c && !s {
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn until(&mut self, what: &str, mut done: impl FnMut(&mut Self) -> bool) {
        let end = Instant::now() + Duration::from_secs(10);
        while !done(self) {
            assert!(Instant::now() < end, "timed out: {what}");
            self.turn();
        }
    }

    /// Open a path from 127.0.0.2; returns its ID and local address.
    fn second_path(&mut self, backup: bool) -> (u32, SocketAddr) {
        let local = self.client.add_path_socket(addr("127.0.0.2:0"), None);
        let local = local.unwrap();
        let mut id = None;
        self.until("open", |p| {
            let now = p.client.now();
            id = p.conn().open_path(now, Some(local), None, backup).ok();
            id.is_some()
        });
        let id = id.unwrap();
        self.until("usable", |p| p.events.contains(&Event::PathUsable(id)));
        (id, local)
    }

    fn transfer(&mut self, len: usize) {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        self.got.clear();
        let id = self.conn().open_stream(Dir::Uni).unwrap();
        let mut sent = 0;
        self.until("transfer", |p| {
            if sent < data.len() {
                sent += p.conn().stream_write(id, &data[sent..]).unwrap();
                if sent == data.len() {
                    p.conn().stream_finish(id).unwrap();
                }
            }
            p.got.len() >= data.len()
        });
        assert!(self.got == data, "bytes arrive in order");
    }

    fn path(&mut self, id: u32) -> PathInfo {
        let paths = self.conn().paths();
        paths.into_iter().find(|p| p.id == id).unwrap()
    }
}

#[test]
fn two_sockets_carry_two_paths() {
    let mut p = Pair::new();
    let first = p.client.local_addr().unwrap();
    let (id, second) = p.second_path(true);
    let sh = p.sep.handles()[0];
    let seen: Vec<_> = (p.sep.connection(sh).unwrap().paths().iter())
        .map(|i| i.remote.unwrap())
        .collect();
    assert_eq!(seen, [first, second], "each path leaves from its socket");

    p.transfer(2_000_000);
    let quiet = p.path(id).packets_sent;
    assert!(p.path(0).packets_sent > 1000 && quiet < 50, "{quiet}");

    p.conn().set_path_backup(0, true).unwrap();
    p.conn().set_path_backup(id, false).unwrap();
    assert_eq!(p.conn().selected_path(), id);
    let before = p.path(0).packets_sent;
    p.transfer(2_000_000);
    assert!(p.path(id).packets_sent > 1000);
    assert!(p.path(0).packets_sent < before + 50);
}

/// The system could send both paths out through the same interface.
#[test]
fn a_wildcard_first_socket_refuses_a_second() {
    let mut d = Driver::bind(addr("0.0.0.0:0")).unwrap();
    let e = d.add_path_socket(addr("127.0.0.2:0"), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    let mut d = Driver::bind(addr("127.0.0.1:0")).unwrap();
    let e = d.add_path_socket(addr("0.0.0.0:0"), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput, "nor may the second be");
    // An interface settles it.
    let mut d = Driver::bind_on(addr("0.0.0.0:0"), Some("lo")).unwrap();
    d.add_path_socket(addr("127.0.0.2:0"), None).unwrap();
}

#[test]
fn a_group_member_refuses_a_second_socket() {
    let mut d = Driver::bind_member(addr("127.0.0.1:0"), 0, 1).unwrap();
    let e = d.add_path_socket(addr("127.0.0.2:0"), None).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidInput);
    assert!(e.to_string().contains("worker"), "{e}");
}

/// Its path must not go on from the wrong address.
#[test]
fn a_removed_socket_ends_its_path_only() {
    let mut p = Pair::new();
    let first = p.client.local_addr().unwrap();
    let (id, second) = p.second_path(true);
    assert!(!p.client.remove_path_socket(first), "the first one stays");
    assert!(p.client.remove_path_socket(second));
    assert!(!p.client.remove_path_socket(second));
    p.conn().ping_path(id).unwrap();
    p.until("failed", |p| {
        p.conn().path_state(id) == Some(PathState::Failed)
    });
    p.transfer(500_000);
    let sh = p.sep.handles()[0];
    let remote = |i: &PathInfo| (i.id == id).then_some(i.remote);
    let seen = p.sep.connection(sh).unwrap().paths();
    let seen = seen.iter().find_map(remote).unwrap();
    assert_eq!(
        seen,
        Some(second),
        "the server saw no packet from elsewhere"
    );
}

#[test]
fn a_wait_covers_both_sockets_and_the_waker() {
    let mut p = Pair::new();
    let (_, second) = p.second_path(true);
    // Let everything settle, so that only what follows ends a wait.
    let settle = Instant::now() + Duration::from_millis(300);
    while Instant::now() < settle {
        p.turn();
    }
    let empty = Endpoint::new(Config::default(), None);
    let long = Some(Duration::from_secs(5));
    let short = Some(Duration::from_millis(20));
    assert!(!p.client.wait(&empty, short).unwrap(), "nothing there yet");

    let from = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    from.send_to(b"x", second).unwrap();
    let start = Instant::now();
    assert!(p.client.wait(&empty, long).unwrap());
    assert!(start.elapsed() < Duration::from_secs(2));
    p.client.pump(&mut p.cep).unwrap();

    let waker = p.client.waker();
    let t = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        waker.wake();
    });
    let start = Instant::now();
    assert!(p.client.wait(&empty, long).unwrap());
    assert!(start.elapsed() < Duration::from_secs(2));
    t.join().unwrap();
    assert!(
        !p.client.wait(&empty, short).unwrap(),
        "one wake, one return"
    );
}
