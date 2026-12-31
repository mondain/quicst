use super::*;
use crate::paths::Pending;
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Dir, default_provider};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::sync::Arc;

fn endpoints() -> (Endpoint, Endpoint, Arc<rustls::ClientConfig>) {
    endpoints_with(Config::default())
}

fn endpoints_with(cfg: Config) -> (Endpoint, Endpoint, Arc<rustls::ClientConfig>) {
    let id = Identity::self_signed(&["localhost"]).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(id.cert.clone()).unwrap();
    let p = default_provider();
    let server = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .unwrap();
    let client = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (
        Endpoint::new(cfg.clone(), Some(Arc::new(server))),
        Endpoint::new(cfg, None),
        Arc::new(client),
    )
}

/// What a full socket buffer refuses is sent once there is room, and nothing is lost: with one
/// send per burst and with `sendmmsg`, with and without GSO bursts.
#[test]
fn a_full_socket_buffer_delays_datagrams_and_loses_none() {
    for (many, max_segs) in [(false, 64), (false, 1), (true, 64), (true, 1)] {
        let (mut sep, mut cep, tls) = endpoints();
        let bind = || Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let (mut s, mut c) = (bind(), bind());
        c.set_send_many(many);
        c.max_segs = max_segs;
        let name = ServerName::try_from("localhost").unwrap();
        let ch = cep
            .connect(c.now(), s.local_addr().unwrap(), tls, name)
            .unwrap();
        let payload: Vec<u8> = (0..400_000u32).map(|i| (i % 251) as u8).collect();
        let (mut stream, mut sh) = (None, None);
        let (mut written, mut got) = (0, Vec::new());
        let mut buf = vec![0u8; 65536];
        let (mut held, mut turn) = (0, 0u32);
        let deadline = Wall::now() + Duration::from_secs(20);
        while got.len() < payload.len() {
            assert!(Wall::now() < deadline, "stalled at {} bytes", got.len());
            let conn = cep.connection(ch).unwrap();
            stream = stream.or_else(|| conn.open_stream(Dir::Uni));
            if let Some(id) = stream {
                written += conn.stream_write(id, &payload[written..]).unwrap();
            }
            // Two turns in three the socket takes nothing.
            turn += 1;
            c.links[0].refuse_sends = !turn.is_multiple_of(3);
            c.pump(&mut cep).unwrap();
            if !c.links[0].pend.is_empty() {
                held += 1;
                assert!(c.links[0].refuse_sends, "held although the socket has room");
                let sent = cep.connection(ch).unwrap().stats().datagrams_sent;
                c.pump(&mut cep).unwrap();
                assert_eq!(
                    cep.connection(ch).unwrap().stats().datagrams_sent,
                    sent,
                    "nothing more is taken from the endpoint while a burst waits"
                );
            }
            s.pump(&mut sep).unwrap();
            sh = sh.or_else(|| sep.accept());
            if let (Some(h), Some(id)) = (sh, stream) {
                let conn = sep.connection(h).unwrap();
                while let Ok((n, _)) = conn.stream_read(id, &mut buf) {
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
            }
        }
        assert!(got == payload, "bytes arrive in order");
        assert!(held > 0, "the socket never refused a burst");
        let st = cep.connection(ch).unwrap().stats();
        assert_eq!(st.packets_lost, 0, "many={many} max_segs={max_segs}");
    }
}

/// A timer that comes due while a burst waits for room is not progress: the caller would spin
/// on it instead of waiting for the socket.
#[test]
fn a_due_timer_is_no_progress_while_a_burst_is_held() {
    for blocked in [true, false] {
        let (_, mut ep, tls) = endpoints();
        let mut d = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        // Bound and never answering, so the client's probe timeout comes due.
        let peer = UdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = peer.local_addr().unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        ep.connect(d.now(), to, tls, name).unwrap();
        while d.pump(&mut ep).unwrap() {}
        if blocked {
            d.links[0].refuse_sends = true;
            d.links[0].pend.push(Pending {
                to,
                start: 0,
                end: 10,
                seg: 10,
                ecn: 0,
            });
        }
        let due = ep.poll_timeout().expect("a probe timeout is armed");
        assert!(due > d.now());
        while d.now() < due {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(d.pump(&mut ep).unwrap(), !blocked);
    }
}

/// While a burst waits for room, a wait returns as soon as the socket is writable.
#[test]
fn a_wait_ends_when_a_held_burst_can_go() {
    let (_, ep, _) = endpoints();
    let mut d = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let long = Some(Duration::from_millis(100));
    assert!(!d.wait(&ep, long).unwrap(), "nothing to wait for");
    let to = d.local_addr().unwrap();
    d.links[0].pend.push(Pending {
        to,
        start: 0,
        end: 10,
        seg: 10,
        ecn: 0,
    });
    let start = Wall::now();
    assert!(d.wait(&ep, Some(Duration::from_secs(5))).unwrap());
    assert!(start.elapsed() < Duration::from_secs(1));
}

/// A client with a standby path on its second socket, connected, and its server.
struct TwoSockets {
    c: Driver,
    s: Driver,
    cep: Endpoint,
    sep: Endpoint,
    h: quicst_proto::Handle,
    got: usize,
}

impl TwoSockets {
    /// With one socket so far, and nothing sent yet.
    fn connecting() -> Self {
        let mut cfg = Config::default();
        cfg.max_paths = 2;
        let (sep, mut cep, tls) = endpoints_with(cfg);
        let c = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let s = Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let name = ServerName::try_from("localhost").unwrap();
        let to = s.local_addr().unwrap();
        let h = cep.connect(c.now(), to, tls, name).unwrap();
        Self {
            c,
            s,
            cep,
            sep,
            h,
            got: 0,
        }
    }

    fn new(standby: bool) -> Self {
        let mut t = Self::connecting();
        let h = t.h;
        let second = "127.0.0.2:0".parse().unwrap();
        let local = t.c.add_path_socket(second, None).unwrap();
        for _ in 0..200 {
            t.turn().unwrap();
            let now = t.c.now();
            let conn = t.cep.connection(h).unwrap();
            if standby && conn.paths().len() < 2 {
                let _ = conn.open_path(now, Some(local), None, true);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let usable = |p: &quicst_proto::PathInfo| p.state == quicst_proto::PathState::Usable;
        let paths = t.conn().paths();
        assert_eq!(
            paths.iter().filter(|p| usable(p)).count(),
            1 + usize::from(standby)
        );
        t
    }

    fn conn(&mut self) -> &mut quicst_proto::Connection {
        self.cep.connection(self.h).unwrap()
    }

    fn turn(&mut self) -> io::Result<bool> {
        let moved = self.c.pump(&mut self.cep)?;
        self.s.pump(&mut self.sep)?;
        let mut buf = [0u8; 65536];
        for h in self.sep.handles() {
            let conn = self.sep.connection(h).unwrap();
            // The client's first unidirectional stream.
            while let Ok((n, _)) = conn.stream_read(2, &mut buf) {
                if n == 0 {
                    break;
                }
                self.got += n;
            }
        }
        Ok(moved)
    }

    /// Send `len` bytes; returns how long they took to arrive.
    fn transfer(&mut self, len: usize) -> io::Result<Duration> {
        let start = Wall::now();
        let id = self.conn().open_stream(Dir::Uni).unwrap();
        assert_eq!(id, 2);
        let data = vec![7; len];
        let mut sent = 0;
        while self.got < len {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{} of {len}",
                self.got
            );
            sent += self.conn().stream_write(id, &data[sent..]).unwrap();
            if !self.turn()? {
                self.c.wait(&self.cep, Some(Duration::from_millis(1)))?;
            }
        }
        Ok(start.elapsed())
    }
}

/// Also `EINVAL`, which Linux returns once the address of the socket is gone.
#[cfg(target_os = "linux")]
#[test]
fn an_unreachable_send_marks_the_path_down() {
    for kind in [
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::NetworkDown,
        io::ErrorKind::AddrNotAvailable,
        io::ErrorKind::InvalidInput,
    ] {
        let mut t = TwoSockets::new(true);
        t.c.links[0].fail_sends = Some(kind);
        t.transfer(1_000_000).unwrap();
        assert_eq!(t.conn().selected_path(), 1, "{kind}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn with_one_path_a_send_error_is_still_returned() {
    let mut t = TwoSockets::new(false);
    t.c.links[0].fail_sends = Some(io::ErrorKind::NetworkUnreachable);
    let e = t.transfer(1_000_000).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NetworkUnreachable);
}

/// The buffer of a dead radio link may fill and stay full, without an error. By then the window is
/// larger than what the driver can hold for the socket.
#[cfg(target_os = "linux")]
#[test]
fn a_full_socket_does_not_hold_up_the_other() {
    let mut t = TwoSockets::new(true);
    let id = t.conn().open_stream(Dir::Uni).unwrap();
    let data = vec![7; 20_000_000];
    let (mut sent, mut full, mut held) = (0, None, 0);
    let end = Wall::now() + Duration::from_secs(10);
    while t.got < data.len() {
        assert!(Wall::now() < end, "stalled at {}", t.got);
        sent += t.conn().stream_write(id, &data[sent..]).unwrap();
        if t.got > data.len() / 2 && full.is_none() {
            assert!(t.conn().congestion_window() > 200_000);
            t.c.links[0].refuse_sends = true;
            full = Some(Wall::now());
        }
        if !t.turn().unwrap() {
            t.c.wait(&t.cep, Some(Duration::from_millis(1))).unwrap();
        }
        held = held.max(t.c.links[0].pend.iter().map(|p| p.end - p.start).sum());
    }
    assert!(held > 60_000, "the transmit buffer never filled: {held}");
    let took = full.unwrap().elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(t.conn().selected_path(), 1);
}

/// What a full socket refuses for a moment is not lost.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_full_for_a_moment_keeps_its_path() {
    for many in [false, true] {
        let mut t = TwoSockets::new(true);
        t.c.set_send_many(many);
        let id = t.conn().open_stream(Dir::Uni).unwrap();
        let data = vec![7; 1_000_000];
        let (mut sent, mut turn, mut held) = (0, 0u32, 0);
        let end = Wall::now() + Duration::from_secs(10);
        while t.got < data.len() {
            assert!(Wall::now() < end, "stalled at {}", t.got);
            sent += t.conn().stream_write(id, &data[sent..]).unwrap();
            turn += 1;
            t.c.links[0].refuse_sends = !turn.is_multiple_of(3);
            t.turn().unwrap();
            held += u32::from(!t.c.links[0].pend.is_empty());
        }
        assert!(held > 0, "the socket never refused a burst");
        assert_eq!(t.conn().selected_path(), 0);
        assert_eq!(t.conn().paths()[0].packets_lost, 0);
    }
}

/// A second socket may be added while bursts wait for room in the first. They hold their place in
/// its transmit buffer.
#[cfg(target_os = "linux")]
#[test]
fn adding_a_socket_keeps_what_the_first_still_holds() {
    let mut t = TwoSockets::connecting();
    for _ in 0..100 {
        t.turn().unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let id = t.conn().open_stream(Dir::Uni).unwrap();
    let data = vec![7; 5_000_000];
    let (mut sent, mut added) = (0, false);
    let end = Wall::now() + Duration::from_secs(10);
    while t.got < data.len() {
        assert!(Wall::now() < end, "stalled at {}", t.got);
        sent += t.conn().stream_write(id, &data[sent..]).unwrap();
        if t.got > data.len() / 2 && !added {
            t.c.links[0].refuse_sends = true;
            t.turn().unwrap();
            assert!(!t.c.links[0].pend.is_empty());
            let second = "127.0.0.2:0".parse().unwrap();
            t.c.add_path_socket(second, None).unwrap();
            t.turn().unwrap();
            t.c.links[0].refuse_sends = false;
            added = true;
        }
        t.turn().unwrap();
    }
    assert_eq!(t.conn().paths()[0].packets_lost, 0);
}
