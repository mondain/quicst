//! A receiver with a long queue on its socket acknowledges while it drains it, not only once it is
//! empty: a sender limited by its window would otherwise sit idle for the whole drain.

use quicst_driver::Driver;
use quicst_harness::certs::Identity;
use quicst_proto::default_provider;
use quicst_proto::{Config, Dir, Endpoint, Handle};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Side {
    d: Driver,
    ep: Endpoint,
    h: Option<Handle>,
}

impl Side {
    fn pump(&mut self) {
        self.d.pump(&mut self.ep).unwrap();
        self.h = self.h.or_else(|| self.ep.accept());
    }

    /// (datagrams received, datagrams sent, stream bytes read) after draining every stream.
    fn read(&mut self, stream: u64) -> (u64, u64, usize) {
        let Some(c) = self.h.and_then(|h| self.ep.connection(h)) else {
            return (0, 0, 0);
        };
        let mut buf = [0u8; 16 * 1024];
        let mut n = 0;
        while let Ok((len, _)) = c.stream_read(stream, &mut buf) {
            if len == 0 {
                break;
            }
            n += len;
        }
        let s = c.stats();
        (s.datagrams_recv, s.datagrams_sent, n)
    }
}

/// A server and a client on their own drivers, not yet connected.
fn pair() -> (Side, Side, Handle) {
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

    let bind = || Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let s = Side {
        d: bind(),
        ep: Endpoint::new(Config::default(), Some(Arc::new(server))),
        h: None,
    };
    let mut c = Side {
        d: bind(),
        ep: Endpoint::new(Config::default(), None),
        h: None,
    };
    let now = c.d.now();
    let addr = s.d.local_addr().unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let ch = c.ep.connect(now, addr, Arc::new(client), name).unwrap();
    c.h = Some(ch);

    (s, c, ch)
}

#[test]
fn a_long_receive_queue_is_acknowledged_more_than_once() {
    let (mut s, mut c, ch) = pair();
    let chunk = vec![3u8; 64 * 1024];
    let mut stream = None;
    let mut read = 0;
    let deadline = Instant::now() + Duration::from_secs(20);
    // Fill the sender's window: transfer until it has grown well past a few datagrams, then let
    // only the sender run, so that a queue builds up on the receiver's socket.
    loop {
        assert!(
            Instant::now() < deadline,
            "no long queue after {read} bytes"
        );
        let conn = c.ep.connection(ch).unwrap();
        if stream.is_none() {
            stream = conn.open_stream(Dir::Uni);
        }
        if let Some(id) = stream {
            let _ = conn.stream_write(id, &chunk);
        }
        c.pump();
        let Some(id) = stream else {
            s.pump();
            continue;
        };
        if read < 2 << 20 {
            s.pump();
            read += s.read(id).2;
            std::thread::sleep(Duration::from_micros(100));
            continue;
        }
        // Pacing releases the window a burst at a time: keep the sender going for a while.
        let until = Instant::now() + Duration::from_millis(5);
        while Instant::now() < until {
            let _ = c.ep.connection(ch).unwrap().stream_write(id, &chunk);
            c.pump();
        }
        let (recv, sent, _) = s.read(id);
        s.pump();
        let (recv_after, sent_after, n) = s.read(id);
        read += n;
        let drained = recv_after - recv;
        if drained >= 100 {
            let acks = sent_after - sent;
            assert!(acks >= 3, "{acks} datagrams sent while draining {drained}");
            break;
        }
    }
}

/// A queue of small datagrams (a sender receiving acknowledgements from many peers looks like
/// this) is drained in one go: stopping to answer would cut its own sends into small pieces.
#[test]
fn a_long_queue_of_small_datagrams_is_answered_once() {
    let (mut s, mut c, ch) = pair();
    let deadline = Instant::now() + Duration::from_secs(10);
    while s.h.is_none()
        || c.ep
            .connection(ch)
            .unwrap()
            .max_datagram_payload()
            .is_none()
    {
        assert!(Instant::now() < deadline, "no handshake");
        c.pump();
        s.pump();
    }
    // Let the handshake's last acknowledgements settle.
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(2));
        c.pump();
        s.pump();
    }
    let h = s.h.unwrap();
    let before = s.ep.connection(h).unwrap().stats();
    for _ in 0..100 {
        assert!(c.ep.connection(ch).unwrap().send_datagram(vec![1; 40]));
        c.pump();
    }
    std::thread::sleep(Duration::from_millis(2));
    s.d.pump(&mut s.ep).unwrap();
    let after = s.ep.connection(h).unwrap().stats();
    let drained = after.datagrams_recv - before.datagrams_recv;
    assert!(drained >= 64, "only {drained} datagrams queued");
    assert_eq!(after.datagrams_sent - before.datagrams_sent, 1);
}
