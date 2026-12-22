use super::*;
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Dir, default_provider};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use std::sync::Arc;

fn endpoints() -> (Endpoint, Endpoint, Arc<rustls::ClientConfig>) {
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
        Endpoint::new(Config::default(), Some(Arc::new(server))),
        Endpoint::new(Config::default(), None),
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
            c.refuse_sends = !turn.is_multiple_of(3);
            c.pump(&mut cep).unwrap();
            if !c.pend.is_empty() {
                held += 1;
                assert!(c.refuse_sends, "held although the socket has room");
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
            d.refuse_sends = true;
            d.pend.push(Pending {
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
    d.pend.push(Pending {
        to: d.local_addr().unwrap(),
        start: 0,
        end: 10,
        seg: 10,
        ecn: 0,
    });
    let start = Wall::now();
    assert!(d.wait(&ep, Some(Duration::from_secs(5))).unwrap());
    assert!(start.elapsed() < Duration::from_secs(1));
}
