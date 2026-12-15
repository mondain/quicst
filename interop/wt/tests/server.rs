//! web-transport-quinn's client against the quicst C API server.

use quicst_capi::*;
use rustls::pki_types::CertificateDer;
use std::ffi::{CStr, CString, c_char};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use web_transport_quinn::proto::ConnectRequest;

/// What the server saw.
#[derive(Debug, Default)]
struct Seen {
    draft: i32,
    path: String,
    protocol: String,
    stream: Vec<u8>,
    datagram: Vec<u8>,
    closed: Option<(u64, u32, String)>,
}

fn text(f: impl Fn(*mut c_char, usize) -> i32) -> String {
    let mut b = [0 as c_char; 512];
    assert!(f(b.as_mut_ptr(), b.len()) >= 0);
    unsafe { CStr::from_ptr(b.as_ptr()) }
        .to_str()
        .unwrap()
        .into()
}

/// Run an echoing WebTransport server until its one session has closed.
fn serve(cert: CString, key: CString, address: mpsc::Sender<String>) -> Seen {
    let mut err = [0 as c_char; 256];
    let ep = unsafe {
        let mut cfg = std::mem::zeroed::<QsConfig>();
        qs_config_default(&mut cfg);
        cfg.alpn = c"h3".as_ptr();
        cfg.cert_path = cert.as_ptr();
        cfg.key_path = key.as_ptr();
        cfg.enable_webtransport = 1;
        qs_endpoint_new(&cfg, 1, err.as_mut_ptr(), err.len())
    };
    assert!(!ep.is_null());
    assert_eq!(unsafe { qs_bind(ep, c"127.0.0.1:0".as_ptr()) }, 0);
    address
        .send(text(|b, n| unsafe { qs_local_addr(ep, b, n) }))
        .unwrap();
    let mut seen = Seen::default();
    let mut echo = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while seen.closed.is_none() && Instant::now() < deadline {
        assert_eq!(unsafe { qs_poll(ep, 20) }, 0);
        let mut ev = QsEvent::default();
        while unsafe { qs_next_event(ep, &mut ev) } == 1 {
            let conn = ev.conn;
            let get = |field| text(|b, n| unsafe { qs_wt_get(ep, conn, field, b, n) });
            match ev.kind {
                QS_EV_WT_REQUEST => {
                    seen.draft = unsafe { qs_wt_draft(ep, conn) };
                    seen.path = get(QS_WT_PATH);
                    let offered = get(QS_WT_OFFERED);
                    let pick = CString::new(offered.split(',').next().unwrap()).unwrap();
                    assert_eq!(unsafe { qs_wt_accept(ep, conn, pick.as_ptr()) }, 0);
                    seen.protocol = get(QS_WT_PROTOCOL);
                }
                QS_EV_CONNECTED => {
                    let mut stream = 0;
                    assert_eq!(unsafe { qs_stream_open(ep, conn, 0, &mut stream) }, 0);
                    assert_eq!(
                        unsafe { qs_stream_write(ep, conn, stream, b"push".as_ptr(), 4) },
                        4
                    );
                    assert_eq!(unsafe { qs_stream_finish(ep, conn, stream) }, 0);
                }
                QS_EV_STREAM_READABLE => {
                    let mut b = [0u8; 256];
                    let mut fin = 0;
                    loop {
                        let n = unsafe {
                            qs_stream_read(ep, conn, ev.stream, b.as_mut_ptr(), b.len(), &mut fin)
                        };
                        if n > 0 {
                            echo.extend_from_slice(&b[..n as usize]);
                        }
                        if n <= 0 || fin != 0 {
                            break;
                        }
                    }
                    // A bidirectional stream of the client's: send it back.
                    if fin != 0 && ev.stream & 3 == 0 && !echo.is_empty() {
                        seen.stream = std::mem::take(&mut echo);
                        let n = seen.stream.len();
                        assert_eq!(
                            unsafe {
                                qs_stream_write(ep, conn, ev.stream, seen.stream.as_ptr(), n)
                            },
                            n as i64
                        );
                        assert_eq!(unsafe { qs_stream_finish(ep, conn, ev.stream) }, 0);
                    }
                }
                QS_EV_DATAGRAM => {
                    let mut b = [0u8; 1500];
                    let n = unsafe { qs_datagram_recv(ep, conn, b.as_mut_ptr(), b.len()) };
                    if n >= 0 {
                        seen.datagram = b[..n as usize].to_vec();
                        assert_eq!(
                            unsafe { qs_datagram_send(ep, conn, b.as_ptr(), n as usize) },
                            0
                        );
                    }
                }
                QS_EV_CLOSED => {
                    let why = text(|b, n| unsafe { qs_conn_close_reason(ep, conn, b, n) });
                    seen.closed = Some((ev.code, ev.flags, why));
                }
                _ => {}
            }
        }
    }
    unsafe { qs_endpoint_free(ep) };
    seen
}

#[tokio::test]
async fn web_transport_quinn_client() -> anyhow::Result<()> {
    let id = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let dir = std::env::temp_dir().join(format!("quicst-wt-interop-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let file = |name: &str, body: String| -> anyhow::Result<CString> {
        let p = dir.join(name);
        std::fs::write(&p, body)?;
        Ok(CString::new(p.to_str().unwrap())?)
    };
    let cert = file("cert.pem", id.cert.pem())?;
    let key = file("key.pem", id.signing_key.serialize_pem())?;
    let (tx, rx) = mpsc::channel();
    let server = std::thread::spawn(move || serve(cert, key, tx));
    let address = rx.recv()?;

    let client = web_transport_quinn::ClientBuilder::new()
        .with_server_certificates(vec![CertificateDer::from(id.cert.der().to_vec())])?;
    let url: url::Url = format!("https://{address}/interop").parse()?;
    let request = ConnectRequest::new(url).with_protocol("moqt-18");
    let limit = Duration::from_secs(10);
    let session = tokio::time::timeout(limit, client.connect(request)).await??;
    assert_eq!(session.response().protocol.as_deref(), Some("moqt-18"));

    let mut push = tokio::time::timeout(limit, session.accept_uni()).await??;
    assert_eq!(push.read_to_end(64).await?, b"push");

    let (mut send, mut recv) = session.open_bi().await?;
    send.write_all(b"hello").await?;
    send.finish()?;
    let echoed = tokio::time::timeout(limit, recv.read_to_end(64)).await??;
    assert_eq!(echoed, b"hello");

    session.send_datagram(bytes::Bytes::from_static(b"ping"))?;
    let got = tokio::time::timeout(limit, session.read_datagram()).await??;
    assert_eq!(&got[..], b"ping");

    session.close(7, b"bye");
    tokio::time::timeout(limit, session.closed()).await?;

    let seen = server.join().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(seen.path, "/interop");
    assert_eq!(seen.protocol, "moqt-18");
    assert_eq!(seen.draft, 2, "{seen:?}");
    assert_eq!(seen.stream, b"hello");
    assert_eq!(seen.datagram, b"ping");
    assert_eq!(
        seen.closed,
        Some((7, QS_FLAG_APP | QS_FLAG_REMOTE, "bye".into()))
    );
    Ok(())
}
