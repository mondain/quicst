#![no_main]
//! Raw datagrams into a server endpoint: header parsing, routing, stateless responses, and the
//! Initial authentication check.
use libfuzzer_sys::fuzz_target;
use quic_harness::certs::Identity;
use quic_proto::{Config, Endpoint, Instant};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

#[allow(deprecated)]
fn tls() -> Arc<rustls::ServerConfig> {
    static T: OnceLock<Arc<rustls::ServerConfig>> = OnceLock::new();
    T.get_or_init(|| {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let p = Arc::new(rustls::crypto::ring::default_provider());
        let mut s = rustls::ServerConfig::builder_with_provider(p)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![id.cert], id.key)
            .unwrap();
        s.alpn_protocols = vec![b"t".to_vec()];
        Arc::new(s)
    })
    .clone()
}

fuzz_target!(|data: &[u8]| {
    let mut ep = Endpoint::new(Config::default(), Some(tls()));
    let from: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let mut now = Instant::from_micros(1_000_000);
    // The input is a sequence of datagrams: a length byte, then that many bytes.
    let mut rest = data;
    let mut out = vec![0u8; 2048];
    while let Some((&n, tail)) = rest.split_first() {
        let n = (n as usize).min(tail.len());
        let mut d = tail[..n].to_vec();
        ep.handle_datagram(now, from, &mut d);
        while ep.poll_transmit(now, &mut out).is_some() {}
        now = Instant::from_micros(now.as_micros() + 1_000);
        ep.handle_timeout(now);
        rest = &tail[n..];
    }
});
