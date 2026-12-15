#![no_main]
//! Frames the fuzzer chooses, inside a correctly protected client Initial, so they reach the
//! connection's frame handlers (Initial keys derive from the public destination ID).
use libfuzzer_sys::fuzz_target;
use quicst_crypto::{Side, initial_keys};
use quicst_harness::certs::Identity;
use quicst_proto::{Config, Endpoint, Instant};
use quicst_wire::{ConnectionId, PacketType, VERSION_1, VarInt, Writer, write_long};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

#[allow(deprecated)]
fn tls() -> Arc<rustls::ServerConfig> {
    static T: OnceLock<Arc<rustls::ServerConfig>> = OnceLock::new();
    T.get_or_init(|| {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let p = quicst_proto::default_provider();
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

fn initial(dcid: &[u8], pn: u64, frames: &[u8]) -> Vec<u8> {
    let (send, _) = initial_keys(dcid, Side::Client);
    let mut buf = vec![0u8; 1400];
    let (d, s) = (
        ConnectionId::new(dcid).unwrap(),
        ConnectionId::new(&[1, 2, 3, 4]).unwrap(),
    );
    let mut w = Writer::new(&mut buf);
    let l = write_long(&mut w, PacketType::Initial, VERSION_1, &d, &s, &[], 4).unwrap();
    w.bytes(&(pn as u32).to_be_bytes()).unwrap();
    let hl = w.position();
    let mut p = frames[..frames.len().min(1000)].to_vec();
    p.resize(1200 - hl - 16, 0);
    w.bytes(&p).unwrap();
    let total = hl + p.len() + 16;
    let mut tmp = [0u8; 2];
    VarInt::new((total - l.pn_offset) as u64)
        .unwrap()
        .encode_with_len(2, &mut tmp)
        .unwrap();
    w.patch(l.length_offset.unwrap(), &tmp).unwrap();
    send.packet
        .seal_in_place(pn, &mut buf, hl, p.len())
        .unwrap();
    send.header.protect(&mut buf[..total], l.pn_offset).unwrap();
    buf.truncate(total);
    buf
}

fuzz_target!(|data: &[u8]| {
    let mut ep = Endpoint::new(Config::default(), Some(tls()));
    let from: SocketAddr = "127.0.0.1:5000".parse().unwrap();
    let mut now = Instant::from_micros(1_000_000);
    let mut out = vec![0u8; 2048];
    let dcid = [7u8; 8];
    // Each 0xff-separated chunk is the frame payload of one Initial on the same connection.
    for (i, chunk) in data.split(|b| *b == 0xff).take(32).enumerate() {
        let mut pkt = initial(&dcid, i as u64, chunk);
        ep.handle_datagram(now, from, &mut pkt);
        while ep.poll_transmit(now, &mut out).is_some() {}
        now = Instant::from_micros(now.as_micros() + 1_000);
        ep.handle_timeout(now);
    }
});
