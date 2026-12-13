//! Minimal perf server on kuic, for binary-size comparison (see tools/measure-size.sh).
use quic_harness::certs::Identity;
use quic_harness::tls;
use quic_harness::{Node, UdpEndpoint};
use quic_perf::{ALPN, Server};

fn main() {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let cfg = tls::server_config(identity, &[ALPN]).unwrap();
    let mut ep = UdpEndpoint::bind(
        "127.0.0.1:4433".parse().unwrap(),
        Node::server(cfg).unwrap(),
    )
    .unwrap();
    let mut server = Server::new();
    loop {
        ep.poll().unwrap();
        if !server.step(&mut ep.node) {
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
    }
}
