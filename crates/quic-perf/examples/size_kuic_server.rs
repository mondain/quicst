//! Minimal perf server on kuic, for binary-size comparison (see tools/measure-size.sh).
use quicst_harness::certs::Identity;
use quicst_harness::tls;
use quicst_harness::{BatchedUdpEndpoint, Node};
use quicst_perf::{ALPN, Server};

fn main() {
    let identity = Identity::self_signed(&["localhost"]).unwrap();
    let cfg = tls::server_config(identity, &[ALPN]).unwrap();
    let addr = "127.0.0.1:4433".parse().unwrap();
    let mut ep = BatchedUdpEndpoint::bind(addr, Node::server(cfg).unwrap(), usize::MAX).unwrap();
    let mut server = Server::new();
    loop {
        let busy = ep.poll().unwrap();
        if !server.step(&mut ep.node) && !busy {
            ep.wait(std::time::Duration::from_millis(1)).unwrap();
        }
    }
}
