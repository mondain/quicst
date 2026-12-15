//! What a user of the `quicst` crate can reach through it.

use quicst::proto::{Config, Endpoint, default_provider};

#[test]
fn the_engine_is_reachable() {
    let _provider = default_provider();
    let _build: fn(
        Config,
        Option<std::sync::Arc<quicst::proto::rustls::ServerConfig>>,
    ) -> Endpoint = Endpoint::new;
}

#[cfg(feature = "driver")]
#[test]
fn the_driver_binds_a_socket() {
    let driver = quicst::driver::Driver::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let _waker: quicst::udp::Waker = driver.waker();
}

#[cfg(feature = "wt")]
#[test]
fn webtransport_is_reachable() {
    assert!(quicst::wt::Settings::server().connect_protocol);
}
