//! Which key exchange groups the build's provider offers, and that it still meets peers that
//! differ.
#![allow(deprecated)]
mod common;
use rustls::NamedGroup;

#[cfg(feature = "post-quantum")]
#[test]
fn the_post_quantum_build_prefers_the_hybrid_group() {
    assert_eq!(
        quic_proto::default_provider().kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
}

#[cfg(not(feature = "post-quantum"))]
mod classical {
    use super::*;
    use crate::common::{ALPN, Net};
    use quic_harness::certs::Identity;
    use quic_proto::{Config, Event};
    use rustls::RootCertStore;
    use rustls::crypto::{CryptoProvider, aws_lc_rs};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn the_default_build_offers_only_classical_groups() {
        let got: Vec<NamedGroup> = quic_proto::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            got,
            [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }

    // rustls's server picks the group, and ranks secp384r1 above X25519 and secp256r1 whatever
    // order the lists are in. So the default build ends on secp384r1, after a HelloRetryRequest
    // because the client's key share was X25519. The same was true with ring.

    /// A peer that prefers the hybrid group and has the three classical ones too.
    fn hybrid() -> Arc<CryptoProvider> {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![
            aws_lc_rs::kx_group::X25519MLKEM768,
            aws_lc_rs::kx_group::X25519,
            aws_lc_rs::kx_group::SECP256R1,
            aws_lc_rs::kx_group::SECP384R1,
        ];
        Arc::new(p)
    }

    fn negotiated(client: Arc<CryptoProvider>, server: Arc<CryptoProvider>) -> Option<String> {
        let id = Identity::self_signed(&["localhost"]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(id.cert.clone()).unwrap();
        let mut s = rustls::ServerConfig::builder_with_provider(server)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![id.cert], id.key)
            .unwrap();
        s.alpn_protocols = vec![ALPN.to_vec()];
        let mut c = rustls::ClientConfig::builder_with_provider(client)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        c.alpn_protocols = vec![ALPN.to_vec()];
        let mut net = Net::with_tls(
            Config::default(),
            Config::default(),
            Arc::new(c),
            Arc::new(s),
        );
        assert!(net.run_until(Duration::from_secs(10), |n| {
            n.client_events.contains(&Event::Connected)
                && n.server_events.contains(&Event::Connected)
        }));
        net.client.key_exchange_group()
    }

    #[test]
    fn two_default_peers_agree_on_secp384r1() {
        let got = negotiated(
            quic_proto::default_provider(),
            quic_proto::default_provider(),
        );
        assert_eq!(got.as_deref(), Some("secp384r1"));
    }

    #[test]
    fn a_default_client_uses_a_classical_group_against_a_hybrid_server() {
        let got = negotiated(quic_proto::default_provider(), hybrid());
        assert_eq!(got.as_deref(), Some("secp384r1"));
    }

    #[test]
    fn a_hybrid_client_falls_back_against_a_default_server() {
        let got = negotiated(hybrid(), quic_proto::default_provider());
        assert_eq!(got.as_deref(), Some("secp384r1"));
    }
}
