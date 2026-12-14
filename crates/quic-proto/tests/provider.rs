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
        assert_eq!(got, [NamedGroup::X25519, NamedGroup::secp256r1]);
    }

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
    fn two_default_peers_agree_on_x25519() {
        let got = negotiated(
            quic_proto::default_provider(),
            quic_proto::default_provider(),
        );
        assert_eq!(got.as_deref(), Some("X25519"));
    }

    fn only(group: &'static dyn rustls::crypto::SupportedKxGroup) -> Arc<CryptoProvider> {
        let mut p = aws_lc_rs::default_provider();
        p.kx_groups = vec![group];
        Arc::new(p)
    }

    /// secp256r1 is the group TLS 1.3 requires: a peer with nothing else must still connect.
    #[test]
    fn a_peer_with_only_secp256r1_connects_either_way() {
        let p256 = || only(aws_lc_rs::kx_group::SECP256R1);
        for (c, s) in [
            (p256(), quic_proto::default_provider()),
            (quic_proto::default_provider(), p256()),
        ] {
            assert_eq!(negotiated(c, s).as_deref(), Some("secp256r1"));
        }
    }

    #[test]
    fn a_default_client_uses_a_classical_group_against_a_hybrid_server() {
        let got = negotiated(quic_proto::default_provider(), hybrid());
        assert_eq!(got.as_deref(), Some("X25519"));
    }

    #[test]
    fn a_hybrid_client_falls_back_against_a_default_server() {
        let got = negotiated(hybrid(), quic_proto::default_provider());
        assert_eq!(got.as_deref(), Some("X25519"));
    }
}
