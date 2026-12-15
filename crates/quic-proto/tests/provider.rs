//! Which key exchange groups the build's provider offers, and that it still meets peers that
//! differ.
#![allow(deprecated)]
mod common;
use quicst_proto::{Dir, Event};
use rustls::crypto::CryptoProvider;
use rustls::{CipherSuite, NamedGroup};

#[cfg(feature = "post-quantum")]
#[test]
fn the_post_quantum_build_prefers_the_hybrid_group() {
    assert_eq!(
        quicst_proto::default_provider().kx_groups[0].name(),
        NamedGroup::X25519MLKEM768
    );
}

#[cfg(not(feature = "post-quantum"))]
mod classical {
    use super::*;
    use crate::common::{ALPN, Net};
    use quicst_harness::certs::Identity;
    use quicst_proto::Config;
    use rustls::RootCertStore;
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn the_default_build_offers_only_classical_groups() {
        let got: Vec<NamedGroup> = quicst_proto::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(got, [NamedGroup::X25519, NamedGroup::secp256r1]);
    }

    /// A peer that prefers the hybrid group and has the three classical ones too.
    fn hybrid() -> Arc<CryptoProvider> {
        let mut p = rind_rustls::default_provider();
        p.kx_groups = vec![
            rind_rustls::kx_group::X25519MLKEM768,
            rind_rustls::kx_group::X25519,
            rind_rustls::kx_group::SECP256R1,
            rind_rustls::kx_group::SECP384R1,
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
            quicst_proto::default_provider(),
            quicst_proto::default_provider(),
        );
        assert_eq!(got.as_deref(), Some("X25519"));
    }

    fn only(group: &'static dyn rustls::crypto::SupportedKxGroup) -> Arc<CryptoProvider> {
        let mut p = rind_rustls::default_provider();
        p.kx_groups = vec![group];
        Arc::new(p)
    }

    /// secp256r1 is the group TLS 1.3 requires: a peer with nothing else must still connect.
    #[test]
    fn a_peer_with_only_secp256r1_connects_either_way() {
        let p256 = || only(rind_rustls::kx_group::SECP256R1);
        for (c, s) in [
            (p256(), quicst_proto::default_provider()),
            (quicst_proto::default_provider(), p256()),
        ] {
            assert_eq!(negotiated(c, s).as_deref(), Some("secp256r1"));
        }
    }

    #[test]
    fn a_default_client_uses_a_classical_group_against_a_hybrid_server() {
        let got = negotiated(quicst_proto::default_provider(), hybrid());
        assert_eq!(got.as_deref(), Some("X25519"));
    }

    #[test]
    fn a_hybrid_client_falls_back_against_a_default_server() {
        let got = negotiated(hybrid(), quicst_proto::default_provider());
        assert_eq!(got.as_deref(), Some("X25519"));
    }
}

/// All three TLS 1.3 suites, AES-128 first where the CPU has AES. (Test builds also carry TLS 1.2
/// suites, turned on by the benchmark harness; no connection here can use them.)
#[test]
fn every_tls13_suite_is_offered_aes_128_first() {
    let got: Vec<CipherSuite> = quicst_proto::default_provider()
        .cipher_suites
        .iter()
        .filter(|c| c.tls13().is_some())
        .map(|c| c.suite())
        .collect();
    assert_eq!(got.len(), 3, "{got:?}");
    for want in SUITES {
        assert!(got.contains(&want), "{want:?} missing from {got:?}");
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    assert_eq!(got[0], CipherSuite::TLS13_AES_128_GCM_SHA256);
}

const SUITES: [CipherSuite; 3] = [
    CipherSuite::TLS13_AES_128_GCM_SHA256,
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// A peer that prefers another suite (a CPU without AES prefers ChaCha20, a policy may want
/// AES-256) gets it, moves data and updates keys. rustls refuses QUIC without AES-128, for the
/// Initial packets, so no peer can lack it.
#[test]
fn each_suite_carries_data_across_a_key_update() {
    for suite in SUITES {
        let mut client = (*quicst_proto::default_provider()).clone();
        client.cipher_suites.sort_by_key(|c| c.suite() != suite);
        transfer_across_a_key_update(
            std::sync::Arc::new(client),
            quicst_proto::default_provider(),
            &format!("{suite:?}"),
        );
    }
}

fn transfer_across_a_key_update(
    client: std::sync::Arc<CryptoProvider>,
    server: std::sync::Arc<CryptoProvider>,
    what: &str,
) {
    let mut net = common::Net::with_providers(client, server);
    let limit = std::time::Duration::from_secs(20);
    let connected = |n: &mut common::Net| {
        n.client_events.contains(&Event::Connected) && n.server_events.contains(&Event::Connected)
    };
    assert!(net.run_until(limit, connected), "{what}: no handshake");
    let id = net.client.open_stream(Dir::Uni).expect("stream credit");
    let data = vec![9u8; 200_000];
    let (mut written, mut got, mut fin, mut updated) = (0, 0, false, false);
    let ok = net.run_until(limit, |n| {
        if written < data.len() {
            written += n.client.stream_write(id, &data[written..]).unwrap();
            if written == data.len() {
                n.client.stream_finish(id).unwrap();
            }
        }
        if got > 20_000 && !updated {
            updated = n.client.initiate_key_update();
        }
        let mut buf = [0u8; 16 * 1024];
        if let Some(s) = n.server.as_mut() {
            while let Ok((k, f)) = s.stream_read(id, &mut buf) {
                got += k;
                fin |= f;
                if k == 0 {
                    break;
                }
            }
        }
        fin
    });
    assert!(ok, "{what}: {got} bytes arrived");
    assert_eq!(got, data.len(), "{what}");
    assert!(updated, "{what}: no key update");
}
