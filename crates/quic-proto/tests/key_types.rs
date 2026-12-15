//! Server keys as operators have them: every common type and PEM form loads and completes a
//! handshake. Keys are made with the `openssl` command, so the test needs it (Linux CI has it).
#![allow(deprecated)]
mod common;
use common::{ALPN, Net};
use quicst_proto::{Config, Event, default_provider};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .expect("the openssl command");
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `key.pem` holds the key; a self-signed certificate for localhost is made from it.
fn handshake(dir: &Path, key: &str) {
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            key,
            "-out",
            "cert.pem",
            "-days",
            "2",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-addext",
            "basicConstraints=critical,CA:FALSE",
        ],
    );
    let cert = CertificateDer::from_pem_file(dir.join("cert.pem")).unwrap();
    let private = PrivateKeyDer::from_pem_file(dir.join(key)).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], private)
        .unwrap_or_else(|e| panic!("{key}: {e}"));
    server.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = rustls::ClientConfig::builder_with_provider(default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client.alpn_protocols = vec![ALPN.to_vec()];
    let mut net = Net::with_tls(
        Config::default(),
        Config::default(),
        Arc::new(client),
        Arc::new(server),
    );
    assert!(
        net.run_until(Duration::from_secs(10), |n| {
            n.client_events.contains(&Event::Connected)
                && n.server_events.contains(&Event::Connected)
        }),
        "{key}: no handshake"
    );
}

#[test]
fn server_keys_of_every_common_type_work() {
    let dir = std::env::temp_dir().join(format!("quicst-keys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let d = dir.as_path();
    for (name, curve) in [("p256", "P-256"), ("p384", "P-384")] {
        let pkcs8 = format!("{name}.pem");
        let sec1 = format!("{name}-ec.pem");
        let opt = format!("ec_paramgen_curve:{curve}");
        openssl(
            d,
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                &opt,
                "-out",
                &pkcs8,
            ],
        );
        openssl(d, &["ec", "-in", &pkcs8, "-out", &sec1]);
        handshake(d, &pkcs8);
        handshake(d, &sec1);
    }
    openssl(
        d,
        &["genpkey", "-algorithm", "ED25519", "-out", "ed25519.pem"],
    );
    handshake(d, "ed25519.pem");
    openssl(
        d,
        &[
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            "rsa.pem",
        ],
    );
    openssl(
        d,
        &[
            "rsa",
            "-in",
            "rsa.pem",
            "-traditional",
            "-out",
            "rsa-pkcs1.pem",
        ],
    );
    handshake(d, "rsa.pem");
    handshake(d, "rsa-pkcs1.pem");
    std::fs::remove_dir_all(&dir).unwrap();
}
