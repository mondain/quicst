//! TLS configs with ALPN, for tools that must interoperate with other QUIC stacks.

use std::sync::Arc;

use kuic::{client, server};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::certs::Identity;

/// A server config presenting `identity` and negotiating one of `alpn`.
pub fn server_config(identity: Identity, alpn: &[&str]) -> Result<server::Config, rustls::Error> {
    let mut tls = rustls::ServerConfig::builder_with_provider(moq_crypto::provider::rind())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert], identity.key)?;
    tls.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(server::Config::new(Arc::new(tls)))
}

/// How a client decides whether to trust the server's certificate.
pub enum Trust {
    /// Trust exactly these roots.
    Roots(RootCertStore),
    /// Accept any certificate and skip handshake signature checks. Benchmark tooling against
    /// throwaway servers only: this offers no protection against an active attacker.
    Insecure,
}

/// A client config offering `alpn`.
pub fn client_config(trust: Trust, alpn: &[&str]) -> Result<client::Config, rustls::Error> {
    let provider = moq_crypto::provider::provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    let mut tls = match trust {
        Trust::Roots(roots) => builder.with_root_certificates(roots).with_no_client_auth(),
        Trust::Insecure => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
            .with_no_client_auth(),
    };
    tls.alpn_protocols = alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
    Ok(client::Config::new(Arc::new(tls)))
}

#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    // The handshake signature is not checked either: some stacks (msquic's built-in
    // self-signed certificate) present X.509 v1 certificates that webpki refuses to parse.
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
