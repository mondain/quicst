//! The one place that chooses the TLS crypto provider for builds of this workspace.

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use std::sync::Arc;

/// aws-lc-rs. Without the `post-quantum` feature only the classical groups are offered: rustls
/// includes X25519MLKEM768 in the aws-lc-rs defaults, so they are listed here. With the feature
/// the provider is used as rustls ships it, hybrid group first.
pub fn default_provider() -> Arc<CryptoProvider> {
    #[allow(unused_mut)]
    let mut provider = aws_lc_rs::default_provider();
    #[cfg(not(feature = "post-quantum"))]
    {
        use aws_lc_rs::kx_group::{SECP256R1, SECP384R1, X25519};
        provider.kx_groups = vec![X25519, SECP256R1, SECP384R1];
    }
    Arc::new(provider)
}
