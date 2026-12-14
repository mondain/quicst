//! The one place that chooses the TLS crypto provider for builds of this workspace.

use rustls::crypto::CryptoProvider;
use std::sync::Arc;

/// rind, through `rind-rustls`. Without the `post-quantum` feature only the classical groups are
/// offered: the provider's defaults include X25519MLKEM768, so they are listed here. With the
/// feature the provider is used as it ships, hybrid group first.
pub fn default_provider() -> Arc<CryptoProvider> {
    #[allow(unused_mut)]
    let mut provider = rind_rustls::default_provider();
    #[cfg(not(feature = "post-quantum"))]
    {
        // secp256r1 is the group TLS 1.3 requires. secp384r1 is left out: rustls's server ranks
        // it above the other two, so offering it cost every handshake a HelloRetryRequest.
        use rind_rustls::kx_group::{SECP256R1, X25519};
        provider.kx_groups = vec![X25519, SECP256R1];
    }
    Arc::new(provider)
}
