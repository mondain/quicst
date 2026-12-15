//! What a Rust user of the C API crate can build from outside it.

use quicst_capi::QsConfig;

/// `QsConfig` is `#[non_exhaustive]`, so `default()` is how a caller gets one.
#[test]
fn a_default_config_is_what_qs_config_default_fills_in() {
    let c = QsConfig::default();
    assert_eq!(c.struct_size, std::mem::size_of::<QsConfig>());
    assert!(c.alpn.is_null());
    assert_eq!(c.use_preferred_addr, 1);
    assert!(c.idle_timeout_ms > 0);
}
