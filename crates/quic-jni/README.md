# quicst-jni

JNI bridge for the red5 MoQ relay: exposes the [quicst](https://crates.io/crates/quicst) QUIC and
WebTransport stack to `org.red5.server.net.quicst.QuicstServer` and `QuicstClient`. The exported
symbol names are tied to those Java classes.

The crate builds `libquicst_jni`. A dependent crate with `crate-type = ["cdylib"]` can build the same
library from crates.io with `pub use quicst_jni::*;`.
