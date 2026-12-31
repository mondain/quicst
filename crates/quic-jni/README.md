# quicst-jni

JNI bridge for the red5 MoQ relay: exposes the [quicst](https://crates.io/crates/quicst) QUIC and
WebTransport stack to `org.red5.server.net.quicst.QuicstServer` and `QuicstClient`. The exported
symbol names are tied to those Java classes.

The crate builds `libquicst_jni`. A dependent crate with `crate-type = ["cdylib"]` can build the same
library from crates.io with `pub use quicst_jni::*;`.

## Several network paths

The relay can use multipath QUIC (RFC 10069): one path carries the data, and another takes over when
it stops delivering. These native methods control it; Java classes that do not declare them work as
before.

| Method | |
|---|---|
| `QuicstServer.configureMultipathNative(int maxPaths) -> boolean` | Paths per connection, for servers and clients created afterwards. 0 or 1 is off (the default), at most 8. |
| `QuicstClient.configureInterfaceNative(String localAddress, String interfaceName) -> boolean` | Where clients created afterwards bind: an IP address, an interface (Linux) or both. Needed to open more paths. |
| `QuicstClient.openPathNative(long client, String local, String interfaceName, String remote, boolean backup) -> long` | The path ID, or a negative error: -3 before the handshake is confirmed or if the peer does not allow it, -5 while no path is free, -4 for the socket. |
| `QuicstClient.abandonPathNative(long client, long path) -> int` | 0, or a negative error: -3 for the last path. |

`client` is what `connectNative` returned. Null or empty text means any, and a null `remote` the
address in use. What happens to a path is written to standard error.
