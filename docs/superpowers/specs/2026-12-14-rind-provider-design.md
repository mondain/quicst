# Replace aws-lc-rs with rind

Status: approved (2026-12-14).

## Intent

Use rind for all cryptography in place of aws-lc-rs, so that quicst has one pure-Rust crypto
library, needs no C compiler or cmake to build, and matches what `kuic` and the MoQ crates use.
Performance must not get worse.

## Approaches

1. rind as an opt-in build option, aws-lc-rs the default: speed where the risk is accepted, but two
   libraries to test. Not chosen.
2. Replace aws-lc-rs entirely: one library and the simplest build; all of quicst's security then
   rests on rind. Chosen.
3. Stay on aws-lc-rs and only prefer AES-128: no new risk, smaller gain. Not chosen.

## Accepted risk

rind is below 1.0, was written with AI coding agents, has had no third-party audit and is not FIPS
140-3 validated (its own README). README and the changelog will say so, so users can decide. There
is no FIPS path after this change.

## Design

- `quic-crypto`, `quic-proto` and `quic-capi` call rind's own API where they call `aws_lc_rs` today
  (AEAD, header protection, HKDF, HMAC, random). Not the `rind-aws-lc-rs` rename adapter: the code
  should name what it runs on.
- rustls uses the `rind-rustls` provider, and no crate enables rustls's `aws_lc_rs` or `ring`
  features. This covers tests, `quic-perf` and `fuzz`. Exception, found while planning:
  `interop/wt`'s peer (`web-transport-quinn`) has no rind backend, so that test crate, which is
  outside the workspace and ships nothing, keeps aws-lc-rs on the peer's side.
- Versions: `rind` 0.5, `rind-rustls` 0.23.5 (MSRV 1.90, ours is 1.91).
- Key exchange offered is unchanged, listed explicitly: default build X25519 and secp256r1;
  `post-quantum` build X25519MLKEM768, X25519, secp256r1, secp384r1 in that order.
- Cipher suites take rind's order, AES-128-GCM first (today AES-256-GCM is first). All three TLS 1.3
  suites are still offered.
- `qs_tls_provider()` returns `rind`, or `rind+mlkem` for the post-quantum build. Header comment, C
  test, README, RELEASING, FEATURE_MATRIX, CHANGELOG and third-party licenses follow.
- The jitter entropy setting goes (`.cargo/config.toml`, the build script warning, the script
  exports). The relay then needs no such variable.
- Library names, layout and the C and Java APIs do not change.

## Done means

- `cargo tree` for every target shows no `aws-lc-rs`, `aws-lc-sys` or `ring`.
- Workspace tests (including the RFC 9001 vectors), the post-quantum tests, the C API test, the
  fuzz build and `tools/release-check.sh` with the picoquic and msquic peers pass.
- CI is green on the branch, and a manual native build of all platforms (Linux, macOS arm64,
  Windows) succeeds.
- `tools/perf-ab.sh compare` against the current build passes its 5% gate, both builds measured with
  the 8 MiB socket buffer limits. Library sizes and idle memory are reported.
- The `kuic` comparison in `docs/BENCHMARKS.md` is rerun; both stacks then use the same crypto
  library and cipher.

## Not in scope

Merging or releasing; changes to other repositories; any FIPS option.
