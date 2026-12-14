# Replace ring with aws-lc-rs

Status: approved and built (2026-12-14). Later the same day the user had secp384r1 removed from the
default build and CPU jitter entropy turned off; see docs/CHANGELOG.txt.

## Intent

Use aws-lc-rs, which the post-quantum build already needs, for all cryptography, so the project has
one crypto library instead of two. Performance must not get worse.

## Approaches

1. One build with post-quantum preferred: removes the `-pq` variants and the second CI matrix, but
   changes what goes on the wire by default. Not chosen.
2. One provider, both variants kept: default behavior stays as it is. Chosen.

## Design

- `quic-crypto`, `quic-proto` and `quic-capi` call `aws_lc_rs` where they call `ring` today (AEAD,
  header protection, HKDF, HMAC, random).
- rustls and webpki are built with the `aws_lc_rs` feature and without `ring`, in every crate and in
  `interop/wt`.
- The default build offers only X25519, secp256r1 and secp384r1. This has to be set explicitly:
  rustls 0.23.49 includes X25519MLKEM768 in the aws-lc-rs default groups.
- The `post-quantum` feature keeps its name and behavior (hybrid group preferred).
- `qs_tls_provider()` returns `aws-lc-rs` for the default build and `aws-lc-rs+mlkem` for the
  post-quantum one. The C test, header comment, README, RELEASING and CHANGELOG follow.
- Artifact names and layout do not change.

## Performance gate

The baseline is built and saved from the unchanged tree before any code changes. Old and new
binaries then run alternately in the same session on the same host (i7-9700), 7 runs each, default
build, own engine as client and server.

| Measure | Tool |
|---|---|
| Server CPU per GB, 32 clients | `tools/fanout.sh`, `WORKLOAD=bulk`, `ONLY=own` |
| Server CPU per request, 64 clients | `tools/fanout.sh`, `WORKLOAD=small`, `ONLY=own` |
| Single-connection throughput, down and up | own pair, as in `tools/throughput.sh` |
| Handshake CPU time | `handshake_cost` in `quic-proto/tests/post_quantum.rs` |
| Idle memory per connection | `tools/measure-idle.sh` |
| Library size | `tools/measure-size.sh` or file size |

The scripts get a way to point at a saved binary, where they lack one.

A measure fails if its new median is more than 5% worse than the old one and the two sets of runs do
not overlap. A failure is investigated and reported before anything is merged. Library size is
reported but does not fail the gate, since growth is expected (the post-quantum library is about
twice the size). Results go in `docs/BENCHMARKS.md`.

Limits: loopback only, one CPU model. arm64 is built and tested in CI but not benchmarked.

## Done when

- `cargo tree` shows no `ring` in the shipped libraries (`quic-capi`, `quic-jni`), both variants.
- Tests, clippy, `tools/capi-test.sh` (both variants) and `tools/interop.sh` pass.
- The performance gate passes.

## Constraints and non-goals

- Test-only peers (kuic and its dependencies) may still pull `ring` into `Cargo.lock`. Removing
  that is not part of this work.
- Building from source now always needs a C toolchain and cmake; Windows may also need NASM.
- No library rename, no wire-behavior change, no release, no changes in moqxr, moq5 or the relay.

## Left to the builder

Order of the crate changes, and how the key exchange group list is shared between crates.
