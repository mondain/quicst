# rind Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace aws-lc-rs with rind for all of quicst's cryptography, with no loss of behavior or more than 5% of performance.

**Architecture:** Direct calls in `quic-crypto`, `quic-proto` and `quic-capi` move to rind's own API; TLS moves to the `rind-rustls` provider. A guard script proves no aws-lc or ring remains. Crates are switched from the bottom up, so every commit builds and passes.

**Tech Stack:** Rust (MSRV 1.91), `rind` 0.5, `rind-rustls` 0.23.5, rustls 0.23.

**Spec:** `docs/superpowers/specs/2026-12-14-rind-provider-design.md`

## Global Constraints

- `rind = { version = "0.5", default-features = false }`; `rind-rustls = { version = "0.23.5", default-features = false, features = ["std"] }` (no `tls12`: quicst is TLS 1.3 only).
- `rustls = { version = "0.23.47", default-features = false, features = ["std"] }` in every workspace and `fuzz` manifest. No `aws_lc_rs`, no `ring`.
- Every rustls config and verifier is built with an explicit provider (`builder_with_provider`); with no provider feature, `builder()` panics.
- Key exchange offered: default build `X25519, secp256r1`; `post-quantum` build `X25519MLKEM768, X25519, secp256r1, secp384r1`.
- `qs_tls_provider()` returns exactly `rind` or `rind+mlkem`.
- Library names, file layout, C and Java APIs unchanged.
- Commits: no Claude tagline, no Co-Authored-By, no emoji. Do not push without the user's permission.
- Stop only processes you started, by PID.

## Review Focus

- Tickets, retry and reset tokens made by the aws-lc build, with a shared operator key or secret, are accepted after the upgrade (Task 1 pins the bytes).
- A forged or damaged packet: dropped, the connection lives, and a stateless reset is still recognised although rind clears the buffer on a failed decrypt (Task 2).
- A client or server that only has AES-256-GCM or ChaCha20-Poly1305 (as on a CPU without AES, where rind prefers ChaCha20): connects, transfers, updates keys (Task 3).
- Server keys as operators have them: ECDSA P-256 and P-384, Ed25519, RSA, in PKCS#8 and in the older `EC PRIVATE KEY` / `RSA PRIVATE KEY` PEM forms: load and handshake (Task 3).
- Builds on macOS arm64 and Windows, where rind has never been built for this project (Task 6).

---

### Task 1: Baseline and compatibility vectors (before any dependency change)

**Files:**
- Modify: `crates/quic-capi/src/lib.rs` (tests module, line ~1904)
- Modify: `crates/quic-proto/src/connection.rs` (tests, next to the reset token function at ~4086)

**Interfaces:**
- Produces: `.upstream/perf-aws/` (saved build for Task 6); two tests that must stay green unchanged through every later task.

- [ ] **Step 1: Save the baseline.** Run: `tools/perf-ab.sh save .upstream/perf-aws`. Expected: `saved <HEAD> to .../perf-aws`.
- [ ] **Step 2: Pin a ticket.** Test `a_ticket_sealed_by_the_aws_lc_build_still_opens`: `KeyedTicketer::new(&[7; 32])` decrypts a byte constant to `b"ticket from the aws-lc build"`. Get the constant by printing one `encrypt` result once, then commit only the constant.
- [ ] **Step 3: Pin the reset token.** Test `the_reset_token_does_not_change_across_builds`: the token function at connection.rs ~4086 with key `[7; 32]` and CID `[1,2,3,4,5,6,7,8]` equals a 16-byte constant taken from this build.
- [ ] **Step 4: Run.** `cargo test -q -p quic-capi a_ticket_sealed && cargo test -q -p quic-proto the_reset_token`. Expected: PASS (they describe today's behavior; they are the oracle for Tasks 3 and 4, where a change in format or derivation makes them fail).
- [ ] **Step 5: Commit** `test: pin ticket and reset token compatibility`.

### Task 2: `quic-crypto` on rind

**Files:**
- Modify: `crates/quic-crypto/Cargo.toml`, `src/{aead,suite,hkdf,retry}.rs`
- Test: `crates/quic-crypto/tests/vectors.rs`
- Create: `tools/crypto-deps.sh`

**Interfaces:**
- Produces: `tools/crypto-deps.sh [package...]` - exits 1 and lists the path if `cargo tree --target all -e normal,build,dev` for the packages (default: the workspace) contains `aws-lc-rs`, `aws-lc-sys` or `ring`. The public API of `quic-crypto` is unchanged.

- [ ] **Step 1: Write the guard** and run `tools/crypto-deps.sh quic-crypto`. Expected: FAIL, lists aws-lc-rs.
- [ ] **Step 2: Test.** Add `a_failed_open_leaves_the_header_and_tag` to `vectors.rs`: seal a packet, flip one ciphertext byte, `open_in_place` returns `Err(Error::Decrypt)`, and both `buf[..header_len]` and the last `TAG_LEN` bytes equal what they were. Run it; expected PASS today, and it must stay so.
- [ ] **Step 3: Switch.** `aead::Key::new(alg, key)` for packet keys, AAD as `&[u8]`; `aead::quic::{AES_128, AES_256, CHACHA20}` with `mask(&[u8; 16])` (a sample of another length stays `Error::Length`); `hkdf::{HKDF_SHA256, HKDF_SHA384}` with `Salt::new(..).extract(..)`, `Prk::new` and `Prk::fill(info, out)`.
- [ ] **Step 4: Verify.** `cargo test -q -p quic-crypto` (RFC 9001 vectors) PASS; `tools/crypto-deps.sh quic-crypto` PASS; `cargo test -q --workspace` PASS.
- [ ] **Step 5: Commit** `quic-crypto: use rind`.

### Task 3: `quic-proto` and the rustls provider

**Files:**
- Modify: `crates/quic-proto/Cargo.toml`, `src/{provider,endpoint,connection}.rs`
- Modify: `crates/quic-{driver,wt,perf}/Cargo.toml`, `fuzz/Cargo.toml`
- Test: `crates/quic-proto/tests/{provider,post_quantum,handshake_cost}.rs`
- Create: `crates/quic-proto/tests/key_types.rs`

**Interfaces:**
- Consumes: Task 1's reset token test.
- Produces: `quic_proto::default_provider() -> Arc<CryptoProvider>` (same signature), built on `rind_rustls::default_provider()`.

- [ ] **Step 1: Tests first.** In `provider.rs`: replace `aws_lc_rs` with `rind_rustls` (groups under `rind_rustls::kx_group`); add `every_tls13_suite_is_offered_and_no_other` (the three TLS 1.3 suites, nothing else; on a CPU with AES the first is `TLS13_AES_128_GCM_SHA256`) and `each_suite_alone_connects_and_updates_keys` (a provider cut to one suite on one side: handshake, transfer, key update, for all three). In `key_types.rs`: `server_keys_of_every_common_type_work` - make keys with the `openssl` CLI in a temporary directory (P-256, P-384, Ed25519, RSA-2048; PKCS#8, plus `openssl ec` and `openssl rsa -traditional` PEM), load each as `server_config` does (`PrivateKeyDer::from_pem_file`), and complete a handshake with `default_provider()`.
- [ ] **Step 2: Run** `cargo test -q -p quic-proto --test provider`. Expected: FAIL (does not compile: no `rind_rustls`; after adding the dependency only, the order assertion fails on AES-256 first).
- [ ] **Step 3: Switch.** Provider: default build `kx_groups = vec![X25519, SECP256R1]` from `rind_rustls::kx_group`; `post-quantum` uses the provider as shipped (its list is the constraint's). `endpoint.rs`: `aead::Key::new(&aead::CHACHA20_POLY1305, ..)`, `hmac::{Key::new(&HMAC_SHA256, ..), sign}`, `rand::fill`; `seal_in_place_append_tag`, `open_in_place(nonce, aad, in_out)` take the ciphertext with its tag. `connection.rs`: same for random and the reset token. Keep each `expect` message and each ignored error as it is.
- [ ] **Step 4: Verify.** `cargo test -q --workspace` PASS including Task 1's and `stateless.rs`; `cargo test -q -p quic-proto --features post-quantum` PASS; `cargo +nightly fuzz build` PASS; `tools/crypto-deps.sh quic-proto` PASS.
- [ ] **Step 5: Commit** `quic-proto: use rind and the rind-rustls provider`.

### Task 4: `quic-capi`, `quic-jni` and removing the aws-lc settings

**Files:**
- Modify: `crates/quic-capi/{Cargo.toml,build.rs,src/lib.rs,include/quicst.h,tests/c/*}`
- Modify: `.cargo/config.toml` (delete the `AWS_LC_SYS_NO_JITTER_ENTROPY` entry; delete the file if nothing else remains)
- Modify: `tools/{capi-test,moqt-probe,relay-integration,perf-ab}.sh`, `.github/workflows/{ci,native}.yml`

**Interfaces:**
- Consumes: `tools/crypto-deps.sh`; Task 1's ticket test.

- [ ] **Step 1: Test.** Change the C test's expected provider to `rind` / `rind+mlkem`. Run `tools/capi-test.sh`. Expected: FAIL on the provider name.
- [ ] **Step 2: Switch** `KeyedTicketer` to `aead::Key` and `rand::fill`, the returned names, and the header comment. Remove the build script warning (keep the macOS install name), the exports and the `jent_` check.
- [ ] **Step 3: Guard in CI:** add `tools/crypto-deps.sh` as a step of the `test` job.
- [ ] **Step 4: Verify.** `tools/capi-test.sh` and `QUICST_FEATURES=post-quantum tools/capi-test.sh` PASS; `tools/crypto-deps.sh` (whole workspace) PASS; `cargo test -q --workspace` PASS; `cd interop/wt && cargo test -q` PASS.
- [ ] **Step 5: Commit** `quic-capi: use rind; drop the aws-lc build settings`.

### Task 5: Documents and licences

**Files:**
- Modify: `README.md`, `docs/{CHANGELOG.txt,RELEASING.txt,FEATURE_MATRIX.md,PROVENANCE.md,ADR-0003.md}`, `THIRD-PARTY-LICENSES.txt` (by `tools/third-party-licenses.sh`)

- [ ] **Step 1: Write.** README and CHANGELOG state the spec's "Accepted risk" in those words (unaudited, AI-written, below 1.0, no FIPS), the cipher order change, and that cmake and a C compiler are no longer needed. Note CI and RELEASING toolchain lists. ADR-0003 gets a dated entry, not a rewrite.
- [ ] **Step 2: Verify.** `tools/third-party-licenses.sh` then `git diff --stat` shows aws-lc entries gone and rind entries present; `grep -rniE 'aws.?lc' --include=*.md --include=*.txt --include=*.h --include=*.sh --include=*.yml . | grep -vE 'superpowers|BENCHMARKS|CHANGELOG|ADR|PROVENANCE|target/|interop/wt'` prints nothing unexplained.
- [ ] **Step 3: Commit** `docs: rind replaces aws-lc-rs`.

### Task 6: Release checks, performance gate, other platforms

**Files:**
- Modify: `docs/BENCHMARKS.md`

- [ ] **Step 1: Release check** with the peers in `.upstream/ref`: `tools/release-check.sh 0.2.1 <picoquicdemo> <certs> <secnetperf> <msquic-lib>`. Expected: `failures: 0`, `release check passed`.
- [ ] **Step 2: Gate.** Confirm `/proc/sys/net/core/rmem_max` is 8388608, load below 1, then `tools/perf-ab.sh save .upstream/perf-rind && tools/perf-ab.sh compare .upstream/perf-aws .upstream/perf-rind`. Expected: exit 0 (do not pipe it: the pipe hides the exit code). On FAIL, stop and report the numbers.
- [ ] **Step 3: Benchmarks.** `tools/throughput.sh`, `fanout.sh` (both workloads, GSO on and `QUIC_PERF_MAX_SEGS=1`), `measure-idle.sh 1000 0`, `measure-size.sh`. Add a dated section: the same tables as the `kuic` section, library sizes, and that both stacks now use rind.
- [ ] **Step 4: Commit** `docs: benchmarks on rind`.
- [ ] **Step 5: Other platforms.** Ask the user before pushing. Then `git push -u origin feat/rind`, `gh workflow run native.yml --ref feat/rind -f platforms=all`, and watch CI and that run. Expected: all green, including macos-arm64 and Windows.
