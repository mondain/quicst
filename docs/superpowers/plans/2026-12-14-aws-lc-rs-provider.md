# aws-lc-rs Provider Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Remove `ring` from the shipped libraries by using aws-lc-rs for all cryptography, keeping both build variants and showing that performance did not get worse.

**Architecture:** First save a baseline built on `ring` and pin the key-derived outputs with known-answer tests. Then swap the direct `ring` calls (near-identical API) and put the rustls `CryptoProvider` choice in one function in `quic-proto`, used by the C API and the perf tool. Finish with an alternating old/new benchmark.

**Tech Stack:** Rust 2024 (MSRV 1.91), rustls 0.23, aws-lc-rs 1.19, bash, Python 3.

**Spec:** `docs/superpowers/specs/2026-12-14-aws-lc-rs-provider-design.md`

## Global Constraints

- The default build offers only X25519, secp256r1, secp384r1, in that order.
- The `post-quantum` feature keeps its name and behavior (X25519MLKEM768 preferred).
- `qs_tls_provider()` returns `aws-lc-rs` (default) or `aws-lc-rs+mlkem`.
- Artifact names and layout do not change (`libquic_capi`, `libquicst_jni`, `-pq` folders).
- No `ring` in `cargo tree -e normal,build` for `quic-capi` or `quic-jni`, either variant. Test-only peers may still pull it.
- Gate: a measure fails if the new median is more than 5% worse AND the two sets of runs do not overlap. 7 alternating runs each. Library size is reported, not gated.
- No release, no version bump, no changes in moqxr, moq5 or the relay.
- Commits: no emoji, no Claude author or co-author lines.
- Accepted difference from "no wire change": aws-lc-rs also advertises ECDSA P-521 in `signature_algorithms`. Note it in the changelog; do not filter it.

## Review Focus

1. A rolling upgrade: session tickets and stateless reset tokens made by a `ring` node must be accepted by an aws-lc-rs node with the same keys (Task 2).
2. The default build silently offering the hybrid group (Task 4).
3. A default-build peer talking to a hybrid-preferring peer, either direction: falls back to X25519 (Task 4).
4. Linux libraries needing a newer glibc than 2.34 once built with aws-lc (Task 7).
5. The shipped license file missing the AWS-LC terms for the default build (Task 6).

---

### Task 1: Branch, benchmark tooling and ring baseline

**Files:**
- Create: `tools/perf-gate.py`, `tools/perf-ab.sh`, `crates/quic-proto/tests/handshake_cost.rs`
- Modify: `tools/fanout.sh`, `tools/measure-idle.sh`

**Interfaces:**
- Produces: `tools/perf-ab.sh save <dir>` (build and copy `quic-perf`, the `handshake_cost` test binary, and both variants of the two libraries into `<dir>`); `tools/perf-ab.sh compare <old-dir> <new-dir>` (exit 0 pass, 1 fail). Baseline in `.upstream/perf-baseline/` (gitignored).

- [ ] **Step 1: Branch and commit the documents**

```bash
git switch -c feat/aws-lc-rs
git add docs/superpowers
git commit -m "docs: design and plan for replacing ring with aws-lc-rs"
```

- [ ] **Step 2: Write the gate with its self-test**

`tools/perf-gate.py`: `verdict(old: list[float], new: list[float], higher_is_better: bool) -> bool` (True = pass), with `--self-test` running:

```python
assert verdict([100,101,102], [100,101,103], False)       # same
assert not verdict([100,101,102], [110,111,112], False)   # 10% worse, no overlap
assert verdict([100,101,120], [110,111,112], False)       # worse median, ranges overlap
assert verdict([100,101,102], [103,104,104.5], False)     # no overlap, under 5%
assert not verdict([900,910,920], [800,810,820], True)    # throughput drop
assert verdict([900,910,920], [1000,1010,1020], True)     # faster
assert not verdict([], [1], False)                        # missing data fails
```

As a CLI it reads lines `measure old|new value higher|lower` on stdin, prints one row per measure (old median, new median, change %, PASS/FAIL), and exits 1 on any FAIL.

Run: `python3 -I tools/perf-gate.py --self-test`. Expected: exit 0.

- [ ] **Step 3: Let the scripts take a saved binary**

In `tools/fanout.sh` and `tools/measure-idle.sh`: `BIN=${BIN:-$ROOT/target/release/quic-perf}`. In `measure-idle.sh` add `ONLY` (default `own kuic picoquic msquic`) so only the named stacks run. Update both header comments.

- [ ] **Step 4: Add the handshake measure**

`crates/quic-proto/tests/handshake_cost.rs`, one `#[test] #[ignore] fn handshake_cost()`: 200 full handshakes with `Net::with_tls(Config::default(), Config::default(), c, s)` using `common::configs()`, printing exactly `handshake_us <mean microseconds>`. Built without features it measures the default provider.

Run: `cargo test -p quic-proto --release --test handshake_cost -- --ignored --nocapture`. Expected: one `handshake_us` line.

- [ ] **Step 5: Write `tools/perf-ab.sh`**

`compare` does 7 iterations; in each, every measure runs old then new. Both client and server come from the same directory. Own engine only. Measure names and sources:

| name | direction | source |
|---|---|---|
| `bulk_cpu_s_per_gb` | lower | `BIN=.. ONLY=own RUNS=1 WORKLOAD=bulk tools/fanout.sh - - - -`, column 5 |
| `small_cpu_us_per_req` | lower | same with `WORKLOAD=small`, column 5 |
| `single_down_mbit`, `single_up_mbit` | higher | one client, 1 stream, 200m, timed as in `tools/throughput.sh` |
| `handshake_us` | lower | saved `handshake_cost --ignored --nocapture` |
| `idle_b_per_conn` | lower | `BIN=.. ONLY=own tools/measure-idle.sh 1000 0 - - - -` |

A run that fails or reports failed clients aborts the script. It pipes the results to `perf-gate.py`, then prints the library sizes of both directories side by side.

- [ ] **Step 6: Check the harness with identical inputs, then save the baseline**

```bash
tools/perf-ab.sh save .upstream/perf-baseline
tools/perf-ab.sh compare .upstream/perf-baseline .upstream/perf-baseline
```

Expected: all six measures PASS with changes near 0%. A FAIL here means the harness is too noisy: stop and report. Close other heavy processes first and note the load average.

- [ ] **Step 7: Commit**

```bash
git add tools crates/quic-proto/tests/handshake_cost.rs
git commit -m "tools: alternating old/new performance comparison"
```

### Task 2: Pin outputs that must survive the swap

**Files:**
- Test: `crates/quic-proto/src/connection.rs` (new `#[cfg(test)]` module or the existing one), `crates/quic-capi/src/lib.rs` (same)

**Interfaces:**
- Consumes: `pub(crate) fn reset_token(key: &[u8; 32], cid: &[u8]) -> [u8; 16]`; `KeyedTicketer::new(&[u8])` and its `ProducesTickets::decrypt`.

- [ ] **Step 1: Write the known-answer tests** (vectors computed independently with Python)

```rust
#[test]
fn reset_tokens_do_not_depend_on_the_crypto_library() {
    assert_eq!(
        reset_token(&[0x11; 32], &[1, 2, 3, 4, 5, 6, 7, 8]),
        0x250a8578172bf9cdcfe1d3eccd2fab1a_u128.to_be_bytes()
    );
}
```

```rust
#[test]
fn a_ticket_sealed_elsewhere_with_the_same_key_opens() {
    let hex = "000102030405060708090a0b3da2c496d87f51a570b9f3406fe83a36e1cd46b371cd411f3baff4670aaedcb2a3cfc5a0b5df46cb";
    let sealed: Vec<u8> = (0..hex.len()).step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
    let t = KeyedTicketer::new(&[0x22; 32]).unwrap();
    assert_eq!(t.decrypt(&sealed).as_deref(), Some(&b"ticket from a ring build"[..]));
}
```

- [ ] **Step 2: Run them on `ring`**

Run: `cargo test -p quic-proto --lib reset_tokens && cargo test -p quic-capi --lib a_ticket_sealed`
Expected: PASS (they must pass before and after the swap).

- [ ] **Step 3: Commit** (`test: pin reset token and ticket formats`)

### Task 3: `quic-crypto` on aws-lc-rs

**Files:**
- Modify: `crates/quic-crypto/Cargo.toml`, `src/{aead,hkdf,suite,retry}.rs`, `Cargo.lock`

**Interfaces:**
- Produces: the same public API as before. Dependency line used here and in later tasks: `aws-lc-rs = { version = "1.19", default-features = false, features = ["aws-lc-sys"] }`.

- [ ] **Step 1: Replace the dependency and the `ring::` paths with `aws_lc_rs::`.** The modules (`aead`, `aead::quic`, `hkdf`) have the same names. Change the crate description or docs where they say `ring`.
- [ ] **Step 2: Run** `cargo test -p quic-crypto` (the RFC 9001 vectors are the check). Expected: PASS.
- [ ] **Step 3: Run** `cargo tree -p quic-crypto -e normal,build | grep -c ' ring '`. Expected: `0`.
- [ ] **Step 4: Commit** (`quic-crypto: use aws-lc-rs`)

### Task 4: `quic-proto` on aws-lc-rs, with the provider function

**Files:**
- Create: `crates/quic-proto/src/provider.rs`, `crates/quic-proto/tests/provider.rs`
- Modify: `crates/quic-proto/Cargo.toml`, `src/lib.rs`, `src/connection.rs`, `src/endpoint.rs`, every `tests/*.rs` that names `rustls::crypto::ring`

**Interfaces:**
- Produces: `pub fn default_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider>`, exported as `quic_proto::default_provider`.
- Features: rustls `["std", "aws_lc_rs"]`; `post-quantum = ["rustls/prefer-post-quantum"]`.

- [ ] **Step 1: Write the failing tests** in `tests/provider.rs`

```rust
#[cfg(not(feature = "post-quantum"))]
#[test]
fn the_default_build_offers_only_classical_groups() {
    let got: Vec<NamedGroup> = quic_proto::default_provider().kx_groups.iter().map(|g| g.name()).collect();
    assert_eq!(got, [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1]);
}

#[cfg(feature = "post-quantum")]
#[test]
fn the_post_quantum_build_prefers_the_hybrid_group() {
    assert_eq!(quic_proto::default_provider().kx_groups[0].name(), NamedGroup::X25519MLKEM768);
}
```

Plus, default build only, two handshake tests using `Net::with_tls`: `a_default_client_uses_x25519_against_a_hybrid_server` and `a_hybrid_client_falls_back_against_a_default_server`. The hybrid side is `aws_lc_rs::default_provider()` with `kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519]`; the other side is `quic_proto::default_provider()`. Both assert `net.client.key_exchange_group().as_deref() == Some("X25519")` after `Event::Connected` on both ends.

- [ ] **Step 2: Run** `cargo test -p quic-proto --test provider`. Expected: compile FAIL, `default_provider` not found.
- [ ] **Step 3: Implement `default_provider`.** Default build: `aws_lc_rs::default_provider()` with `kx_groups` replaced by `[kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]`. With `post-quantum`: the unmodified `aws_lc_rs::default_provider()`.
- [ ] **Step 4: Swap the direct calls** in `connection.rs` and `endpoint.rs` to `aws_lc_rs::{aead, hmac, rand}`, drop `ring` from `Cargo.toml`, and point tests at `quic_proto::default_provider()`. In `tests/post_quantum.rs` delete the `ring X25519` measurement (its `aws-lc-rs X25519` line covers classical) and fix the doc comment.
- [ ] **Step 5: Run** `cargo test -p quic-proto` and `cargo test -p quic-proto --features post-quantum`. Expected: PASS both.
- [ ] **Step 6: Commit** (`quic-proto: use aws-lc-rs, one place for the provider choice`)

### Task 5: C API, perf tool and the remaining crates

**Files:**
- Modify: `crates/quic-capi/{Cargo.toml,src/lib.rs,include/quicst.h,tests/wt.rs,tests/c/echo.c}`, `crates/quic-perf/{Cargo.toml,src/own.rs}`, `crates/{quic-driver,quic-wt}/Cargo.toml` and their tests, `interop/wt/Cargo.toml` (and `tests/`), `fuzz/Cargo.toml`, `fuzz/fuzz_targets/{initial_frames,endpoint_datagram}.rs`

**Interfaces:**
- Consumes: `quic_proto::default_provider()`.
- Features: `quic-capi` and `quic-perf` use `post-quantum = ["quic-proto/post-quantum"]` (without this forward the variant silently builds classical). All rustls lines use `aws_lc_rs` instead of `ring`. In `interop/wt`, `web-transport-quinn` uses `features = ["aws-lc-rs"]`.

- [ ] **Step 1: Change the expectation in `echo.c`** to: hybrid group required when `qs_tls_provider()` equals `"aws-lc-rs+mlkem"`, forbidden otherwise; also `CHECK` the provider is one of `"aws-lc-rs"` or `"aws-lc-rs+mlkem"`.
- [ ] **Step 2: Run** `bash tools/capi-test.sh`. Expected: FAIL on the provider name.
- [ ] **Step 3: Implement.** Delete the local `provider()` functions in `lib.rs` and `own.rs` in favor of `quic_proto::default_provider()`; change `KeyedTicketer` to `aws_lc_rs::{aead, rand}`; return the new names from `qs_tls_provider()`; update the header comment; change manifests and test imports.
- [ ] **Step 4: Run**

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo clippy -p quic-proto -p quic-capi -p quic-jni -p quic-perf --all-targets --features post-quantum -- -D warnings
bash tools/capi-test.sh && QUICST_FEATURES=post-quantum bash tools/capi-test.sh
(cd interop/wt && cargo test)
```

Expected: all pass, including the two Task 2 tests. `capi-test.sh` prints `tls aws-lc-rs, group X25519` and `tls aws-lc-rs+mlkem, group X25519MLKEM768`. If `cargo fuzz` is installed also run `cargo fuzz build`; if not, `cargo check --manifest-path fuzz/Cargo.toml` and say which ran.

- [ ] **Step 5: Verify ring is gone**

```bash
for p in quic-capi quic-jni; do for f in "" "--features post-quantum"; do
  echo "$p $f: $(cargo tree -p $p $f -e normal,build | grep -cE '(^| )ring v')"; done; done
```

Expected: `0` on all four lines.

- [ ] **Step 6: Commit** (`Use aws-lc-rs everywhere in place of ring`)

### Task 6: Documents and license notices

**Files:**
- Modify: `README.md` (lines 79, 111, 115), `docs/RELEASING.txt` (TLS bullet), `docs/CHANGELOG.txt`, `docs/ADR-0003.md` (provider agility bullet), `.github/workflows/{ci,native}.yml` (comments), `tools/release-check.sh` (step labels), `tools/third-party-licenses.sh` (the note at line 68 saying aws-lc is only in the post-quantum build), `THIRD-PARTY-LICENSES.txt`

- [ ] **Step 1: Update the text.** Default build: aws-lc-rs with classical groups; `-pq`: hybrid preferred. Building from source now always needs a C toolchain and cmake; Windows may need NASM. Changelog: new `Unreleased` section with the provider change, the new `qs_tls_provider()` value, P-521 in signature algorithms, and larger libraries. Keep the old handshake timing figures labelled as measured before this change.
- [ ] **Step 2: Regenerate** with `tools/third-party-licenses.sh`, then `tools/third-party-licenses.sh --check`. Expected: exit 0, and `grep -c '^ring ' THIRD-PARTY-LICENSES.txt` finds no ring entry while `aws-lc-sys` is listed.
- [ ] **Step 3: Run** `git grep -nwi ring -- README.md docs/RELEASING.txt crates interop/wt tools .github`. Expected: only ring-buffer wording and the Task 2 test string.
- [ ] **Step 4: Commit** (`docs: aws-lc-rs is the only crypto library`)

### Task 7: Gate and final verification

**Files:**
- Modify: `docs/BENCHMARKS.md` (new dated section)

- [ ] **Step 1: Compare**

```bash
tools/perf-ab.sh save .upstream/perf-new
tools/perf-ab.sh compare .upstream/perf-baseline .upstream/perf-new
```

Expected: exit 0. On any FAIL, stop, profile, and report to the user before going further. Do not change the threshold.

- [ ] **Step 2: Check glibc.** `objdump -T <lib> | grep -o 'GLIBC_[0-9.]*' | sort -uV | tail -1` on the local libraries only shows this host's need, so push the branch only with the user's permission and read the "Report glibc requirement" step of `native.yml`. Expected: `GLIBC_2.34` or lower on linux-x86_64 and linux-arm64, both variants. Without permission, report this as not verified.
- [ ] **Step 3: Interop**

```bash
tools/build-reference-perf.sh ../picoquic ../msquic .upstream/ref
cargo build --release -p quic-perf
tools/interop.sh .upstream/ref/picoquic/picoquicdemo ../picoquic/certs \
  .upstream/ref/msquic/bin/Release/secnetperf .upstream/ref/msquic/bin/Release
```

Expected: `failures: 0`.

- [ ] **Step 4: Full check** `tools/release-check.sh 0.2.1` (the current crate version; no bump). Expected: `release check passed`.
- [ ] **Step 5: Record** the gate table, library sizes, load average and limits (loopback, i7-9700, arm64 not benchmarked) in `docs/BENCHMARKS.md`, then commit (`docs: benchmark aws-lc-rs against ring`).
