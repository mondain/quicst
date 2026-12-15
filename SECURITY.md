# Security policy

quicst is early-stage software (0.x). It has not had an external security audit. Treat it accordingly before exposing it to untrusted networks.

## Supported versions

Only the latest commit on the default branch and the most recent 0.x release receive security fixes.

## Reporting a vulnerability

Please do not open a public issue for a vulnerability. Use the repository's private vulnerability reporting (GitHub: Security tab, "Report a vulnerability"). If that is not available, contact the maintainers privately through the address listed on the repository profile.

Include what you can: affected version or commit, a description, steps or a packet capture to reproduce, and the impact you expect. We aim to acknowledge a report within 7 days and to agree a disclosure date with you, normally within 90 days of the report.

## Scope

In scope: the Rust crates in this repository (`quicst`, `quicst-wire`, `quicst-crypto`, `quicst-recovery`, `quicst-udp`, `quicst-proto`, `quicst-driver`, `quicst-wt`), the C API (`quicst-capi`) and the JNI layer (`quicst-jni`). Typical issues: memory-safety bugs in the FFI crates, panics or unbounded resource use reachable from the network, amplification or reflection, and protocol violations that weaken the guarantees of RFC 9000 and RFC 9001.

Out of scope: the test and benchmark tools (`quicst-perf`, `quicst-harness`), vulnerabilities in third-party stacks used as test peers (picoquic, msquic, kuic), and weaknesses in dependencies that have their own reporting channels (report those upstream).

## Hardening already in place

- The core crates forbid `unsafe` code; `unsafe` is confined to `quicst-udp`, `quicst-capi` and `quicst-jni`.
- Handshake timeout, connection and pending-handshake caps, automatic Retry under load, Initial authentication before state is created, bounded receive buffers and queues, replay floor, and optimistic-ACK detection.
- Parsers are covered by randomized mutation tests in CI; coverage-guided fuzz targets live in `fuzz/`.

Known gaps are tracked in `docs/punchlist.txt`.
