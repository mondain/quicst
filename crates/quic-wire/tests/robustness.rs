//! Robustness: every parser must return an error, never panic or loop, on arbitrary input.
//!
//! A seeded xorshift generator keeps the runs reproducible and the crate free of dependencies.
//! `cargo fuzz` targets live in `fuzz/` for coverage-guided runs on nightly; this file is the
//! stable-toolchain regression net that runs in every CI job.

use quicst_wire::{Frame, Header, Reader, TransportParams, VarInt, Writer, parse_invariants};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = self.below(max + 1);
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Parse every frame in `buf`; stop at the first error. Walks ACK ranges too.
fn walk_frames(buf: &[u8]) {
    let mut r = Reader::new(buf);
    for _ in 0..4096 {
        let before = r.position();
        match Frame::parse(&mut r) {
            Ok(f) => {
                if let Frame::Ack(a) | Frame::PathAck { ack: a, .. } = &f {
                    for _ in a.ranges().take(4096) {}
                }
                let mut out = vec![0u8; 4096];
                let mut w = Writer::new(&mut out);
                let _ = f.encode(&mut w);
                let _ = f.is_ack_eliciting();
                assert!(r.position() > before, "parser made no progress");
            }
            Err(_) => return,
        }
    }
}

const ITER: usize = 60_000;

#[test]
fn random_bytes_never_panic_any_parser() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..ITER {
        let b = rng.bytes(300);
        let _ = VarInt::decode(&b);
        walk_frames(&b);
        let _ = parse_invariants(&b);
        let _ = TransportParams::parse(&b);
        for cid_len in [0usize, 4, 8, 18, 20] {
            let _ = Header::parse(&b, cid_len);
        }
    }
}

#[test]
fn frame_type_prefixed_random_payloads_reach_every_frame_parser() {
    // Random bytes rarely get past the type byte; force each frame type (0x00..=0x40 and the
    // extension types) in front of random payloads.
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let types: Vec<u64> = (0u64..=0x40)
        .chain([0x30, 0x31, 0x1e, 0x1f, 0xaf, 0x2f00])
        .chain(0x3e75..=0x3e7d)
        .collect();
    for _ in 0..ITER / 4 {
        for &t in &types {
            let mut buf = vec![0u8; 16];
            let n = VarInt::new(t)
                .map(|v| v.encode(&mut buf).unwrap_or(0))
                .unwrap_or(0);
            buf.truncate(n);
            buf.extend(rng.bytes(64));
            walk_frames(&buf);
        }
    }
}

#[test]
fn mutated_valid_frames_never_panic() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    // A seed corpus produced by the encoder: parse random frames, keep what re-encodes.
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    for _ in 0..ITER {
        let b = rng.bytes(60);
        let mut r = Reader::new(&b);
        if let Ok(f) = Frame::parse(&mut r) {
            let mut out = vec![0u8; 256];
            let mut w = Writer::new(&mut out);
            if f.encode(&mut w).is_ok() {
                corpus.push(w.written().to_vec());
            }
        }
    }
    assert!(!corpus.is_empty(), "no seed frames");
    for _ in 0..ITER {
        let mut m = corpus[rng.below(corpus.len())].clone();
        for _ in 0..1 + rng.below(4) {
            match rng.below(4) {
                0 if !m.is_empty() => {
                    let i = rng.below(m.len());
                    m[i] ^= 1 << rng.below(8);
                }
                1 if !m.is_empty() => {
                    let n = rng.below(m.len());
                    m.truncate(n);
                }
                2 => m.push(rng.next() as u8),
                _ if !m.is_empty() => {
                    let i = rng.below(m.len());
                    m[i] = 0xff;
                }
                _ => {}
            }
        }
        walk_frames(&m);
    }
}

#[test]
fn varint_roundtrips_for_every_length_class() {
    let mut rng = Rng(7);
    for _ in 0..ITER {
        let v = rng.next() & ((1 << 62) - 1);
        let v = v >> rng.below(62);
        let vi = VarInt::new(v).unwrap();
        let mut b = [0u8; 8];
        let n = vi.encode(&mut b).unwrap();
        let (back, used) = VarInt::decode(&b[..n]).unwrap();
        assert_eq!((back.get(), used), (v, n));
    }
}
