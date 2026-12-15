#![no_main]
use libfuzzer_sys::fuzz_target;
use quicst_wire::{Header, parse_invariants};

fuzz_target!(|data: &[u8]| {
    let _ = parse_invariants(data);
    for cid_len in [0usize, 8, 20] {
        let _ = Header::parse(data, cid_len);
    }
});
