#![no_main]
use libfuzzer_sys::fuzz_target;
use quicst_wire::{Frame, Reader, TransportParams, Writer};

fuzz_target!(|data: &[u8]| {
    let mut r = Reader::new(data);
    while let Ok(f) = Frame::parse(&mut r) {
        let mut out = [0u8; 4096];
        let _ = f.encode(&mut Writer::new(&mut out));
        if let Frame::Ack(a) | Frame::PathAck { ack: a, .. } = &f {
            for _ in a.ranges().take(4096) {}
        }
        if r.position() >= data.len() {
            break;
        }
    }
    let _ = TransportParams::parse(data);
});
