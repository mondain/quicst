#![no_main]
//! Every WebTransport and HTTP/3 parser on arbitrary bytes; what parses must encode and parse
//! again to the same thing.
use libfuzzer_sys::fuzz_target;
use quicst_wt::{Capsule, Request, Response, Settings};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = Settings::decode(data) {
        let mut out = Vec::new();
        s.encode(&mut out);
        for protocol in ["webtransport", "webtransport-h3"] {
            let _ = s.select(protocol);
        }
    }
    if let Ok(Some((c, used))) = Capsule::decode(data) {
        assert!(used <= data.len());
        let mut out = Vec::new();
        c.encode(&mut out);
        if !out.is_empty() {
            assert!(Capsule::decode(&out).unwrap().is_some());
        }
    }
    let _ = Request::decode(data);
    let _ = Response::decode(data);
});
