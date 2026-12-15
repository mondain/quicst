use quicst_wt::{Capsule, Draft, Settings, app_to_h3, h3_to_app};

/// Encoded SETTINGS back to the frame payload `decode` takes.
fn payload(s: &Settings) -> Vec<u8> {
    let mut out = Vec::new();
    s.encode(&mut out);
    assert_eq!(
        &out[..2],
        &[0x00, 0x04],
        "control stream type, SETTINGS frame"
    );
    assert_eq!(usize::from(out[2]), out.len() - 3);
    out[3..].to_vec()
}

fn client(d02: bool, d16: bool, d17: bool) -> Settings {
    {
        let mut c = Settings::default();
        c.connect_protocol = false;
        c.h3_datagram = true;
        c.wt_d02 = d02;
        c.wt_d16 = d16;
        c.wt_d17 = d17;
        c
    }
}

#[test]
fn settings_round_trip() {
    for s in [Settings::server(), Settings::client()] {
        assert_eq!(Settings::decode(&payload(&s)).unwrap(), s);
    }
    let s = Settings::server();
    assert!(s.connect_protocol && s.h3_datagram && s.wt_d02 && s.wt_d16 && s.wt_d17);
    let c = Settings::client();
    assert!(
        !c.wt_d02 && c.wt_d16 && c.wt_d17,
        "the client speaks 16 and 17"
    );
}

#[test]
fn unknown_settings_are_ignored() {
    // 0x21 (grease) = 7, then H3_DATAGRAM (0x33) = 1.
    let s = Settings::decode(&[0x21, 0x07, 0x33, 0x01]).unwrap();
    assert!(s.h3_datagram && !s.connect_protocol);
    // The draft-04 datagram setting Chrome still offers, 0xffd277.
    assert!(
        Settings::decode(&[0x80, 0xff, 0xd2, 0x77, 0x01])
            .unwrap()
            .h3_datagram
    );
}

#[test]
fn bad_settings_are_h3_settings_error() {
    for bad in [
        &[0x33, 0x01, 0x33, 0x01][..], // duplicate
        &[0x08, 0x02],                 // ENABLE_CONNECT_PROTOCOL = 2
        &[0x02, 0x00],                 // reserved HTTP/2 setting
        &[0x33],                       // truncated
    ] {
        assert_eq!(Settings::decode(bad).unwrap_err().code, 0x109, "{bad:x?}");
    }
}

#[test]
fn select_prefers_17_then_16_then_02() {
    let t = "webtransport-h3";
    assert_eq!(client(true, true, true).select(t).unwrap(), Draft::D17);
    assert_eq!(client(true, true, false).select(t).unwrap(), Draft::D16);
    assert_eq!(
        client(true, true, true).select("webtransport").unwrap(),
        Draft::D02
    );
    assert_eq!(
        client(true, false, false).select("webtransport").unwrap(),
        Draft::D02
    );
}

#[test]
fn no_wt_setting_follows_the_token() {
    assert_eq!(
        client(false, false, false)
            .select("webtransport-h3")
            .unwrap(),
        Draft::D17
    );
    assert_eq!(
        client(false, false, false).select("webtransport").unwrap(),
        Draft::D02
    );
}

#[test]
fn a_token_that_does_not_fit_is_refused() {
    assert!(
        client(true, false, false)
            .select("webtransport-h3")
            .is_err()
    );
    assert!(client(false, false, true).select("webtransport").is_err());
    assert!(client(true, true, true).select("websocket").is_err());
}

#[test]
fn app_codes_round_trip() {
    for d in [Draft::D16, Draft::D17] {
        for code in [0, 0x1d, 0x1e, 0xff, u32::MAX] {
            let h = app_to_h3(d, code);
            assert_ne!((h - 0x21) % 0x1f, 0, "a GREASE codepoint");
            assert_eq!(h3_to_app(d, h), Some(code));
        }
    }
    assert_eq!(app_to_h3(Draft::D17, 0), 0x52e4a40fa8db);
    assert_eq!(app_to_h3(Draft::D17, u32::MAX), 0x52e5ac983162);
    // Draft-02 codes are 8 bits.
    assert_eq!(app_to_h3(Draft::D02, 0x100), app_to_h3(Draft::D02, 0xff));
    assert_eq!(app_to_h3(Draft::D02, 0xff), 0x52e4a40fa9e2);
    assert_eq!(h3_to_app(Draft::D02, 0x52e4a40fa9e3), None);
    // Below the range, above it, and the reserved codepoint inside it.
    assert_eq!(h3_to_app(Draft::D17, 0x100), None);
    assert_eq!(h3_to_app(Draft::D17, 0x52e5ac983163), None);
    let grease = 0x52e4a40fa8db + 0x1e;
    assert_eq!((grease - 0x21) % 0x1f, 0);
    assert_eq!(h3_to_app(Draft::D17, grease), None);
}

#[test]
fn close_capsule_needs_more_until_complete() {
    let c = Capsule::Close {
        code: 7,
        reason: "bye".into(),
    };
    let mut out = Vec::new();
    c.encode(&mut out);
    assert_eq!(out, [0x68, 0x43, 0x07, 0, 0, 0, 7, b'b', b'y', b'e']);
    for n in 0..out.len() {
        assert!(Capsule::decode(&out[..n]).unwrap().is_none(), "prefix {n}");
    }
    let len = out.len();
    out.push(0xaa);
    assert_eq!(Capsule::decode(&out).unwrap(), Some((c, len)));
}

#[test]
fn drain_and_unknown_capsules_are_skippable() {
    let mut out = Vec::new();
    Capsule::Drain.encode(&mut out);
    assert_eq!(
        Capsule::decode(&out).unwrap(),
        Some((Capsule::Drain, out.len()))
    );
    assert_eq!(
        Capsule::decode(&[0x21, 0x02, 1, 2]).unwrap(),
        Some((Capsule::Unknown, 4))
    );
    // A declared length of 16 KiB + 1 is refused before it is buffered.
    assert_eq!(
        Capsule::decode(&[0x21, 0x80, 0x00, 0x40, 0x01])
            .unwrap_err()
            .code,
        0x107
    );
}

#[test]
fn long_reason_is_cut_at_a_char_boundary() {
    let mut out = Vec::new();
    Capsule::Close {
        code: 0,
        reason: "\u{e9}".repeat(600),
    }
    .encode(&mut out);
    let Some((Capsule::Close { reason, .. }, _)) = Capsule::decode(&out).unwrap() else {
        panic!("not a close capsule");
    };
    assert_eq!(reason, "\u{e9}".repeat(512));
}
