use quicst_wt::{Request, Response};

/// The field section inside one HEADERS frame.
fn section(frame: &[u8]) -> &[u8] {
    assert_eq!(frame[0], 0x01, "HEADERS");
    let (len, at) = if frame[1] < 0x40 {
        (usize::from(frame[1]), 2)
    } else {
        (
            usize::from(u16::from_be_bytes([frame[1], frame[2]]) & 0x3fff),
            3,
        )
    };
    assert_eq!(frame.len(), at + len);
    &frame[at..]
}

fn request() -> Request {
    {
        let mut c = Request::default();
        c.protocol = "webtransport-h3".into();
        c.scheme = "https".into();
        c.authority = "relay.example:4433".into();
        c.path = "/moq?x=1".into();
        c.origin = Some("https://player.example".into());
        c.protocols = vec!["moqt-18".into(), "a\"b\\c".into()];
        c
    }
}

#[test]
fn request_round_trip() {
    let mut out = Vec::new();
    request().encode(&mut out);
    assert_eq!(Request::decode(section(&out)).unwrap(), request());
}

#[test]
fn response_round_trip() {
    for r in [
        {
            let mut c = Response::default();
            c.status = 200;
            c.protocol = Some("moqt-18".into());
            c.d02 = true;
            c
        },
        {
            let mut c = Response::default();
            c.status = 404;
            c.protocol = None;
            c.d02 = false;
            c
        },
    ] {
        let mut out = Vec::new();
        r.encode(&mut out);
        assert_eq!(Response::decode(section(&out)).unwrap(), r);
    }
}

/// A section from literal (name, value) pairs, names and values under 127 bytes.
fn literal(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut s = vec![0, 0];
    for (n, v) in fields {
        if n.len() < 7 {
            s.push(0x20 | n.len() as u8);
        } else {
            s.extend_from_slice(&[0x27, (n.len() - 7) as u8]);
        }
        s.extend_from_slice(n.as_bytes());
        s.push(v.len() as u8);
        s.extend_from_slice(v.as_bytes());
    }
    s
}

const CONNECT: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":protocol", "webtransport"),
    (":scheme", "https"),
    (":authority", "h"),
    (":path", "/"),
];

#[test]
fn dynamic_table_reference_is_an_error() {
    // Indexed field line, dynamic table; then a nonzero Required Insert Count.
    assert_eq!(Request::decode(&[0, 0, 0x80]).unwrap_err().code, 0x200);
    assert_eq!(Request::decode(&[1, 0]).unwrap_err().code, 0x200);
}

#[test]
fn incomplete_connect_is_h3_message_error() {
    assert!(Request::decode(&literal(&CONNECT)).is_ok());
    for skip in 0..CONNECT.len() {
        let mut fields = CONNECT.to_vec();
        fields.remove(skip);
        assert_eq!(
            Request::decode(&literal(&fields)).unwrap_err().code,
            0x10e,
            "without {skip}"
        );
    }
    let mut get = CONNECT;
    get[0] = (":method", "GET");
    assert_eq!(Request::decode(&literal(&get)).unwrap_err().code, 0x10e);
}

fn offered(value: &str) -> Vec<String> {
    let mut fields = CONNECT.to_vec();
    fields.push(("wt-available-protocols", value));
    Request::decode(&literal(&fields)).unwrap().protocols
}

#[test]
fn protocol_list_parses_quoted_strings_and_ignores_parameters() {
    assert_eq!(
        offered(r#""moqt-18", "moqt-16";q=1;n="a,b""#),
        ["moqt-18", "moqt-16"]
    );
}

#[test]
fn malformed_protocol_list_is_treated_as_absent() {
    for bad in [
        "moqt-18",
        r#""moqt-18", 7"#,
        r#""open"#,
        r#""a","#,
        r#""a" "b""#,
    ] {
        assert_eq!(offered(bad), Vec::<String>::new(), "{bad}");
    }
}

#[test]
fn field_section_over_16_kib_is_refused() {
    let mut s = literal(&CONNECT);
    // Static entry 1 is ":path /": each line costs 32 + 5 + 1 bytes of the budget.
    s.extend(std::iter::repeat_n(0xc1, 500));
    assert_eq!(Request::decode(&s).unwrap_err().code, 0x107);
}
