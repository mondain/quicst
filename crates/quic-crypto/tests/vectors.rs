use quicst_crypto::{Secret, Side, Suite, TAG_LEN, initial_keys, keys_from_secret};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

const DCID: &str = "8394c8f03e515708";

#[test]
fn rfc9001_a1_initial_secrets() {
    let (c_send, s_recv) = initial_keys(&hex(DCID), Side::Client);
    assert_eq!(
        c_send.secret.as_slice(),
        hex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea")
    );
    assert_eq!(
        s_recv.secret.as_slice(),
        hex("3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b")
    );
    // Server's view is the mirror image.
    let (s_send, c_recv) = initial_keys(&hex(DCID), Side::Server);
    assert_eq!(s_send.secret.as_slice(), s_recv.secret.as_slice());
    assert_eq!(c_recv.secret.as_slice(), c_send.secret.as_slice());
}

#[test]
fn rfc9001_a2_header_protection_mask() {
    // Client Initial: the sample from the ciphertext and the mask it must produce.
    let (client, _) = initial_keys(&hex(DCID), Side::Client);
    let mask = client
        .header
        .mask(&hex("d1b1c98dd7689fb8ec11d242b123dc9b"))
        .unwrap();
    assert_eq!(mask.to_vec(), hex("437b9aec36"));
}

#[test]
fn rfc9001_a2_protects_the_header_as_in_the_rfc() {
    let (client, _) = initial_keys(&hex(DCID), Side::Client);
    // Header with packet number 2 in 4 bytes, then a payload stand-in. The sample is taken
    // from the packet itself, so the RFC's exact bytes only come out with the RFC's payload;
    // here we check the transformation is its own inverse and flips only what it should.
    let mut pkt = vec![0u8; 1200];
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    pkt[..header.len()].copy_from_slice(&header);
    let pn_offset = 18;
    let original = pkt.clone();
    client.header.protect(&mut pkt, pn_offset).unwrap();
    assert_ne!(pkt[0], original[0]);
    assert_eq!(
        pkt[0] & 0xf0,
        original[0] & 0xf0,
        "high nibble of a long header is not protected"
    );
    assert_eq!(&pkt[1..pn_offset], &original[1..pn_offset]);
    let pn_len = client.header.unprotect(&mut pkt, pn_offset).unwrap();
    assert_eq!(pn_len, 4);
    assert_eq!(pkt, original);
}

#[test]
fn seal_open_round_trip_every_suite_and_tamper_detection() {
    for suite in [
        Suite::Aes128GcmSha256,
        Suite::Aes256GcmSha384,
        Suite::ChaCha20Poly1305Sha256,
    ] {
        let secret = vec![0x42u8; suite.hash_len()];
        let a = keys_from_secret(suite, Secret::new(&secret));
        let b = keys_from_secret(suite, Secret::new(&secret));
        let header = hex("c300000001088394c8f03e5157080000449e00000007");
        let payload = b"the quick brown fox jumps over the lazy dog, repeatedly".to_vec();
        let mut pkt = vec![0u8; header.len() + payload.len() + TAG_LEN];
        pkt[..header.len()].copy_from_slice(&header);
        pkt[header.len()..header.len() + payload.len()].copy_from_slice(&payload);
        let n = a
            .packet
            .seal_in_place(7, &mut pkt, header.len(), payload.len())
            .unwrap();
        assert_eq!(n, pkt.len());
        a.header.protect(&mut pkt, 18).unwrap();

        // wire image differs from plaintext
        assert_ne!(
            &pkt[header.len()..header.len() + payload.len()],
            &payload[..]
        );

        let mut rx = pkt.clone();
        assert_eq!(b.header.unprotect(&mut rx, 18).unwrap(), 4);
        let len = b.packet.open_in_place(7, &mut rx, header.len()).unwrap();
        assert_eq!(
            &rx[header.len()..header.len() + len],
            &payload[..],
            "{suite:?}"
        );

        // wrong packet number, flipped ciphertext bit, flipped header bit and truncation all fail
        let mut bad = pkt.clone();
        b.header.unprotect(&mut bad, 18).unwrap();
        assert!(
            b.packet
                .open_in_place(8, &mut bad.clone(), header.len())
                .is_err()
        );
        let mut flipped = bad.clone();
        flipped[header.len() + 3] ^= 1;
        assert!(
            b.packet
                .open_in_place(7, &mut flipped, header.len())
                .is_err()
        );
        let mut hdr = bad.clone();
        hdr[2] ^= 1;
        assert!(b.packet.open_in_place(7, &mut hdr, header.len()).is_err());
        assert!(
            b.packet
                .open_in_place(7, &mut bad[..header.len() + 8], header.len())
                .is_err()
        );
    }
}

#[test]
fn key_update_changes_packet_key_but_not_header_key() {
    let suite = Suite::Aes128GcmSha256;
    let k0 = keys_from_secret(suite, Secret::new(&[1u8; 32]));
    let hp_before = k0.header.mask(&[7u8; 16]).unwrap();
    // The caller moves the header key into the next generation (it does not change).
    let k0_secret_before = k0.secret.as_slice().to_vec();
    let k1 = k0.next_generation();
    assert_ne!(k1.secret.as_slice(), &k0_secret_before[..]);
    assert_eq!(k1.header.mask(&[7u8; 16]).unwrap(), hp_before);

    // A packet sealed in phase 1 does not open under phase 0 keys.
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x40;
    pkt[..4].copy_from_slice(&[0x40, 1, 2, 3]);
    pkt[4..8].copy_from_slice(b"data");
    let n = k1.packet.seal_in_place(1, &mut pkt, 4, 4).unwrap();
    assert!(k0.packet.open_in_place(1, &mut pkt[..n], 4).is_err());
}

#[test]
fn limits_match_rfc9001_section_6_6() {
    assert_eq!(Suite::Aes128GcmSha256.confidentiality_limit(), 1 << 23);
    assert_eq!(Suite::Aes128GcmSha256.integrity_limit(), 1 << 52);
    assert_eq!(Suite::ChaCha20Poly1305Sha256.integrity_limit(), 1 << 36);
    assert_eq!(Suite::from_tls_id(0x1302), Some(Suite::Aes256GcmSha384));
    assert_eq!(Suite::from_tls_id(0x00ff), None);
}

/// The caller still needs the header, and a stateless reset token sits where the tag does, so a
/// failed open must leave both alone even if the library clears the ciphertext.
#[test]
fn a_failed_open_leaves_the_header_and_tag() {
    let (client, _) = initial_keys(&hex(DCID), Side::Client);
    let header = hex("c300000001088394c8f03e5157080000449e00000002");
    let mut pkt = header.clone();
    pkt.resize(header.len() + 64 + TAG_LEN, 0x5a);
    client
        .packet
        .seal_in_place(2, &mut pkt, header.len(), 64)
        .unwrap();
    let tag = pkt[header.len() + 64..].to_vec();
    pkt[header.len()] ^= 1;
    assert!(
        client
            .packet
            .open_in_place(2, &mut pkt, header.len())
            .is_err()
    );
    assert_eq!(&pkt[..header.len()], &header[..]);
    assert_eq!(&pkt[header.len() + 64..], &tag[..]);
}
