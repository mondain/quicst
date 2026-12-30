//! What a Rust user of the C API crate can build from outside it.

use quicst_capi::QsConfig;

/// `QsConfig` is `#[non_exhaustive]`, so `default()` is how a caller gets one.
#[test]
fn a_default_config_is_what_qs_config_default_fills_in() {
    let c = QsConfig::default();
    assert_eq!(c.struct_size, std::mem::size_of::<QsConfig>());
    assert!(c.alpn.is_null());
    assert_eq!(c.use_preferred_addr, 1);
    assert!(c.idle_timeout_ms > 0);
}

/// The size of `qs_config` in the 0.5.1 header, on 64-bit systems.
#[cfg(target_pointer_width = "64")]
const V0_5_1: usize = 160;

/// A program built with an older header has room for that header's struct and no more.
#[cfg(target_pointer_width = "64")]
#[test]
fn qs_config_default_writes_no_more_than_an_old_caller_has() {
    let mut room = [0xAAAA_AAAA_AAAA_AAAAu64; 64];
    // SAFETY: the buffer is aligned and larger than any version of the struct.
    unsafe { quicst_capi::qs_config_default(room.as_mut_ptr().cast()) };
    assert_eq!(room[0] as usize, V0_5_1, "struct_size");
    let end = V0_5_1 / 8;
    assert!(room[end..].iter().all(|w| *w == 0xAAAA_AAAA_AAAA_AAAA));
    assert!(
        room[end - 1] != 0xAAAA_AAAA_AAAA_AAAA,
        "the last field is set"
    );
}

/// The end of the old struct was padding, which may hold anything: no new field may lie there.
#[cfg(target_pointer_width = "64")]
#[test]
fn new_config_fields_start_after_the_old_struct() {
    assert!(std::mem::offset_of!(QsConfig, max_paths) >= V0_5_1);
    assert!(std::mem::offset_of!(QsConfig, path_keep_alive_ms) >= V0_5_1);
}

#[test]
fn a_config_can_be_filled_up_to_any_size() {
    let full = QsConfig::default();
    assert_eq!((full.max_paths, full.path_keep_alive_ms), (1, 15_000));
    let mut c = QsConfig::default();
    c.max_paths = 9;
    c.path_keep_alive_ms = 9;
    let part = std::mem::offset_of!(QsConfig, path_keep_alive_ms);
    // SAFETY: `c` has room for `part` bytes.
    unsafe { quicst_capi::qs_config_init(&mut c, part) };
    assert_eq!(
        (c.struct_size, c.max_paths, c.path_keep_alive_ms),
        (part, 1, 9)
    );
}
