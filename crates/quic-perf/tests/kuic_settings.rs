//! kuic is compared under the settings our engine runs with.

use kuic::transport;

#[test]
fn kuic_gets_our_engines_windows_and_stream_limit() {
    let mut t = transport::Config::default();
    quicst_perf::kuic_settings::apply(&mut t, None).unwrap();
    let ours = quicst_proto::Config::default();
    assert_eq!(
        t.limits.receive_window.unwrap().get(),
        ours.initial_max_data
    );
    assert_eq!(
        t.limits.stream_receive_window.unwrap().get(),
        ours.initial_max_stream_data
    );
    assert_eq!(
        t.limits.max_streams.unwrap().get(),
        ours.initial_max_streams_bidi
    );
}

#[test]
fn the_controller_follows_quic_perf_cc() {
    let pick = |cc| quicst_perf::kuic_settings::apply(&mut transport::Config::default(), cc);
    assert_eq!(pick(None).unwrap(), "cubic");
    assert_eq!(pick(Some("cubic")).unwrap(), "cubic");
    assert_eq!(pick(Some("bbr")).unwrap(), "bbr3");
}

#[test]
fn a_controller_kuic_does_not_have_is_an_error_not_a_silent_substitute() {
    let mut t = transport::Config::default();
    assert!(quicst_perf::kuic_settings::apply(&mut t, Some("newreno")).is_err());
}
