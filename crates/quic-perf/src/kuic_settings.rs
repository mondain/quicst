//! The settings kuic is benchmarked with: our engine's windows and stream limit, and the same
//! congestion controller. The path MTU ceiling (1452) is already both stacks' default.

use kuic::transport;
use std::num::NonZeroU64;
use std::sync::Arc;

/// Apply the matched settings to `t`. `cc` is `QUIC_PERF_CC`; returns the controller chosen.
/// kuic has no NewReno (our engine's default), so comparisons run both on CUBIC or BBR.
pub fn apply(t: &mut transport::Config, cc: Option<&str>) -> Result<&'static str, String> {
    let ours = quicst_proto::Config::default();
    t.limits.receive_window = NonZeroU64::new(ours.initial_max_data);
    t.limits.stream_receive_window = NonZeroU64::new(ours.initial_max_stream_data);
    t.limits.max_streams = NonZeroU64::new(ours.initial_max_streams_bidi);
    Ok(match cc {
        None | Some("" | "cubic") => {
            t.congestion = Arc::new(kongest::cubic::Config::default());
            "cubic"
        }
        Some("bbr") => {
            t.congestion = Arc::new(kongest::bbr3::Config::default());
            "bbr3"
        }
        Some(other) => {
            return Err(format!(
                "kuic has no congestion controller {other:?}: set QUIC_PERF_CC to cubic or bbr"
            ));
        }
    })
}
