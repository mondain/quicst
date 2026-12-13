//! Minimal perf server on our own engine, for binary-size comparison (see tools/measure-size.sh).
fn main() {
    let bind = "127.0.0.1:4433".parse().unwrap();
    if let Err(e) = quic_perf::own::run_server(bind, false, 1) {
        eprintln!("{e}");
    }
}
