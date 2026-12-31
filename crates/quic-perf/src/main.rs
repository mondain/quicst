//! `quic-perf`: a perf-protocol (ALPN `perf`) server and client on kuic.
//!
//! The kuic engine runs on kuic's own socket layer (GSO, GRO), with our engine's windows and
//! the controller `QUIC_PERF_CC` names (CUBIC when unset). `QUIC_PERF_MAX_SEGS=1` turns GSO off
//! for either engine.

use std::net::{SocketAddr, ToSocketAddrs};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use quicst_harness::certs::Identity;
use quicst_harness::tls::{self, Trust};
use quicst_harness::{BatchedUdpEndpoint, Node};
use quicst_perf::paths::{Action, PathOptions};
use quicst_perf::{ALPN, Client, ClientConfig, Server, kuic_settings};

const USAGE: &str = "\
usage:
  quic-perf server [--engine kuic|own] [--bind ADDR] [--verbose 1] [--workers N (own)]   (default 0.0.0.0:4433)
  quic-perf client [--engine kuic|own] --target HOST:PORT [--name SNI] [--streams N]
                   [--up BYTES] [--down BYTES] (--count N | --duration SECS) [--interval MS (own)]

Several network paths (own engine):
  --max-paths N                         allow N paths; client and server
  --local IP[%INTERFACE]                client: where the first socket is bound; needed with --path
  --path IP[%INTERFACE][,backup]        client: open another path from there; repeatable
  --at MS:down:ID, --at MS:abandon:ID   give up on a path that long after connecting; repeatable
--interval launches a request every MS milliseconds, at most --streams at once.

--engine own runs on this project's own QUIC engine (quicst-proto); kuic is the default.
QUIC_PERF_CC=cubic|bbr picks the congestion controller (kuic: CUBIC when unset; own: NewReno,
which kuic lacks). QUIC_PERF_MAX_SEGS=1 turns GSO off.
quic-perf client --target HOST:PORT --idle N [--hold SECS]  opens N idle connections (own engine) and
holds them, printing ESTABLISHED: used by tools/measure-idle.sh.

BYTES accepts k/m/g suffixes (powers of 1024). The client does not verify the server
certificate: it is a benchmark tool for throwaway servers.";

fn controller() -> Option<String> {
    std::env::var("QUIC_PERF_CC").ok()
}

/// `QUIC_PERF_MAX_SEGS`, read the same way our engine's driver reads it.
fn max_segments() -> usize {
    std::env::var("QUIC_PERF_MAX_SEGS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(usize::MAX)
}

fn parse_bytes(s: &str) -> Result<u64, String> {
    let (num, mult) = match s.chars().last() {
        Some('k' | 'K') => (&s[..s.len() - 1], 1u64 << 10),
        Some('m' | 'M') => (&s[..s.len() - 1], 1 << 20),
        Some('g' | 'G') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.parse::<u64>()
        .map(|n| n * mult)
        .map_err(|e| format!("bad size {s:?}: {e}"))
}

#[cfg(feature = "heap-stats")]
#[global_allocator]
static ALLOC: quicst_perf::heap::Counting = quicst_perf::heap::Counting;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    let (mode, rest) = args.split_first().ok_or("missing mode")?;
    let mut opts = std::collections::HashMap::new();
    let mut it = rest.iter();
    while let Some(flag) = it.next() {
        let key = flag
            .strip_prefix("--")
            .ok_or(format!("unexpected argument {flag:?}"))?;
        let val = it.next().ok_or(format!("--{key} needs a value"))?;
        // Those that may be given several times are kept one to a line.
        let several = matches!(key, "path" | "at");
        opts.entry(key.to_string())
            .and_modify(|v: &mut String| {
                *v = if several {
                    format!("{v}\n{val}")
                } else {
                    val.clone()
                }
            })
            .or_insert_with(|| val.clone());
    }
    match mode.as_str() {
        "server" => server(&opts),
        "client" => client(&opts),
        other => Err(format!("unknown mode {other:?}")),
    }
}

fn server(opts: &std::collections::HashMap<String, String>) -> Result<ExitCode, String> {
    if opts.get("engine").is_some_and(|e| e == "own") {
        let bind: SocketAddr = opts
            .get("bind")
            .map(String::as_str)
            .unwrap_or("0.0.0.0:4433")
            .parse()
            .map_err(|e| format!("bad --bind: {e}"))?;
        quicst_perf::own::run_server(
            bind,
            opts.get("verbose").is_some_and(|v| v != "0"),
            opts.get("workers")
                .and_then(|w| w.parse().ok())
                .unwrap_or(1),
            max_paths(opts)?,
            &actions(opts)?,
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    let bind: SocketAddr = opts
        .get("bind")
        .map(String::as_str)
        .unwrap_or("0.0.0.0:4433")
        .parse()
        .map_err(|e| format!("bad --bind: {e}"))?;
    let identity = Identity::self_signed(&["localhost"]).map_err(|e| e.to_string())?;
    let mut cfg = tls::server_config(identity, &[ALPN]).map_err(|e| e.to_string())?;
    kuic_settings::apply(&mut cfg.transport, controller().as_deref())?;
    let node = Node::server(cfg).map_err(|e| format!("{e:?}"))?;
    let mut ep = BatchedUdpEndpoint::bind(bind, node, max_segments()).map_err(|e| e.to_string())?;
    eprintln!(
        "listening on {}",
        ep.local_addr().map_err(|e| e.to_string())?
    );
    let mut server = Server::new();
    let verbose = opts.get("verbose").is_some_and(|v| v != "0");
    let mut seen: std::collections::HashMap<_, bool> = std::collections::HashMap::new();
    loop {
        let busy = ep.poll().map_err(|e| e.to_string())?;
        if verbose {
            for h in ep.node.handles() {
                let failed = ep
                    .node
                    .connection(h)
                    .and_then(|c| c.error().map(|e| format!("{e:?}")));
                match (seen.get(&h).copied(), failed) {
                    (None, None) => {
                        eprintln!("connection {h:?} accepted");
                        seen.insert(h, false);
                    }
                    (None | Some(false), Some(err)) => {
                        eprintln!(
                            "connection {h:?} ended: {err} (served={} unsupported={} malformed={})",
                            server.completed, server.unsupported, server.malformed
                        );
                        seen.insert(h, true);
                    }
                    _ => {}
                }
            }
        }
        if !server.step(&mut ep.node) && !busy {
            ep.wait(Duration::from_millis(1))
                .map_err(|e| e.to_string())?;
        }
    }
}

fn max_paths(opts: &std::collections::HashMap<String, String>) -> Result<u32, String> {
    let n = opts.get("max-paths").map_or("1", String::as_str);
    n.parse().map_err(|e| format!("--max-paths: {e}"))
}

fn each<T: std::str::FromStr<Err = String>>(v: Option<&String>) -> Result<Vec<T>, String> {
    v.map_or("", String::as_str)
        .lines()
        .map(str::parse)
        .collect()
}

fn actions(opts: &std::collections::HashMap<String, String>) -> Result<Vec<Action>, String> {
    let mut a: Vec<Action> = each(opts.get("at"))?;
    a.sort_by_key(|a| a.at);
    Ok(a)
}

fn path_options(opts: &std::collections::HashMap<String, String>) -> Result<PathOptions, String> {
    let interval = opts.get("interval").map(|i| i.parse());
    Ok(PathOptions {
        max_paths: max_paths(opts)?,
        local: opts.get("local").map(|l| l.parse()).transpose()?,
        more: each(opts.get("path"))?,
        actions: actions(opts)?,
        interval: interval
            .transpose()
            .map_err(|e| format!("--interval: {e}"))?
            .map(Duration::from_millis),
    })
}

fn client(opts: &std::collections::HashMap<String, String>) -> Result<ExitCode, String> {
    let target = opts.get("target").ok_or("--target is required")?;
    let remote = target
        .to_socket_addrs()
        .map_err(|e| format!("cannot resolve {target}: {e}"))?
        .next()
        .ok_or("no address")?;
    let get = |k: &str, d: &str| opts.get(k).map(String::as_str).unwrap_or(d).to_string();
    if let Some(n) = opts.get("idle") {
        let n: usize = n.parse().map_err(|e| format!("--idle: {e}"))?;
        let hold: f64 = get("hold", "5")
            .parse()
            .map_err(|e| format!("--hold: {e}"))?;
        quicst_perf::own::run_idle(
            remote,
            &get("name", "localhost"),
            n,
            get("idle-streams", "0")
                .parse()
                .map_err(|e| format!("--idle-streams: {e}"))?,
            Duration::from_secs_f64(hold),
        )?;
        return Ok(ExitCode::SUCCESS);
    }
    let cfg = ClientConfig {
        remote,
        server_name: get("name", "localhost"),
        streams: get("streams", "1")
            .parse()
            .map_err(|e| format!("--streams: {e}"))?,
        up: parse_bytes(&get("up", "0"))?,
        down: parse_bytes(&get("down", "0"))?,
        count: opts
            .get("count")
            .map(|c| c.parse().map_err(|e| format!("--count: {e}")))
            .transpose()?,
        duration: opts
            .get("duration")
            .map(|d| {
                d.parse::<f64>()
                    .map(Duration::from_secs_f64)
                    .map_err(|e| format!("--duration: {e}"))
            })
            .transpose()?,
    };
    if cfg.count.is_none() && cfg.duration.is_none() {
        return Err("give --count or --duration".into());
    }
    if opts.get("engine").is_some_and(|e| e == "own") {
        let r = quicst_perf::own::run_client(cfg, &path_options(opts)?)?;
        return Ok(print_report(&r));
    }
    let mut tls = tls::client_config(Trust::Insecure, &[ALPN]).map_err(|e| e.to_string())?;
    kuic_settings::apply(&mut tls.transport, controller().as_deref())?;
    let any: SocketAddr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    let node = Node::client().map_err(|e| format!("{e:?}"))?;
    let mut ep = BatchedUdpEndpoint::bind(any, node, max_segments()).map_err(|e| e.to_string())?;
    let mut client = Client::new(cfg, tls);

    let hard_stop = Instant::now() + Duration::from_secs(600);
    while !client.is_done() {
        if Instant::now() > hard_stop {
            return Err("gave up after 600s".into());
        }
        let busy = ep.poll().map_err(|e| e.to_string())?;
        if !client.step(&mut ep.node) && !busy {
            ep.wait(Duration::from_millis(1))
                .map_err(|e| e.to_string())?;
        }
    }
    // Let the CONNECTION_CLOSE leave.
    ep.poll().map_err(|e| e.to_string())?;

    Ok(print_report(client.report()))
}

fn print_report(r: &quicst_perf::Report) -> ExitCode {
    println!(
        "completed={} errors={} elapsed={:.3}s",
        r.completed,
        r.errors,
        r.elapsed.as_secs_f64()
    );
    println!("bytes_up={} bytes_down={}", r.bytes_up, r.bytes_down);
    println!(
        "goodput={:.1} Mbps  requests={:.1}/s  connect={:.1} ms",
        r.goodput_mbps(),
        r.requests_per_sec(),
        r.connect_time.as_secs_f64() * 1e3
    );
    for (label, p) in [("p50", 0.5), ("p95", 0.95), ("p99", 0.99), ("max", 1.0)] {
        if let Some(d) = r.percentile(p) {
            println!("{label}={:.2} ms", d.as_secs_f64() * 1e3);
        }
    }
    println!("longest_gap={:.2} ms", r.longest_gap.as_secs_f64() * 1e3);
    if let Some(why) = &r.failed {
        eprintln!("FAILED: {why}");
        return ExitCode::FAILURE;
    }
    if r.errors == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
