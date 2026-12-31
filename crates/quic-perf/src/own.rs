//! The perf protocol on our own engine (`quicst-proto`) over a plain UDP socket.
//!
//! Same wire behaviour as the kuic-based [`crate::Server`] and [`crate::Client`], so results
//! from the two backends are comparable and both can be pointed at picoquic and msquic.

use crate::paths::{Action, PathOptions, Paths};
use crate::{CHUNK, ClientConfig, Report, ZEROS};
use quicst_harness::certs::Identity;
use quicst_proto::default_provider;
use quicst_proto::{Config, Dir, Endpoint, Event, Handle};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant as Wall};

#[derive(Debug)]
struct AcceptAny(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

use quicst_driver::{DGRAM_ROOM, Driver};

/// `QUIC_PERF_KU_INTERVAL=n` starts a key update every n packets (default: the engine's).
fn key_update_interval() -> u64 {
    std::env::var("QUIC_PERF_KU_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(Config::default().key_update_interval)
}

/// `QUIC_PERF_CC=newreno|cubic|bbr` picks the congestion controller (default NewReno).
fn congestion_control() -> quicst_proto::CongestionControl {
    use quicst_proto::CongestionControl as Cc;
    match std::env::var("QUIC_PERF_CC").as_deref() {
        Ok("cubic") => Cc::Cubic,
        Ok("bbr") => Cc::Bbr,
        _ => Cc::NewReno,
    }
}

/// Datagram size ceiling for path MTU probing; `QUIC_PERF_MTU` raises it (up to `DGRAM_ROOM`).
fn max_mtu() -> usize {
    std::env::var("QUIC_PERF_MTU")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(Config::default().max_mtu, |n: usize| {
            n.clamp(1200, DGRAM_ROOM)
        })
}

// ---- server -------------------------------------------------------------------------------

struct Request {
    header: [u8; 8],
    header_len: usize,
    response: Option<u64>,
    got_fin: bool,
    sent: u64,
}

/// Counters a server reports.
#[derive(Default, Debug, Clone, Copy)]
pub struct ServerStats {
    pub completed: u64,
    pub unsupported: u64,
    pub malformed: u64,
}

/// Serve the perf protocol on `bind` forever, on `workers` threads sharing the port
/// (`SO_REUSEPORT`, steered by connection ID) when `workers` is above 1.
/// `max_paths` network paths are allowed on a connection, and `actions` are done on each.
pub fn run_server(
    bind: SocketAddr,
    verbose: bool,
    workers: usize,
    max_paths: u32,
    actions: &[Action],
) -> Result<(), String> {
    let id = Identity::self_signed(&["localhost"]).map_err(|e| e.to_string())?;
    let mut tls = rustls::ServerConfig::builder_with_provider(default_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(vec![id.cert], id.key)
        .map_err(|e| e.to_string())?;
    tls.alpn_protocols = vec![crate::ALPN.as_bytes().to_vec()];
    let tls = Arc::new(tls);
    if workers <= 1 {
        let drv = Driver::bind(bind).map_err(|e| e.to_string())?;
        return serve_loop(drv, tls, verbose, None, max_paths, actions);
    }
    let drivers = Driver::bind_group(bind, workers).map_err(|e| e.to_string())?;
    let mut handles = vec![];
    for (i, drv) in drivers.into_iter().enumerate() {
        let (tls, actions) = (tls.clone(), actions.to_vec());
        handles.push(std::thread::spawn(move || {
            serve_loop(
                drv,
                tls,
                verbose && i == 0,
                Some(i as u8),
                max_paths,
                &actions,
            )
        }));
    }
    for h in handles {
        h.join().map_err(|_| "worker panicked".to_string())??;
    }
    Ok(())
}

fn serve_loop(
    mut drv: Driver,
    tls: Arc<rustls::ServerConfig>,
    verbose: bool,
    shard: Option<u8>,
    max_paths: u32,
    actions: &[Action],
) -> Result<(), String> {
    let cfg = {
        let mut c = Config::default();
        c.initial_max_streams_bidi = 1000;
        c.initial_max_streams_uni = 100;
        c.max_datagram_frame_size = None;
        c.max_mtu = max_mtu();
        c.key_update_interval = key_update_interval();
        c.congestion_control = congestion_control();
        c.cid_shard = shard;
        c.max_paths = max_paths;
        c
    };
    let mut ep = Endpoint::new(cfg, Some(tls));
    // QUIC_PERF_RETRY=1: make every client prove its address with a Retry first.
    ep.set_retry(std::env::var_os("QUIC_PERF_RETRY").is_some());
    eprintln!(
        "listening on {}",
        drv.local_addr().map_err(|e| e.to_string())?
    );
    #[cfg(feature = "heap-stats")]
    let mut last_heap = Wall::now();
    let mut conns: HashMap<Handle, BTreeMap<u64, Request>> = HashMap::new();
    // Only with actions: what an idle connection costs is measured with this server.
    let mut paths: HashMap<Handle, Paths> = HashMap::new();
    let mut stats = ServerStats::default();
    loop {
        let mut busy = drv.pump(&mut ep).map_err(|e| e.to_string())?;
        while let Some(h) = ep.accept() {
            conns.insert(h, Default::default());
            if verbose {
                eprintln!("connection {h:?} accepted");
            }
        }
        let now = drv.now();
        for h in ep.handles() {
            let Some(c) = ep.connection(h) else { continue };
            let reqs = conns.entry(h).or_default();
            let mut paths = (!actions.is_empty()).then(|| {
                let new = || Paths::accepted(actions);
                paths.entry(h).or_insert_with(new)
            });
            let before = stats.completed;
            busy |= serve(c, reqs, &mut stats, paths.as_deref_mut());
            if let Some(p) = paths {
                p.step(c, now)?;
            }
            if verbose && stats.completed != before {
                let st = c.stats();
                eprintln!(
                    "connection {h:?} request done: sent={} lost={} dgrams_in={} rtt={:?} cwnd={} ecn={:?} ce={}",
                    st.packets_sent,
                    st.packets_lost,
                    st.datagrams_recv,
                    c.rtt(),
                    c.congestion_window(),
                    c.ecn_status(),
                    c.ecn_ce_marks()
                );
            }
        }
        for h in ep.reap_closed() {
            conns.remove(&h);
            paths.remove(&h);
            if verbose {
                eprintln!(
                    "connection {h:?} closed (served={} unsupported={} malformed={})",
                    stats.completed, stats.unsupported, stats.malformed
                );
            }
        }
        busy |= drv.pump(&mut ep).map_err(|e| e.to_string())?;
        #[cfg(feature = "heap-stats")]
        if verbose && last_heap.elapsed() >= Duration::from_secs(1) {
            last_heap = Wall::now();
            let rss_kb = std::fs::read_to_string("/proc/self/statm")
                .ok()
                .and_then(|t| {
                    t.split_whitespace()
                        .nth(1)
                        .and_then(|v| v.parse::<usize>().ok())
                })
                .map_or(0, |pages| pages * 4);
            eprintln!(
                "HEAP live={} B rss={} kB conns={}",
                crate::heap::live(),
                rss_kb,
                conns.len()
            );
        }
        if !busy {
            // Sleep in the kernel until a datagram arrives or the next timer is due, instead of a
            // fixed 50 us nap that leaves the pipe idle after every window of acknowledgements.
            let _ = drv.wait(&ep, Some(Duration::from_millis(1)));
        }
    }
}

/// Most bytes written to one stream before looking at the network again: a full stream buffer.
const MAX_TURN_BYTES: u64 = 4 << 20;

/// One buffer of zeros every response shares: the stream references it instead of copying it, as a
/// relay would hand one received object to every subscriber.
fn shared_zeros() -> &'static quicst_proto::SharedBytes {
    static Z: std::sync::OnceLock<quicst_proto::SharedBytes> = std::sync::OnceLock::new();
    Z.get_or_init(|| std::sync::Arc::new(ZEROS[..CHUNK].to_vec()))
}

fn serve(
    c: &mut quicst_proto::Connection,
    reqs: &mut BTreeMap<u64, Request>,
    stats: &mut ServerStats,
    mut paths: Option<&mut Paths>,
) -> bool {
    let mut progress = false;
    while let Some(e) = c.poll_event() {
        progress = true;
        if let Some(p) = &mut paths {
            p.on_event(&e);
        }
        if let Event::StreamOpened(id) = e {
            reqs.insert(
                id,
                Request {
                    header: [0; 8],
                    header_len: 0,
                    response: None,
                    got_fin: false,
                    sent: 0,
                },
            );
        }
    }
    let mut done = vec![];
    let mut buf = [0u8; 16 * 1024];
    for (&id, req) in reqs.iter_mut() {
        while !req.got_fin {
            match c.stream_read(id, &mut buf) {
                Ok((n, fin)) => {
                    progress |= n > 0 || fin;
                    let take = (8 - req.header_len).min(n);
                    req.header[req.header_len..req.header_len + take].copy_from_slice(&buf[..take]);
                    req.header_len += take;
                    req.got_fin = fin;
                    if req.header_len == 8 && req.response.is_none() {
                        req.response = Some(u64::from_be_bytes(req.header));
                    }
                    if n == 0 {
                        break;
                    }
                }
                Err(_) => {
                    done.push(id);
                    break;
                }
            }
        }
        if done.last() == Some(&id) {
            continue;
        }
        if req.got_fin && req.header_len < 8 {
            let _ = c.stream_reset(id, 2);
            stats.malformed += 1;
            done.push(id);
            continue;
        }
        let Some(response) = req.response else {
            continue;
        };
        if response >> 32 >= 0xFFFF_FFFD && response >> 32 != 0xFFFF_FFFF {
            let _ = c.stream_reset(id, 1);
            stats.unsupported += 1;
            done.push(id);
            continue;
        }
        if !req.got_fin {
            continue;
        }
        // A closing connection takes and discards any number of bytes, so an endless response (a
        // timed download the client has ended) would never fill it: write a bounded amount a turn.
        let turn_end = response.min(req.sent.saturating_add(MAX_TURN_BYTES));
        while req.sent < turn_end {
            let n = ((turn_end - req.sent).min(CHUNK as u64)) as usize;
            match c.stream_write_shared(id, shared_zeros(), 0, n) {
                Ok(0) => break,
                Ok(k) => {
                    req.sent += k as u64;
                    progress = true;
                }
                Err(_) => {
                    done.push(id);
                    break;
                }
            }
        }
        if done.last() != Some(&id) && req.sent == response {
            let _ = c.stream_finish(id);
            stats.completed += 1;
            done.push(id);
            progress = true;
        }
    }
    for id in done {
        reqs.remove(&id);
    }
    progress
}

// ---- client -------------------------------------------------------------------------------

struct Flight {
    id: u64,
    header: [u8; 8],
    header_sent: usize,
    post_left: u64,
    fin_sent: bool,
    rx: u64,
    started: Wall,
}

/// Run the client workload on our engine.
pub fn run_client(cfg: ClientConfig, opts: &PathOptions) -> Result<Report, String> {
    let provider = default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![crate::ALPN.as_bytes().to_vec()];
    let ccfg = {
        let mut c = Config::default();
        c.max_mtu = max_mtu();
        c.key_update_interval = key_update_interval();
        c.congestion_control = congestion_control();
        c.max_datagram_frame_size = None;
        c.max_paths = opts.max_paths.max(1);
        c
    };
    let mut ep = Endpoint::new(ccfg, None);
    let any: SocketAddr = if cfg.remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    let mut drv = match &opts.local {
        Some(l) => Driver::bind_on(SocketAddr::new(l.addr, 0), l.interface.as_deref()),
        None => Driver::bind(any),
    }
    .map_err(|e| e.to_string())?;
    let mut paths = Paths::new(opts, &mut drv)?;
    let start = Wall::now();
    let name = ServerName::try_from(cfg.server_name.clone()).map_err(|e| e.to_string())?;
    let h = ep
        .connect(drv.now(), cfg.remote, Arc::new(tls), name)
        .map_err(|e| e.to_string())?;
    let mut report = Report::default();
    let mut flights: Vec<Flight> = vec![];
    let mut launched = 0u64;
    let mut connected = false;
    let mut began: Option<Wall> = None;
    let hard_stop = Wall::now() + Duration::from_secs(600);
    let mut buf = vec![0u8; 64 * 1024];
    let mut heard = Wall::now();
    let mut closed_ids: BTreeSet<u64> = BTreeSet::new();
    loop {
        if Wall::now() > hard_stop {
            return Err("gave up after 600s".into());
        }
        let mut busy = drv.pump(&mut ep).map_err(|e| e.to_string())?;
        let now = drv.now();
        let Some(c) = ep.connection(h) else { break };
        while let Some(e) = c.poll_event() {
            busy = true;
            paths.on_event(&e);
            match e {
                Event::Connected => {
                    connected = true;
                    report.connect_time = start.elapsed();
                    began = Some(Wall::now());
                }
                Event::Closed(r) => {
                    if !connected
                        || launched < cfg.count.unwrap_or(0)
                            && flights.len() + report.completed as usize != 0
                    {
                        report.failed = Some(format!("connection closed: {r:?}"));
                    }
                    return Ok(finish(report, began));
                }
                _ => {}
            }
        }
        if connected {
            let began_at = began.unwrap();
            paths.step(c, now)?;
            // Launch new requests.
            loop {
                let due = |i: Duration| began_at.elapsed() >= i.mul_f64(launched as f64);
                let more = flights.len() < cfg.streams
                    && opts.interval.is_none_or(due)
                    && cfg.count.is_none_or(|n| launched < n)
                    && cfg.duration.is_none_or(|d| began_at.elapsed() < d);
                if !more {
                    break;
                }
                let Some(id) = c.open_stream(Dir::Bi) else {
                    break;
                };
                flights.push(Flight {
                    id,
                    header: cfg.down.to_be_bytes(),
                    header_sent: 0,
                    post_left: cfg.up,
                    fin_sent: false,
                    rx: 0,
                    started: Wall::now(),
                });
                launched += 1;
                busy = true;
            }
            let mut finished = vec![];
            let awaited = !flights.is_empty();
            let before = (report.bytes_down, report.completed);
            for f in flights.iter_mut() {
                // Send: header, then post data, then FIN.
                while f.header_sent < 8 {
                    match c.stream_write(f.id, &f.header[f.header_sent..]) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            f.header_sent += n;
                            busy = true;
                        }
                    }
                }
                while f.header_sent == 8 && f.post_left > 0 {
                    let n = f.post_left.min(CHUNK as u64) as usize;
                    match c.stream_write(f.id, &ZEROS[..n]) {
                        Ok(0) | Err(_) => break,
                        Ok(k) => {
                            f.post_left -= k as u64;
                            report.bytes_up += k as u64;
                            busy = true;
                        }
                    }
                }
                if f.header_sent == 8 && f.post_left == 0 && !f.fin_sent {
                    let _ = c.stream_finish(f.id);
                    f.fin_sent = true;
                }
                // Receive.
                loop {
                    match c.stream_read(f.id, &mut buf) {
                        Ok((n, fin)) => {
                            f.rx += n as u64;
                            report.bytes_down += n as u64;
                            busy |= n > 0;
                            if fin {
                                if f.rx == cfg.down {
                                    report.completed += 1;
                                    report.latencies.push(f.started.elapsed());
                                } else {
                                    report.errors += 1;
                                }
                                finished.push(f.id);
                                break;
                            }
                            if n == 0 {
                                break;
                            }
                        }
                        Err(_) => {
                            report.errors += 1;
                            finished.push(f.id);
                            break;
                        }
                    }
                }
            }
            // The time from one response byte to the next, or to the last look while none came.
            if !awaited || before != (report.bytes_down, report.completed) {
                heard = Wall::now();
            } else {
                report.longest_gap = report.longest_gap.max(heard.elapsed());
            }
            for id in finished {
                flights.retain(|f| f.id != id);
                closed_ids.insert(id);
            }
            let out_of_work = cfg.count.is_some_and(|n| launched >= n)
                || cfg.duration.is_some_and(|d| began_at.elapsed() >= d);
            if out_of_work && flights.is_empty() {
                report.elapsed = began_at.elapsed();
                paths.finish(c)?;
                let now = drv.now();
                c.close(now, 0, "done");
                // Give the CONNECTION_CLOSE a chance to leave.
                let _ = drv.pump(&mut ep);
                report.latencies.sort();
                return Ok(report);
            }
        }
        if !busy {
            // Sleep in the kernel until a datagram arrives or the next timer is due, instead of a
            // fixed 50 us nap that leaves the pipe idle after every window of acknowledgements.
            let _ = drv.wait(&ep, Some(Duration::from_millis(1)));
        }
    }
    Err("connection vanished".into())
}

fn finish(mut r: Report, began: Option<Wall>) -> Report {
    if let Some(b) = began {
        r.elapsed = b.elapsed();
    }
    r.latencies.sort();
    r
}

/// Open `conns` connections to `remote`, wait until every handshake completes, print
/// `ESTABLISHED <n>` on stdout (so a script can sample the server), then hold them idle for
/// `hold` and close. Used to measure a server's memory per idle connection.
pub fn run_idle(
    remote: SocketAddr,
    server_name: &str,
    conns: usize,
    streams_per_conn: usize,
    hold: Duration,
) -> Result<(), String> {
    let provider = default_provider();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![crate::ALPN.as_bytes().to_vec()];
    let tls = Arc::new(tls);
    let cfg = {
        let mut c = Config::default();
        c.max_datagram_frame_size = None;
        c.max_idle_timeout = Duration::from_secs(120);
        c
    };
    let mut ep = Endpoint::new(cfg, None);
    let any: SocketAddr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .unwrap();
    let mut drv = Driver::bind(any).map_err(|e| e.to_string())?;
    let start = Wall::now();
    let name = ServerName::try_from(server_name.to_string()).map_err(|e| e.to_string())?;
    let mut handles = Vec::with_capacity(conns);
    let mut connected = 0usize;
    let mut launched = 0usize;
    let deadline = Wall::now() + Duration::from_secs(120);
    // Start connections in small batches so the server's accept queue and our socket buffers keep up.
    while connected < conns {
        if Wall::now() > deadline {
            return Err(format!("only {connected}/{conns} connections established"));
        }
        while launched < conns && launched < connected + 50 {
            handles.push(
                ep.connect(drv.now(), remote, tls.clone(), name.clone())
                    .map_err(|e| e.to_string())?,
            );
            launched += 1;
        }
        let busy = drv.pump(&mut ep).map_err(|e| e.to_string())?;
        for h in &handles {
            if let Some(c) = ep.connection(*h) {
                while let Some(e) = c.poll_event() {
                    match e {
                        Event::Connected => connected += 1,
                        Event::Closed(r) => {
                            return Err(format!("connection closed during handshake: {r:?}"));
                        }
                        _ => {}
                    }
                }
            }
        }
        if !busy {
            // Sleep in the kernel until a datagram arrives or the next timer is due, instead of a
            // fixed 50 us nap that leaves the pipe idle after every window of acknowledgements.
            let _ = drv.wait(&ep, Some(Duration::from_millis(1)));
        }
    }
    println!(
        "ESTABLISHED {connected} in {:.3}s",
        start.elapsed().as_secs_f64()
    );
    use std::io::Write;
    let _ = std::io::stdout().flush();
    // Optionally open streams and leave each one half-written (4 of the 8 header bytes), so
    // the server holds an open, idle stream for each.
    if streams_per_conn > 0 {
        sleep(Duration::from_millis(1500)); // let the caller take its connection-only sample
        let mut opened = 0usize;
        for h in &handles {
            if let Some(c) = ep.connection(*h) {
                for _ in 0..streams_per_conn {
                    let id = c
                        .open_stream(quicst_proto::Dir::Bi)
                        .ok_or("peer stream limit reached")?;
                    c.stream_write(id, &[0, 0, 0, 0])
                        .map_err(|e| format!("{e:?}"))?;
                    opened += 1;
                }
            }
        }
        let settle = Wall::now() + Duration::from_millis(500);
        while Wall::now() < settle {
            let busy = drv.pump(&mut ep).map_err(|e| e.to_string())?;
            if !busy {
                sleep(Duration::from_micros(200));
            }
        }
        println!("STREAMS {opened}");
        let _ = std::io::stdout().flush();
    }
    let until = Wall::now() + hold;
    while Wall::now() < until {
        let busy = drv.pump(&mut ep).map_err(|e| e.to_string())?;
        if !busy {
            sleep(Duration::from_millis(1));
        }
    }
    Ok(())
}
