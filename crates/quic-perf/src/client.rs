use std::net::SocketAddr;
use std::task::Poll;
use std::time::{Duration, Instant};

use bytes::Buf;
use kuic::VarInt;
use kuic::client;
use kuic::endpoint::ConnectionHandle;
use kuic::send::Options;
use kuic::stream::{Dir, Id as StreamId};
use quicst_harness::Node;

use crate::{CHUNK, ZEROS, waiter};

/// What a [`Client`] should do.
pub struct ClientConfig {
    pub remote: SocketAddr,
    pub server_name: String,
    /// Requests kept in flight at once.
    pub streams: usize,
    /// Bytes sent after the 8-byte header on each request.
    pub up: u64,
    /// Bytes the server must send back on each request.
    pub down: u64,
    /// Stop after this many requests, if set.
    pub count: Option<u64>,
    /// Stop launching after this long, if set. At least one of `count`/`duration` must be set.
    pub duration: Option<Duration>,
}

/// Outcome of a run.
#[derive(Debug, Default, Clone)]
pub struct Report {
    pub completed: u64,
    pub errors: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub elapsed: Duration,
    /// Per-request time from first write to server FIN, sorted ascending.
    pub latencies: Vec<Duration>,
    /// Longest time without a byte of a response while one was awaited (our engine only).
    pub longest_gap: Duration,
    pub connect_time: Duration,
    pub failed: Option<String>,
}

impl Report {
    pub fn goodput_mbps(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs == 0.0 {
            return 0.0;
        }
        (self.bytes_up + self.bytes_down) as f64 * 8.0 / secs / 1e6
    }

    pub fn requests_per_sec(&self) -> f64 {
        let secs = self.elapsed.as_secs_f64();
        if secs == 0.0 {
            0.0
        } else {
            self.completed as f64 / secs
        }
    }

    /// Latency at percentile `p` (0.0..=1.0).
    pub fn percentile(&self, p: f64) -> Option<Duration> {
        if self.latencies.is_empty() {
            return None;
        }
        let idx = ((self.latencies.len() as f64 - 1.0) * p).round() as usize;
        Some(self.latencies[idx])
    }
}

struct Flight {
    id: StreamId,
    header: [u8; 8],
    header_sent: usize,
    post_left: u64,
    fin_sent: bool,
    rx: u64,
    started: Instant,
}

/// Runs one connection's worth of batch requests.
pub struct Client {
    cfg: ClientConfig,
    tls: client::Config,
    handle: Option<ConnectionHandle>,
    flights: Vec<Flight>,
    launched: u64,
    began: Instant,
    started_at: Option<Instant>,
    report: Report,
    done: bool,
}

impl Client {
    pub fn new(cfg: ClientConfig, tls: client::Config) -> Self {
        assert!(
            cfg.count.is_some() || cfg.duration.is_some(),
            "need a count or a duration"
        );
        assert!(cfg.streams > 0);
        Self {
            cfg,
            tls,
            handle: None,
            flights: Vec::new(),
            launched: 0,
            began: Instant::now(),
            started_at: None,
            report: Report::default(),
            done: false,
        }
    }

    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The final report. Meaningful once [`Client::is_done`].
    pub fn report(&self) -> &Report {
        &self.report
    }

    fn should_launch(&self, now: Instant) -> bool {
        if let Some(count) = self.cfg.count
            && self.launched >= count
        {
            return false;
        }
        if let (Some(limit), Some(start)) = (self.cfg.duration, self.started_at)
            && now.duration_since(start) >= limit
        {
            return false;
        }
        true
    }

    fn fail(&mut self, why: String) {
        self.report.failed = Some(why);
        self.done = true;
    }

    /// Advance the run; returns true if anything happened.
    pub fn step(&mut self, node: &mut Node) -> bool {
        if self.done {
            return false;
        }
        let now = Instant::now();
        let handle = match self.handle {
            Some(h) => h,
            None => {
                self.began = now;
                match node.connect(
                    kio::clock::Instant::now(),
                    &self.tls,
                    self.cfg.remote,
                    &self.cfg.server_name,
                ) {
                    Ok(h) => {
                        self.handle = Some(h);
                        h
                    }
                    Err(e) => {
                        self.fail(format!("connect: {e:?}"));
                        return true;
                    }
                }
            }
        };
        let Some(conn) = node.connection(handle) else {
            self.fail("connection vanished".into());
            return true;
        };
        if let Some(err) = conn.error() {
            let msg = format!("connection error: {err:?}");
            self.fail(msg);
            return true;
        }
        let w = waiter();
        if self.started_at.is_none() {
            match conn.poll_connected(&w) {
                Poll::Ready(Ok(())) => {
                    self.started_at = Some(now);
                    self.report.connect_time = now.duration_since(self.began);
                }
                Poll::Ready(Err(e)) => {
                    let msg = format!("handshake: {e:?}");
                    self.fail(msg);
                    return true;
                }
                Poll::Pending => return false,
            }
        }
        let mut progress = false;

        while self.flights.len() < self.cfg.streams && self.should_launch(now) {
            match conn.streams().poll_open(&w, Dir::Bi, Options::default()) {
                Poll::Ready(Ok(id)) => {
                    self.flights.push(Flight {
                        id,
                        header: self.cfg.down.to_be_bytes(),
                        header_sent: 0,
                        post_left: self.cfg.up,
                        fin_sent: false,
                        rx: 0,
                        started: now,
                    });
                    self.launched += 1;
                    progress = true;
                }
                _ => break,
            }
        }

        let mut finished = Vec::new();
        for (i, f) in self.flights.iter_mut().enumerate() {
            // Send side: header, post data, FIN.
            if !f.fin_sent {
                let mut send = conn.send_stream(f.id);
                while f.header_sent < 8 {
                    let mut rest = &f.header[f.header_sent..];
                    match send.poll_write(&w, &mut rest) {
                        Poll::Ready(Ok(0)) | Poll::Pending => break,
                        Poll::Ready(Ok(k)) => {
                            f.header_sent += k;
                            progress = true;
                        }
                        Poll::Ready(Err(_)) => break,
                    }
                }
                while f.header_sent == 8 && f.post_left > 0 {
                    let n = f.post_left.min(CHUNK as u64) as usize;
                    let mut data = &ZEROS[..n];
                    match send.poll_write(&w, &mut data) {
                        Poll::Ready(Ok(0)) | Poll::Pending => break,
                        Poll::Ready(Ok(k)) => {
                            f.post_left -= k as u64;
                            progress = true;
                        }
                        Poll::Ready(Err(_)) => break,
                    }
                }
                if f.header_sent == 8 && f.post_left == 0 && send.finish().is_ok() {
                    f.fin_sent = true;
                    send.release();
                    progress = true;
                }
            }

            // Receive side.
            let mut recv = conn.recv_stream(f.id);
            loop {
                match recv.poll_lease(&w, 1) {
                    Poll::Ready(Ok(mut lease)) => {
                        let n = lease.remaining();
                        f.rx += n as u64;
                        lease.advance(n);
                        progress = true;
                        let fin = lease.is_fin();
                        recv.release(lease);
                        if fin {
                            finished.push((i, true));
                            break;
                        }
                    }
                    Poll::Ready(Err(_)) => {
                        finished.push((i, false));
                        break;
                    }
                    Poll::Pending => break,
                }
            }
        }
        for (i, ok) in finished.into_iter().rev() {
            let f = self.flights.remove(i);
            if ok && f.rx == self.cfg.down {
                self.report.completed += 1;
                self.report.bytes_up += 8 + self.cfg.up;
                self.report.bytes_down += f.rx;
                self.report.latencies.push(now.duration_since(f.started));
            } else {
                self.report.errors += 1;
            }
        }

        if self.flights.is_empty() && !self.should_launch(now) {
            self.report.elapsed = now.duration_since(self.started_at.unwrap_or(self.began));
            self.report.latencies.sort();
            if let Some(conn) = node.connection(handle) {
                conn.close(
                    kio::clock::Instant::now(),
                    VarInt::from_u32(0),
                    String::new(),
                );
            }
            self.done = true;
            progress = true;
        }
        progress
    }
}
