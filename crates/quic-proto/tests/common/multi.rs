//! A client with two network links to one server, in virtual time.
use super::configs;
use quicst_proto::{Config, Connection, Event, Instant};
use rustls::pki_types::ServerName;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct Link {
    /// The client's address on this link.
    pub addr: SocketAddr,
    /// The address the server sees, if a NAT changes it.
    pub nat: Option<SocketAddr>,
    pub up_c2s: bool,
    pub up_s2c: bool,
    pub delay: Duration,
    pub mtu: usize,
    /// Shorter datagrams from the server are dropped.
    pub least_s2c: usize,
    /// Called with `from_client`; true drops the datagram.
    pub loss: Box<dyn FnMut(bool) -> bool>,
}

/// One datagram put on the wire, delivered or not.
#[derive(Clone)]
pub struct Sent {
    pub at: Instant,
    pub from_client: bool,
    pub link: usize,
    pub data: Vec<u8>,
}

struct Flying {
    from_client: bool,
    link: usize,
    data: Vec<u8>,
}

pub struct MultiNet {
    pub now: Instant,
    pub client: Connection,
    pub server: Option<Connection>,
    pub links: [Link; 2],
    pub server_addr: SocketAddr,
    pub client_events: Vec<Event>,
    pub server_events: Vec<Event>,
    pub log: Vec<Sent>,
    server_cfg: Config,
    server_tls: Arc<rustls::ServerConfig>,
    flying: BTreeMap<(Instant, u64), Flying>,
    next: u64,
    idle_steps: u32,
}

pub fn addr(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

impl MultiNet {
    pub fn new(client: Config, server: Config) -> Self {
        let (ctls, stls) = configs();
        let now = Instant::from_micros(1_000_000);
        let name = ServerName::try_from("localhost").unwrap();
        let server_addr = addr("10.9.0.1:443");
        let mut client = Connection::client(client, ctls, name, now).unwrap();
        client.set_peer_addr(server_addr);
        let link = |a| Link {
            addr: addr(a),
            nat: None,
            up_c2s: true,
            up_s2c: true,
            delay: Duration::from_millis(25),
            mtu: 1500,
            least_s2c: 0,
            loss: Box::new(|_| false),
        };
        Self {
            now,
            client,
            server: None,
            links: [link("10.0.0.1:5000"), link("10.0.1.1:5000")],
            server_addr,
            client_events: vec![],
            server_events: vec![],
            log: vec![],
            server_cfg: server,
            server_tls: stls,
            flying: BTreeMap::new(),
            next: 0,
            idle_steps: 0,
        }
    }

    /// Connected on link 0, with `max_paths` on both sides and connection IDs exchanged.
    #[allow(clippy::field_reassign_with_default)] // `Config` is non-exhaustive outside the crate
    pub fn connected(max_paths: u32) -> Self {
        let mut c = Config::default();
        c.max_paths = max_paths;
        Self::connected_with(c.clone(), c)
    }

    pub fn connected_with(client: Config, server: Config) -> Self {
        let mut net = Self::new(client, server);
        assert!(net.run_until(Duration::from_secs(5), |n| {
            n.client_events.contains(&Event::Connected)
                && n.server_events.contains(&Event::Connected)
        }));
        net.run_for(Duration::from_millis(200));
        net
    }

    /// Open a path from the client over link 1.
    pub fn open(&mut self, backup: bool) -> Result<u32, quicst_proto::PathError> {
        let local = self.links[1].addr;
        self.client.open_path(self.now, Some(local), None, backup)
    }

    /// Open a path over link 1 and wait until both sides have validated it.
    pub fn open_usable(&mut self, backup: bool) -> u32 {
        let id = self.open(backup).unwrap();
        let usable = Event::PathUsable(id);
        assert!(self.run_until(Duration::from_secs(5), |n| {
            n.client_events.contains(&usable) && n.server_events.contains(&usable)
        }));
        id
    }

    pub fn server(&mut self) -> &mut Connection {
        self.server.as_mut().unwrap()
    }

    /// Datagrams sent over `link` in one direction since `since`.
    pub fn sent(&self, link: usize, from_client: bool, since: Instant) -> usize {
        self.log
            .iter()
            .filter(|s| s.link == link && s.from_client == from_client && s.at >= since)
            .count()
    }

    fn put(&mut self, from_client: bool, link: usize, data: Vec<u8>) {
        let l = &mut self.links[link];
        let up = if from_client { l.up_c2s } else { l.up_s2c };
        let sized = data.len() <= l.mtu && (from_client || data.len() >= l.least_s2c);
        let kept = sized && !(l.loss)(from_client) && up;
        self.log.push(Sent {
            at: self.now,
            from_client,
            link,
            data: data.clone(),
        });
        if kept {
            self.next += 1;
            let key = (self.now + l.delay, self.next);
            self.flying.insert(
                key,
                Flying {
                    from_client,
                    link,
                    data,
                },
            );
        }
    }

    fn flush(&mut self) {
        let mut buf = vec![0u8; 2048];
        while let Some(n) = self.client.poll_transmit(self.now, &mut buf) {
            let link = match self.client.tx_local() {
                None => 0,
                Some(a) => self.links.iter().position(|l| l.addr == a).unwrap(),
            };
            self.put(true, link, buf[..n].to_vec());
        }
        while let Some(s) = self.server.as_mut()
            && let Some(n) = s.poll_transmit(self.now, &mut buf)
        {
            let to = s.tx_dest().unwrap();
            // An address no link has any more goes nowhere.
            if let Some(link) = (self.links.iter()).position(|l| l.nat.unwrap_or(l.addr) == to) {
                self.put(false, link, buf[..n].to_vec());
            }
        }
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some(e) = self.server.as_mut().and_then(|s| s.poll_event()) {
            self.server_events.push(e);
        }
    }

    fn deliver(&mut self, mut f: Flying) {
        let l = &self.links[f.link];
        if f.from_client {
            let from = l.nat.unwrap_or(l.addr);
            if self.server.is_none() {
                self.server = Connection::server(
                    self.server_cfg.clone(),
                    self.server_tls.clone(),
                    &f.data,
                    self.now,
                )
                .ok();
            }
            if let Some(s) = self.server.as_mut() {
                s.handle_datagram_on(self.now, Some(self.server_addr), from, 0, &mut f.data);
            }
        } else {
            self.client.handle_datagram_on(
                self.now,
                Some(l.addr),
                self.server_addr,
                0,
                &mut f.data,
            );
        }
    }

    /// Advance to the next event, but not past `limit`. False when `limit` was reached.
    fn step(&mut self, limit: Instant) -> bool {
        self.flush();
        let next = [
            self.flying.keys().next().map(|k| k.0),
            self.client.poll_timeout(),
            self.server.as_ref().and_then(|s| s.poll_timeout()),
        ];
        let next = next.into_iter().flatten().min().unwrap_or(limit);
        if next > limit {
            self.now = limit;
            return false;
        }
        // An engine whose timer stays in the past would keep a driver spinning.
        self.idle_steps = if next > self.now {
            0
        } else {
            self.idle_steps + 1
        };
        assert!(self.idle_steps < 10_000, "time stands still");
        self.now = self.now.max(next);
        while let Some(e) = self.flying.first_entry()
            && e.key().0 <= self.now
        {
            let f = e.remove();
            self.deliver(f);
        }
        let now = self.now;
        for c in [Some(&mut self.client), self.server.as_mut()]
            .into_iter()
            .flatten()
        {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
        }
        self.flush();
        self.now < limit
    }

    pub fn run_for(&mut self, d: Duration) {
        self.run_until(d, |_| false);
    }

    /// Run until `done` holds or `limit` of virtual time has passed; returns whether it held.
    pub fn run_until(
        &mut self,
        limit: Duration,
        mut done: impl FnMut(&mut MultiNet) -> bool,
    ) -> bool {
        let end = self.now + limit;
        loop {
            if done(self) {
                return true;
            }
            if !self.step(end) {
                return done(self);
            }
        }
    }
}
