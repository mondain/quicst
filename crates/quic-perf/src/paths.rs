//! Several network paths for the client on our engine: `--local`, `--path`, `--at`.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant as Wall};

use quicst_driver::Driver;
use quicst_proto::{Connection, Event};

/// `IP[%INTERFACE][,backup]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Local {
    pub addr: IpAddr,
    pub interface: Option<String>,
    pub backup: bool,
}

impl std::str::FromStr for Local {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (rest, backup) = match s.split_once(',') {
            None => (s, false),
            Some((rest, "backup")) => (rest, true),
            Some((_, other)) => return Err(format!("{other:?} is not \"backup\"")),
        };
        let (addr, interface) = match rest.split_once('%') {
            None => (rest, None),
            Some((_, "")) => return Err(format!("no interface name in {s:?}")),
            Some((a, i)) => (a, Some(i.to_string())),
        };
        Ok(Self {
            addr: addr.parse().map_err(|e| format!("{addr:?}: {e}"))?,
            interface,
            backup,
        })
    }
}

/// `MS:down:ID` or `MS:abandon:ID`: what to do with a path that long after connecting.
#[derive(Debug, Clone, PartialEq)]
pub struct Action {
    pub at: Duration,
    pub abandon: bool,
    pub path: u32,
}

impl std::str::FromStr for Action {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let bad = || format!("{s:?} is not MS:down:ID or MS:abandon:ID");
        let mut parts = s.splitn(3, ':');
        let mut next = || parts.next().ok_or_else(bad);
        let at = Duration::from_millis(next()?.parse().map_err(|_| bad())?);
        let abandon = match next()? {
            "down" => false,
            "abandon" => true,
            _ => return Err(bad()),
        };
        let path = next()?.parse().map_err(|_| bad())?;
        Ok(Self { at, abandon, path })
    }
}

/// What the client does with network paths.
#[derive(Debug, Clone, Default)]
pub struct PathOptions {
    /// Paths to allow; 0 and 1 leave multipath off.
    pub max_paths: u32,
    /// Where the first socket is bound; unset: anywhere.
    pub local: Option<Local>,
    pub more: Vec<Local>,
    pub actions: Vec<Action>,
    /// Launch a request this often instead of as soon as there is room.
    pub interval: Option<Duration>,
}

/// Carries [`PathOptions`] out on one connection, telling on standard output what happens when.
pub(crate) struct Paths {
    /// Bound, but not opened yet: address and backup mark.
    unopened: Vec<(SocketAddr, bool)>,
    actions: Vec<Action>,
    began: Option<Wall>,
}

impl Paths {
    pub(crate) fn new(opts: &PathOptions, drv: &mut Driver) -> Result<Self, String> {
        let mut unopened = vec![];
        for l in &opts.more {
            let at = drv
                .add_path_socket(SocketAddr::new(l.addr, 0), l.interface.as_deref())
                .map_err(|e| format!("--path {}: {e}", l.addr))?;
            unopened.push((at, l.backup));
        }
        Ok(Self {
            unopened,
            actions: opts.actions.clone(),
            began: None,
        })
    }

    /// For a connection a server accepted: it opens no paths.
    pub(crate) fn accepted(actions: &[Action]) -> Self {
        Self {
            unopened: vec![],
            actions: actions.to_vec(),
            began: None,
        }
    }

    fn say(&self, what: &str) {
        let at = self.began.map_or(0.0, |b| b.elapsed().as_secs_f64());
        println!("{at:.3} {what}");
    }

    pub(crate) fn on_event(&mut self, e: &Event) {
        match e {
            Event::Connected => self.began = Some(Wall::now()),
            Event::PathUsable(id) => self.say(&format!("path {id} usable")),
            Event::PathFailed(id) => self.say(&format!("path {id} failed")),
            Event::PathClosed(id, code) => self.say(&format!("path {id} closed ({code:#x})")),
            _ => {}
        }
    }

    /// Open what can be opened and do what is due.
    pub(crate) fn step(
        &mut self,
        c: &mut Connection,
        now: quicst_proto::Instant,
    ) -> Result<(), String> {
        let Some(began) = self.began else {
            return Ok(());
        };
        // Refused until the handshake is confirmed and the peer has given us an ID for the path.
        while let Some(&(local, backup)) = self.unopened.first() {
            if c.open_path(now, Some(local), None, backup).is_err() {
                break;
            }
            self.unopened.remove(0);
        }
        while let Some(a) = self.actions.first().filter(|a| began.elapsed() >= a.at) {
            let r = if a.abandon {
                c.abandon_path(now, a.path, 0)
            } else {
                c.path_down(now, a.path)
            };
            r.map_err(|e| format!("path {}: {e}", a.path))?;
            self.actions.remove(0);
        }
        Ok(())
    }

    /// A line for each path. An error if one that was asked for never opened.
    pub(crate) fn finish(&self, c: &Connection) -> Result<(), String> {
        for p in c.paths() {
            println!(
                "path {}: {:?}{} packets_sent={} packets_lost={} rtt={:.1} ms",
                p.id,
                p.state,
                if p.id == c.selected_path() {
                    " selected"
                } else {
                    ""
                },
                p.packets_sent,
                p.packets_lost,
                p.rtt.as_secs_f64() * 1e3
            );
        }
        match self.unopened.first() {
            Some((a, _)) => Err(format!("the path from {a} was never opened")),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_parse() {
        let l: Local = "10.0.0.2%wlan0,backup".parse().unwrap();
        assert_eq!(l.addr, "10.0.0.2".parse::<IpAddr>().unwrap());
        assert_eq!((l.interface.as_deref(), l.backup), (Some("wlan0"), true));
        let l: Local = "::1".parse().unwrap();
        assert_eq!((l.interface, l.backup), (None, false));
        for bad in ["", "10.0.0.2%", "10.0.0.2,spare", "wlan0"] {
            assert!(bad.parse::<Local>().is_err(), "{bad:?}");
        }
        let a: Action = "1500:abandon:1".parse().unwrap();
        assert_eq!(a.at, Duration::from_millis(1500));
        assert_eq!((a.abandon, a.path), (true, 1));
        for bad in ["", "5", "5:down", "x:down:0", "5:drop:0"] {
            assert!(bad.parse::<Action>().is_err(), "{bad:?}");
        }
    }
}
