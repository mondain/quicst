use crate::Instant;
use alloc::collections::VecDeque;

/// A packet number space (RFC 9000 section 12.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Space {
    /// Initial packets.
    Initial = 0,
    /// Handshake packets.
    Handshake = 1,
    /// 0-RTT and 1-RTT packets.
    Application = 2,
}

impl Space {
    /// All spaces in handshake order.
    pub const ALL: [Space; 3] = [Space::Initial, Space::Handshake, Space::Application];
}

/// What the caller learns about a packet that was acknowledged or declared lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SentPacket {
    /// Packet number.
    pub pn: u64,
    /// When it was sent.
    pub time_sent: Instant,
    /// Bytes on the wire.
    pub size: u32,
    /// Contains frames other than ACK, PADDING and CONNECTION_CLOSE.
    pub ack_eliciting: bool,
    /// Counts against the congestion window (ack-eliciting or contains PADDING).
    pub in_flight: bool,
    /// A path MTU probe: losing it says the path takes less than its size, not that the path is
    /// congested (RFC 9000 section 14.4).
    pub mtu_probe: bool,
    /// Opaque value for the caller, for example a handle to the frames it carried.
    pub cookie: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Sent,
    Acked,
    Lost,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Entry {
    pub pkt: SentPacket,
    pub state: State,
}

/// Per-space bookkeeping. Resolved packets stay as tombstones until they reach the front, so
/// persistent congestion can see which packets in a run were lost and which acknowledged.
#[derive(Debug, Default)]
pub(crate) struct SpaceState {
    pub entries: VecDeque<Entry>,
    pub largest_acked: Option<u64>,
    pub loss_time: Option<Instant>,
    pub last_ack_eliciting_sent: Option<Instant>,
    pub ack_eliciting_in_flight: u32,
}

impl SpaceState {
    pub fn push(&mut self, pkt: SentPacket) {
        debug_assert!(
            self.entries.back().is_none_or(|e| e.pkt.pn < pkt.pn),
            "packet numbers must increase"
        );
        self.entries.push_back(Entry {
            pkt,
            state: State::Sent,
        });
    }

    pub fn index_of(&self, pn: u64) -> Option<usize> {
        let i = self.entries.partition_point(|e| e.pkt.pn < pn);
        (self.entries.get(i)?.pkt.pn == pn).then_some(i)
    }

    /// Drop resolved entries from the front.
    pub fn trim(&mut self) {
        while self.entries.front().is_some_and(|e| e.state != State::Sent) {
            self.entries.pop_front();
        }
    }
}
