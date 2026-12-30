//! Frames (RFC 9000 section 19, RFC 9221). Parsing borrows from the packet payload.

use crate::{ConnectionId, Error, Reader, Result, VarInt, Writer};

// Frame types of the multipath extension (RFC 10069 section 6).
const PATH_ACK: u64 = 0x3e;
const PATH_ACK_ECN: u64 = 0x3f;
const PATH_ABANDON: u64 = 0x3e75;
const PATH_STATUS_BACKUP: u64 = 0x3e76;
const PATH_STATUS_AVAILABLE: u64 = 0x3e77;
const PATH_NEW_CONNECTION_ID: u64 = 0x3e78;
const PATH_RETIRE_CONNECTION_ID: u64 = 0x3e79;
const FRAME_MAX_PATH_ID: u64 = 0x3e7a;
const PATHS_BLOCKED: u64 = 0x3e7b;
const PATH_CIDS_BLOCKED: u64 = 0x3e7c;

const MAX_STREAMS_LIMIT: u64 = 1 << 60;

/// ECN counts carried by an ACK frame of type 0x03.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcnCounts {
    /// ECT(0) count.
    pub ect0: VarInt,
    /// ECT(1) count.
    pub ect1: VarInt,
    /// ECN-CE count.
    pub ce: VarInt,
}

/// An ACK frame. The additional ranges stay as the raw bytes they arrived in and are decoded
/// lazily by [`AckFrame::ranges`], so parsing allocates nothing and a huge range count costs
/// nothing until iterated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckFrame<'a> {
    /// Largest packet number acknowledged.
    pub largest: VarInt,
    /// Encoded ACK delay (multiply by 2^ack_delay_exponent for microseconds).
    pub delay: VarInt,
    /// Number of packets before `largest` in the first range.
    pub first_range: VarInt,
    /// Number of additional (gap, length) pairs in `raw_ranges`.
    pub range_count: VarInt,
    /// The additional ranges exactly as encoded.
    pub raw_ranges: &'a [u8],
    /// ECN counts, if the frame had type 0x03.
    pub ecn: Option<EcnCounts>,
}

impl<'a> AckFrame<'a> {
    /// The acknowledged ranges as inclusive `(smallest, largest)` pairs from the highest down.
    /// An item is an error if a range would go below packet number 0.
    pub fn ranges(&self) -> AckRanges<'a> {
        AckRanges {
            first: Some((self.largest.get(), self.first_range.get())),
            reader: Reader::new(self.raw_ranges),
            remaining: self.range_count.get(),
            prev_smallest: 0,
            failed: false,
        }
    }
}

/// Iterator over the ranges of an [`AckFrame`].
#[derive(Debug, Clone)]
pub struct AckRanges<'a> {
    first: Option<(u64, u64)>,
    reader: Reader<'a>,
    remaining: u64,
    prev_smallest: u64,
    failed: bool,
}

impl Iterator for AckRanges<'_> {
    type Item = Result<(u64, u64)>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let fail = |this: &mut Self, e: Error| {
            this.failed = true;
            Some(Err(e))
        };
        if let Some((largest, len)) = self.first.take() {
            return match largest.checked_sub(len) {
                Some(smallest) => {
                    self.prev_smallest = smallest;
                    Some(Ok((smallest, largest)))
                }
                None => fail(self, Error::Invalid("ack range below zero")),
            };
        }
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        let (gap, len) = match (self.reader.varint(), self.reader.varint()) {
            (Ok(g), Ok(l)) => (g.get(), l.get()),
            _ => return fail(self, Error::Truncated),
        };
        // largest = prev_smallest - gap - 2; smallest = largest - len
        let largest = match self
            .prev_smallest
            .checked_sub(gap)
            .and_then(|v| v.checked_sub(2))
        {
            Some(l) => l,
            None => return fail(self, Error::Invalid("ack gap below zero")),
        };
        match largest.checked_sub(len) {
            Some(smallest) => {
                self.prev_smallest = smallest;
                Some(Ok((smallest, largest)))
            }
            None => fail(self, Error::Invalid("ack range below zero")),
        }
    }
}

/// A STREAM frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamFrame<'a> {
    /// Stream ID.
    pub id: VarInt,
    /// Offset of `data` in the stream.
    pub offset: VarInt,
    /// The data.
    pub data: &'a [u8],
    /// Whether this frame ends the stream.
    pub fin: bool,
}

/// A CONNECTION_CLOSE frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionCloseFrame<'a> {
    /// Error code.
    pub error_code: VarInt,
    /// For a transport close (type 0x1c), the frame type that caused the error.
    /// `None` marks an application close (type 0x1d).
    pub frame_type: Option<VarInt>,
    /// Human-readable reason (not required to be valid UTF-8).
    pub reason: &'a [u8],
}

/// A QUIC frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Frame<'a> {
    /// A run of this many PADDING bytes.
    Padding(usize),
    /// PING.
    Ping,
    /// ACK.
    Ack(AckFrame<'a>),
    /// RESET_STREAM.
    ResetStream {
        /// Stream.
        id: VarInt,
        /// Application error code.
        error_code: VarInt,
        /// Final size of the stream.
        final_size: VarInt,
    },
    /// RESET_STREAM_AT (reliable stream reset): like RESET_STREAM, but the receiver still
    /// delivers the first `reliable_size` bytes.
    ResetStreamAt {
        /// Stream.
        id: VarInt,
        /// Application error code.
        error_code: VarInt,
        /// Final size of the stream.
        final_size: VarInt,
        /// Bytes that are delivered before the reset is reported.
        reliable_size: VarInt,
    },
    /// STOP_SENDING.
    StopSending {
        /// Stream.
        id: VarInt,
        /// Application error code.
        error_code: VarInt,
    },
    /// CRYPTO.
    Crypto {
        /// Offset in the crypto stream.
        offset: VarInt,
        /// Handshake bytes.
        data: &'a [u8],
    },
    /// NEW_TOKEN.
    NewToken(&'a [u8]),
    /// STREAM.
    Stream(StreamFrame<'a>),
    /// MAX_DATA.
    MaxData(VarInt),
    /// MAX_STREAM_DATA.
    MaxStreamData {
        /// Stream.
        id: VarInt,
        /// New limit.
        max: VarInt,
    },
    /// MAX_STREAMS.
    MaxStreams {
        /// True for bidirectional streams.
        bidi: bool,
        /// New limit (at most 2^60).
        max: VarInt,
    },
    /// DATA_BLOCKED.
    DataBlocked(VarInt),
    /// STREAM_DATA_BLOCKED.
    StreamDataBlocked {
        /// Stream.
        id: VarInt,
        /// The limit that blocked it.
        limit: VarInt,
    },
    /// STREAMS_BLOCKED.
    StreamsBlocked {
        /// True for bidirectional streams.
        bidi: bool,
        /// The limit that blocked it (at most 2^60).
        limit: VarInt,
    },
    /// NEW_CONNECTION_ID.
    NewConnectionId {
        /// Sequence number.
        sequence: VarInt,
        /// Retire all IDs with a lower sequence number.
        retire_prior_to: VarInt,
        /// The connection ID (1 to 20 bytes).
        cid: ConnectionId,
        /// Stateless reset token for this ID.
        reset_token: [u8; 16],
    },
    /// RETIRE_CONNECTION_ID.
    RetireConnectionId(VarInt),
    /// PATH_CHALLENGE.
    PathChallenge([u8; 8]),
    /// PATH_RESPONSE.
    PathResponse([u8; 8]),
    /// CONNECTION_CLOSE.
    ConnectionClose(ConnectionCloseFrame<'a>),
    /// HANDSHAKE_DONE.
    HandshakeDone,
    /// DATAGRAM (RFC 9221).
    Datagram(&'a [u8]),
    /// PATH_ACK: an ACK for the packet number space of one path (RFC 10069).
    PathAck {
        /// The path whose packets are acknowledged.
        path_id: VarInt,
        /// The acknowledgement.
        ack: AckFrame<'a>,
    },
    /// PATH_ABANDON: the path is no longer used.
    PathAbandon {
        /// The path.
        path_id: VarInt,
        /// Why.
        error_code: VarInt,
    },
    /// PATH_STATUS_BACKUP: the sender prefers that this path is not used.
    PathStatusBackup {
        /// The path.
        path_id: VarInt,
        /// Orders the status frames of one path.
        sequence: VarInt,
    },
    /// PATH_STATUS_AVAILABLE: the path may be used freely.
    PathStatusAvailable {
        /// The path.
        path_id: VarInt,
        /// Orders the status frames of one path.
        sequence: VarInt,
    },
    /// PATH_NEW_CONNECTION_ID: a connection ID for one path.
    PathNewConnectionId {
        /// The path the ID belongs to.
        path_id: VarInt,
        /// Sequence number among the IDs of the path.
        sequence: VarInt,
        /// Retire the IDs of the path with a lower sequence number.
        retire_prior_to: VarInt,
        /// The connection ID (1 to 20 bytes).
        cid: ConnectionId,
        /// Stateless reset token for this ID.
        reset_token: [u8; 16],
    },
    /// PATH_RETIRE_CONNECTION_ID.
    PathRetireConnectionId {
        /// The path the ID belongs to.
        path_id: VarInt,
        /// Sequence number of the ID.
        sequence: VarInt,
    },
    /// MAX_PATH_ID: the highest path ID the sender accepts.
    MaxPathId(VarInt),
    /// PATHS_BLOCKED: the sender wanted a path beyond this maximum path ID.
    PathsBlocked(VarInt),
    /// PATH_CIDS_BLOCKED: the sender has no unused connection ID for a path.
    PathCidsBlocked {
        /// The path.
        path_id: VarInt,
        /// The sequence number it expects next.
        next_sequence: VarInt,
    },
}

impl<'a> Frame<'a> {
    /// Parse one frame. A run of PADDING bytes is returned as one `Padding(n)`.
    pub fn parse(r: &mut Reader<'a>) -> Result<Self> {
        let before = r.position();
        let ty = r.varint()?;
        // RFC 9000 section 12.4: a frame type must use its shortest encoding.
        if r.position() - before != ty.size() {
            return Err(Error::Invalid("non-minimal frame type"));
        }
        Ok(match ty.get() {
            0x00 => {
                let mut n = 1;
                while r.peek_u8() == Ok(0) {
                    r.u8()?;
                    n += 1;
                }
                Self::Padding(n)
            }
            0x01 => Self::Ping,
            t @ (0x02 | 0x03) => Self::Ack(ack_body(r, t == 0x03)?),
            0x04 => Self::ResetStream {
                id: r.varint()?,
                error_code: r.varint()?,
                final_size: r.varint()?,
            },
            0x24 => Self::ResetStreamAt {
                id: r.varint()?,
                error_code: r.varint()?,
                final_size: r.varint()?,
                reliable_size: r.varint()?,
            },
            0x05 => Self::StopSending {
                id: r.varint()?,
                error_code: r.varint()?,
            },
            0x06 => {
                let offset = r.varint()?;
                let len = r.varint_len()?;
                let data = r.bytes(len)?;
                check_end(offset, len)?;
                Self::Crypto { offset, data }
            }
            0x07 => {
                let len = r.varint_len()?;
                if len == 0 {
                    return Err(Error::Invalid("empty NEW_TOKEN"));
                }
                Self::NewToken(r.bytes(len)?)
            }
            t @ 0x08..=0x0f => {
                let id = r.varint()?;
                let offset = if t & 0x04 != 0 {
                    r.varint()?
                } else {
                    VarInt::ZERO
                };
                let data = if t & 0x02 != 0 {
                    let len = r.varint_len()?;
                    r.bytes(len)?
                } else {
                    r.rest()
                };
                check_end(offset, data.len())?;
                Self::Stream(StreamFrame {
                    id,
                    offset,
                    data,
                    fin: t & 0x01 != 0,
                })
            }
            0x10 => Self::MaxData(r.varint()?),
            0x11 => Self::MaxStreamData {
                id: r.varint()?,
                max: r.varint()?,
            },
            t @ (0x12 | 0x13) => {
                let max = r.varint()?;
                if max.get() > MAX_STREAMS_LIMIT {
                    return Err(Error::Invalid("MAX_STREAMS above 2^60"));
                }
                Self::MaxStreams {
                    bidi: t == 0x12,
                    max,
                }
            }
            0x14 => Self::DataBlocked(r.varint()?),
            0x15 => Self::StreamDataBlocked {
                id: r.varint()?,
                limit: r.varint()?,
            },
            t @ (0x16 | 0x17) => {
                let limit = r.varint()?;
                if limit.get() > MAX_STREAMS_LIMIT {
                    return Err(Error::Invalid("STREAMS_BLOCKED above 2^60"));
                }
                Self::StreamsBlocked {
                    bidi: t == 0x16,
                    limit,
                }
            }
            0x18 => {
                let n = new_cid(r)?;
                Self::NewConnectionId {
                    sequence: n.sequence,
                    retire_prior_to: n.retire_prior_to,
                    cid: n.cid,
                    reset_token: n.reset_token,
                }
            }
            0x19 => Self::RetireConnectionId(r.varint()?),
            0x1a => Self::PathChallenge(eight(r)?),
            0x1b => Self::PathResponse(eight(r)?),
            t @ (0x1c | 0x1d) => {
                let error_code = r.varint()?;
                let frame_type = if t == 0x1c { Some(r.varint()?) } else { None };
                let len = r.varint_len()?;
                Self::ConnectionClose(ConnectionCloseFrame {
                    error_code,
                    frame_type,
                    reason: r.bytes(len)?,
                })
            }
            0x1e => Self::HandshakeDone,
            0x30 => Self::Datagram(r.rest()),
            0x31 => {
                let len = r.varint_len()?;
                Self::Datagram(r.bytes(len)?)
            }
            t @ (PATH_ACK | PATH_ACK_ECN) => Self::PathAck {
                path_id: r.varint()?,
                ack: ack_body(r, t == PATH_ACK_ECN)?,
            },
            PATH_ABANDON => Self::PathAbandon {
                path_id: r.varint()?,
                error_code: r.varint()?,
            },
            PATH_STATUS_BACKUP => Self::PathStatusBackup {
                path_id: r.varint()?,
                sequence: r.varint()?,
            },
            PATH_STATUS_AVAILABLE => Self::PathStatusAvailable {
                path_id: r.varint()?,
                sequence: r.varint()?,
            },
            PATH_NEW_CONNECTION_ID => {
                let path_id = r.varint()?;
                let n = new_cid(r)?;
                Self::PathNewConnectionId {
                    path_id,
                    sequence: n.sequence,
                    retire_prior_to: n.retire_prior_to,
                    cid: n.cid,
                    reset_token: n.reset_token,
                }
            }
            PATH_RETIRE_CONNECTION_ID => Self::PathRetireConnectionId {
                path_id: r.varint()?,
                sequence: r.varint()?,
            },
            FRAME_MAX_PATH_ID => Self::MaxPathId(r.varint()?),
            PATHS_BLOCKED => Self::PathsBlocked(r.varint()?),
            PATH_CIDS_BLOCKED => Self::PathCidsBlocked {
                path_id: r.varint()?,
                next_sequence: r.varint()?,
            },
            other => return Err(Error::UnknownFrameType(other)),
        })
    }

    /// Write the frame. STREAM and DATAGRAM frames always carry an explicit length.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<()> {
        match *self {
            Self::Padding(n) => w.zeros(n),
            Self::Ping => w.u8(0x01),
            Self::Ack(a) => {
                w.u8(if a.ecn.is_some() { 0x03 } else { 0x02 })?;
                encode_ack_body(w, &a)
            }
            Self::ResetStream {
                id,
                error_code,
                final_size,
            } => {
                w.u8(0x04)?;
                w.varint(id)?;
                w.varint(error_code)?;
                w.varint(final_size)
            }
            Self::ResetStreamAt {
                id,
                error_code,
                final_size,
                reliable_size,
            } => {
                w.u8(0x24)?;
                w.varint(id)?;
                w.varint(error_code)?;
                w.varint(final_size)?;
                w.varint(reliable_size)
            }
            Self::StopSending { id, error_code } => {
                w.u8(0x05)?;
                w.varint(id)?;
                w.varint(error_code)
            }
            Self::Crypto { offset, data } => {
                w.u8(0x06)?;
                w.varint(offset)?;
                w.varint_u64(data.len() as u64)?;
                w.bytes(data)
            }
            Self::NewToken(t) => {
                w.u8(0x07)?;
                w.varint_u64(t.len() as u64)?;
                w.bytes(t)
            }
            Self::Stream(s) => {
                let off = s.offset.get() != 0;
                w.u8(0x08 | 0x02 | (u8::from(off) << 2) | u8::from(s.fin))?;
                w.varint(s.id)?;
                if off {
                    w.varint(s.offset)?;
                }
                w.varint_u64(s.data.len() as u64)?;
                w.bytes(s.data)
            }
            Self::MaxData(v) => {
                w.u8(0x10)?;
                w.varint(v)
            }
            Self::MaxStreamData { id, max } => {
                w.u8(0x11)?;
                w.varint(id)?;
                w.varint(max)
            }
            Self::MaxStreams { bidi, max } => {
                w.u8(if bidi { 0x12 } else { 0x13 })?;
                w.varint(max)
            }
            Self::DataBlocked(v) => {
                w.u8(0x14)?;
                w.varint(v)
            }
            Self::StreamDataBlocked { id, limit } => {
                w.u8(0x15)?;
                w.varint(id)?;
                w.varint(limit)
            }
            Self::StreamsBlocked { bidi, limit } => {
                w.u8(if bidi { 0x16 } else { 0x17 })?;
                w.varint(limit)
            }
            Self::NewConnectionId {
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                w.u8(0x18)?;
                encode_new_cid(w, sequence, retire_prior_to, &cid, &reset_token)
            }
            Self::RetireConnectionId(v) => {
                w.u8(0x19)?;
                w.varint(v)
            }
            Self::PathChallenge(d) => {
                w.u8(0x1a)?;
                w.bytes(&d)
            }
            Self::PathResponse(d) => {
                w.u8(0x1b)?;
                w.bytes(&d)
            }
            Self::ConnectionClose(c) => {
                w.u8(if c.frame_type.is_some() { 0x1c } else { 0x1d })?;
                w.varint(c.error_code)?;
                if let Some(t) = c.frame_type {
                    w.varint(t)?;
                }
                w.varint_u64(c.reason.len() as u64)?;
                w.bytes(c.reason)
            }
            Self::HandshakeDone => w.u8(0x1e),
            Self::Datagram(d) => {
                w.u8(0x31)?;
                w.varint_u64(d.len() as u64)?;
                w.bytes(d)
            }
            Self::PathAck { path_id, ack } => {
                w.varint_u64(if ack.ecn.is_some() {
                    PATH_ACK_ECN
                } else {
                    PATH_ACK
                })?;
                w.varint(path_id)?;
                encode_ack_body(w, &ack)
            }
            Self::PathAbandon {
                path_id,
                error_code,
            } => varints(w, PATH_ABANDON, &[path_id, error_code]),
            Self::PathStatusBackup { path_id, sequence } => {
                varints(w, PATH_STATUS_BACKUP, &[path_id, sequence])
            }
            Self::PathStatusAvailable { path_id, sequence } => {
                varints(w, PATH_STATUS_AVAILABLE, &[path_id, sequence])
            }
            Self::PathNewConnectionId {
                path_id,
                sequence,
                retire_prior_to,
                cid,
                reset_token,
            } => {
                varints(w, PATH_NEW_CONNECTION_ID, &[path_id])?;
                encode_new_cid(w, sequence, retire_prior_to, &cid, &reset_token)
            }
            Self::PathRetireConnectionId { path_id, sequence } => {
                varints(w, PATH_RETIRE_CONNECTION_ID, &[path_id, sequence])
            }
            Self::MaxPathId(v) => varints(w, FRAME_MAX_PATH_ID, &[v]),
            Self::PathsBlocked(v) => varints(w, PATHS_BLOCKED, &[v]),
            Self::PathCidsBlocked {
                path_id,
                next_sequence,
            } => varints(w, PATH_CIDS_BLOCKED, &[path_id, next_sequence]),
        }
    }

    /// True for the frames of the multipath extension, which may only be used once both sides
    /// offered it (RFC 10069 section 4).
    pub const fn is_multipath(&self) -> bool {
        matches!(
            self,
            Self::PathAck { .. }
                | Self::PathAbandon { .. }
                | Self::PathStatusBackup { .. }
                | Self::PathStatusAvailable { .. }
                | Self::PathNewConnectionId { .. }
                | Self::PathRetireConnectionId { .. }
                | Self::MaxPathId(_)
                | Self::PathsBlocked(_)
                | Self::PathCidsBlocked { .. }
        )
    }

    /// True for frames that make a packet ack-eliciting (everything but ACK, PADDING and
    /// CONNECTION_CLOSE, RFC 9002 section 2).
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Self::Padding(_) | Self::Ack(_) | Self::PathAck { .. } | Self::ConnectionClose(_)
        )
    }
}

/// The fields of an ACK after its type (and, for PATH_ACK, its path ID).
fn ack_body<'a>(r: &mut Reader<'a>, with_ecn: bool) -> Result<AckFrame<'a>> {
    let largest = r.varint()?;
    let delay = r.varint()?;
    let range_count = r.varint()?;
    let first_range = r.varint()?;
    let start = r.position();
    for _ in 0..range_count.get() {
        r.varint()?;
        r.varint()?;
    }
    let raw_ranges = &r.peek_rest_from(start)[..r.position() - start];
    let ecn = if with_ecn {
        Some(EcnCounts {
            ect0: r.varint()?,
            ect1: r.varint()?,
            ce: r.varint()?,
        })
    } else {
        None
    };
    Ok(AckFrame {
        largest,
        delay,
        first_range,
        range_count,
        raw_ranges,
        ecn,
    })
}

fn encode_ack_body(w: &mut Writer<'_>, a: &AckFrame<'_>) -> Result<()> {
    w.varint(a.largest)?;
    w.varint(a.delay)?;
    w.varint(a.range_count)?;
    w.varint(a.first_range)?;
    w.bytes(a.raw_ranges)?;
    if let Some(e) = a.ecn {
        w.varint(e.ect0)?;
        w.varint(e.ect1)?;
        w.varint(e.ce)?;
    }
    Ok(())
}

/// The fields NEW_CONNECTION_ID and PATH_NEW_CONNECTION_ID share.
struct NewCid {
    sequence: VarInt,
    retire_prior_to: VarInt,
    cid: ConnectionId,
    reset_token: [u8; 16],
}

fn new_cid(r: &mut Reader<'_>) -> Result<NewCid> {
    let sequence = r.varint()?;
    let retire_prior_to = r.varint()?;
    if retire_prior_to > sequence {
        return Err(Error::Invalid("retire_prior_to above sequence"));
    }
    let len = usize::from(r.u8()?);
    if !(1..=crate::MAX_CID_LEN).contains(&len) {
        return Err(Error::Invalid("NEW_CONNECTION_ID length"));
    }
    let cid = ConnectionId::new(r.bytes(len)?)?;
    let mut reset_token = [0u8; 16];
    reset_token.copy_from_slice(r.bytes(16)?);
    Ok(NewCid {
        sequence,
        retire_prior_to,
        cid,
        reset_token,
    })
}

fn encode_new_cid(
    w: &mut Writer<'_>,
    sequence: VarInt,
    retire_prior_to: VarInt,
    cid: &ConnectionId,
    reset_token: &[u8; 16],
) -> Result<()> {
    w.varint(sequence)?;
    w.varint(retire_prior_to)?;
    w.u8(cid.len() as u8)?;
    w.bytes(cid.as_slice())?;
    w.bytes(reset_token)
}

/// A frame that is a type and some variable-length integers.
fn varints(w: &mut Writer<'_>, ty: u64, fields: &[VarInt]) -> Result<()> {
    w.varint_u64(ty)?;
    fields.iter().try_for_each(|&v| w.varint(v))
}

fn eight(r: &mut Reader<'_>) -> Result<[u8; 8]> {
    let mut d = [0u8; 8];
    d.copy_from_slice(r.bytes(8)?);
    Ok(d)
}

/// offset + length must stay below 2^62.
fn check_end(offset: VarInt, len: usize) -> Result<()> {
    match offset.get().checked_add(len as u64) {
        Some(end) if end <= VarInt::MAX.get() => Ok(()),
        _ => Err(Error::Invalid("offset plus length exceeds 2^62 - 1")),
    }
}

/// Iterate the frames of a decrypted packet payload. After the first error the iterator ends.
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    reader: Reader<'a>,
    failed: bool,
}

impl<'a> Frames<'a> {
    /// Frames of `payload`.
    pub const fn new(payload: &'a [u8]) -> Self {
        Self {
            reader: Reader::new(payload),
            failed: false,
        }
    }
}

impl<'a> Iterator for Frames<'a> {
    type Item = Result<Frame<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.reader.is_empty() {
            return None;
        }
        let item = Frame::parse(&mut self.reader);
        self.failed = item.is_err();
        Some(item)
    }
}

/// Write an ACK frame for `ranges`, which must be inclusive `(smallest, largest)` pairs from
/// the highest down, non-overlapping and separated by at least one missing packet.
pub fn write_ack<I>(
    w: &mut Writer<'_>,
    delay: VarInt,
    ranges: I,
    ecn: Option<EcnCounts>,
) -> Result<()>
where
    I: IntoIterator<Item = (u64, u64)>,
    I::IntoIter: ExactSizeIterator,
{
    let ty = if ecn.is_some() { 0x03 } else { 0x02 };
    write_ack_as(w, |w| w.u8(ty), delay, ranges, ecn)
}

/// Write a PATH_ACK frame for packets received on path `path_id`; otherwise like [`write_ack`].
pub fn write_path_ack<I>(
    w: &mut Writer<'_>,
    path_id: u32,
    delay: VarInt,
    ranges: I,
    ecn: Option<EcnCounts>,
) -> Result<()>
where
    I: IntoIterator<Item = (u64, u64)>,
    I::IntoIter: ExactSizeIterator,
{
    let ty = if ecn.is_some() {
        PATH_ACK_ECN
    } else {
        PATH_ACK
    };
    let head = |w: &mut Writer<'_>| varints(w, ty, &[VarInt::from_u32(path_id)]);
    write_ack_as(w, head, delay, ranges, ecn)
}

/// `head` writes what comes before the largest acknowledged packet number.
fn write_ack_as<I>(
    w: &mut Writer<'_>,
    head: impl FnOnce(&mut Writer<'_>) -> Result<()>,
    delay: VarInt,
    ranges: I,
    ecn: Option<EcnCounts>,
) -> Result<()>
where
    I: IntoIterator<Item = (u64, u64)>,
    I::IntoIter: ExactSizeIterator,
{
    let mut it = ranges.into_iter();
    let count = it.len();
    let (first_small, largest) = it.next().ok_or(Error::Invalid("ACK with no ranges"))?;
    if first_small > largest {
        return Err(Error::Invalid("inverted range"));
    }
    head(w)?;
    w.varint_u64(largest)?;
    w.varint(delay)?;
    w.varint_u64((count - 1) as u64)?;
    w.varint_u64(largest - first_small)?;
    let mut prev_smallest = first_small;
    for (small, large) in it {
        if small > large || large + 2 > prev_smallest {
            return Err(Error::Invalid("ACK ranges overlap or are out of order"));
        }
        w.varint_u64(prev_smallest - large - 2)?;
        w.varint_u64(large - small)?;
        prev_smallest = small;
    }
    if let Some(e) = ecn {
        w.varint(e.ect0)?;
        w.varint(e.ect1)?;
        w.varint(e.ce)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn v(x: u64) -> VarInt {
        VarInt::new(x).unwrap()
    }

    fn round_trip(f: Frame<'_>) {
        let mut buf = [0u8; 512];
        let mut w = Writer::new(&mut buf);
        f.encode(&mut w).unwrap();
        let n = w.position();
        let mut r = Reader::new(&buf[..n]);
        let back = Frame::parse(&mut r).unwrap();
        assert!(r.is_empty(), "{f:?} left bytes");
        assert_eq!(back, f);
    }

    #[test]
    fn every_frame_type_round_trips() {
        let cid = ConnectionId::new(&[1, 2, 3, 4]).unwrap();
        for f in [
            Frame::Padding(7),
            Frame::Ping,
            Frame::ResetStream {
                id: v(4),
                error_code: v(9),
                final_size: v(1000),
            },
            Frame::ResetStreamAt {
                id: v(4),
                error_code: v(9),
                final_size: v(1000),
                reliable_size: v(40),
            },
            Frame::StopSending {
                id: v(8),
                error_code: v(1),
            },
            Frame::Crypto {
                offset: v(300),
                data: b"hello",
            },
            Frame::NewToken(b"token"),
            Frame::Stream(StreamFrame {
                id: v(0),
                offset: v(0),
                data: b"abc",
                fin: false,
            }),
            Frame::Stream(StreamFrame {
                id: v(7),
                offset: v(70_000),
                data: b"",
                fin: true,
            }),
            Frame::MaxData(v(1 << 40)),
            Frame::MaxStreamData {
                id: v(4),
                max: v(99),
            },
            Frame::MaxStreams {
                bidi: true,
                max: v(100),
            },
            Frame::MaxStreams {
                bidi: false,
                max: v(1 << 60),
            },
            Frame::DataBlocked(v(5)),
            Frame::StreamDataBlocked {
                id: v(4),
                limit: v(7),
            },
            Frame::StreamsBlocked {
                bidi: false,
                limit: v(3),
            },
            Frame::NewConnectionId {
                sequence: v(5),
                retire_prior_to: v(2),
                cid,
                reset_token: [7; 16],
            },
            Frame::RetireConnectionId(v(3)),
            Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
            Frame::ConnectionClose(ConnectionCloseFrame {
                error_code: v(0x0a),
                frame_type: Some(v(6)),
                reason: b"bad",
            }),
            Frame::ConnectionClose(ConnectionCloseFrame {
                error_code: v(42),
                frame_type: None,
                reason: b"",
            }),
            Frame::HandshakeDone,
            Frame::Datagram(b"payload"),
        ] {
            round_trip(f);
        }
    }

    #[test]
    fn stream_frame_type_bits() {
        // 0x08..=0x0f: OFF=4 LEN=2 FIN=1. 0x0b = LEN|FIN, no offset.
        let bytes = [0x0b, 0x04, 0x02, b'h', b'i'];
        let f = Frame::parse(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(
            f,
            Frame::Stream(StreamFrame {
                id: v(4),
                offset: v(0),
                data: b"hi",
                fin: true
            })
        );
        // 0x08 has no length: data runs to the end of the packet.
        let bytes = [0x08, 0x00, 1, 2, 3];
        assert_eq!(
            Frame::parse(&mut Reader::new(&bytes)).unwrap(),
            Frame::Stream(StreamFrame {
                id: v(0),
                offset: v(0),
                data: &[1, 2, 3],
                fin: false
            })
        );
    }

    #[test]
    fn ack_ranges_decode_and_encode() {
        // Acknowledge 10..=12, 5..=7 and 0..=1 (gaps: 8..=9 and 2..=4 missing).
        let ranges = [(10u64, 12u64), (5, 7), (0, 1)];
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_ack(&mut w, v(25), ranges, None).unwrap();
        let n = w.position();
        let Frame::Ack(a) = Frame::parse(&mut Reader::new(&buf[..n])).unwrap() else {
            panic!()
        };
        assert_eq!(
            (
                a.largest.get(),
                a.delay.get(),
                a.first_range.get(),
                a.range_count.get()
            ),
            (12, 25, 2, 2)
        );
        let got: Vec<_> = a.ranges().collect::<Result<_>>().unwrap();
        assert_eq!(got, ranges);
        // ECN variant.
        let ecn = EcnCounts {
            ect0: v(5),
            ect1: v(0),
            ce: v(2),
        };
        let mut buf = [0u8; 64];
        let mut w = Writer::new(&mut buf);
        write_ack(&mut w, v(0), [(3u64, 3u64)], Some(ecn)).unwrap();
        let n = w.position();
        let Frame::Ack(a) = Frame::parse(&mut Reader::new(&buf[..n])).unwrap() else {
            panic!()
        };
        assert_eq!(a.ecn, Some(ecn));
    }

    #[test]
    fn ack_ranges_reject_underflow_and_disorder() {
        // largest 3, first range 5: would go below zero.
        let bytes = [0x02, 0x03, 0x00, 0x00, 0x05];
        let Frame::Ack(a) = Frame::parse(&mut Reader::new(&bytes)).unwrap() else {
            panic!()
        };
        assert!(a.ranges().next().unwrap().is_err());
        // Gap that walks below zero.
        let bytes = [0x02, 0x05, 0x00, 0x01, 0x00, 0x09, 0x00];
        let Frame::Ack(a) = Frame::parse(&mut Reader::new(&bytes)).unwrap() else {
            panic!()
        };
        let items: Vec<_> = a.ranges().collect();
        assert!(items[0].is_ok() && items[1].is_err() && items.len() == 2);
        // Encoder refuses overlapping input.
        let mut buf = [0u8; 32];
        let mut w = Writer::new(&mut buf);
        assert!(write_ack(&mut w, v(0), [(5u64, 9u64), (3, 6)], None).is_err());
        assert!(write_ack(&mut w, v(0), core::iter::empty::<(u64, u64)>(), None).is_err());
    }

    #[test]
    fn huge_ack_range_count_fails_without_allocating_or_hanging() {
        // range_count = 2^62-1 with no bytes behind it: parse must stop at truncation.
        let mut bytes = [0u8; 16];
        bytes[0] = 0x02;
        bytes[1] = 0x01; // largest
        bytes[2] = 0x00; // delay
        bytes[3..11].copy_from_slice(&0xc000_0000_0000_0000u64.to_be_bytes());
        bytes[3] |= 0x3f;
        for b in &mut bytes[4..11] {
            *b = 0xff;
        }
        assert_eq!(
            Frame::parse(&mut Reader::new(&bytes)).unwrap_err(),
            Error::Truncated
        );
    }

    #[test]
    fn rejects_malformed_frames() {
        // Non-minimal frame type (PING as 2 bytes).
        assert_eq!(
            Frame::parse(&mut Reader::new(&[0x40, 0x01])).unwrap_err(),
            Error::Invalid("non-minimal frame type")
        );
        assert_eq!(
            Frame::parse(&mut Reader::new(&[0x3d])).unwrap_err(),
            Error::UnknownFrameType(0x3d)
        );
        // MAX_STREAMS above 2^60.
        let mut b = [0u8; 9];
        b[0] = 0x12;
        b[1..].copy_from_slice(&(((1u64 << 60) + 1) | 0xc000_0000_0000_0000).to_be_bytes());
        assert!(Frame::parse(&mut Reader::new(&b)).is_err());
        // retire_prior_to > sequence.
        let mut b = [0u8; 40];
        b[0] = 0x18;
        b[1] = 1;
        b[2] = 2;
        b[3] = 4;
        assert!(Frame::parse(&mut Reader::new(&b)).is_err());
        // Zero-length NEW_CONNECTION_ID.
        let mut b = [0u8; 40];
        b[0] = 0x18;
        assert!(Frame::parse(&mut Reader::new(&b)).is_err());
        // Declared length longer than the data.
        assert_eq!(
            Frame::parse(&mut Reader::new(&[0x06, 0x00, 0x05, 1, 2])).unwrap_err(),
            Error::Truncated
        );
        // Empty NEW_TOKEN.
        assert!(Frame::parse(&mut Reader::new(&[0x07, 0x00])).is_err());
    }

    #[test]
    fn frames_iterator_stops_after_an_error_and_merges_padding() {
        let payload = [0x01, 0x00, 0x00, 0x00, 0x1e, 0xff];
        let items: Vec<_> = Frames::new(&payload).collect();
        assert_eq!(items[0], Ok(Frame::Ping));
        assert_eq!(items[1], Ok(Frame::Padding(3)));
        assert_eq!(items[2], Ok(Frame::HandshakeDone));
        assert!(items[3].is_err());
        assert_eq!(items.len(), 4);
    }

    #[test]
    fn ack_eliciting_classification() {
        assert!(Frame::Ping.is_ack_eliciting());
        assert!(!Frame::Padding(1).is_ack_eliciting());
        assert!(Frame::Datagram(b"x").is_ack_eliciting());
        assert!(
            !Frame::ConnectionClose(ConnectionCloseFrame {
                error_code: v(0),
                frame_type: None,
                reason: b""
            })
            .is_ack_eliciting()
        );
    }

    fn multipath_frames() -> [(Frame<'static>, &'static [u8]); 10] {
        let ack = |ecn| AckFrame {
            largest: v(9),
            delay: v(4),
            first_range: v(2),
            range_count: v(1),
            raw_ranges: &[1, 3],
            ecn,
        };
        let counts = EcnCounts {
            ect0: v(7),
            ect1: v(0),
            ce: v(70),
        };
        let path_id = v(3);
        [
            (
                Frame::PathAck {
                    path_id,
                    ack: ack(None),
                },
                &[0x3e, 3, 9, 4, 1, 2, 1, 3],
            ),
            (
                Frame::PathAck {
                    path_id,
                    ack: ack(Some(counts)),
                },
                &[0x3f, 3, 9, 4, 1, 2, 1, 3, 7, 0, 0x40, 70],
            ),
            (
                Frame::PathAbandon {
                    path_id,
                    error_code: v(0x3e76),
                },
                &[0x7e, 0x75, 3, 0x7e, 0x76],
            ),
            (
                Frame::PathStatusBackup {
                    path_id,
                    sequence: v(5),
                },
                &[0x7e, 0x76, 3, 5],
            ),
            (
                Frame::PathStatusAvailable {
                    path_id,
                    sequence: v(6),
                },
                &[0x7e, 0x77, 3, 6],
            ),
            (
                Frame::PathNewConnectionId {
                    path_id,
                    sequence: v(2),
                    retire_prior_to: v(1),
                    cid: ConnectionId::new(&[0xc1, 0xc2]).unwrap(),
                    reset_token: [0xee; 16],
                },
                &[
                    0x7e, 0x78, 3, 2, 1, 2, 0xc1, 0xc2, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
                    0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
                ],
            ),
            (
                Frame::PathRetireConnectionId {
                    path_id,
                    sequence: v(2),
                },
                &[0x7e, 0x79, 3, 2],
            ),
            (Frame::MaxPathId(v(8)), &[0x7e, 0x7a, 8]),
            (Frame::PathsBlocked(v(8)), &[0x7e, 0x7b, 8]),
            (
                Frame::PathCidsBlocked {
                    path_id,
                    next_sequence: v(1),
                },
                &[0x7e, 0x7c, 3, 1],
            ),
        ]
    }

    /// RFC 10069 section 4: types and layouts, byte for byte.
    #[test]
    fn multipath_frames_use_the_registered_types() {
        for (f, bytes) in multipath_frames() {
            round_trip(f);
            let mut buf = [0u8; 64];
            let mut w = Writer::new(&mut buf);
            f.encode(&mut w).unwrap();
            assert_eq!(w.written(), bytes, "{f:?}");
            assert!(f.is_multipath());
            assert_eq!(
                f.is_ack_eliciting(),
                !matches!(f, Frame::PathAck { .. }),
                "{f:?}"
            );
            for n in 0..bytes.len() {
                assert!(
                    Frame::parse(&mut Reader::new(&bytes[..n])).is_err(),
                    "{f:?} cut to {n} bytes"
                );
            }
        }
        assert!(!Frame::Ping.is_multipath());
        assert!(!Frame::PathChallenge([0; 8]).is_multipath());
    }

    #[test]
    fn path_new_connection_id_checks_what_new_connection_id_does() {
        let frame = |seq, prior, len: u8| {
            let mut b = std::vec![0x7e, 0x78, 0, seq, prior, len];
            b.extend(std::vec![1; usize::from(len) + 16]);
            Frame::parse(&mut Reader::new(&b)).map(|_| ())
        };
        assert!(frame(2, 2, 8).is_ok());
        assert!(frame(2, 3, 8).is_err(), "retire_prior_to above sequence");
        assert!(frame(2, 0, 0).is_err(), "empty ID");
        assert!(frame(2, 0, 21).is_err(), "ID too long");
    }

    #[test]
    fn write_path_ack_is_an_ack_with_a_path() {
        let ranges = [(20u64, 25u64), (10, 12)];
        let (mut a, mut b) = ([0u8; 64], [0u8; 64]);
        let (mut wa, mut wb) = (Writer::new(&mut a), Writer::new(&mut b));
        write_ack(&mut wa, v(4), ranges, None).unwrap();
        write_path_ack(&mut wb, 300, v(4), ranges, None).unwrap();
        assert_eq!(wb.written()[..3], [0x3e, 0x41, 0x2c]);
        assert_eq!(wb.written()[3..], wa.written()[1..]);
        let Frame::PathAck { path_id, ack } = Frame::parse(&mut Reader::new(wb.written())).unwrap()
        else {
            panic!("not a PATH_ACK");
        };
        assert_eq!(path_id, v(300));
        let got: Vec<_> = ack.ranges().map(|r| r.unwrap()).collect();
        assert_eq!(got, ranges);
    }

    #[test]
    fn arbitrary_bytes_never_panic() {
        let mut x: u64 = 0x1234_5678_9abc_def1;
        let mut buf = [0u8; 48];
        for _ in 0..50_000 {
            for b in buf.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x >> 24) as u8;
            }
            let n = (x % 48) as usize;
            for f in Frames::new(&buf[..n]) {
                if let Ok(Frame::Ack(a)) = f {
                    for r in a.ranges().take(64) {
                        let _ = r;
                    }
                }
            }
        }
    }
}
