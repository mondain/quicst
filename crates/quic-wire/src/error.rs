/// Why a parse or an encode failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ended before the value did.
    Truncated,
    /// The output buffer is too small for the value.
    BufferTooSmall,
    /// A value does not fit in a variable-length integer (2^62 - 1 is the maximum).
    VarIntRange,
    /// A connection ID longer than allowed.
    CidTooLong,
    /// The first byte or a field combination is not valid for the packet or frame.
    Invalid(&'static str),
    /// A frame type this crate does not know.
    UnknownFrameType(u64),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => f.write_str("input truncated"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::VarIntRange => f.write_str("value exceeds 2^62 - 1"),
            Self::CidTooLong => f.write_str("connection ID longer than 20 bytes"),
            Self::Invalid(why) => write!(f, "invalid: {why}"),
            Self::UnknownFrameType(t) => write!(f, "unknown frame type {t:#x}"),
        }
    }
}
