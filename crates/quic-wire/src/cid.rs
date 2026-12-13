use crate::{Error, Result};

/// The longest connection ID QUIC version 1 allows.
pub const MAX_CID_LEN: usize = 20;

/// A connection ID of 0 to 20 bytes, stored inline.
#[derive(Clone, Copy)]
pub struct ConnectionId {
    len: u8,
    bytes: [u8; MAX_CID_LEN],
}

impl ConnectionId {
    /// The zero-length connection ID.
    pub const EMPTY: Self = Self {
        len: 0,
        bytes: [0; MAX_CID_LEN],
    };

    /// Copy `b`; fails if it is longer than 20 bytes.
    pub fn new(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_CID_LEN {
            return Err(Error::CidTooLong);
        }
        let mut bytes = [0; MAX_CID_LEN];
        bytes[..b.len()].copy_from_slice(b);
        Ok(Self {
            len: b.len() as u8,
            bytes,
        })
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Length in bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True for the zero-length ID.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl PartialEq for ConnectionId {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}
impl Eq for ConnectionId {}

impl core::hash::Hash for ConnectionId {
    fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl core::fmt::Debug for ConnectionId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ConnectionId(")?;
        for b in self.as_slice() {
            write!(f, "{b:02x}")?;
        }
        f.write_str(")")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_limit_and_equality_ignore_padding() {
        assert!(ConnectionId::new(&[0; 20]).is_ok());
        assert_eq!(ConnectionId::new(&[0; 21]).unwrap_err(), Error::CidTooLong);
        assert_eq!(
            ConnectionId::new(&[1, 2]).unwrap(),
            ConnectionId::new(&[1, 2]).unwrap()
        );
        assert_ne!(
            ConnectionId::new(&[1, 2]).unwrap(),
            ConnectionId::new(&[1, 2, 0]).unwrap()
        );
        assert!(ConnectionId::EMPTY.is_empty());
    }
}
