//! Minimal little-endian byte reader/writer used by the codecs.

use crate::{
    Error,
    Result,
    types::{ApplicationId, GpdId},
};

/// Reads the fields of a payload front to back.
pub struct Reader<'buf> {
    /// The bytes not read yet.
    rest: &'buf [u8],
}

impl<'buf> Reader<'buf> {
    /// The next `N` bytes, [`Error::Truncated`] when the payload is shorter.
    pub const fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, rest) = self.rest.split_first_chunk::<N>().ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(*head)
    }

    /// The next `len` bytes, [`Error::Truncated`] when the payload is shorter.
    pub const fn bytes(&mut self, len: usize) -> Result<&'buf [u8]> {
        let Some((head, rest)) = self.rest.split_at_checked(len) else { return Err(Error::Truncated) };
        self.rest = rest;
        Ok(head)
    }

    /// [`Error::TrailingBytes`] unless every byte was read (strict parsers).
    pub const fn finish(&self) -> Result<()> { if self.rest.is_empty() { Ok(()) } else { Err(Error::TrailingBytes) } }

    /// The GPD ID of a GP cluster command for `app`: a 4-byte `SrcID`, or an
    /// IEEE address and an endpoint.
    pub const fn gpd_id(&mut self, app: ApplicationId) -> Result<GpdId> {
        match app {
            ApplicationId::SrcId => Ok(GpdId::SrcId(self.u32()?)),
            ApplicationId::Ieee => {
                let ieee = self.array::<8>()?;
                Ok(GpdId::Ieee { ieee, endpoint: self.u8()? })
            },
            ApplicationId::Lped => Err(Error::Unsupported),
        }
    }

    /// A reader at the start of `buf`.
    pub const fn new(buf: &'buf [u8]) -> Self { Self { rest: buf } }

    /// The number of bytes not read yet.
    pub const fn remaining(&self) -> usize { self.rest.len() }

    /// Every byte not read yet; the reader is at the end afterwards.
    pub const fn rest(&mut self) -> &'buf [u8] {
        let rest = self.rest;
        self.rest = &[];
        rest
    }

    /// The next little-endian 16-bit field.
    pub const fn u16(&mut self) -> Result<u16> { self.array().map(u16::from_le_bytes) }

    /// The next little-endian 24-bit field.
    pub const fn u24(&mut self) -> Result<u32> {
        let [low, middle, high] = self.array()?;
        Ok(u32::from_le_bytes([low, middle, high, 0]))
    }

    /// The next little-endian 32-bit field.
    pub const fn u32(&mut self) -> Result<u32> { self.array().map(u32::from_le_bytes) }

    /// The next byte.
    pub const fn u8(&mut self) -> Result<u8> { self.array().map(const |[byte]| byte) }
}

/// Writes the fields of a payload front to back, never past the end of its
/// buffer.
pub struct Writer<'buf> {
    /// The buffer the payload goes to.
    buf: &'buf mut [u8],
    /// The bytes written so far.
    len: usize,
}

impl<'buf> Writer<'buf> {
    /// Write `data`, [`Error::BufferFull`] when it does not fit.
    pub const fn bytes(&mut self, data: &[u8]) -> Result<()> {
        let end = self.len.checked_add(data.len()).ok_or(Error::BufferFull)?;
        self.buf.get_mut(self.len..end).ok_or(Error::BufferFull)?.copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    /// Write the GPD ID of a GP cluster command: the `SrcID`, or the IEEE
    /// address and the endpoint.
    pub const fn gpd_id(&mut self, id: &GpdId) -> Result<()> {
        match *id {
            GpdId::SrcId(src_id) => self.u32(src_id),
            GpdId::Ieee { ieee, endpoint } => {
                self.bytes(&ieee)?;
                self.u8(endpoint)
            },
        }
    }

    /// The number of bytes written so far.
    pub const fn len(&self) -> usize { self.len }

    /// A writer at the start of `buf`.
    pub const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, len: 0 } }

    /// Write `value` little-endian.
    pub const fn u16(&mut self, value: u16) -> Result<()> { self.bytes(&value.to_le_bytes()) }

    /// Write the low 24 bits of `value` little-endian.
    pub const fn u24(&mut self, value: u32) -> Result<()> {
        let [low, middle, high, _] = value.to_le_bytes();
        self.bytes(&[low, middle, high])
    }

    /// Write `value` little-endian.
    pub const fn u32(&mut self, value: u32) -> Result<()> { self.bytes(&value.to_le_bytes()) }

    /// Write one byte.
    pub const fn u8(&mut self, value: u8) -> Result<()> { self.bytes(&[value]) }
}

/// `mask` when `set`, no bit otherwise: one flag of an options field.
pub fn flag<T>(set: bool, mask: T) -> T
where
    T: Default,
{
    if set { mask } else { T::default() }
}
