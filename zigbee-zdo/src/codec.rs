//! Bounds-checked reading and writing of ZDP frame fields.
//!
//! Every ZDP field is little-endian. A [`Reader`] that runs out of input
//! reports [`ZdoError::InvalidLength`], a [`Writer`] that runs out of room
//! [`ZdoError::BufferTooSmall`], so the parsers and serializers never index
//! past the end of a slice.

use crate::ZdoError;
use zigbee_types::ShortAddress;

/// Reads the fields of a frame front to back.
pub struct Reader<'data> {
    /// The bytes not read yet.
    rest: &'data [u8],
}

impl<'data> Reader<'data> {
    /// The next `N` bytes.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when fewer than `N` bytes are left.
    pub const fn array<const N: usize>(&mut self) -> Result<[u8; N], ZdoError> {
        let (&head, rest) = self.rest.split_first_chunk::<N>().ok_or(ZdoError::InvalidLength)?;
        self.rest = rest;
        Ok(head)
    }

    /// The next byte.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when the frame is exhausted.
    pub const fn byte(&mut self) -> Result<u8, ZdoError> {
        let (&byte, rest) = self.rest.split_first().ok_or(ZdoError::InvalidLength)?;
        self.rest = rest;
        Ok(byte)
    }

    /// A reader of `data`.
    pub const fn new(data: &'data [u8]) -> Self { Self { rest: data } }

    /// The bytes not read yet.
    pub const fn rest(&self) -> &'data [u8] { self.rest }

    /// The next little-endian 16-bit short address.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when fewer than two bytes are left.
    pub const fn short_address(&mut self) -> Result<ShortAddress, ZdoError> { self.u16().map(ShortAddress::new) }

    /// The next `len` bytes.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when fewer than `len` bytes are left.
    pub const fn take(&mut self, len: usize) -> Result<&'data [u8], ZdoError> {
        let (head, rest) = self.rest.split_at_checked(len).ok_or(ZdoError::InvalidLength)?;
        self.rest = rest;
        Ok(head)
    }

    /// The next little-endian 16-bit field.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] when fewer than two bytes are left.
    pub const fn u16(&mut self) -> Result<u16, ZdoError> { self.array().map(u16::from_le_bytes) }
}

/// Writes the fields of a frame front to back, never past the end of its
/// buffer.
pub struct Writer<'buf> {
    /// The buffer the frame goes to.
    buf: &'buf mut [u8],
    /// The bytes written so far.
    len: usize,
}

impl<'buf> Writer<'buf> {
    /// Write `byte`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the buffer is full.
    pub const fn byte(&mut self, byte: u8) -> Result<(), ZdoError> { self.put(&[byte]) }

    /// The written part of the buffer, which outlives the writer.
    pub const fn into_written(self) -> &'buf [u8] {
        let Self { buf, len } = self;
        let written: &'buf [u8] = buf;
        written.get(..len).unwrap_or_default()
    }

    /// The bytes written so far.
    pub const fn len(&self) -> usize { self.len }

    /// A writer at the start of `buf`.
    pub const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, len: 0 } }

    /// Write `bytes`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when they do not fit.
    pub const fn put(&mut self, bytes: &[u8]) -> Result<(), ZdoError> {
        let end = self.len.checked_add(bytes.len()).ok_or(ZdoError::BufferTooSmall)?;
        self.buf.get_mut(self.len..end).ok_or(ZdoError::BufferTooSmall)?.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }

    /// Write `address` little-endian.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when it does not fit.
    pub const fn short_address(&mut self, address: ShortAddress) -> Result<(), ZdoError> { self.u16(address.get()) }

    /// Count `len` bytes a nested serializer wrote into [`Self::tail`].
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when the buffer has fewer than `len`
    /// unwritten bytes.
    pub const fn skip(&mut self, len: usize) -> Result<(), ZdoError> {
        let end =
            self.len.checked_add(len).filter(const |&end| end <= self.buf.len()).ok_or(ZdoError::BufferTooSmall)?;
        self.len = end;
        Ok(())
    }

    /// The unwritten rest of the buffer, for a nested serializer that reports
    /// how much of it it used through [`Self::skip`].
    pub const fn tail(&mut self) -> &mut [u8] { self.buf.get_mut(self.len..).unwrap_or_default() }

    /// Write `value` little-endian.
    ///
    /// # Errors
    ///
    /// [`ZdoError::BufferTooSmall`] when it does not fit.
    pub const fn u16(&mut self, value: u16) -> Result<(), ZdoError> { self.put(&value.to_le_bytes()) }
}
