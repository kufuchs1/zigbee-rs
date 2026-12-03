//! Host model of the TLSR8258 RAM-source programming contract (HW-03).
//!
//! The TLSR8258 flash programmer rejects source buffers that live in XIP
//! flash. Host flash mocks accept any pointer, so this wrapper rejects the
//! exact promoted `'static` marker constants that the journals must stage in
//! stack-backed record buffers before programming.

use core::ptr;
use embedded_storage::nor_flash::{ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash};

/// Why a [`StaticSourceGuard`] operation failed.
#[derive(Debug)]
pub enum StaticSourceError {
    /// The wrapped flash failed with this kind of error.
    Flash(NorFlashErrorKind),
    /// A write programmed straight from a forbidden `'static` marker.
    StaticSource,
}

impl NorFlashError for StaticSourceError {
    fn kind(&self) -> NorFlashErrorKind {
        match *self {
            Self::Flash(kind) => kind,
            Self::StaticSource => NorFlashErrorKind::Other,
        }
    }
}

/// A flash that refuses to program from the forbidden `'static` markers.
pub struct StaticSourceGuard<F> {
    /// The `'static` marker constants a write must not program from.
    pub forbidden: &'static [&'static [u8]],
    /// The wrapped flash.
    pub inner:     F,
    /// Writes refused because they programmed from a forbidden marker.
    pub rejected:  usize,
}

impl<F> StaticSourceGuard<F> {
    /// `inner`, refusing writes from the `forbidden` markers.
    pub const fn new(inner: F, forbidden: &'static [&'static [u8]]) -> Self { Self { forbidden, inner, rejected: 0 } }
}

impl<F> ErrorType for StaticSourceGuard<F> {
    type Error = StaticSourceError;
}

impl<F: ReadNorFlash> ReadNorFlash for StaticSourceGuard<F> {
    const READ_SIZE: usize = F::READ_SIZE;

    fn capacity(&self) -> usize { self.inner.capacity() }

    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.inner.read(offset, bytes).map_err(|error| StaticSourceError::Flash(error.kind()))
    }
}

impl<F: NorFlash> NorFlash for StaticSourceGuard<F> {
    const ERASE_SIZE: usize = F::ERASE_SIZE;
    const WRITE_SIZE: usize = F::WRITE_SIZE;

    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        self.inner.erase(from, to).map_err(|error| StaticSourceError::Flash(error.kind()))
    }

    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        if self.forbidden.iter().any(|marker| ptr::eq(marker.as_ptr(), bytes.as_ptr())) {
            self.rejected = self.rejected.saturating_add(1);
            return Err(StaticSourceError::StaticSource);
        }
        self.inner.write(offset, bytes).map_err(|error| StaticSourceError::Flash(error.kind()))
    }
}
