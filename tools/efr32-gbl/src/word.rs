//! Little-endian words in byte slices, and the conversions between offsets
//! and 32-bit bus addresses.

use crate::failure::GblError;

/// The little-endian `u32` at byte offset `at` of `bytes`, if it is inside.
pub fn read(bytes: &[u8], at: usize) -> Option<u32> {
    let chunk: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(chunk))
}

/// The little-endian `u16` at byte offset `at` of `bytes`, if it is inside.
pub fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let chunk: [u8; 2] = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(chunk))
}

/// Stores `value` little endian at byte offset `at` of `bytes`; `None` if
/// the word is not inside.
pub fn write(bytes: &mut [u8], at: usize, value: u32) -> Option<()> {
    bytes.get_mut(at..at.checked_add(4)?)?.copy_from_slice(&value.to_le_bytes());
    Some(())
}

/// `length` as a 32-bit length, or why it is not one.
pub fn length(length: usize) -> Result<u32, GblError> {
    u32::try_from(length).map_err(|_error| GblError::Layout("more than 4 GiB".into()))
}

/// The bus address of byte offset `offset` of an image at `base`.
pub fn address(base: u32, offset: usize) -> Option<u32> { base.checked_add(u32::try_from(offset).ok()?) }

/// The byte offset of `address` in an image at `base`.
pub fn offset(base: u32, address: u32) -> Option<usize> { usize::try_from(address.checked_sub(base)?).ok() }

/// The end (exclusive) of `length` bytes at `base`, widened so that it
/// cannot overflow.
pub fn end(base: u32, length: usize) -> u64 {
    u64::from(base).saturating_add(u64::try_from(length).unwrap_or(u64::MAX))
}
