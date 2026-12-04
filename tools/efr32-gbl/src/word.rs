//! Little-endian words in byte slices, and the conversions between offsets
//! and 32-bit bus addresses.

use crate::failure::GblError;

/// The little-endian `u32` at byte offset `at` of `bytes`, if it is inside.
pub const fn read(bytes: &[u8], at: usize) -> Option<u32> {
    let &chunk = bytes.get(at..)?.first_chunk()?;
    Some(u32::from_le_bytes(chunk))
}

/// The little-endian `u16` at byte offset `at` of `bytes`, if it is inside.
pub const fn read_u16(bytes: &[u8], at: usize) -> Option<u16> {
    let &chunk = bytes.get(at..)?.first_chunk()?;
    Some(u16::from_le_bytes(chunk))
}

/// Stores `value` little endian at byte offset `at` of `bytes`; `None` if
/// the word is not inside.
pub const fn write(bytes: &mut [u8], at: usize, value: u32) -> Option<()> {
    bytes.get_mut(at..at.checked_add(4)?)?.copy_from_slice(&value.to_le_bytes());
    Some(())
}

// The words of a slice are read and written where they lie, and nowhere else.
const _: () = {
    let bytes = [0x11, 0x22, 0x33, 0x44, 0x55];
    assert!(read(&bytes, 1) == Some(0x5544_3322) && read(&bytes, 2).is_none(), "a word read is out of place");
    assert!(read_u16(&bytes, 3) == Some(0x5544) && read_u16(&bytes, 4).is_none(), "a half-word read is out of place");
    let mut written = [0_u8; 5];
    assert!(
        write(&mut written, 1, 0x0403_0201).is_some() && write(&mut written, 2, 0).is_none(),
        "a word write is out of place"
    );
    assert!(
        read(&written, 0) == Some(0x0302_0100) && read(&written, 1) == Some(0x0403_0201),
        "a word write is out of place"
    );
    assert!(
        address(0x0800_6000, 0x10) == Some(0x0800_6010) && address(u32::MAX, 1).is_none(),
        "an address does not follow its offset"
    );
    assert!(
        offset(0x0800_6000, 0x0800_6010) == Some(0x10) && offset(0x0800_6000, 0x0800_5FFF).is_none(),
        "an offset does not follow its address"
    );
    assert!(end(u32::MAX, 1) == 0x1_0000_0000, "an end overflows");
};

/// `length` as a 32-bit length, or why it is not one.
pub fn length(length: usize) -> Result<u32, GblError> {
    u32::try_from(length).map_err(|_error| GblError::Layout("more than 4 GiB".into()))
}

/// The bus address of byte offset `offset` of an image at `base`.
pub const fn address(base: u32, offset: usize) -> Option<u32> { base.checked_add(u32::try_from(offset).ok()?) }

/// The byte offset of `address` in an image at `base`.
pub const fn offset(base: u32, address: u32) -> Option<usize> { usize::try_from(address.checked_sub(base)?).ok() }

/// The end (exclusive) of `length` bytes at `base`, widened so that it
/// cannot overflow.
pub const fn end(base: u32, length: usize) -> u64 {
    u64::from(base).saturating_add(u64::try_from(length).unwrap_or(u64::MAX))
}
