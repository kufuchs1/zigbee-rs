//! Synthetic ELF32 files and application images for the tests.

use alloc::vec::Vec;

/// The load address of the test images: the MG24 application space.
pub const BASE: u32 = 0x0800_6000;

/// The 512-byte application of the Commander fixtures: vector table,
/// `ApplicationProperties_t` at `0x0800_6100` referenced by vector word 13,
/// a branch-to-self.
pub const APP13: &[u8] = include_bytes!("../fixtures/app13.bin");

/// An ELF32 little-endian ARM file whose program headers are `segments`:
/// `(p_type, load address, contents)`, the contents one after the other
/// behind the headers.
pub fn elf(segments: &[(u32, u32, &[u8])]) -> Vec<u8> {
    let count = u16::try_from(segments.len()).unwrap_or_default();
    let mut out = Vec::new();
    out.extend_from_slice(b"\x7FELF\x01\x01\x01\0\0\0\0\0\0\0\0\0");
    for half in [2_u16, 40, 1] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    for word in [BASE | 1, 52, 0, 0x0500_0400] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    for half in [52_u16, 32, count, 40, 0, 0] {
        out.extend_from_slice(&half.to_le_bytes());
    }
    let mut file = 52_usize.saturating_add(32_usize.saturating_mul(segments.len()));
    for &(kind, load, data) in segments {
        let length = u32::try_from(data.len()).unwrap_or_default();
        let offset = u32::try_from(file).unwrap_or_default();
        for word in [kind, offset, load, load, length, length, 5, 4] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        file = file.saturating_add(data.len());
    }
    for &(_, _, data) in segments {
        out.extend_from_slice(data);
    }
    out
}

/// [`APP13`] with vector word 13 cleared, as a linker leaves it.
pub fn app13_unpatched() -> Vec<u8> {
    let mut image = APP13.to_vec();
    if let Some(word) = image.get_mut(52..56) {
        word.fill(0);
    }
    image
}
