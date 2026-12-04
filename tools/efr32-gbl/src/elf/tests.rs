//! The flash image of synthetic ELF files and the word patch.

use super::{PT_LOAD, flash_image, patch_word};
use crate::{
    failure::GblError,
    test_elf::{BASE, elf},
};
use core::ops::Range;

/// Everything below SRAM.
const FLASH: Range<u32> = 0..0x2000_0000;

/// `PT_NOTE`.
const PT_NOTE: u32 = 4;

#[test]
fn segments_merge_with_gaps_of_ff() {
    let file = elf(&[
        (PT_LOAD, BASE.saturating_add(8), &[5, 6]),
        (PT_LOAD, BASE, &[1, 2, 3, 4]),
        (PT_NOTE, BASE.saturating_add(16), &[9; 4]),
        // RAM contents (`.data`'s virtual address) are not flash.
        (PT_LOAD, 0x2000_0000, &[7; 4]),
    ]);
    assert_eq!(flash_image(&file, &FLASH), Ok((BASE, [1, 2, 3, 4, 0xFF, 0xFF, 0xFF, 0xFF, 5, 6].to_vec())));
}

#[test]
fn bad_files_are_refused() {
    assert_eq!(
        flash_image(b"not an ELF file at all, not at all, no, not at all, no", &FLASH),
        Err(GblError::Elf("not an ELF file"))
    );
    let mut big_endian = elf(&[(PT_LOAD, BASE, &[1; 4])]);
    if let Some(byte) = big_endian.get_mut(5) {
        *byte = 2;
    }
    assert_eq!(flash_image(&big_endian, &FLASH), Err(GblError::Elf("not ELF32 little endian")));
    let overlapping = elf(&[(PT_LOAD, BASE, &[1; 8]), (PT_LOAD, BASE.saturating_add(4), &[2; 8])]);
    assert_eq!(flash_image(&overlapping, &FLASH), Err(GblError::Elf("overlapping flash segments")));
    let past = elf(&[(PT_LOAD, 0x1FFF_FFFC, &[1; 8])]);
    assert_eq!(flash_image(&past, &FLASH), Err(GblError::Elf("segment runs past the flash range")));
    let none = elf(&[(PT_LOAD, 0x2000_0000, &[1; 8])]);
    assert_eq!(flash_image(&none, &FLASH), Err(GblError::Elf("no loadable flash segment")));
    let mut cut = elf(&[(PT_LOAD, BASE, &[1; 8])]);
    cut.truncate(cut.len().saturating_sub(1));
    assert_eq!(flash_image(&cut, &FLASH), Err(GblError::Elf("segment outside the file")));
}

#[test]
fn the_patched_word_lands_in_the_loading_segment() {
    let mut file = elf(&[(PT_LOAD, BASE, &[0; 64]), (PT_LOAD, BASE.saturating_add(64), &[0xAA; 8])]);
    assert_eq!(patch_word(&mut file, BASE.saturating_add(52), 0x0800_6100), Ok(()));
    let (_, image) = assert_ok!(flash_image(&file, &FLASH));
    assert_eq!(image.get(52..56), Some(&0x0800_6100_u32.to_le_bytes()[..]));
    assert_eq!(image.iter().filter(|&&byte| byte != 0).count(), 2_usize.saturating_add(8));
    // Straddling the end of a segment, or outside every segment.
    assert_eq!(patch_word(&mut file, BASE.saturating_add(62), 1), Err(GblError::Elf("no segment loads the word")));
    assert_eq!(patch_word(&mut file, 0x0900_0000, 1), Err(GblError::Elf("no segment loads the word")));
}
