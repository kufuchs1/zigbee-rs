//! Packaging synthetic application ELF files.

use super::package;
use crate::{
    checksum::crc32,
    elf::flash_image,
    failure::GblError,
    gbl::{parse, program_image},
    startup::{CRC_SLOT_PLACEHOLDER, CRC32_RESIDUE, GeckoTarget, SIGNATURE_CRC32, crc32_holds, gecko_boot_check},
    test_elf::{APP13, BASE, app13_unpatched, elf},
};
use alloc::vec::Vec;

/// `PT_LOAD`.
const PT_LOAD: u32 = 1;

/// The application end of the PMG24 layout: the NV window above it.
const APP_END: u32 = 0x0815_8000;

#[test]
fn package_sets_word13_in_the_gbl_and_the_elf() {
    let data = [0x5A_u8; 12];
    let file = elf(&[(PT_LOAD, BASE, &app13_unpatched()), (PT_LOAD, BASE.saturating_add(0x200), &data)]);
    let metadata = br#"{"baudrate": 115200, "fw_type": "zigbee_ncp", "metadata_version": 2}"#;
    let packaged = assert_ok!(package(&file, &GeckoTarget::MG24_F1536, APP_END, Some(metadata)));
    let mut expected = APP13.to_vec();
    expected.extend_from_slice(&data);
    assert_eq!((packaged.base, packaged.image.clone()), (BASE, expected.clone()));
    assert_eq!(packaged.properties.address, 0x0800_6100);
    assert_eq!(packaged.boot.reset_vector, 0x0800_6181);
    let parsed = assert_ok!(parse(&packaged.gbl));
    assert_eq!(program_image(&parsed), Some((BASE, expected.clone())));
    assert_eq!(parsed.metadata.as_deref(), Some(&metadata[..]));
    assert_eq!(parsed.application, Some(packaged.properties.app));
    assert_eq!(flash_image(&packaged.elf, &(0..0x2000_0000)), Ok((BASE, expected)));
    // Only vector word 13 of the ELF changed: the file holds the first
    // segment right behind the file header and two program headers.
    let mut word13 = file;
    let at = 52_usize.saturating_add(2 * 32).saturating_add(52);
    if let Some(word) = word13.get_mut(at..at.saturating_add(4)) {
        word.copy_from_slice(&0x0800_6100_u32.to_le_bytes());
    }
    assert_eq!(packaged.elf, word13);
}

#[test]
fn nothing_below_the_application_or_in_the_nv_window() {
    let target = GeckoTarget::MG24_F1536;
    let below = elf(&[(PT_LOAD, BASE, &app13_unpatched()), (PT_LOAD, 0x0800_5FF0, &[1; 4])]);
    assert!(matches!(package(&below, &target, APP_END, None), Err(GblError::Layout(_))), "bootloader");
    let bootloader = elf(&[(PT_LOAD, 0x0800_0000, &app13_unpatched())]);
    assert!(matches!(package(&bootloader, &target, APP_END, None), Err(GblError::Layout(_))), "linked at 0");
    let nv = elf(&[(PT_LOAD, BASE, &app13_unpatched()), (PT_LOAD, APP_END, &[1; 4])]);
    assert!(matches!(package(&nv, &target, APP_END, None), Err(GblError::Layout(_))), "NV window");
    let straddling = elf(&[(PT_LOAD, BASE, &app13_unpatched()), (PT_LOAD, APP_END.saturating_sub(2), &[1; 4])]);
    assert!(matches!(package(&straddling, &target, APP_END, None), Err(GblError::Layout(_))), "into the NV window");
    let fits = elf(&[(PT_LOAD, BASE, &app13_unpatched()), (PT_LOAD, APP_END.saturating_sub(4), &[1; 4])]);
    assert!(package(&fits, &target, APP_END, None).is_ok(), "up to the NV window");
    assert!(matches!(package(&fits, &target, 0x0818_2000, None), Err(GblError::Layout(_))), "end past the flash");
    assert!(matches!(package(&fits, &target, BASE, None), Err(GblError::Layout(_))), "empty window");
}

#[test]
fn signed_or_conflicting_images_are_refused() {
    let target = GeckoTarget::MG24_F1536;
    let mut signed = app13_unpatched();
    if let Some(word) = signed.get_mut(0x100 + 20..0x100 + 24) {
        word.copy_from_slice(&1_u32.to_le_bytes());
    }
    let file = elf(&[(PT_LOAD, BASE, &signed)]);
    assert!(matches!(package(&file, &target, APP_END, None), Err(GblError::GeckoBoot(_))), "signed");
    let mut conflict = APP13.to_vec();
    if let Some(word) = conflict.get_mut(52..56) {
        word.copy_from_slice(&0x0800_7000_u32.to_le_bytes());
    }
    let conflicting = elf(&[(PT_LOAD, BASE, &conflict)]);
    assert!(
        matches!(
            package(&conflicting, &target, APP_END, None),
            Err(GblError::Word13Conflict { expected: _, found: _ })
        ),
        "word 13"
    );
}

/// [`app13_unpatched`] declaring a CRC-32 signature (`signatureType` 2,
/// `signatureLocation` 0), and the slot a linker leaves behind it.
fn crc32_app() -> (Vec<u8>, [u8; 4]) {
    let mut image = app13_unpatched();
    if let Some(word) = image.get_mut(0x100 + 20..0x100 + 24) {
        word.copy_from_slice(&SIGNATURE_CRC32.to_le_bytes());
    }
    (image, CRC_SLOT_PLACEHOLDER.to_le_bytes())
}

#[test]
fn crc32_signature_is_stored_in_the_slot_the_bootloader_checks() {
    let target = GeckoTarget::MG24_F1536;
    let (image, slot) = crc32_app();
    let file = elf(&[(PT_LOAD, BASE, &image), (PT_LOAD, BASE.saturating_add(0x200), &slot)]);
    let packaged = assert_ok!(package(&file, &target, APP_END, None));
    let location = BASE.saturating_add(0x200);
    assert_eq!(packaged.image.len(), 0x204);
    assert_eq!(packaged.properties.signature_type, SIGNATURE_CRC32);
    assert_eq!(packaged.properties.signature_location, location);
    // The bootloader's check: the CRC register over the application and its
    // stored CRC ends at the residue.
    assert_eq!(crc32(&packaged.image), CRC32_RESIDUE);
    let stored = u32::from_le_bytes(assert_some!(packaged.image.get(0x200..).and_then(|word| word.try_into().ok())));
    assert_eq!(stored, crc32(packaged.image.get(..0x200).unwrap_or_default()));
    assert_eq!(packaged.boot.image_crc, Some(stored));
    // Word 13 and signatureLocation are covered: they were set first.
    assert_eq!(packaged.image.get(52..56), Some(&0x0800_6100_u32.to_le_bytes()[..]));
    assert_eq!(packaged.image.get(0x100 + 24..0x100 + 28), Some(&location.to_le_bytes()[..]));
    // The GBL and the patched ELF hold the same image.
    let parsed = assert_ok!(parse(&packaged.gbl));
    assert_eq!(program_image(&parsed), Some((BASE, packaged.image.clone())));
    assert_eq!(flash_image(&packaged.elf, &(0..0x2000_0000)), Ok((BASE, packaged.image.clone())));
    // Packaging the patched ELF again finds the CRC in place.
    let again = assert_ok!(package(&packaged.elf, &target, APP_END, None));
    assert_eq!((again.gbl, again.elf), (packaged.gbl, packaged.elf));
}

#[test]
fn a_crc32_image_must_end_with_its_slot() {
    let target = GeckoTarget::MG24_F1536;
    let (image, slot) = crc32_app();
    // No slot: the last word is code, not the placeholder.
    let no_slot = elf(&[(PT_LOAD, BASE, &image)]);
    assert!(matches!(package(&no_slot, &target, APP_END, None), Err(GblError::CrcSlot(_))), "no slot");
    // The slot is not the last word.
    let behind = elf(&[
        (PT_LOAD, BASE, &image),
        (PT_LOAD, BASE.saturating_add(0x200), &slot),
        (PT_LOAD, BASE.saturating_add(0x204), &[0; 4]),
    ]);
    assert!(matches!(package(&behind, &target, APP_END, None), Err(GblError::CrcSlot(_))), "slot not last");
    // signatureLocation names another word.
    let mut elsewhere = image.clone();
    if let Some(word) = elsewhere.get_mut(0x100 + 24..0x100 + 28) {
        word.copy_from_slice(&0x0800_6150_u32.to_le_bytes());
    }
    let named = elf(&[(PT_LOAD, BASE, &elsewhere), (PT_LOAD, BASE.saturating_add(0x200), &slot)]);
    assert!(matches!(package(&named, &target, APP_END, None), Err(GblError::CrcSlot(_))), "other location");
    // An unaligned end cannot hold the slot.
    let unaligned = elf(&[(PT_LOAD, BASE, &image), (PT_LOAD, BASE.saturating_add(0x200), &[0xC3; 6])]);
    assert!(matches!(package(&unaligned, &target, APP_END, None), Err(GblError::CrcSlot(_))), "unaligned");
}

#[test]
fn the_crc32_check_catches_a_changed_or_missing_byte() {
    let target = GeckoTarget::MG24_F1536;
    let (image, slot) = crc32_app();
    let file = elf(&[(PT_LOAD, BASE, &image), (PT_LOAD, BASE.saturating_add(0x200), &slot)]);
    let packaged = assert_ok!(package(&file, &target, APP_END, None));
    let location = packaged.properties.signature_location;
    assert!(crc32_holds(&packaged.image, BASE, location), "packaged");
    for at in [0x10_usize, 0x120, 0x1FF, 0x202] {
        let mut flipped = packaged.image.clone();
        if let Some(byte) = flipped.get_mut(at) {
            *byte ^= 0x01;
        }
        assert!(!crc32_holds(&flipped, BASE, location), "byte {at:#x}");
        assert!(matches!(gecko_boot_check(&flipped, BASE, &target), Err(GblError::GeckoBoot(_))), "check {at:#x}");
    }
    // What a bootloader that dropped the end of the image would find:
    // erased flash where the end and the CRC were.
    let mut truncated = packaged.image.clone();
    truncated.get_mut(0x180..).unwrap_or_default().fill(0xFF);
    assert!(matches!(gecko_boot_check(&truncated, BASE, &target), Err(GblError::GeckoBoot(_))), "dropped end");
    // The location outside the image, or below it.
    assert!(!crc32_holds(&packaged.image, BASE, location.saturating_add(4)), "past the image");
    assert!(!crc32_holds(&packaged.image, BASE, BASE.saturating_sub(4)), "below the image");
}
