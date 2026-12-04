//! Packaging synthetic application ELF files.

use super::package;
use crate::{
    elf::flash_image,
    failure::GblError,
    gbl::{parse, program_image},
    startup::GeckoTarget,
    test_elf::{APP13, BASE, app13_unpatched, elf},
};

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
