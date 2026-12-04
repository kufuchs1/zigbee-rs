//! Byte-for-byte comparison with Simplicity Commander 1v22p1b1957, the
//! parser, and the stock SONOFF Dongle-M GBL.
//!
//! The fixtures were made from a synthetic 512-byte application (vector
//! table, `ApplicationProperties_t` at `0x0800_6100` referenced by vector
//! word 13, a branch-to-self) with `commander convert app13.bin --address
//! 0x08006000` and `commander gbl create golden-plain.gbl --app app13.s37`
//! (`--metadata meta.json` for golden-meta.gbl; `odd.bin` is the same image
//! plus 3 bytes for golden-odd.gbl).

use super::{TAG_BOOTLOADER, TAG_END, parse, program_image, write, write_erase};
use crate::{
    checksum::crc32,
    failure::GblError,
    startup::{GeckoTarget, find_app_properties, gecko_boot_check, prepare_app_image},
    test_elf::{APP13, BASE},
};
use alloc::{vec, vec::Vec};
use core::ops::Range;
use std::{
    env,
    fs,
    io::{self, Write as _},
};

/// `golden-plain.gbl`.
const GOLDEN_PLAIN: &[u8] = include_bytes!("../../fixtures/golden-plain.gbl");
/// `golden-meta.gbl`.
const GOLDEN_META: &[u8] = include_bytes!("../../fixtures/golden-meta.gbl");
/// `golden-odd.gbl`.
const GOLDEN_ODD: &[u8] = include_bytes!("../../fixtures/golden-odd.gbl");
/// `meta.json`.
const META: &[u8] = include_bytes!("../../fixtures/meta.json");
/// `odd.bin`.
const ODD: &[u8] = include_bytes!("../../fixtures/odd.bin");

/// The stock SONOFF Dongle-M GBL is pinned by its length and CRC-32.
const STOCK_LEN: usize = 251_808;
/// See [`STOCK_LEN`].
const STOCK_CRC: u32 = 0x2144_DF1C;

/// The SRAM of the MG24.
const RAM: Range<u32> = 0x2000_0000..0x2004_0000;

/// `image` with the word at `at` replaced by `value`.
fn patched(image: &[u8], at: usize, value: u32) -> Vec<u8> {
    let mut out = image.to_vec();
    if let Some(word) = out.get_mut(at..at.saturating_add(4)) {
        word.copy_from_slice(&value.to_le_bytes());
    }
    out
}

#[test]
fn plain_gbl_matches_commander() {
    let props = assert_ok!(find_app_properties(APP13, BASE));
    assert_eq!(props.address, 0x0800_6100);
    assert_eq!(assert_ok!(write(&props.app, BASE, APP13, None)), GOLDEN_PLAIN);
}

#[test]
fn metadata_gbl_matches_commander() {
    let props = assert_ok!(find_app_properties(APP13, BASE));
    assert_eq!(assert_ok!(write(&props.app, BASE, APP13, Some(META))), GOLDEN_META);
}

#[test]
fn unaligned_image_is_padded_like_commander() {
    let props = assert_ok!(find_app_properties(ODD, BASE));
    assert_eq!(assert_ok!(write(&props.app, BASE, ODD, None)), GOLDEN_ODD);
}

#[test]
fn parse_round_trip_and_crc_check() {
    let parsed = assert_ok!(parse(GOLDEN_META));
    assert_eq!(parsed.gbl_type, 0);
    assert!(!parsed.signed && !parsed.encrypted, "plain");
    assert_eq!(parsed.programs, vec![(BASE, 512)]);
    assert_eq!(parsed.metadata.as_deref(), Some(META));
    assert_eq!(parsed.application.map(|app| app.version), Some(0x0001_0000));
    let mut broken = GOLDEN_META.to_vec();
    if let Some(byte) = broken.get_mut(40) {
        *byte ^= 1;
    }
    assert!(matches!(parse(&broken), Err(GblError::BadCrc { computed: _, stored: _ })), "a flipped bit fails the CRC");
    // Trailing padding is not part of the record chain; a cut CRC is.
    let len = GOLDEN_META.len();
    assert!(parse(GOLDEN_META.get(..len.saturating_sub(3)).unwrap_or_default()).is_ok(), "padding cut");
    assert!(parse(GOLDEN_META.get(..len.saturating_sub(5)).unwrap_or_default()).is_err(), "CRC cut");
    assert_eq!(parse(GOLDEN_META.get(..8).unwrap_or_default()), Err(GblError::Truncated));
    assert_eq!(parse(&[]), Err(GblError::MissingEnd));
}

#[test]
fn a_file_without_header_is_refused() {
    let mut gbl = Vec::new();
    gbl.extend_from_slice(&TAG_END.to_le_bytes());
    gbl.extend_from_slice(&4_u32.to_le_bytes());
    let crc = crc32(&gbl);
    gbl.extend_from_slice(&crc.to_le_bytes());
    assert_eq!(parse(&gbl), Err(GblError::BadHeader));
}

#[test]
fn bootloader_records_are_flagged() {
    let props = assert_ok!(find_app_properties(APP13, BASE));
    let plain = assert_ok!(write(&props.app, BASE, &[0; 8], None));
    assert!(!assert_ok!(parse(&plain)).updates_bootloader, "an application GBL");
    // A bootloader record in front of the end record, with the CRC fixed.
    let mut gbl = plain.get(..plain.len().saturating_sub(12)).unwrap_or_default().to_vec();
    gbl.extend_from_slice(&TAG_BOOTLOADER.to_le_bytes());
    gbl.extend_from_slice(&4_u32.to_le_bytes());
    gbl.extend_from_slice(&[0; 4]);
    gbl.extend_from_slice(&TAG_END.to_le_bytes());
    gbl.extend_from_slice(&4_u32.to_le_bytes());
    let crc = crc32(&gbl);
    gbl.extend_from_slice(&crc.to_le_bytes());
    assert!(assert_ok!(parse(&gbl)).updates_bootloader, "a bootloader record");
}

#[test]
fn word13_is_patched_and_conflicts_are_refused() {
    let mut image = patched(APP13, 52, 0);
    let props = assert_ok!(prepare_app_image(&mut image, BASE, &RAM));
    assert_eq!(image, APP13);
    assert_eq!(props.signature_type, 0);
    let mut conflict = patched(APP13, 52, 0x0800_7000);
    assert_eq!(
        prepare_app_image(&mut conflict, BASE, &RAM),
        Err(GblError::Word13Conflict { expected: 0x0800_6100, found: 0x0800_7000 })
    );
    let mut bad_sp = patched(APP13, 0, 0x1000_0000);
    assert!(prepare_app_image(&mut bad_sp, BASE, &RAM).is_err(), "SP outside RAM");
    let mut arm_reset = patched(APP13, 4, 0x0800_6180);
    assert!(prepare_app_image(&mut arm_reset, BASE, &RAM).is_err(), "reset vector not Thumb");
    let mut twice = APP13.to_vec();
    twice.extend_from_slice(APP13.get(0x100..0x150).unwrap_or_default());
    assert_eq!(prepare_app_image(&mut twice, BASE, &RAM), Err(GblError::AmbiguousAppProperties));
    let mut none = vec![0_u8; 256];
    none.splice(..8, APP13.iter().copied().take(8));
    assert_eq!(find_app_properties(&none, BASE), Err(GblError::NoAppProperties));
}

#[test]
fn gecko_start_up_checks() {
    let target = GeckoTarget::MG24_F1536;
    let boot = assert_ok!(gecko_boot_check(APP13, BASE, &target));
    assert_eq!((boot.initial_sp, boot.reset_vector, boot.properties.address), (0x2004_0000, 0x0800_6181, 0x0800_6100));
    // The program data of the GBL is the same image.
    let parsed = assert_ok!(parse(GOLDEN_PLAIN));
    assert_eq!(program_image(&parsed), Some((BASE, APP13.to_vec())));

    let check = |at: usize, value: u32| gecko_boot_check(&patched(APP13, at, value), BASE, &target);
    // SP past the end of SRAM, reset vector in the bootloader or ARM mode,
    // word 13 not set (or inside the first 64 bytes), signed image.
    assert!(check(0, 0x2004_0004).is_err(), "SP");
    assert!(check(4, 0x0800_0101).is_err(), "reset in the bootloader");
    assert!(check(4, 0x0800_6180).is_err(), "ARM reset vector");
    assert!(check(52, 0).is_err(), "word 13 clear");
    assert!(check(52, 0x0800_6020).is_err(), "word 13 in the core vectors");
    assert!(check(52, 0x0800_61C0).is_err(), "word 13 past the image");
    assert!(check(0x100 + 20, 1).is_err(), "signed");
    // Struct major 2 would be refused by every GSDK 3.x and 4.x bootloader.
    assert!(check(0x100 + 16, 0x0000_0202).is_err(), "major 2");
    // Linked elsewhere than the application space.
    assert!(gecko_boot_check(APP13, 0x0800_4000, &target).is_err(), "base");
    assert!(gecko_boot_check(APP13.get(..40).unwrap_or_default(), BASE, &target).is_err(), "short");
}

#[test]
fn nv_clear_gbl_erases_only_its_window() {
    let allowed = BASE..0x0818_0000;
    let gbl = assert_ok!(write_erase(&(0x0815_8000..0x0818_0000), 8192, &allowed));
    let parsed = assert_ok!(parse(&gbl));
    assert_eq!(parsed.gbl_type, 0);
    assert!(parsed.application.is_none() && parsed.metadata.is_none(), "erase only");
    assert!(!parsed.signed && !parsed.encrypted && !parsed.updates_bootloader, "plain");
    assert_eq!(parsed.programs, vec![(0x0815_8000, 0x2_8000)]);
    let (base, image) = assert_some!(program_image(&parsed));
    assert_eq!(base, 0x0815_8000);
    assert!(image.iter().all(|&byte| byte == 0xFF), "erased");
    // Unaligned or empty ranges, and ranges outside the allowed window, are
    // refused: never the bootloader.
    assert!(write_erase(&(0x0815_8000..0x0815_8001), 8192, &allowed).is_err(), "unaligned end");
    assert!(write_erase(&(0x0815_9000..0x0818_0000), 8192, &allowed).is_err(), "unaligned start");
    assert!(write_erase(&(0x0818_0000..0x0818_0000), 8192, &allowed).is_err(), "empty");
    assert!(write_erase(&(0x0800_4000..0x0800_8000), 8192, &allowed).is_err(), "bootloader");
    assert!(write_erase(&(0x0817_E000..0x0818_2000), 8192, &allowed).is_err(), "past the flash");
    assert!(write_erase(&(0x0815_8000..0x0818_0000), 0, &allowed).is_err(), "no page size");
}

/// The stock SONOFF Dongle-M firmware GBL against the parser, the writer and
/// the start-up check.
///
/// The stock image is not redistributed here. Point
/// `EFR32_GBL_STOCK_DONGLE_M` at a copy of
/// `donglem_mg24_zigbee_stable_1.0.0_115200_7.4.5.gbl` (= SONOFF's
/// `zigbee_ncp_uart_hw_donglem_v7.4.5.gbl`; iHost-Open-Source-Project
/// `hassio-ihost-sonoff-dongle-flasher` at commit `136ab2fe`,
/// `firmware-build/`, SHA-256
/// `44b81c1ecf81032b98d625388ae44c10d7c8a6abd1dcea10b2e2d934d7a311fa`).
/// Without the variable the test returns early; a file of another length or
/// CRC-32 fails.
#[test]
fn stock_dongle_m_gbl_round_trips_and_passes_the_start_up_check() {
    let Some(path) = env::var_os("EFR32_GBL_STOCK_DONGLE_M") else {
        writeln!(io::stderr().lock(), "EFR32_GBL_STOCK_DONGLE_M not set: stock GBL test skipped").unwrap_or_default();
        return;
    };
    let stock = assert_ok!(fs::read(&path));
    assert_eq!((stock.len(), crc32(&stock)), (STOCK_LEN, STOCK_CRC), "not the pinned stock GBL");

    let parsed = assert_ok!(parse(&stock));
    // GBL v3, plain: header, application, one erase-and-program, end; no
    // metadata, no signature.
    assert_eq!(stock.get(8..12), Some(&0x0300_0000_u32.to_le_bytes()[..]));
    assert_eq!(parsed.gbl_type, 0);
    assert!(!parsed.signed && !parsed.encrypted && !parsed.updates_bootloader, "plain");
    assert_eq!(parsed.records.len(), 4);
    assert_eq!(parsed.metadata, None);
    assert_eq!(parsed.programs, vec![(0x0800_6000, 0x3_D754)]);
    let app = assert_some!(parsed.application);
    assert_eq!((app.app_type, app.version), (1, 1));

    // The writer reproduces the file byte for byte from its application
    // record and program data: the structure of our GBLs (plus the metadata
    // record) is the one SONOFF's bootloader accepts.
    let (base, image) = assert_some!(program_image(&parsed));
    assert_eq!(assert_ok!(write(&app, base, &image, None)), stock);

    // The bootloader's start-up checks pass on the stock application.
    let boot = assert_ok!(gecko_boot_check(&image, base, &GeckoTarget::MG24_F1536));
    assert_eq!(boot.properties.address, 0x0803_C148);
    assert_eq!(boot.properties.struct_version, 0x0201);
    assert_eq!(boot.properties.app, app);
}
