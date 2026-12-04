//! Gecko Bootloader re-entry from the application (Series 2).
//!
//! The resident Gecko Bootloader (GSDK 4.5.0 `platform/bootloader/core/
//! btl_main.c` `enterBootloader`) stays in bootload mode after a reset only
//! if `EMU_RSTCAUSE.SYSREQ` is set and the `BootloaderResetCause_t` word at
//! `SRAM_BASE` (`btl_reset.c`, application side) holds a valid signature and
//! one of the bootload reasons. That is the mechanism `EmberZNet` uses for
//! `launchStandaloneBootloader`; it is the only software path into a
//! bootloader built without GPIO activation (for example the Home Assistant
//! Connect ZBT-1 UART/`XMODEM` bootloader).
//!
//! This is mechanism only. The product decides whether a resident Gecko
//! Bootloader exists (the MG22 WSTK product has none: there the reset simply
//! restarts the application) and what may trigger re-entry.

use core::ops::Range;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::ptr;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::{asm, interrupt, peripheral::SCB};

/// `BOOTLOADER_RESET_REASON_BOOTLOAD` (`btl_reset_info.h`).
pub const RESET_REASON_BOOTLOAD: u16 = 0x0202;
/// `BOOTLOADER_RESET_SIGNATURE_VALID` (`btl_reset_info.h`).
pub const RESET_SIGNATURE_VALID: u16 = 0xF00F;
/// `BOOTLOADER_RESET_SIGNATURE_INVALID` (`btl_reset_info.h`).
pub const RESET_SIGNATURE_INVALID: u16 = 0xC33C;
/// `SRAM_BASE`: the application-side `BootloaderResetCause_t` location.
pub const RESET_CAUSE_ADDRESS: u32 = 0x2000_0000;
/// `BOOTLOADER_MAGIC_MAIN` (`btl_interface.h`): `MainBootloaderTable_t`
/// `header.type`.
pub const MAIN_TABLE_MAGIC: u32 = 0x5ECD_B007;
/// `BTL_MAIN_BOOTLOADER_TABLE_BASE` of a Series 2 part with a Secure Engine.
///
/// No first stage, the main bootloader at `FLASH_BASE`: the word of the
/// bootloader's vector table (`BareBootTable_t.table`) that points at its
/// `MainBootloaderTable_t`.
pub const MAIN_TABLE_POINTER: u32 = 0x0800_0028;

/// The part of the resident bootloader's `MainBootloaderTable_t`
/// (`btl_interface.h`) an application can use: its version and the
/// application space it programs and starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct MainTable {
    /// `capabilities` (`BOOTLOADER_CAPABILITY_*`).
    pub capabilities:       u32,
    /// `endOfAppSpace`: the end of the space a GBL may program.
    pub end_of_app_space:   u32,
    /// `startOfAppSpace`: where the application's vector table must be.
    pub start_of_app_space: u32,
    /// `header.version`: `major << 24 | minor << 16 | customer`.
    pub version:            u32,
}

impl MainTable {
    /// The table the bootloader in `region` points at from
    /// [`MAIN_TABLE_POINTER`].
    ///
    /// Read through `read` (a flash word; `None` where nothing may be
    /// read). `None` unless the pointer and the whole
    /// table lie word-aligned inside `region` and the table carries
    /// [`MAIN_TABLE_MAGIC`].
    #[inline]
    #[must_use = "the table is only decoded"]
    pub fn decode<R>(read: R, region: &Range<u32>) -> Option<Self>
    where
        R: Fn(u32) -> Option<u32>,
    {
        let inside = |address: u32| address.is_multiple_of(4) && region.contains(&address);
        let table = read(MAIN_TABLE_POINTER).filter(|_word| inside(MAIN_TABLE_POINTER))?;
        let last = table.checked_add(24)?;
        if !inside(table) || !inside(last) || read(table)? != MAIN_TABLE_MAGIC {
            return None;
        }
        let word = |offset: u32| read(table.checked_add(offset)?);
        Some(Self {
            capabilities:       word(24)?,
            end_of_app_space:   word(20)?,
            start_of_app_space: word(16)?,
            version:            word(8)?,
        })
    }

    /// The version as `EZSP getStandaloneBootloaderVersionPlatMicroPhy`
    /// reports a standalone bootloader's.
    ///
    /// Major and minor, `0xMMmm` (never `0xFFFF`, which means no
    /// bootloader).
    #[inline]
    #[must_use = "the version is only derived"]
    pub const fn standalone_version(&self) -> u16 {
        let version: u16 = (self.version >> 16_u32).truncate();
        if version == u16::MAX { u16::MAX - 1 } else { version }
    }
}

/// The resident bootloader's table in the flash region `region`.
///
/// [`MainTable::decode`]; only words inside `region` are read.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the table is only read"]
pub fn main_table(region: &Range<u32>) -> Option<MainTable> {
    MainTable::decode(
        |address| {
            region.contains(&address).then(|| {
                let word: *const u32 = ptr::with_exposed_provenance(address.saturating_cast());
                // SAFETY: `address` is a word-aligned address of on-chip
                // flash (the caller's bootloader region, checked by
                // `decode`), always mapped and readable.
                unsafe { word.read_volatile() }
            })
        },
        region,
    )
}

/// `BootloaderResetCause_t { uint16_t reason; uint16_t signature; }` as one
/// little-endian word.
#[inline]
#[must_use = "the word is only built"]
pub const fn reset_cause_word(reason: u16) -> u32 { u32::from(reason) | (u32::from(RESET_SIGNATURE_VALID) << 16_u32) }

/// The `BootloaderResetCause_t` word in the first SRAM word.
#[cfg(all(target_arch = "arm", target_os = "none"))]
const fn reset_cause_mailbox() -> *mut u32 { ptr::with_exposed_provenance_mut(RESET_CAUSE_ADDRESS.saturating_cast()) }

/// Leave `word` in the reset-cause mailbox and reset (`SYSRESETREQ`).
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn reset_with_word(word: u32) -> ! {
    interrupt::disable();
    // SAFETY: the system is about to reset; the first SRAM word is the
    // bootloader's documented reset-cause mailbox and no code that could
    // observe the clobbered word runs afterwards.
    unsafe { reset_cause_mailbox().write_volatile(word) }
    asm::dsb();
    SCB::sys_reset()
}

/// Leave `reason` in the `BootloaderResetCause_t` word without resetting.
///
/// A reset that follows without writing the word (a watchdog reset, a
/// lockup) finds it there, and the resident bootloader starts the
/// application for every reason but the bootload ones
/// ([`reason_enters_bootloader`]).
///
/// # Safety
///
/// As [`take_reset_reason`]: the image must not place any RAM data in the
/// first SRAM word.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
pub unsafe fn leave_reset_reason(reason: u16) {
    // SAFETY: per the contract, the word is reserved for the reset cause.
    unsafe { reset_cause_mailbox().write_volatile(reset_cause_word(reason)) }
}

/// Ask the resident Gecko Bootloader to stay in bootload mode, then reset.
///
/// Overwrites the first SRAM word; nothing after this call runs.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
pub fn reboot_to_bootloader() -> ! { reset_with_word(reset_cause_word(RESET_REASON_BOOTLOAD)) }

/// Reasons for which the resident bootloader stays in bootload mode after a
/// software reset instead of starting the application (GSDK 4.5.0
/// `btl_main.c` `enterBootloader`: `BOOTLOAD`, `FORCE`, `BADAPP`,
/// `UPGRADE`).
#[inline]
#[must_use = "the reason is only classified"]
pub const fn reason_enters_bootloader(reason: u16) -> bool { matches!(reason, 0x0202 | 0x0205 | 0x0208 | 0x0209) }

/// The reason of a `BootloaderResetCause_t` word, if its signature is
/// valid.
#[inline]
#[must_use = "the word is only decoded"]
pub const fn reset_cause_reason(word: u32) -> Option<u16> {
    let signature: u16 = (word >> 16_u32).truncate();
    if signature == RESET_SIGNATURE_VALID { Some(word.truncate()) } else { None }
}

/// Software reset that leaves `reason` in the `BootloaderResetCause_t`
/// word for the next boot of the application ([`take_reset_reason`]).
///
/// The resident bootloader starts the application for every reason except
/// the bootload ones ([`reason_enters_bootloader`]); without a bootloader
/// the SRAM word simply survives the `SYSRESETREQ`. Mechanism only: the
/// product owns the reason codes and when to reset.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
pub fn reset_with_reason(reason: u16) -> ! { reset_with_word(reset_cause_word(reason)) }

/// Take the reason the previous software reset left in the
/// `BootloaderResetCause_t` word and invalidate the word.
///
/// The reason was left by [`reset_with_reason`] or by the bootloader
/// itself (e.g. `GO`/`BADIMAGE`); the invalidated word keeps a later reset
/// without a reason from being mistaken for it. The word is only meaningful
/// after a `SYSRESETREQ` reset: SRAM is undefined after power-on, so the caller
/// checks the reset cause.
///
/// # Safety
///
/// The image must not place any RAM data in the first SRAM word (its
/// linker script starts RAM at `RESET_CAUSE_ADDRESS + 4`); otherwise
/// start-up has already overwritten the word and this clobbers live data.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the word is invalidated: the reason is lost unless used"]
pub unsafe fn take_reset_reason() -> Option<u16> {
    let word = reset_cause_mailbox();
    // SAFETY: per the contract, the word is reserved for the reset cause.
    let value = unsafe { word.read_volatile() };
    // SAFETY: as above.
    unsafe { word.write_volatile(u32::from(RESET_SIGNATURE_INVALID) << 16_u32) }
    reset_cause_reason(value)
}

#[cfg(test)]
mod tests {
    use super::{
        MAIN_TABLE_MAGIC,
        MAIN_TABLE_POINTER,
        MainTable,
        RESET_REASON_BOOTLOAD,
        RESET_SIGNATURE_INVALID,
        reason_enters_bootloader,
        reset_cause_reason,
        reset_cause_word,
    };

    #[test]
    fn reset_cause_layout_matches_gsdk() {
        // reason at offset 0, signature at offset 2, little-endian.
        let word = reset_cause_word(RESET_REASON_BOOTLOAD);
        assert_eq!(word.to_le_bytes(), [0x02, 0x02, 0x0F, 0xF0]);
    }

    #[test]
    fn only_a_validly_signed_word_carries_a_reason() {
        assert_eq!(reset_cause_reason(reset_cause_word(0x0980)), Some(0x0980));
        assert_eq!(reset_cause_reason((u32::from(RESET_SIGNATURE_INVALID) << 16_u32) | 0x0980), None);
        assert_eq!(reset_cause_reason(0), None);
        assert_eq!(reset_cause_reason(0xFFFF_FFFF), None);
    }

    /// A flash of `words` at `0x0800_0000`, read as the bootloader's.
    fn flash(words: &[(u32, u32)]) -> impl Fn(u32) -> Option<u32> + '_ {
        |address| words.iter().find(|&&(at, _)| at == address).map(|&(_, word)| word)
    }

    #[test]
    fn main_table_is_found_through_the_vector_table() {
        let region = 0x0800_0000..0x0800_6000;
        let words = [
            (MAIN_TABLE_POINTER, 0x0800_5000),
            (0x0800_5000, MAIN_TABLE_MAGIC),
            (0x0800_5004, 0),
            (0x0800_5008, 0x0204_0002),
            (0x0800_500C, 0x5800),
            (0x0800_5010, 0x0800_6000),
            (0x0800_5014, 0x0818_0000),
            (0x0800_5018, 0x0000_0011),
        ];
        let table = MainTable::decode(flash(&words), &region);
        assert_eq!(
            table,
            Some(MainTable {
                capabilities:       0x11,
                end_of_app_space:   0x0818_0000,
                start_of_app_space: 0x0800_6000,
                version:            0x0204_0002,
            })
        );
        assert_eq!(table.map(|found| found.standalone_version()), Some(0x0204));
        // No magic, a pointer outside the region or unaligned, a table that
        // runs out of it, a blank bootloader area.
        let mut bad = words;
        bad[1].1 = 0xFFFF_FFFF;
        assert_eq!(MainTable::decode(flash(&bad), &region), None, "magic");
        for pointer in [0x0800_6000, 0x0800_5002, 0x0800_5FF0, 0xFFFF_FFFF] {
            let mut moved = words;
            moved[0].1 = pointer;
            assert_eq!(MainTable::decode(flash(&moved), &region), None, "pointer {pointer:#X}");
        }
        assert_eq!(MainTable::decode(|_address| Some(0xFFFF_FFFF), &region), None, "blank");
        assert_eq!(MainTable::decode(flash(&words), &(0x0800_6000..0x0800_8000)), None, "region");
    }

    #[test]
    fn standalone_version_never_says_no_bootloader() {
        let table = MainTable {
            capabilities:       0,
            end_of_app_space:   0,
            start_of_app_space: 0,
            version:            0xFFFF_0001,
        };
        assert_eq!(table.standalone_version(), 0xFFFE);
    }

    #[test]
    fn bootload_reasons_match_btl_main() {
        // BOOTLOAD, FORCE, BADAPP, UPGRADE keep the bootloader running.
        for reason in [0x0202, 0x0205, 0x0208, 0x0209] {
            assert!(reason_enters_bootloader(reason));
        }
        // GO, BADIMAGE, FATAL, OTAVALID and application reasons do not.
        for reason in [0x0201, 0x0203, 0x0204, 0x0206, 0x0601, 0x0980] {
            assert!(!reason_enters_bootloader(reason));
        }
        assert!(reason_enters_bootloader(RESET_REASON_BOOTLOAD));
    }
}
