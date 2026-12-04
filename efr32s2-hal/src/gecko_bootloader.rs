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
