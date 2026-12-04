//! Reset cause (`EMU_RSTCAUSE`) and software reset.
//!
//! `EMU_RSTCAUSE` (offset 0x94) and `EMU_CMD.RSTCAUSECLR` (offset 0x70,
//! bit 17) are at the same place on xG21, xG22 and xG24; the bits used here
//! (POR, PIN, EM4, WDOG0, LOCKUP, SYSREQ, the brown-out group) have the same
//! positions on the three dies (GSDK 4.5.0 `efr32mg2{1,2,4}_emu.h`).

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use crate::chip::base;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::ptr;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::peripheral::SCB;

/// `EMU_CMD`: the EMU command register.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const EMU_CMD: u32 = base::EMU + 0x070;
/// `EMU_RSTCAUSE`: the latched reset causes.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const EMU_RSTCAUSE: u32 = base::EMU + 0x094;
/// `EMU_CMD.RSTCAUSECLR`: clears `EMU_RSTCAUSE`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
const EMU_CMD_RSTCAUSECLR: u32 = 1 << 17;

/// `EMU_RSTCAUSE.POR`: power-on reset.
const POR: u32 = 1 << 0;
/// `EMU_RSTCAUSE.PIN`: the reset pin.
const PIN: u32 = 1 << 1;
/// `EMU_RSTCAUSE.EM4`: wake-up from EM4.
const EM4: u32 = 1 << 2;
/// `EMU_RSTCAUSE.WDOG0`: watchdog 0 timeout.
const WDOG0: u32 = 1 << 3;
/// `EMU_RSTCAUSE.WDOG1`: watchdog 1 timeout.
const WDOG1: u32 = 1 << 4;
/// `EMU_RSTCAUSE.LOCKUP`: Cortex-M lockup.
const LOCKUP: u32 = 1 << 5;
/// `EMU_RSTCAUSE.SYSREQ`: `SYSRESETREQ`, a software reset.
const SYSREQ: u32 = 1 << 6;
/// DVDD, DVDDLE, DEC, AVDD and IOVDD0 brown-out detectors.
const BROWNOUT: u32 = 0x1F << 7;

/// Why the chip last reset (highest-priority cause wins).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust")]
#[expect(clippy::exhaustive_enums, reason = "kufuchs1/pmg24_rust maps every cause exhaustively to an ASH reset code")]
pub enum ResetCause {
    /// One of the brown-out detectors.
    BrownOut,
    /// Wake-up from EM4.
    Em4Wakeup,
    /// Cortex-M lockup.
    Lockup,
    /// The reset pin.
    Pin,
    /// Power-on reset.
    PowerOn,
    /// `SYSRESETREQ` (software reset, including a return from the Gecko
    /// bootloader).
    Software,
    /// No recognised bit (e.g. a cleared register).
    Unknown,
    /// A watchdog timeout.
    Watchdog,
}

/// Decode a raw `EMU_RSTCAUSE` value. Power-on and brown-out leave other
/// bits set too, so they are checked first.
#[inline]
#[must_use = "the cause is only decoded"]
pub const fn decode(raw: u32) -> ResetCause {
    if raw & POR != 0 {
        ResetCause::PowerOn
    } else if raw & BROWNOUT != 0 {
        ResetCause::BrownOut
    } else if raw & (WDOG0 | WDOG1) != 0 {
        ResetCause::Watchdog
    } else if raw & LOCKUP != 0 {
        ResetCause::Lockup
    } else if raw & SYSREQ != 0 {
        ResetCause::Software
    } else if raw & EM4 != 0 {
        ResetCause::Em4Wakeup
    } else if raw & PIN != 0 {
        ResetCause::Pin
    } else {
        ResetCause::Unknown
    }
}

/// Read and clear `EMU_RSTCAUSE` (call once, early at boot).
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the register is cleared: the cause is lost unless used"]
pub fn take_reset_cause() -> (ResetCause, u32) {
    let rstcause = ptr::with_exposed_provenance::<u32>(EMU_RSTCAUSE.saturating_cast());
    let cmd = ptr::with_exposed_provenance_mut::<u32>(EMU_CMD.saturating_cast());
    // SAFETY: `EMU_RSTCAUSE` is a readable register of the always-on EMU.
    let raw = unsafe { rstcause.read_volatile() };
    // SAFETY: `EMU_CMD` is the EMU's write-only command register; the
    // `RSTCAUSECLR` command only clears the latched causes read above.
    unsafe { cmd.write_volatile(EMU_CMD_RSTCAUSECLR) }
    (decode(raw), raw)
}

/// Read and clear `EMU_RSTCAUSE`: off the target there is no register, so
/// the cause is [`ResetCause::Unknown`].
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
#[must_use = "the register is cleared: the cause is lost unless used"]
pub const fn take_reset_cause() -> (ResetCause, u32) { (ResetCause::Unknown, 0) }

/// Software reset (`SYSRESETREQ`).
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust")]
pub fn system_reset() -> ! { SCB::sys_reset() }

#[cfg(test)]
mod tests {
    use super::{EMU_CMD, EMU_RSTCAUSE, PIN, POR, ResetCause, SYSREQ, WDOG0, decode};

    #[test]
    fn decode_priorities() {
        assert_eq!(decode(POR | PIN), ResetCause::PowerOn);
        assert_eq!(decode(1 << 7_u32), ResetCause::BrownOut);
        assert_eq!(decode(WDOG0 | PIN), ResetCause::Watchdog);
        assert_eq!(decode(SYSREQ), ResetCause::Software);
        assert_eq!(decode(PIN), ResetCause::Pin);
        assert_eq!(decode(0), ResetCause::Unknown);
        assert_eq!((EMU_CMD, EMU_RSTCAUSE), (0x4000_4070, 0x4000_4094));
    }
}
