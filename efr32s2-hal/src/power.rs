//! EM2 (deep sleep) entry for EFR32 Series 2.
//!
//! Follows GSDK 4.5.0 `em_emu.c` `EMU_EnterEM2`:
//!
//! * Series 2 restores the HF oscillators on demand in hardware, so no CMU
//!   save/restore is needed; the only `EMU_Save`/`EMU_Restore` work on xG22 is
//!   the DPLL, which this HAL does not use (SYSCLK = HFXO).
//! * xG22 (`_SILICON_LABS_GECKO_INTERNAL_SDID_205`) executes the `WFI` from RAM
//!   inside a critical section and, with a debugger attached, spins a few
//!   cycles after wake (`ramWFI`). This module does the same on both dies: the
//!   RAM function is a few bytes and harmless on xG21.
//!
//! Wake sources in EM2 are the LF peripherals (RTCC here) and GPIO ports
//! A/B. The radio, TIMER0 and USARTs are stopped; register contents are
//! retained, but callers must re-validate radio state after wake.
//!
//! The DC-DC converter is left in its reset (bypass) state, so EM2 current
//! is higher than the datasheet's DC-DC figure.

use crate::{
    chip::base,
    mmio::Register,
    rtcc::{self, Channel},
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::arch::asm;
use core::sync::atomic::{AtomicU32, Ordering, compiler_fence};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::{interrupt, register::primask};

/// `EMU_CTRL`.
const EMU_CTRL: Register = Register::new(base::EMU + 0x074);
/// `EMU_CTRL.EM2DBGEN`: keeps the debug interface alive in EM2.
const EMU_CTRL_EM2DBGEN: u32 = 1 << 0;
/// `EMU_STATUS` (offset 0x84, GSDK `efr32mg24_emu.h`).
const EMU_STATUS: Register = Register::new(base::EMU + 0x084);
/// `EMU_STATUS.FIRSTTEMPDONE`: the sensor finished its first conversion
/// since reset; `EMU_TEMP` reads 0 (0 K) before.
const EMU_STATUS_FIRSTTEMPDONE: u32 = 1 << 1;
/// `EMU_TEMP` (offset 0x88 on xG21 and xG22): die temperature in quarter
/// kelvin in `TEMP[10:2]:TEMPLSB[1:0]`, updated by hardware in EM0-EM2.
const EMU_TEMP: Register = Register::new(base::EMU + 0x088);
/// `EMU_TEMP.TEMP` and `EMU_TEMP.TEMPLSB`.
const EMU_TEMP_MASK: u32 = 0x7FF;
/// `SCB_SCR`, the Cortex-M system control register.
const SCB_SCR: Register = Register::new(0xE000_ED10);
/// `SCB_SCR.SLEEPDEEP`: `WFI` enters EM2 instead of EM1.
const SCB_SCR_SLEEPDEEP: u32 = 1 << 2;
/// `DHCSR`, the debug halting control and status register (bit 0
/// `C_DEBUGEN`: a debugger is attached).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const DHCSR: u32 = 0xE000_EDF0;

/// Wakes of the blocking sleep that were neither the deadline nor the
/// caller's interrupt condition (e.g. the Embassy alarm on CC0) before
/// [`sleep_em2`] gives up. Each one costs one ISR run.
pub const MAX_FOREIGN_WAKES: u32 = 10_000;

/// EM2 entries so far (wrapping).
static EM2_ENTRIES: AtomicU32 = AtomicU32::new(0);

/// How [`sleep_em2`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SleepOutcome {
    /// The RTCC deadline was reached.
    Deadline,
    /// `interrupted()` became true first.
    Interrupted,
}

/// Why [`sleep_em2`] gave up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// More than [`MAX_FOREIGN_WAKES`] unrelated wakes.
    WakeStorm,
}

/// Number of EM2 entries so far (wrapping); lab and power diagnostics.
#[inline]
#[must_use = "the count is only read"]
pub fn em2_entries() -> u32 { EM2_ENTRIES.load(Ordering::Relaxed) }

/// Keep the debug interface alive in EM2 (`EMU_CTRL.EM2DBGEN`).
///
/// Disable for representative current measurements; enable while
/// debugging. GSDK enables it by default in debug builds.
#[inline]
pub fn set_em2_debug(enable: bool) {
    let alias = if enable { EMU_CTRL.set() } else { EMU_CTRL.clear() };
    alias.write(EMU_CTRL_EM2DBGEN);
}

/// Enter EM2 once unless `abort()` is true with interrupts masked.
///
/// Returns `false` without sleeping if `abort()` held. Any enabled
/// interrupt (pending in the NVIC) ends the sleep; its handler runs after
/// this function restores PRIMASK.
#[inline]
pub fn enter_em2_unless<F>(abort: F) -> bool
where
    F: FnOnce() -> bool,
{
    let primask = disable_interrupts();
    if abort() {
        restore_interrupts(primask);
        return false;
    }
    SCB_SCR.write(SCB_SCR.read() | SCB_SCR_SLEEPDEEP);
    compiler_fence(Ordering::SeqCst);
    ram_wfi();
    compiler_fence(Ordering::SeqCst);
    SCB_SCR.write(SCB_SCR.read() & !SCB_SCR_SLEEPDEEP);
    EM2_ENTRIES.fetch_add(1, Ordering::Relaxed);
    restore_interrupts(primask);
    true
}

/// Sleep in EM2 for `ticks` RTCC ticks or until `interrupted()`.
///
/// Uses RTCC CC1 (CC0 stays with the Embassy time driver). The RTCC NVIC
/// line must be enabled and its handler must clear the flags
/// ([`rtcc::take_flags`]); the `time-driver` feature provides one.
/// CC1 is disarmed on every return path.
///
/// # Errors
///
/// [`Error::WakeStorm`] after more than [`MAX_FOREIGN_WAKES`] wakes that
/// were neither the deadline nor `interrupted()`.
#[inline]
pub fn sleep_em2<F>(ticks: u32, mut interrupted: F) -> Result<SleepOutcome, Error>
where
    F: FnMut() -> bool,
{
    let deadline = rtcc::arm(Channel::Cc1, ticks);
    let mut foreign = 0_u32;
    let outcome = loop {
        if interrupted() {
            break Ok(SleepOutcome::Interrupted);
        }
        if rtcc::reached(rtcc::now(), deadline) {
            break Ok(SleepOutcome::Deadline);
        }
        enter_em2_unless(|| interrupted() || rtcc::reached(rtcc::now(), deadline));
        if !rtcc::reached(rtcc::now(), deadline) && !interrupted() {
            foreign = foreign.strict_add(1);
            if foreign > MAX_FOREIGN_WAKES {
                break Err(Error::WakeStorm);
            }
        }
    };
    rtcc::disarm(Channel::Cc1);
    outcome
}

/// Die temperature from the EMU sensor, in 0.01 °C.
///
/// GSDK `EMU_TemperatureGet` (devices with `_EMU_TEMP_TEMPLSB_MASK`):
/// `(TEMP & 0x7FF) / 4 - 273.15`. This is the chip temperature, not an
/// ambient measurement.
///
/// `None` until the sensor's first conversion after reset is done
/// (`EMU_STATUS.FIRSTTEMPDONE`): `EMU_TEMP` reads 0, i.e. -273.15 °C, before
/// it, which is no temperature (GSDK `EMU_TemperatureReady`).
#[inline]
#[must_use = "the temperature is only read"]
pub fn die_temperature_centi_celsius() -> Option<i16> { temperature_reading(EMU_STATUS.read(), EMU_TEMP.read()) }

/// `WFI` executed from SRAM (GSDK xG22 `ramWFI`), plus the post-wake
/// settle loop GSDK runs when `DHCSR.C_DEBUGEN` is set.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[cfg_attr(ram_code, unsafe(link_section = ".ram_code"))]
#[cfg_attr(not(ram_code), unsafe(link_section = ".data.efr32s2_ram_wfi"))]
#[inline(never)]
extern "C" fn ram_wfi() {
    // SAFETY: `DSB`, `WFI`, a load of the always-readable `DHCSR` and a
    // register countdown; the scratch register is declared and no stack or
    // memory the program owns is touched.
    unsafe {
        asm!(
            "dsb",
            "wfi",
            "ldr {t}, [{dhcsr}]",
            "lsls {t}, {t}, #31",
            "beq 2f",
            "movs {t}, #24",
            "1:",
            "subs {t}, {t}, #1",
            "bne 1b",
            "2:",
            dhcsr = in(reg) DHCSR,
            t = out(reg) _,
            options(nostack),
        );
    }
}

/// Off the target there is nothing to sleep on.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn ram_wfi() {}

/// Mask interrupts (PRIMASK); whether they were enabled before.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
fn disable_interrupts() -> bool {
    let active = primask::read().is_active();
    interrupt::disable();
    active
}

/// Off the target there are no interrupts to mask.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn disable_interrupts() -> bool { false }

/// Unmask interrupts again if [`disable_interrupts`] found them enabled.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
fn restore_interrupts(was_active: bool) {
    if was_active {
        // SAFETY: interrupts were enabled when `disable_interrupts` masked
        // them; this ends that masked section and no other.
        unsafe { interrupt::enable() }
    }
}

/// Off the target there are no interrupts to unmask.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn restore_interrupts(_was_active: bool) {}

/// The die temperature from `EMU_STATUS` and `EMU_TEMP`: `None` before
/// the first conversion.
const fn temperature_reading(status: u32, temp: u32) -> Option<i16> {
    if status & EMU_STATUS_FIRSTTEMPDONE == 0 { None } else { Some(quarter_kelvin_to_centi_celsius(temp)) }
}

/// The `EMU_TEMP` reading `raw` in 0.01 °C: `(raw & 0x7FF) * 25 - 27315`.
const fn quarter_kelvin_to_centi_celsius(raw: u32) -> i16 {
    let quarter_kelvin: u16 = (raw & EMU_TEMP_MASK).truncate();
    let centi_celsius = i32::from(quarter_kelvin).strict_mul(25).strict_sub(27_315);
    centi_celsius.saturating_cast()
}

#[cfg(test)]
mod tests {
    use super::{
        EMU_CTRL,
        EMU_CTRL_EM2DBGEN,
        EMU_STATUS,
        EMU_STATUS_FIRSTTEMPDONE,
        EMU_TEMP,
        die_temperature_centi_celsius,
        enter_em2_unless,
        quarter_kelvin_to_centi_celsius,
        temperature_reading,
    };

    #[test]
    fn emu_temp_conversion_matches_gsdk() {
        assert_eq!(EMU_TEMP.address(), 0x4000_4088, "EMU_TEMP");
        // 298.25 K = 25.10 °C.
        assert_eq!(quarter_kelvin_to_centi_celsius(1193), 2_510, "room temperature");
        assert_eq!(quarter_kelvin_to_centi_celsius(0), -27_315, "zero kelvin");
        assert_eq!(quarter_kelvin_to_centi_celsius(0x7FF), 23_860, "largest reading");
    }

    #[test]
    fn no_temperature_before_the_first_conversion() {
        // efr32mg24_emu.h: offsetof(EMU_TypeDef, STATUS) = 0x84,
        // EMU_STATUS_FIRSTTEMPDONE bit 1.
        assert_eq!(EMU_STATUS.address(), 0x4000_4084, "EMU_STATUS");
        assert_eq!(EMU_STATUS_FIRSTTEMPDONE, 0x2, "FIRSTTEMPDONE");
        // Before the first conversion `EMU_TEMP` reads 0 (0 K): no reading,
        // whatever the register holds.
        assert_eq!(temperature_reading(0, 0), None);
        assert_eq!(temperature_reading(!EMU_STATUS_FIRSTTEMPDONE, 1193), None);
        assert_eq!(temperature_reading(EMU_STATUS_FIRSTTEMPDONE, 1193), Some(2_510));
        // The host's registers read 0: no conversion done.
        assert_eq!(die_temperature_centi_celsius(), None);
    }

    #[test]
    fn emu_ctrl_matches_gsdk() {
        // GSDK 4.5.0: offsetof(EMU_TypeDef, CTRL) = 0x74, EM2DBGEN bit 0.
        assert_eq!(EMU_CTRL.address(), 0x4000_4074, "EMU_CTRL");
        assert_eq!(EMU_CTRL_EM2DBGEN, 1, "EM2DBGEN");
    }

    #[test]
    fn abort_skips_sleep() {
        assert!(!enter_em2_unless(|| true), "an abort skips the sleep");
        assert!(enter_em2_unless(|| false), "no abort sleeps");
    }
}
