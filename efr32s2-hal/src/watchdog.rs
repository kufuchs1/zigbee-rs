//! WDOG0 in reset mode on the ULFRCO.
//!
//! Register map and sequences from GSDK 4.5.0 (`efr32mg2{1,2}_wdog.h`,
//! `efr32mg2{1,2}_cmu.h`, `em_wdog.c`); identical on xG21 and xG22 apart
//! from the xG22 bus-clock gate (`CMU_CLKEN0.WDOG0`):
//!
//! * `WDOG0` at `0x4A01_8000` (secure alias): `EN` `0x04`, `CFG` `0x08`, `CMD`
//!   `0x0C`, `STATUS` `0x14` (bit 31 `LOCK`), `SYNCBUSY` `0x24` (bit 0 `CMD`);
//!   set/clear aliases at `+0x1000`/`+0x2000`.
//! * `CMU_WDOG0CLKCTRL` at `CMU + 0x200`, `CLKSEL` `ULFRCO = 3` (reset value
//!   `LFRCO = 1`).
//! * `CFG` may only change while `EN = 0`; the timeout is `2^(3 + PERSEL) + 1`
//!   watchdog clock cycles. A `CMD.CLEAR` written while a previous clear is
//!   still synchronizing is a bus fault, so [`Watchdog::kick`] skips a kick
//!   while `SYNCBUSY.CMD` is set (as `WDOGn_Feed` does): the previous clear is
//!   still on its way.
//!
//! The ULFRCO (nominally 1 kHz) runs in every energy mode down to EM3, so
//! the longest period is about 262 s. Its frequency is uncalibrated;
//! [`Period::from_ms`] picks the shortest period that is still at least the
//! requested time at [`ULFRCO_MAX_HZ`], the assumed upper bound (10 % above
//! nominal). The watchdog is paused during a debug halt (`DEBUGRUN = 0`) and
//! in EM2/EM3 (`EM2RUN = EM3RUN = 0`): it bounds CPU-active work only.
//!
//! A locked watchdog (`STATUS.LOCK`, set by earlier code with
//! `LOCK = 0`) cannot be reconfigured until reset; [`Watchdog::arm`] then
//! refuses rather than waiting on a `SYNCBUSY` that may never clear.
//!
//! Hardware status: register sequence from the SDK; host-tested period
//! arithmetic only, not yet measured on silicon.

use crate::{
    chip::{BusClock, base},
    clock,
    mmio::Register,
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::interrupt;

/// `WDOG_EN`.
const WDOG_EN: Register = Register::new(base::WDOG0 + 0x04);
/// `WDOG_CFG`: the period and the modes, writable only while `EN = 0`.
const WDOG_CFG: Register = Register::new(base::WDOG0 + 0x08);
/// `WDOG_CMD`.
const WDOG_CMD: Register = Register::new(base::WDOG0 + 0x0C);
/// `WDOG_STATUS`.
const WDOG_STATUS: Register = Register::new(base::WDOG0 + 0x14);
/// `WDOG_SYNCBUSY`: writes still crossing into the watchdog clock domain.
const WDOG_SYNCBUSY: Register = Register::new(base::WDOG0 + 0x24);

/// `EN.EN`.
const WDOG_EN_EN: u32 = 1 << 0;
/// `CMD.CLEAR`: restart the count.
const WDOG_CMD_CLEAR: u32 = 1 << 0;
/// `STATUS.LOCK`: locked until reset.
const WDOG_STATUS_LOCK: u32 = 1 << 31;
/// `SYNCBUSY.CMD`: a clear is still synchronizing.
const WDOG_SYNCBUSY_CMD: u32 = 1 << 0;
/// `CFG.PERSEL` position.
const WDOG_CFG_PERSEL_SHIFT: u32 = 16;

/// `CMU_LOCK`: writing [`CMU_LOCK_UNLOCK`] opens the CMU registers.
const CMU_LOCK: Register = Register::new(base::CMU + 0x010);
/// `CMU_LOCK.LOCKKEY` unlock code.
const CMU_LOCK_UNLOCK: u32 = 0x93F7;
/// `CMU_WDOG0CLKCTRL`.
const CMU_WDOG0CLKCTRL: Register = Register::new(base::CMU + 0x200);
/// `CMU_WDOG0CLKCTRL.CLKSEL` ULFRCO.
const CMU_WDOG0CLKCTRL_ULFRCO: u32 = 3;

/// Bound on every `SYNCBUSY` wait: the ULFRCO synchronizer needs a few
/// 1 kHz cycles (a few ms); this is tens of ms even at 80 MHz.
const SYNC_TIMEOUT_ITERATIONS: u32 = 1_000_000;

/// Assumed upper bound of the uncalibrated ULFRCO (nominal 1000 Hz + 10 %).
pub const ULFRCO_MAX_HZ: u32 = 1_100;

/// Largest `CFG.PERSEL`.
pub const PERSEL_MAX: u8 = 15;

/// Longest period [`Period::from_ms`] accepts: `2^18 + 1` cycles at
/// [`ULFRCO_MAX_HZ`].
pub const MAX_PERIOD_MS: u32 = Period { persel: PERSEL_MAX }.min_ms();

/// A watchdog timeout (`CFG.PERSEL`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Period {
    /// `CFG.PERSEL`: `2^(3 + persel) + 1` cycles.
    persel: u8,
}

/// Exclusive ownership of WDOG0.
pub struct WdogToken {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Why [`Watchdog::arm`] refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// `STATUS.LOCK`: configured and locked by earlier code until reset.
    Locked,
    /// A `SYNCBUSY` wait did not finish.
    SyncTimeout,
}

/// An armed WDOG0; the chip resets unless [`Watchdog::kick`] runs at least
/// once per period of CPU-active time.
pub struct Watchdog {
    /// The token the watchdog was armed with.
    token: WdogToken,
}

impl Period {
    /// Watchdog clock cycles to a reset: `2^(3 + PERSEL) + 1`.
    #[inline]
    #[must_use = "the period is only computed"]
    pub const fn cycles(self) -> u32 { 1_u32.strict_shl(u32::from(self.persel).strict_add(3)).strict_add(1) }

    /// The shortest period that lasts at least `period_ms` even at
    /// [`ULFRCO_MAX_HZ`], or `None` for `0` or above [`MAX_PERIOD_MS`].
    #[inline]
    #[must_use = "the period is only computed"]
    pub const fn from_ms(period_ms: u32) -> Option<Self> {
        if period_ms == 0 {
            return None;
        }
        let mut persel = 0;
        while persel <= PERSEL_MAX {
            let period = Self { persel };
            if period.min_ms() >= period_ms {
                return Some(period);
            }
            persel = persel.strict_add(1);
        }
        None
    }

    /// Shortest timeout, at [`ULFRCO_MAX_HZ`].
    #[inline]
    #[must_use = "the period is only computed"]
    pub const fn min_ms(self) -> u32 { self.cycles().strict_mul(1000).div_euclid(ULFRCO_MAX_HZ) }

    /// Nominal timeout at 1 kHz.
    #[inline]
    #[must_use = "the period is only computed"]
    pub const fn nominal_ms(self) -> u32 { self.cycles() }

    /// `CFG.PERSEL`.
    #[inline]
    #[must_use = "the field is only read"]
    pub const fn persel(self) -> u8 { self.persel }
}

impl WdogToken {
    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

impl Watchdog {
    /// Clock WDOG0 from the ULFRCO and start it in reset mode with
    /// `period`, counting from zero. A running, unlocked watchdog is
    /// stopped and reconfigured first.
    ///
    /// # Errors
    ///
    /// The token back with [`Error::Locked`] for a watchdog locked by
    /// earlier code, or with [`Error::SyncTimeout`] if a running one did
    /// not stop.
    #[inline]
    pub fn arm(token: WdogToken, period: Period) -> Result<Self, (WdogToken, Error)> {
        clock::enable_bus(BusClock::WDOG0);
        if WDOG_STATUS.read() & WDOG_STATUS_LOCK != 0 {
            return Err((token, Error::Locked));
        }
        if let Err(error) = stop() {
            return Err((token, error));
        }
        CMU_LOCK.write(CMU_LOCK_UNLOCK);
        CMU_WDOG0CLKCTRL.write(CMU_WDOG0CLKCTRL_ULFRCO);
        // CLRSRC = software, EM2RUN = EM3RUN = 0, EM4BLOCK = 0,
        // DEBUGRUN = 0, no warning or window, reset enabled.
        WDOG_CFG.write(u32::from(period.persel()) << WDOG_CFG_PERSEL_SHIFT);
        WDOG_EN.set().write(WDOG_EN_EN);
        Ok(Self { token })
    }

    /// Stop the watchdog. On a synchronizer timeout the watchdog may still
    /// run; the token is returned either way.
    #[inline]
    pub fn disarm(self) -> (WdogToken, Result<(), Error>) {
        let result = stop();
        (self.token, result)
    }

    /// Restart the count (skipped while the previous clear synchronizes).
    #[inline]
    pub fn kick(&mut self) {
        critical(|| {
            if WDOG_SYNCBUSY.read() & WDOG_SYNCBUSY_CMD == 0 {
                WDOG_CMD.write(WDOG_CMD_CLEAR);
            }
        });
    }
}

/// Clear `EN` once pending synchronization has finished.
fn stop() -> Result<(), Error> {
    if WDOG_EN.read() & WDOG_EN_EN == 0 {
        return Ok(());
    }
    if !WDOG_SYNCBUSY.wait(u32::MAX, 0, SYNC_TIMEOUT_ITERATIONS) {
        return Err(Error::SyncTimeout);
    }
    WDOG_EN.clear().write(WDOG_EN_EN);
    Ok(())
}

/// Run `section` with interrupts masked.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn critical<F>(section: F)
where
    F: FnOnce(),
{
    interrupt::free(|_cs| section());
}

/// Off the target there are no interrupts to mask.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
fn critical<F>(section: F)
where
    F: FnOnce(),
{
    section();
}

#[cfg(test)]
mod tests {
    use super::{MAX_PERIOD_MS, PERSEL_MAX, Period, Watchdog, WdogToken};

    #[test]
    fn period_cycles_follow_persel() {
        assert_eq!(Period { persel: 0 }.cycles(), 9, "2^3 + 1");
        assert_eq!(Period { persel: 7 }.cycles(), 1025, "2^10 + 1");
        assert_eq!(Period { persel: 15 }.cycles(), 0x0004_0001, "2^18 + 1");
        assert_eq!(MAX_PERIOD_MS, 238_313, "2^18 + 1 cycles at 1.1 kHz");
    }

    #[test]
    fn from_ms_picks_the_shortest_period_that_is_long_enough() {
        assert_eq!(Period::from_ms(0), None, "no zero period");
        assert_eq!(Period::from_ms(1).map(Period::persel), Some(0), "the shortest period");
        // 8 s needs 8800 cycles at 1.1 kHz: 2^14 + 1 (PERSEL 11).
        let eight = Period::from_ms(8_000);
        assert_eq!(eight.map(Period::persel), Some(11), "8 s");
        assert!(eight.is_some_and(|period| period.min_ms() >= 8_000), "8 s is long enough");
        assert!(Period { persel: 10 }.min_ms() < 8_000, "PERSEL 10 is too short for 8 s");
        assert_eq!(eight.map(Period::nominal_ms), Some(0x4001), "2^14 + 1 ms nominal");
        assert_eq!(Period::from_ms(MAX_PERIOD_MS).map(Period::persel), Some(PERSEL_MAX), "the longest period");
        assert_eq!(Period::from_ms(MAX_PERIOD_MS + 1), None, "beyond the longest period");
        for ms in [1, 9, 10, 100, 999, 1_000, 30_000, 60_000, MAX_PERIOD_MS] {
            let period = Period::from_ms(ms);
            assert!(period.is_some_and(|found| found.min_ms() >= ms), "{ms}");
            if let Some(found) = period
                && found.persel() > 0
            {
                assert!(Period { persel: found.persel().strict_sub(1) }.min_ms() < ms, "{ms}");
            }
        }
    }

    #[test]
    fn host_arm_kick_disarm_round_trip() {
        let armed = Period::from_ms(1_000).map(|period| Watchdog::arm(WdogToken::new(), period));
        assert!(matches!(armed, Some(Ok(_))), "host watchdog is unlocked");
        if let Some(Ok(mut watchdog)) = armed {
            watchdog.kick();
            let (_token, result) = watchdog.disarm();
            assert_eq!(result, Ok(()), "host watchdog stops");
        }
    }
}
