//! Free-running 38.4 MHz time base on TIMER0: busy-wait delays and a
//! cycle timestamp.
//!
//! The Cortex-M33 DWT cycle counter is not usable on Series 2: with the
//! core in Secure state and no debugger attached it does not advance
//! (secure non-invasive debug is gated), so a firmware time base built on it
//! only works under a debugger. TIMER0 (32-bit on xG21 and xG22) is clocked
//! from EM01GRPACLK = HFXO with no prescaler, i.e. one tick per HCLK cycle.
//! It stops in EM2/EM3 like the DWT would: use it for the radio's
//! sub-millisecond timing (ACK turnaround, CSMA backoff, ACK wait), not as a
//! wall clock across deep sleep. This module owns TIMER0.
//!
//! With `isr-ack`, compare channel 2 is the radio's step `alarm`: the
//! `TIMER0` interrupt at a cycle stamp, which times the interrupt-driven
//! Imm-Ack (`radio::isr_ack`).

/// Compare channel 2 as the radio's step alarm.
#[cfg(feature = "isr-ack")]
pub(crate) mod alarm;

/// The time base off the target (see [`cycles`]).
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
mod host_clock;

use crate::{
    chip::{BusClock, base},
    clock::{self, HFXO_HZ},
    mmio::Register,
};
use core::hint;
use embedded_hal::delay::DelayNs;

/// `CMU_EM01GRPACLKCTRL`: the clock of the EM01 group A peripherals.
const CMU_EM01GRPACLKCTRL: Register = Register::new(base::CMU + 0x120);
/// `CMU_EM01GRPACLKCTRL.CLKSEL` HFXO.
const EM01GRPACLK_HFXO: u32 = 2;
/// TIMER0 (secure alias).
const TIMER0: u32 = 0x4004_8000;
/// `TIMER_CFG`.
const TIMER_CFG: Register = Register::new(TIMER0 + 0x04);
/// `TIMER_CMD`.
const TIMER_CMD: Register = Register::new(TIMER0 + 0x0C);
/// `TIMER_STATUS`.
const TIMER_STATUS: Register = Register::new(TIMER0 + 0x10);
/// `TIMER_TOP`: the counter's wrap value.
const TIMER_TOP: Register = Register::new(TIMER0 + 0x1C);
/// `TIMER_CNT`: the counter (off the target the time base is `host_clock`).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const TIMER_CNT: Register = Register::new(TIMER0 + 0x24);
/// `TIMER_EN`.
const TIMER_EN: Register = Register::new(TIMER0 + 0x30);
/// `CC[2].CFG` (`CC[n]` at `0x60 + 0x20 * n`, the same on xG21/xG22/xG24).
#[cfg(feature = "isr-ack")]
const TIMER_CC2_CFG: Register = Register::new(TIMER0 + 0xA0);
/// `CC_CFG.MODE` = `OUTPUTCOMPARE` (no pin action: `CC_CTRL` stays at reset).
#[cfg(feature = "isr-ack")]
const CC_CFG_OUTPUTCOMPARE: u32 = 2;
/// `CFG`: up-count, `DIV1`, clocked from the HFXO-derived EM01GRPACLK.
const TIMER_CFG_UP_DIV1: u32 = 0;
/// `CMD.START`.
const TIMER_CMD_START: u32 = 1;
/// `EN.EN`.
const TIMER_EN_EN: u32 = 1;
/// `STATUS.RUNNING`.
const TIMER_STATUS_RUNNING: u32 = 1;
/// `STATUS.SYNCBUSY`: writes still crossing into the timer clock domain.
const TIMER_STATUS_SYNCBUSY: u32 = 1 << 6;

/// HCLK after [`crate::clock::Control::configure_hfxo`] (38.4 MHz, or
/// 39 MHz with `hfxo-39mhz`).
pub const HCLK_HZ: u32 = HFXO_HZ;
/// Time-base cycles per ten microseconds at [`HCLK_HZ`] (38.4 or 39
/// cycles/us exactly).
pub const CYCLES_PER_10_US: u32 = HCLK_HZ.div_euclid(100_000);

/// Bounded deadline on the time base (at most ~55 s ahead).
#[derive(Debug, Clone, Copy)]
pub struct Deadline {
    /// Cycles from `start` to the deadline.
    length: u32,
    /// Cycle stamp the deadline was armed at.
    start:  u32,
}

/// `embedded-hal` delay provider on the TIMER0 time base.
#[derive(Debug, Default, Clone, Copy)]
#[non_exhaustive]
pub struct Delay;

impl Deadline {
    /// A deadline `us` microseconds from now.
    #[inline]
    #[must_use = "the deadline is only armed"]
    pub fn after_us(us: u32) -> Self {
        Self { length: us_to_cycles(us).min(i32::MAX.cast_unsigned()), start: cycles() }
    }

    /// Cycles elapsed since the deadline was armed.
    #[inline]
    #[must_use = "the time is only read"]
    pub fn elapsed_cycles(&self) -> u32 { cycles().wrapping_sub(self.start) }

    /// Whether the deadline has passed.
    #[inline]
    #[must_use = "the time is only read"]
    pub fn expired(&self) -> bool { cycles().wrapping_sub(self.start) >= self.length }
}

impl Delay {
    /// Enable the counter and return a delay provider.
    #[inline]
    #[must_use = "the counter runs either way; the provider is only returned"]
    pub fn new() -> Self {
        enable_cycle_counter();
        Self
    }
}

impl DelayNs for Delay {
    #[inline]
    fn delay_ms(&mut self, ms: u32) {
        let mut remaining = ms;
        while remaining > 0 {
            let step = remaining.min(1_000);
            self.delay_us(step.strict_mul(1_000));
            remaining = remaining.strict_sub(step);
        }
    }

    #[inline]
    fn delay_ns(&mut self, ns: u32) {
        // ceil(ns * 38.4 / 1000) without overflow for any u32 ns.
        let cycles_to_wait: u32 = u64::from(ns).strict_mul(u64::from(CYCLES_PER_10_US)).div_ceil(10_000).truncate();
        // Chunk below i32::MAX so wrapping_sub stays monotone.
        let mut remaining = cycles_to_wait;
        while remaining > 0 {
            let step = remaining.min(1 << 30_u32);
            spin_cycles(step);
            remaining = remaining.strict_sub(step);
        }
    }

    #[inline]
    fn delay_us(&mut self, us: u32) {
        let mut remaining = us;
        while remaining > 0 {
            let step = remaining.min(10_000_000);
            spin_cycles(us_to_cycles(step));
            remaining = remaining.strict_sub(step);
        }
    }
}

/// Start the TIMER0 time base (idempotent). Requires the HFXO to be
/// running (see [`crate::clock::Control::configure_hfxo`]).
#[inline]
pub fn enable_cycle_counter() {
    // Unclocked peripheral access bus-faults on Series 2: clock first.
    clock::enable_bus(BusClock::TIMER0);
    // The channel configuration is only writable with the timer disabled,
    // so a running timer without the alarm channel restarts.
    #[cfg(feature = "isr-ack")]
    let configured = TIMER_CC2_CFG.read() == CC_CFG_OUTPUTCOMPARE;
    #[cfg(not(feature = "isr-ack"))]
    let configured = true;
    if configured && TIMER_EN.read() & TIMER_EN_EN != 0 && TIMER_STATUS.read() & TIMER_STATUS_RUNNING != 0 {
        return;
    }
    CMU_EM01GRPACLKCTRL.write(EM01GRPACLK_HFXO);
    TIMER_EN.write(0);
    TIMER_CFG.write(TIMER_CFG_UP_DIV1);
    #[cfg(feature = "isr-ack")]
    TIMER_CC2_CFG.write(CC_CFG_OUTPUTCOMPARE);
    TIMER_EN.write(TIMER_EN_EN);
    TIMER_TOP.write(u32::MAX);
    wait_status(TIMER_STATUS_SYNCBUSY, 0);
    TIMER_CMD.write(TIMER_CMD_START);
    wait_status(TIMER_STATUS_RUNNING, TIMER_STATUS_RUNNING);
}

/// Raw 32-bit cycle count (wraps every ~111.8 s at 38.4 MHz).
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the counter is only read"]
pub fn cycles() -> u32 { TIMER_CNT.read() }

/// Off the target (host tests): a per-thread time base that advances by one
/// microsecond on every read, so the bounded busy-waits end
/// (module `host_clock`).
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
#[must_use = "the counter is only read"]
pub fn cycles() -> u32 { host_clock::tick() }

/// Off the target: the time base's count without advancing it (the radio's
/// register model stamps each write with it).
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
pub(crate) fn host_now() -> u32 { host_clock::now() }

/// Microseconds to time-base cycles, saturating.
#[inline]
#[must_use = "the time is only converted"]
pub const fn us_to_cycles(us: u32) -> u32 {
    u64::from(us).strict_mul(u64::from(CYCLES_PER_10_US)).div_ceil(10).saturating_cast()
}

/// Time-base cycles to whole microseconds, rounded down.
///
/// `cycles * 10 / CYCLES_PER_10_US` in 32-bit arithmetic (`cycles = q *
/// CYCLES_PER_10_US + r` gives `10 q + 10 r / CYCLES_PER_10_US`): the
/// radio's handlers convert their stamps with it, and a 64-bit division
/// would call `__aeabi_uldivmod`, code in flash (`crate::vectors`).
#[inline]
#[must_use = "the time is only converted"]
pub const fn cycles_to_us(cycles: u32) -> u32 {
    let whole = cycles.div_euclid(CYCLES_PER_10_US);
    let rest = cycles.rem_euclid(CYCLES_PER_10_US);
    whole.strict_mul(10).strict_add(rest.strict_mul(10).div_euclid(CYCLES_PER_10_US))
}

/// Busy-wait for at least `cycles_to_wait` cycles.
#[inline]
pub fn spin_cycles(cycles_to_wait: u32) {
    let start = cycles();
    while cycles().wrapping_sub(start) < cycles_to_wait {
        hint::spin_loop();
    }
}

/// Spin until the bits in `mask` of `TIMER_STATUS` read `expected`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn wait_status(mask: u32, expected: u32) {
    while TIMER_STATUS.read() & mask != expected {
        hint::spin_loop();
    }
}

/// Off the target the timer never runs: there is nothing to wait for.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn wait_status(_mask: u32, _expected: u32) {}

#[cfg(test)]
mod tests {
    use super::{CYCLES_PER_10_US, cycles_to_us, us_to_cycles};

    #[test]
    #[cfg(feature = "hfxo-39mhz")]
    fn conversions_39mhz() {
        assert_eq!(CYCLES_PER_10_US, 390, "39 cycles/us");
        assert_eq!(us_to_cycles(192), 7488, "192 us");
        assert_eq!(cycles_to_us(7488), 192, "7488 cycles");
    }

    #[test]
    #[cfg(not(feature = "hfxo-39mhz"))]
    fn conversions() {
        assert_eq!(CYCLES_PER_10_US, 384, "38.4 cycles/us");
        assert_eq!(us_to_cycles(192), 7373, "192 us, rounded up");
        assert_eq!(cycles_to_us(7373), 192, "7373 cycles, rounded down");
        assert_eq!(us_to_cycles(u32::MAX), u32::MAX, "saturates");
    }

    /// The 32-bit conversion equals the 64-bit `cycles * 10 / K` everywhere
    /// it can differ: around every multiple of `K`, at the ends of the
    /// range and on a sweep across it.
    #[test]
    fn cycles_to_us_is_the_64_bit_quotient() {
        let reference =
            |cycles: u32| -> u64 { u64::from(cycles).strict_mul(10).div_euclid(u64::from(CYCLES_PER_10_US)) };
        let mut checked = 0_u32;
        for cycles in (0..=u32::MAX).step_by(9_973).chain([0, 1, 383, 384, 385, u32::MAX - 1, u32::MAX]) {
            for near in [cycles.saturating_sub(1), cycles, cycles.saturating_add(1)] {
                assert_eq!(u64::from(cycles_to_us(near)), reference(near), "{near} cycles");
                checked = checked.strict_add(1);
            }
        }
        for multiple in (0..2_000_u32).map(|n| n.strict_mul(CYCLES_PER_10_US)) {
            for near in [multiple.saturating_sub(1), multiple, multiple.strict_add(1)] {
                assert_eq!(u64::from(cycles_to_us(near)), reference(near), "{near} cycles");
            }
        }
        assert!(checked > 1_000_000, "the sweep ran: {checked}");
    }
}
