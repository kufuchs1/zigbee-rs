//! RTCC on the 32.768 kHz LFRCO: the EM2-capable time base.
//!
//! TIMER0 (see [`crate::delay`]) stops in EM2, so anything that must keep
//! time across deep sleep (the Embassy time driver, sleep deadlines) runs on
//! the RTCC. The register layout is identical on xG21 and xG22 (GSDK 4.5.0
//! `efr32mg2{1,2}_rtcc.h`, base `0x4800_0000`); the clock source is selected
//! in `CMU_RTCCCLKCTRL` (offset `0x240`, `LFRCO = 1`) on both dies.
//!
//! Channel ownership: CC0 belongs to the Embassy time driver
//! (`time-driver` feature), CC1 to blocking EM2 sleeps in
//! [`crate::power`]. The overflow flag extends the 32-bit counter to 64
//! bits (one wrap every ~36.4 h).
//!
//! The LFRCO is the uncalibrated RC oscillator (datasheet: ±3 % over
//! temperature in normal mode). That is ample for SED poll scheduling; a
//! product that needs wall-clock accuracy should add an LFXO source.
//!
//! xG24 has no RTCC: the same API runs on SYSRTC0 group 0 (GSDK 4.5.0
//! `efr32mg24_sysrtc.h`, `sl_sleeptimer_hal_sysrtc.c`), with compare 0/1
//! in place of CC0/CC1, `GRP0_IF`/`GRP0_IEN` flags OVF/CMP0/CMP1 at bits
//! 0/1/2, compares enabled in `GRP0_CTRL` when armed, and the clock
//! selected in `CMU_SYSRTC0CLKCTRL` (same offset `0x240`, `LFRCO = 1`). The
//! xG24 path is built from those sources and not yet hardware-proven.

#[cfg(feature = "efr32mg24")] mod sysrtc;

use crate::{
    chip::{BusClock, base},
    clock,
    mmio::Register,
};
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(feature = "efr32mg24")]
use sysrtc::{
    RTCC_CFG,
    RTCC_CMD,
    RTCC_CNT,
    RTCC_EN,
    RTCC_IEN,
    RTCC_IF,
    RTCC_LOCK,
    RTCC_STATUS,
    RTCC_SYNCBUSY,
    SYSRTC_EN_DISABLING,
    SYSRTC_GRP0_CTRL,
    SYSRTC_SWRST,
    SYSRTC_SWRST_RESETTING,
    grp0_ctrl_cmpen,
    rtcc_cc_ocvalue,
};

/// RTCC tick rate (LFRCO, prescaler DIV1): 32 768 Hz.
pub const RTCC_HZ: u32 = 0x8000;

/// `CMU_LOCK`: writing [`CMU_LOCK_UNLOCK`] opens the CMU registers.
const CMU_LOCK: Register = Register::new(base::CMU + 0x010);
/// `CMU_LOCK.LOCKKEY` unlock code.
const CMU_LOCK_UNLOCK: u32 = 0x93F7;
/// `CMU_RTCCCLKCTRL` (xG21/xG22) or `CMU_SYSRTC0CLKCTRL` (xG24).
const CMU_RTCCCLKCTRL: Register = Register::new(base::CMU + 0x240);
/// `CMU_RTCCCLKCTRL.CLKSEL` LFRCO.
const CMU_RTCCCLKCTRL_LFRCO: u32 = 1;

/// `CMD.START`.
const RTCC_CMD_START: u32 = 1 << 0;
/// `CMD.STOP`.
const RTCC_CMD_STOP: u32 = 1 << 1;
/// `EN.EN`.
const RTCC_EN_EN: u32 = 1 << 0;
/// `STATUS.RUNNING`.
const RTCC_STATUS_RUNNING: u32 = 1 << 0;
/// `SYSRTC_LOCK.LOCKKEY` unlock code.
#[cfg(feature = "efr32mg24")]
const RTCC_LOCK_UNLOCK: u32 = 0x4776;

/// `RTCC_IF` overflow flag.
pub const IF_OF: u32 = 1 << 0;
// The CC flag positions are the one RTCC difference between the parts
// (GSDK `efr32mg21_rtcc.h`: CC0..CC2 at bits 2/3/4; `efr32mg22_rtcc.h`:
// bits 4/6/8, with the odd bits reserved for capture). IF and IEN share
// the layout.
/// `SYSRTC_GRP0_IF` compare-0 flag (Embassy time driver).
#[cfg(feature = "efr32mg24")]
pub const IF_CC0: u32 = 1 << 1;
/// `SYSRTC_GRP0_IF` compare-1 flag (blocking EM2 sleep).
#[cfg(feature = "efr32mg24")]
pub const IF_CC1: u32 = 1 << 2;
/// `SYSRTC_GRP0_IF` capture-0 flag (unused; checks the layout).
#[cfg(all(test, feature = "efr32mg24"))]
const IF_CC2: u32 = 1 << 3;
/// The flags this crate owns.
const IF_OWNED: u32 = IF_OF | IF_CC0 | IF_CC1;

/// Bound on every start-up and synchronization wait.
const START_TIMEOUT_ITERATIONS: u32 = 1_000_000;

/// Minimum distance between `now` and an armed compare, in ticks.
///
/// GSDK 4.5.0 `sl_sleeptimer_hal_rtcc.c` `SLEEPTIMER_COMPARE_MIN_DIFF`
/// (`2 + 1`): the `OCVALUE` write crosses into the LF clock domain, and a
/// compare closer than this can be passed before it takes effect.
pub const MIN_ARM_TICKS: u32 = 3;
/// Longest single compare hop; further deadlines are re-armed on wake.
pub const MAX_ARM_TICKS: u32 = u32::MAX.div_euclid(2);

/// Counter wraps handled so far: the upper half of [`now64`].
static WRAPS: AtomicU32 = AtomicU32::new(0);

/// Why [`RtccToken::start`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The RTCC did not report RUNNING (LFRCO not starting).
    StartTimeout,
}

/// Compare channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Channel {
    /// Reserved for the Embassy time driver.
    Cc0 = 0,
    /// Reserved for [`crate::power`] blocking sleeps.
    Cc1 = 1,
}

/// Snapshot of the RTCC flags this crate owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Flags {
    /// Compare 0 matched (Embassy time driver).
    pub cc0:      bool,
    /// Compare 1 matched (blocking EM2 sleep).
    pub cc1:      bool,
    /// The counter wrapped.
    pub overflow: bool,
}

/// Exclusive RTCC ownership.
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust (board crate)")]
pub struct RtccToken {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Running RTCC. The free functions in this module operate on it.
pub struct Rtcc {
    /// The token the RTCC was started with.
    _token: RtccToken,
}

impl Channel {
    /// The channel's flag in `IF` and `IEN`.
    const fn flag(self) -> u32 {
        match self {
            Self::Cc0 => IF_CC0,
            Self::Cc1 => IF_CC1,
        }
    }
}

impl RtccToken {
    /// The token, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }

    /// Clock SYSRTC0 from the LFRCO and start it at zero (xG24).
    ///
    /// Mirrors GSDK `sleeptimer_hal_init_timer` (SYSRTC): `sl_hal_sysrtc_init`
    /// (stop and disable a running counter, `DEBUGRUN = 0`), group 0 with
    /// both compares disabled, interrupts off and flags cleared, then
    /// enable, start and zero the counter.
    ///
    /// # Errors
    ///
    /// [`Error::StartTimeout`] if a synchronization did not finish or the
    /// counter did not start.
    #[cfg(feature = "efr32mg24")]
    #[inline]
    pub fn start(self) -> Result<Rtcc, Error> {
        clock::enable_bus(BusClock::LFRCO);
        clock::enable_bus(BusClock::RTCC);
        CMU_LOCK.write(CMU_LOCK_UNLOCK);
        CMU_RTCCCLKCTRL.write(CMU_RTCCCLKCTRL_LFRCO);
        RTCC_LOCK.write(RTCC_LOCK_UNLOCK);
        wait_ready()?;
        if RTCC_EN.read() & RTCC_EN_EN != 0 {
            wait_sync()?;
            RTCC_CMD.write(RTCC_CMD_STOP);
            wait_sync()?;
            RTCC_EN.clear().write(RTCC_EN_EN);
            wait_ready()?;
        }
        RTCC_CFG.write(0);
        SYSRTC_GRP0_CTRL.write(0);
        RTCC_IEN.write(0);
        RTCC_IF.clear().write(u32::MAX);
        RTCC_EN.set().write(RTCC_EN_EN);
        RTCC_CMD.write(RTCC_CMD_START);
        wait_sync()?;
        RTCC_CNT.write(0);
        wait_sync()?;
        if !RTCC_STATUS.wait(RTCC_STATUS_RUNNING, RTCC_STATUS_RUNNING, START_TIMEOUT_ITERATIONS) {
            return Err(Error::StartTimeout);
        }
        WRAPS.store(0, Ordering::Relaxed);
        Ok(Rtcc { _token: self })
    }
}

impl Rtcc {
    /// Raw 32-bit counter ([`now`]).
    #[inline]
    #[must_use = "the counter is only read"]
    pub fn now(&self) -> u32 { now() }

    /// Counter extended to 64 bits ([`now64`]).
    #[inline]
    #[must_use = "the counter is only read"]
    pub fn now64(&self) -> u64 { now64() }
}

/// Decode a raw `RTCC_IF` value.
#[inline]
#[must_use = "the flags are only decoded"]
pub const fn decode_flags(raw: u32) -> Flags {
    Flags { cc0: raw & IF_CC0 != 0, cc1: raw & IF_CC1 != 0, overflow: raw & IF_OF != 0 }
}

/// `OCVALUE` for a compare that should fire when the counter reaches
/// `deadline`: GSDK programs `value - 1` (`sleeptimer_hal_set_compare`).
#[inline]
#[must_use = "the value is only computed"]
pub const fn compare_value(deadline: u32) -> u32 { deadline.wrapping_sub(1) }

/// True once the wrapping counter `now` has reached `deadline`
/// (deadlines are always armed less than half the range ahead).
#[inline]
#[must_use = "the comparison is only computed"]
pub const fn reached(now: u32, deadline: u32) -> bool { now.wrapping_sub(deadline) < 0x8000_0000 }

/// How far ahead a single compare must be armed for a 64-bit `deadline`:
/// `None` if it already passed, otherwise clamped to
/// [`MIN_ARM_TICKS`]..=[`MAX_ARM_TICKS`].
#[inline]
#[must_use = "the distance is only computed"]
pub const fn ticks_until(now: u64, deadline: u64) -> Option<u32> {
    if deadline <= now {
        return None;
    }
    let remaining = deadline.strict_sub(now);
    Some(if remaining > u64::from(MAX_ARM_TICKS) {
        MAX_ARM_TICKS
    } else if remaining < u64::from(MIN_ARM_TICKS) {
        MIN_ARM_TICKS
    } else {
        remaining.truncate()
    })
}

/// Resolve a 64-bit time from two counter samples.
///
/// The samples are taken between two reads of the wrap epoch. `None`
/// means the overflow handler ran in between and the sample must be
/// retaken. A wrap is owed when the hardware overflow flag is latched but
/// not yet handled, or the counter went backwards.
#[inline]
#[must_use = "the time is only computed"]
pub const fn extend(
    epoch_before: u32,
    epoch_after: u32,
    low_before: u32,
    low_after: u32,
    overflow_pending: bool,
) -> Option<u64> {
    if epoch_before != epoch_after {
        return None;
    }
    let epoch = u64::from(epoch_before).strict_add(u64::from(overflow_pending || low_after < low_before));
    Some((epoch << 32_u32) | u64::from(low_after))
}

/// Ticks to milliseconds (floor).
#[inline]
#[must_use = "the time is only converted"]
pub const fn ticks_to_ms(ticks: u64) -> u64 { ticks.strict_mul(1000).div_euclid(RTCC_HZ.widen()) }

/// Milliseconds to ticks (ceiling, saturating at `u32::MAX`).
#[inline]
#[must_use = "the time is only converted"]
pub const fn ms_to_ticks(ms: u32) -> u32 { u64::from(ms).strict_mul(RTCC_HZ.widen()).div_ceil(1000).saturating_cast() }

/// Raw 32-bit counter.
#[inline]
#[must_use = "the counter is only read"]
pub fn now() -> u32 { RTCC_CNT.read() }

/// Counter extended to 64 bits with the overflow epoch.
///
/// Requires the overflow interrupt to be serviced by a handler that calls
/// [`take_flags`] and [`note_overflow`] (the `time-driver` RTCC handler
/// does); safe inside critical sections thanks to the pending-flag check.
#[inline]
#[must_use = "the counter is only read"]
pub fn now64() -> u64 {
    loop {
        let epoch_before = WRAPS.load(Ordering::Acquire);
        let low_before = now();
        let pending = RTCC_IF.read() & IF_OF != 0;
        let low_after = now();
        let epoch_after = WRAPS.load(Ordering::Acquire);
        if let Some(value) = extend(epoch_before, epoch_after, low_before, low_after, pending) {
            return value;
        }
    }
}

/// Record one handled overflow (call once per `overflow` in [`take_flags`]).
#[inline]
pub fn note_overflow() { WRAPS.fetch_add(1, Ordering::AcqRel); }

/// Arm `channel` to fire `ticks` ahead (clamped to [`MIN_ARM_TICKS`]);
/// returns the absolute deadline.
#[inline]
#[must_use = "the deadline is what `reached` compares the counter with"]
pub fn arm(channel: Channel, ticks: u32) -> u32 {
    let deadline = now().wrapping_add(ticks.max(MIN_ARM_TICKS));
    rtcc_cc_ocvalue(channel).write(compare_value(deadline));
    RTCC_IF.clear().write(channel.flag());
    #[cfg(feature = "efr32mg24")]
    SYSRTC_GRP0_CTRL.set().write(grp0_ctrl_cmpen(channel));
    RTCC_IEN.set().write(channel.flag());
    deadline
}

/// Disable the compare interrupt of `channel`.
#[inline]
pub fn disarm(channel: Channel) {
    RTCC_IEN.clear().write(channel.flag());
    #[cfg(feature = "efr32mg24")]
    SYSRTC_GRP0_CTRL.clear().write(grp0_ctrl_cmpen(channel));
}

/// Enable the overflow interrupt (needed for [`now64`] across wraps).
#[inline]
pub fn enable_overflow_interrupt() { RTCC_IEN.set().write(IF_OF); }

/// Read without clearing.
#[inline]
#[must_use = "the flags are only read"]
pub fn peek_flags() -> Flags { decode_flags(RTCC_IF.read()) }

/// Read and clear the flags this crate owns.
#[inline]
#[must_use = "the flags are cleared: unhandled ones are lost"]
pub fn take_flags() -> Flags {
    let raw = RTCC_IF.read() & IF_OWNED;
    if raw != 0 {
        RTCC_IF.clear().write(raw);
    }
    decode_flags(raw)
}

/// `sl_hal_sysrtc_wait_ready`: no reset, disable or sync in progress.
#[cfg(feature = "efr32mg24")]
fn wait_ready() -> Result<(), Error> {
    let ready = (0..START_TIMEOUT_ITERATIONS).any(|_attempt| {
        SYSRTC_SWRST.read() & SYSRTC_SWRST_RESETTING == 0
            && RTCC_EN.read() & SYSRTC_EN_DISABLING == 0
            && RTCC_SYNCBUSY.read() == 0
    });
    if ready { Ok(()) } else { Err(Error::StartTimeout) }
}

/// Wait until no register write is crossing into the LF clock domain.
fn wait_sync() -> Result<(), Error> {
    if RTCC_SYNCBUSY.wait(u32::MAX, 0, START_TIMEOUT_ITERATIONS) { Ok(()) } else { Err(Error::StartTimeout) }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "efr32mg24")]
    use super::{
        CMU_RTCCCLKCTRL,
        IF_CC0,
        IF_CC1,
        IF_CC2,
        RTCC_CNT,
        RTCC_IF,
        RTCC_SYNCBUSY,
        SYSRTC_GRP0_CTRL,
        rtcc_cc_ocvalue,
    };
    use super::{
        Channel,
        Flags,
        IF_OF,
        MAX_ARM_TICKS,
        MIN_ARM_TICKS,
        RTCC_HZ,
        compare_value,
        decode_flags,
        extend,
        ms_to_ticks,
        reached,
        ticks_to_ms,
        ticks_until,
    };

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn sysrtc_map_matches_gsdk_offsets() {
        // offsetof() from GSDK 4.5.0 efr32mg24_sysrtc.h / _cmu.h.
        assert_eq!(RTCC_CNT.address(), 0x400A_8018, "CNT");
        assert_eq!(RTCC_SYNCBUSY.address(), 0x400A_801C, "SYNCBUSY");
        assert_eq!(RTCC_IF.address(), 0x400A_8040, "GRP0_IF");
        assert_eq!(SYSRTC_GRP0_CTRL.address(), 0x400A_8048, "GRP0_CTRL");
        assert_eq!(rtcc_cc_ocvalue(Channel::Cc0).address(), 0x400A_804C, "GRP0_CMP0VALUE");
        assert_eq!(rtcc_cc_ocvalue(Channel::Cc1).address(), 0x400A_8050, "GRP0_CMP1VALUE");
        assert_eq!(CMU_RTCCCLKCTRL.address(), 0x4000_8240, "CMU_SYSRTC0CLKCTRL");
    }

    #[test]
    fn compare_flags_match_gsdk() {
        #[cfg(feature = "efr32mg24")]
        assert_eq!((IF_CC0, IF_CC1, IF_CC2), (0x02, 0x04, 0x08), "GRP0_IF compare and capture flags");
    }

    #[test]
    fn flags_decode() {
        assert_eq!(
            decode_flags(IF_OF | IF_CC1 | IF_CC2),
            Flags { cc0: false, cc1: true, overflow: true },
            "overflow and compare 1, capture ignored"
        );
    }

    #[test]
    fn compare_value_and_reached_wrap() {
        assert_eq!(compare_value(0), u32::MAX, "OCVALUE wraps");
        assert!(reached(5, 5), "a deadline is reached at its tick");
        assert!(reached(2, u32::MAX - 1), "reached across a wrap");
        assert!(!reached(u32::MAX - 1, 2), "not reached before a wrap");
    }

    #[test]
    fn ticks_until_clamps() {
        assert_eq!(ticks_until(10, 10), None, "a passed deadline");
        assert_eq!(ticks_until(10, 11), Some(MIN_ARM_TICKS), "clamped up");
        assert_eq!(ticks_until(0, 1000), Some(1000), "in range");
        assert_eq!(ticks_until(0, u64::MAX), Some(MAX_ARM_TICKS), "clamped down");
    }

    #[test]
    fn extend_handles_pending_and_torn_samples() {
        assert_eq!(extend(1, 2, 0, 0, false), None, "torn sample");
        assert_eq!(extend(0, 0, 5, 6, false), Some(6), "no wrap");
        assert_eq!(extend(0, 0, u32::MAX, 1, false), Some((1_u64 << 32_u32) | 1), "wrap between the samples");
        assert_eq!(extend(3, 3, 7, 8, true), Some((4_u64 << 32_u32) | 8), "pending overflow");
    }

    #[test]
    fn ms_tick_conversion() {
        assert_eq!(ms_to_ticks(1000), RTCC_HZ, "one second");
        assert_eq!(ms_to_ticks(1), 33, "rounded up");
        assert_eq!(ticks_to_ms(u64::from(RTCC_HZ) * 7), 7000, "seven seconds");
        assert_eq!(ms_to_ticks(u32::MAX), u32::MAX, "saturates");
    }
}
