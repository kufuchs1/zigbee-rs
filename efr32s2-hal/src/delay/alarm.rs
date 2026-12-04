//! Compare channel 2 of the time base as a one-shot alarm: the `TIMER0`
//! interrupt (handled by `radio::isr_ack`) once the counter reaches a cycle
//! stamp. Shared with that handler only, which runs with the radio's
//! interrupt lines masked by the same lock.

use super::{CYCLES_PER_10_US, TIMER0, cycles};
use crate::mmio::Register;

/// `TIMER_IF`: the interrupt flags.
const TIMER_IF: Register = Register::new(TIMER0 + 0x14);
/// `TIMER_IEN`: the interrupt enables.
const TIMER_IEN: Register = Register::new(TIMER0 + 0x18);
/// `CC[2].OC`: the output-compare value of channel 2.
const TIMER_CC2_OC: Register = Register::new(TIMER0 + 0xA8);
/// `IF.CC2`: channel 2 matched.
const IF_CC2: u32 = 1 << 6;
/// Cycles ahead of a stamp below which [`set`] raises the interrupt at
/// once (the handler then waits out the rest).
const LEAD: u32 = CYCLES_PER_10_US.div_euclid(5);

/// Raise the interrupt at cycle `at`, or at once if `at` is (about to be)
/// past: the channel matches `CNT == OC` exactly, so a stamp the counter
/// passes before the write lands would otherwise wait a full counter wrap.
pub fn set(at: u32) {
    TIMER_CC2_OC.write(at);
    TIMER_IF.clear().write(IF_CC2);
    TIMER_IEN.set().write(IF_CC2);
    if at.wrapping_sub(cycles()).cast_signed() <= LEAD.cast_signed() {
        TIMER_IF.set().write(IF_CC2);
    }
}

/// Disarm and drop a pending match.
pub fn clear() {
    TIMER_IEN.clear().write(IF_CC2);
    TIMER_IF.clear().write(IF_CC2);
}

/// In the handler: acknowledge the match.
#[cfg(all(target_arch = "arm", target_os = "none"))]
pub fn acknowledge() { TIMER_IF.clear().write(IF_CC2); }
