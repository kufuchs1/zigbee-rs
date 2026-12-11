//! The time base off the target (see [`super::cycles`]): a per-thread
//! counter that advances by one microsecond on every read.

extern crate std;

use super::CYCLES_PER_10_US;
use core::cell::Cell;

std::thread_local! {
    /// Cycles since the thread started.
    static NOW: Cell<u32> = const { Cell::new(0) };
}

/// The time, without advancing it.
pub(super) fn now() -> u32 { NOW.get() }

/// The time, then one microsecond later.
pub(super) fn tick() -> u32 {
    NOW.with(|now| {
        let value = now.get();
        now.set(value.wrapping_add(CYCLES_PER_10_US.div_ceil(10)));
        value
    })
}
