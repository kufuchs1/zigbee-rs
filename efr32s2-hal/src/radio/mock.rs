//! The radio's registers off the target: a model the host tests drive.
//!
//! [`super::read`] and [`super::write`] land here in every build that is not
//! for the chip (only the unit tests run them): each thread has its own
//! register file, which reads zero until written, and a log of every write
//! in order. A Series 2 radio or HFXO register has set, clear and toggle
//! aliases at `+0x1000`, `+0x2000` and `+0x3000` of its 16 KiB block;
//! writes to them change the stored register as the silicon would and are
//! logged at the address written, with the host time base's count
//! (`delay::host_now`). An optional hook answers reads (a
//! register the hardware computes, such as a DC estimate or an RSSI).

extern crate alloc;
extern crate std;

use crate::delay::host_now;
use alloc::{collections::BTreeMap, vec::Vec};
use core::cell::{Cell, RefCell};

/// Answers a read: `(address, stored value)` to the value read.
type ReadHook = fn(u32, u32) -> u32;

std::thread_local! {
    /// The register file of this thread.
    static FILE: RefCell<BTreeMap<u32, u32>> = const { RefCell::new(BTreeMap::new()) };
    /// Answers reads before the register file.
    static HOOK: Cell<Option<ReadHook>> = const { Cell::new(None) };
    /// Every write of this thread, in order: the address written, the value
    /// and the time base's count.
    static LOG: RefCell<Vec<(u32, u32, u32)>> = const { RefCell::new(Vec::new()) };
}

/// The register an alias of `address` names, and which alias it is (0 the
/// register itself, 1 set, 2 clear, 3 toggle). Only the radio blocks at
/// `0xB800_0000..0xB803_0000` and the HFXO at `0x4A00_4000` have aliases.
const fn alias(address: u32) -> (u32, u32) {
    if matches!(address, 0xB800_0000..0xB803_0000 | 0x4A00_4000..0x4A00_8000) {
        (address & !0x3000_u32, (address >> 12_u32) & 0x3_u32)
    } else {
        (address, 0)
    }
}

/// Read the register at `address` (the hook first, then the file).
pub(super) fn read(address: u32) -> u32 {
    let stored = FILE.with_borrow(|file| file.get(&address).copied().unwrap_or_default());
    HOOK.get().map_or(stored, |hook| hook(address, stored))
}

/// Write `value` to `address` (through its alias, if it is one).
pub(super) fn write(address: u32, value: u32) {
    LOG.with_borrow_mut(|log| log.push((address, value, host_now())));
    let (register, kind) = alias(address);
    FILE.with_borrow_mut(|file| {
        let stored = file.entry(register).or_default();
        *stored = match kind {
            1 => *stored | value,
            2 => *stored & !value,
            3 => *stored ^ value,
            _ => value,
        };
    });
}

/// Answer reads with `hook(address, stored)`.
#[cfg(test)]
pub(super) fn hook(hook: ReadHook) { HOOK.set(Some(hook)); }

/// Preset a register (not logged).
#[cfg(test)]
pub(super) fn preset(address: u32, value: u32) {
    FILE.with_borrow_mut(|file| *file.entry(address).or_default() = value);
}

/// Forget every register, write and hook of this thread.
#[cfg(test)]
pub(super) fn reset() {
    FILE.with_borrow_mut(BTreeMap::clear);
    LOG.with_borrow_mut(Vec::clear);
    HOOK.set(None);
}

/// The stored value of `address` (without the hook).
#[cfg(test)]
pub(super) fn value(address: u32) -> u32 { FILE.with_borrow(|file| file.get(&address).copied().unwrap_or_default()) }

/// Every write so far, in order: `(address, value, time base count)`.
#[cfg(test)]
pub(super) fn writes() -> Vec<(u32, u32, u32)> { LOG.with_borrow(Clone::clone) }

/// The values written to `address`, in order.
#[cfg(test)]
pub(super) fn writes_to(address: u32) -> Vec<u32> {
    LOG.with_borrow(|log| log.iter().filter(|entry| entry.0 == address).map(|entry| entry.1).collect())
}
