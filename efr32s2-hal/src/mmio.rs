//! Volatile access to the 32-bit registers of the clock, energy, GPIO,
//! I2C, SYSRTC, TIMER and watchdog blocks.
//!
//! Off the target there are no registers: host builds (the unit tests) read
//! zero and drop writes, the state of an idle peripheral after reset.

use core::hint;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::ptr;

/// Offset of the set alias of a Series 2 peripheral: writing ones sets
/// those bits of the register.
const SET_ALIAS: u32 = 0x1000;
/// Offset of the clear alias of a Series 2 peripheral: writing ones clears
/// those bits of the register.
const CLEAR_ALIAS: u32 = 0x2000;

/// A 32-bit register, as its bus address.
///
/// Only the register maps of this crate build one, from the addresses of
/// the GSDK 4.5.0 device headers (or the Arm v8-M architecture manual for
/// the system control block): every value names a register whose block is
/// always mapped. Accesses are volatile and need no `unsafe`: a register
/// write can stop a clock or reset the chip, but cannot touch memory the
/// program owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Register(u32);

impl Register {
    /// The register's bus address.
    #[cfg(test)]
    pub const fn address(self) -> u32 { self.0 }

    /// The register's clear alias (Series 2 peripherals only): writing ones
    /// clears those bits.
    pub const fn clear(self) -> Self { Self(self.0.strict_add(CLEAR_ALIAS)) }

    /// Read-modify-write: replace the bits in `mask` with those of `value`.
    #[inline]
    pub fn modify(self, mask: u32, value: u32) { self.write((self.read() & !mask) | (value & mask)); }

    /// The register at `address`.
    pub const fn new(address: u32) -> Self { Self(address) }

    /// Volatile read.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn read(self) -> u32 {
        let register = ptr::with_exposed_provenance::<u32>(self.0.saturating_cast());
        // SAFETY: a `Register` names an aligned word register of an always
        // mapped peripheral block (see the type); MMIO lies outside every
        // Rust allocation.
        unsafe { register.read_volatile() }
    }

    /// Off the target: there are no registers, so every one reads zero.
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    #[inline]
    #[expect(
        clippy::missing_const_for_fn,
        reason = "the target read cannot be const; a const host stub makes every register wrapper a const candidate \
                  on the host only"
    )]
    pub fn read(self) -> u32 {
        let Self(_address) = self;
        0
    }

    /// The register's set alias (Series 2 peripherals only): writing ones
    /// sets those bits.
    pub const fn set(self) -> Self { Self(self.0.strict_add(SET_ALIAS)) }

    /// Wait until the bits in `mask` read `expected`, for at most
    /// `attempts` reads. `false` on a timeout.
    #[inline]
    pub fn wait(self, mask: u32, expected: u32, attempts: u32) -> bool {
        (0..attempts).any(|_attempt| {
            let done = self.read() & mask == expected;
            hint::spin_loop();
            done
        })
    }

    /// Volatile write.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn write(self, value: u32) {
        let register = ptr::with_exposed_provenance_mut::<u32>(self.0.saturating_cast());
        // SAFETY: a `Register` names an aligned word register of an always
        // mapped peripheral block (see the type); MMIO lies outside every
        // Rust allocation.
        unsafe { register.write_volatile(value) }
    }

    /// Off the target: there are no registers, so writes are dropped.
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    #[inline]
    #[expect(
        clippy::missing_const_for_fn,
        reason = "the target write cannot be const; a const host stub makes every register wrapper a const candidate \
                  on the host only"
    )]
    pub fn write(self, _value: u32) { let Self(_address) = self; }
}

#[cfg(test)]
mod tests {
    use super::Register;

    #[test]
    fn aliases_and_offsets() {
        let register = Register::new(0x4000_8010);
        assert_eq!(register.set().address(), 0x4000_9010, "set alias");
        assert_eq!(register.clear().address(), 0x4000_A010, "clear alias");
        assert_eq!(register.read(), 0, "host registers read zero");
        assert!(register.wait(1, 0, 1), "a zero bit is reached at once");
        assert!(!register.wait(1, 1, 3), "a set bit never comes on the host");
    }
}
