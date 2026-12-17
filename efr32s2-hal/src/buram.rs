//! The backup RAM (`BURAM`): 32 retention registers of 32 bits in the
//! backup power domain.
//!
//! The registers are not part of the SRAM: neither start-up code nor a
//! resident bootloader that leaves the backup domain alone writes them, and a
//! software reset (`SYSRESETREQ`), a watchdog reset or a lockup leaves them
//! as they were. Their content is undefined after a power-on reset, so the
//! product that keeps a record here guards it (a magic word, a check value)
//! and trusts it only after one of those resets.
//!
//! The bus clock (`CMU_CLKEN0.BURAM`) is off after reset; every access here
//! opens it first, so the functions are usable from a fault handler before
//! the clocks were set up.

use crate::{
    chip::{BusClock, base},
    clock,
    mmio::Register,
};

/// The retention registers.
pub const WORDS: usize = 32;

/// Retention register `index`, `None` past the last.
fn register(index: usize) -> Option<Register> {
    if index >= WORDS {
        return None;
    }
    let offset = u32::try_from(index.strict_mul(4)).ok()?;
    Some(Register::new(base::BURAM.strict_add(offset)))
}

/// The value of retention register `index`; `None` past the last.
#[inline]
#[must_use = "the register is only read"]
pub fn read(index: usize) -> Option<u32> {
    let word = register(index)?;
    clock::enable_bus(BusClock::BURAM);
    Some(word.read())
}

/// Writes `value` into retention register `index`; `None` past the last.
#[inline]
#[must_use = "None: no such register, nothing was written"]
pub fn write(index: usize, value: u32) -> Option<()> {
    let word = register(index)?;
    clock::enable_bus(BusClock::BURAM);
    word.write(value);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_registers_are_consecutive_words_from_the_base() {
        assert_eq!(register(0).map(Register::address), Some(0x4008_0000));
        assert_eq!(register(WORDS - 1).map(Register::address), Some(0x4008_007C));
        assert_eq!(register(WORDS), None);
        assert_eq!(read(WORDS), None);
        assert_eq!(write(WORDS, 1), None);
        // The host has no registers: they read zero.
        assert_eq!(read(3), Some(0));
        assert_eq!(write(3, 1), Some(()));
    }
}
