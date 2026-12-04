//! Background pre-erase of a two-sector journal's spare sector
//! (`journal-pre-erase`).
//!
//! A ping-pong journal erases its spare logical sector at the moment it
//! rolls over, inside the store that needs the room. On a flash whose
//! erase masks interrupts (ESP32 ROM driver) that makes the radio deaf for
//! the whole erase — 8 × ~30 ms for a 32 KiB Trust Center sector — in the
//! middle of a Zigbee exchange. With this helper the journal erases the
//! spare sector ahead of time, one erase unit per call, while the owner
//! knows the radio is quiet, and the rollover only erases what is left.
//!
//! Safety: the journal pre-erases only the sector that does *not* hold its
//! current, validated record, so that sector holds only older generations.
//! What was erased is remembered in RAM only and only until the journal
//! writes to that sector (its rollover) or loses track of its current
//! record; after a reboot the rollover erases the whole sector again, so a
//! power loss during a pre-erase can never leave a half-erased sector that
//! is later programmed without a full erase.
//!
//! Wear: the erase is the one the rollover would do, done earlier; only a
//! reboot between a pre-erase and the rollover repeats it (at most one extra
//! erase of the spare sector per boot).

use embedded_storage::nor_flash::NorFlash;

/// Pre-erase progress of one journal's spare sector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpareErase {
    /// Bytes from its start erased since boot and not written since.
    erased: u32,
    /// Logical sector (0/1) the progress refers to.
    sector: Option<usize>,
}

impl SpareErase {
    /// Erase `sector` for a rollover, skipping the part pre-erased since
    /// boot. The progress is spent either way: the caller writes next.
    pub fn erase_for_rollover<S>(
        &mut self,
        storage: &mut S,
        sector: usize,
        start: u32,
        size: u32,
    ) -> Result<(), S::Error>
    where
        S: NorFlash,
    {
        let done = if self.sector == Some(sector) { self.erased.min(size) } else { 0 };
        self.forget();
        if done < size {
            storage.erase(start.saturating_add(done), start.saturating_add(size))?;
        }
        Ok(())
    }

    /// Forget every pre-erase (the journal wrote the sector, or no longer
    /// knows which record is current).
    pub const fn forget(&mut self) { *self = Self::new(); }

    /// Whether all `size` bytes of `sector` are erased since boot (asked by
    /// the streamed Trust Center journal before it compacts).
    #[cfg(feature = "ncp-capacity")]
    pub const fn is_complete(&self, sector: usize, size: u32) -> bool {
        self.sector == Some(sector) && self.erased >= size
    }

    /// No pre-erase progress.
    pub const fn new() -> Self { Self { erased: 0, sector: None } }

    /// Erase the next erase unit of the spare `sector` (`start..start +
    /// size`). Returns whether it erased (`false`: already fully erased).
    pub fn step<S>(&mut self, storage: &mut S, sector: usize, start: u32, size: u32) -> Result<bool, S::Error>
    where
        S: NorFlash,
    {
        if self.sector != Some(sector) {
            *self = Self { erased: 0, sector: Some(sector) };
        }
        if self.erased >= size {
            return Ok(false);
        }
        // An erase unit wider than the address space is clamped to the rest
        // of the sector all the same.
        let unit = u32::try_from(S::ERASE_SIZE).unwrap_or(u32::MAX).clamp(1, size.saturating_sub(self.erased));
        let from = start.saturating_add(self.erased);
        storage.erase(from, from.saturating_add(unit))?;
        self.erased = self.erased.saturating_add(unit);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_storage::nor_flash::{ErrorType, NorFlashErrorKind, ReadNorFlash};

    /// The flash's erase unit.
    const UNIT: u32 = 4096;
    /// The flash's erase unit, in bytes.
    const UNIT_LEN: usize = 4096;

    /// 2 × 8 KiB, 4 KiB erase units; counts erases per unit.
    struct Flash {
        /// The flash contents.
        bytes:  [u8; 16 * 1024],
        /// Erases of each erase unit.
        erases: [u32; 4],
    }

    impl Flash {
        /// The bytes at `offset..offset + len`.
        fn range(&mut self, offset: u32, len: usize) -> Result<&mut [u8], NorFlashErrorKind> {
            let at = usize::try_from(offset).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            let end = at.checked_add(len).ok_or(NorFlashErrorKind::OutOfBounds)?;
            self.bytes.get_mut(at..end).ok_or(NorFlashErrorKind::OutOfBounds)
        }
    }

    impl ErrorType for Flash {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for Flash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.bytes.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            bytes.copy_from_slice(self.range(offset, bytes.len())?);
            Ok(())
        }
    }

    impl NorFlash for Flash {
        const ERASE_SIZE: usize = UNIT_LEN;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            for unit in from.div_euclid(UNIT)..to.div_euclid(UNIT) {
                let index = usize::try_from(unit).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
                let erases = self.erases.get_mut(index).ok_or(NorFlashErrorKind::OutOfBounds)?;
                *erases = erases.saturating_add(1);
                self.bytes
                    .as_chunks_mut::<UNIT_LEN>()
                    .0
                    .get_mut(index)
                    .ok_or(NorFlashErrorKind::OutOfBounds)?
                    .fill(0xFF);
            }
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            self.range(offset, bytes.len())?.copy_from_slice(bytes);
            Ok(())
        }
    }

    #[test]
    fn a_partial_pre_erase_only_skips_its_prefix() {
        let mut flash = Flash { bytes: [0; 16 * 1024], erases: [0; 4] };
        let mut spare = SpareErase::new();
        assert_eq!(spare.step(&mut flash, 0, 0, 8192), Ok(true));
        assert_eq!(spare.erase_for_rollover(&mut flash, 0, 0, 8192), Ok(()));
        assert_eq!(flash.erases, [1, 1, 0, 0]);
        assert!(flash.bytes.iter().take(8192).all(|byte| *byte == 0xFF));
    }

    #[test]
    fn a_pre_erased_sector_is_not_erased_again_at_rollover() {
        let mut flash = Flash { bytes: [0; 16 * 1024], erases: [0; 4] };
        let mut spare = SpareErase::new();
        assert_eq!(spare.step(&mut flash, 1, 8192, 8192), Ok(true));
        assert_eq!(spare.step(&mut flash, 1, 8192, 8192), Ok(true));
        assert_eq!(spare.step(&mut flash, 1, 8192, 8192), Ok(false));
        assert_eq!(flash.erases, [0, 0, 1, 1]);
        assert_eq!(spare.erase_for_rollover(&mut flash, 1, 8192, 8192), Ok(()));
        assert_eq!(flash.erases, [0, 0, 1, 1], "no second erase");
        // Spent: the next rollover into it erases again.
        assert_eq!(spare.erase_for_rollover(&mut flash, 1, 8192, 8192), Ok(()));
        assert_eq!(flash.erases, [0, 0, 2, 2]);
    }

    #[test]
    fn progress_on_the_other_sector_or_a_forgotten_one_is_not_trusted() {
        let mut flash = Flash { bytes: [0; 16 * 1024], erases: [0; 4] };
        let mut spare = SpareErase::new();
        assert_eq!(spare.step(&mut flash, 1, 8192, 8192), Ok(true));
        assert_eq!(spare.erase_for_rollover(&mut flash, 0, 0, 8192), Ok(()));
        assert_eq!(flash.erases, [1, 1, 1, 0]);
        assert_eq!(spare.step(&mut flash, 1, 8192, 8192), Ok(true));
        spare.forget();
        assert_eq!(spare.erase_for_rollover(&mut flash, 1, 8192, 8192), Ok(()));
        assert_eq!(flash.erases, [1, 1, 3, 1]);
    }
}
