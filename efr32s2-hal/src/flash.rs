//! EFR32 Series 2 (xG21/xG22/xG24) MSC flash controller.
//!
//! Offsets are relative to the main-flash base ([`crate::chip::FLASH_BASE`]:
//! `0x0` on xG21/xG22, `0x0800_0000` on xG24); the MSC is programmed with
//! bus addresses. The MSC register block and command bits are identical on
//! the three dies (GSDK 4.5.0 `efr32mg2{1,2,4}_msc.h`).
//!
//! Sequencing follows GSDK 4.5 `em_msc.c` (`writeBurst`, `mscStatusWait`):
//! `STATUS.TIMEOUT` only reports that a burst ended because `WDATA` arrived
//! late (the next word starts a new write); it is not an error. Every
//! programmed burst is read back and compared, so a silently dropped word
//! is still reported. Hardware-proven on EFR32MG22 (BRD4183A) by the
//! security journal of `examples/efr32mg22-sensor`.

#[cfg(feature = "efr32mg24")]
use crate::chip::FLASH_SIZE;
use crate::{chip::FLASH_BASE, mmio::Register};
use core::ptr;
use embedded_storage::nor_flash::{ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash};

/// EFR32MG24: the smallest part (F768), [`crate::chip::FLASH_SIZE`].
#[cfg(feature = "efr32mg24")]
pub const FLASH_CAPACITY: usize = FLASH_SIZE.saturating_cast();
/// Largest main flash of the EFR32MG24 family (F1536).
#[cfg(feature = "efr32mg24")]
pub const MAX_FLASH_CAPACITY: usize = 1536 * 1024;
/// The erase unit of the main flash.
pub const FLASH_PAGE_SIZE: usize = 8192;
/// `DEVINFO.MSIZE`: `FLASH[15:0]` in KiB, `SRAM[26:16]` in KiB.
const DEVINFO_MSIZE: Register = Register::new(0x0FE0_800C);
/// `MSIZE.FLASH`.
const MSIZE_FLASH_MASK: u32 = 0xFFFF;
/// Bound on every MSC wait.
const PROGRAM_TIMEOUT: u32 = 100_000;

/// The MSC (secure alias).
const MSC_BASE: u32 = 0x4003_0000;
/// `MSC_WRITECTRL`.
const MSC_WRITECTRL: Register = Register::new(MSC_BASE + 0x00C);
/// `MSC_WRITECMD`.
const MSC_WRITECMD: Register = Register::new(MSC_BASE + 0x010);
/// `MSC_ADDRB`: the bus address of the next write or erase.
const MSC_ADDRB: Register = Register::new(MSC_BASE + 0x014);
/// `MSC_WDATA`: the next word to program.
const MSC_WDATA: Register = Register::new(MSC_BASE + 0x018);
/// `MSC_STATUS`.
const MSC_STATUS: Register = Register::new(MSC_BASE + 0x01C);
/// `MSC_LOCK`.
const MSC_LOCK: Register = Register::new(MSC_BASE + 0x03C);

/// `WRITECTRL.WREN`: enables writes and erases.
const MSC_WRITECTRL_WREN: u32 = 1 << 0;
/// `WRITECMD.ERASEPAGE`.
const MSC_WRITECMD_ERASEPAGE: u32 = 1 << 1;
/// `WRITECMD.WRITEEND`: ends a burst.
const MSC_WRITECMD_WRITEEND: u32 = 1 << 2;
/// `STATUS.BUSY`.
const MSC_STATUS_BUSY: u32 = 1 << 0;
/// `STATUS.LOCKED`: the page is locked.
const MSC_STATUS_LOCKED: u32 = 1 << 1;
/// `STATUS.INVADDR`: `ADDRB` is not in the flash.
const MSC_STATUS_INVADDR: u32 = 1 << 2;
/// `STATUS.WDATAREADY`: `WDATA` takes the next word.
const MSC_STATUS_WDATAREADY: u32 = 1 << 3;
/// `STATUS.PENDING`: a write is still pending.
const MSC_STATUS_PENDING: u32 = 1 << 5;
/// `STATUS.REGLOCK`: the MSC registers are locked.
const MSC_STATUS_REGLOCK: u32 = 1 << 16;
/// `LOCK.LOCKKEY` unlock code.
const MSC_LOCK_LOCKKEY_UNLOCK: u32 = 0x1B71;
/// `LOCK.LOCKKEY` lock code.
const MSC_LOCK_LOCKKEY_LOCK: u32 = 0;

/// Why a flash operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The MSC refused the address or a page was locked, or a programmed
    /// byte did not read back.
    Controller,
    /// The offset or length is not a multiple of the write or erase unit.
    NotAligned,
    /// The range is not inside the flash or the partition.
    OutOfBounds,
    /// The MSC did not finish in time.
    Timeout,
}

/// The internal flash (MSC), with offsets relative to [`FLASH_BASE`].
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust (board and firmware)")]
pub struct Efr32s2Flash {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Page-aligned window `[START, START + SIZE)` of the internal flash.
///
/// Offsets are relative to `START` and every access is bounds-checked, so
/// a journal bound to one partition cannot reach the bootloader, the
/// application or another product partition. Products mint partitions from
/// the unique [`Efr32s2Flash`] handle (see [`Self::new_unchecked`]).
#[expect(clippy::module_name_repetitions, reason = "public name used by kufuchs1/pmg24_rust (product stores)")]
pub struct FlashPartition<const START: u32, const SIZE: usize> {
    /// The flash handle the partition was minted from.
    flash: Efr32s2Flash,
}

impl NorFlashError for Error {
    #[inline]
    fn kind(&self) -> NorFlashErrorKind {
        match *self {
            Self::OutOfBounds => NorFlashErrorKind::OutOfBounds,
            Self::NotAligned => NorFlashErrorKind::NotAligned,
            Self::Timeout | Self::Controller => NorFlashErrorKind::Other,
        }
    }
}

impl Efr32s2Flash {
    /// The handle, handed out once by
    /// [`crate::peripherals::Peripherals::take`].
    pub(crate) const fn new() -> Self { Self { _private: () } }

    /// Check that `[offset, offset + length)` is inside the flash.
    fn validate_range(offset: u32, length: usize) -> Result<(), Error> {
        offset
            .saturating_cast::<usize>()
            .checked_add(length)
            .filter(|end| *end <= device_flash_capacity())
            .map(|_end| ())
            .ok_or(Error::OutOfBounds)
    }
}

impl ErrorType for Efr32s2Flash {
    type Error = Error;
}

impl ReadNorFlash for Efr32s2Flash {
    const READ_SIZE: usize = 1;

    #[inline]
    fn capacity(&self) -> usize { device_flash_capacity() }

    #[inline]
    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        Self::validate_range(offset, bytes.len())?;
        for (byte, address) in bytes.iter_mut().zip(FLASH_BASE.strict_add(offset)..) {
            // SAFETY: the range was validated against the flash size.
            *byte = unsafe { read_byte(address) };
        }
        Ok(())
    }
}

impl NorFlash for Efr32s2Flash {
    const ERASE_SIZE: usize = FLASH_PAGE_SIZE;
    const WRITE_SIZE: usize = 4;

    #[inline]
    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        if from >= to {
            return Err(Error::OutOfBounds);
        }
        if !from.saturating_cast::<usize>().is_multiple_of(FLASH_PAGE_SIZE)
            || !to.saturating_cast::<usize>().is_multiple_of(FLASH_PAGE_SIZE)
        {
            return Err(Error::NotAligned);
        }
        Self::validate_range(from, to.strict_sub(from).saturating_cast())?;

        for page in (from..to).step_by(FLASH_PAGE_SIZE) {
            erase_page_ram(page)?;
        }
        Ok(())
    }

    #[inline]
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        if !offset.saturating_cast::<usize>().is_multiple_of(Self::WRITE_SIZE)
            || !bytes.len().is_multiple_of(Self::WRITE_SIZE)
        {
            return Err(Error::NotAligned);
        }
        Self::validate_range(offset, bytes.len())?;

        let mut address = offset;
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let page_remaining =
                FLASH_PAGE_SIZE.strict_sub(address.saturating_cast::<usize>().rem_euclid(FLASH_PAGE_SIZE));
            let (burst, rest) = remaining.split_at(remaining.len().min(page_remaining));
            program_burst_ram(address, burst)?;
            verify(address, burst)?;
            address = address.strict_add(burst.len().saturating_cast());
            remaining = rest;
        }
        Ok(())
    }
}

impl<const START: u32, const SIZE: usize> FlashPartition<START, SIZE> {
    /// The partition's bounds, checked when a partition is minted.
    const VALID: () = {
        assert!(SIZE > 0, "a partition is not empty");
        assert!(START.saturating_cast::<usize>().is_multiple_of(FLASH_PAGE_SIZE), "a partition starts on a page");
        assert!(SIZE.is_multiple_of(FLASH_PAGE_SIZE), "a partition is whole pages");
        assert!(START.saturating_cast::<usize>().strict_add(SIZE) <= MAX_FLASH_CAPACITY, "a partition is in the flash");
    };

    /// A partition of the flash.
    ///
    /// # Safety
    ///
    /// The caller (the product's flash split) must guarantee that no other
    /// live owner issues MSC operations inside `[START, START + SIZE)`, i.e.
    /// partitions minted from one [`Efr32s2Flash`] are pairwise disjoint.
    #[inline]
    #[must_use = "the partition is only minted"]
    pub const unsafe fn new_unchecked() -> Self {
        let () = Self::VALID;
        Self { flash: Efr32s2Flash::new() }
    }

    /// The flash offset of partition offset `offset`, if
    /// `[offset, offset + length)` is inside the partition.
    fn physical_offset(offset: u32, length: usize) -> Result<u32, Error> {
        offset.saturating_cast::<usize>().checked_add(length).filter(|end| *end <= SIZE).ok_or(Error::OutOfBounds)?;
        START.checked_add(offset).ok_or(Error::OutOfBounds)
    }
}

impl<const START: u32, const SIZE: usize> ErrorType for FlashPartition<START, SIZE> {
    type Error = Error;
}

impl<const START: u32, const SIZE: usize> ReadNorFlash for FlashPartition<START, SIZE> {
    const READ_SIZE: usize = Efr32s2Flash::READ_SIZE;

    #[inline]
    fn capacity(&self) -> usize { SIZE }

    #[inline]
    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read(Self::physical_offset(offset, bytes.len())?, bytes)
    }
}

impl<const START: u32, const SIZE: usize> NorFlash for FlashPartition<START, SIZE> {
    const ERASE_SIZE: usize = Efr32s2Flash::ERASE_SIZE;
    const WRITE_SIZE: usize = Efr32s2Flash::WRITE_SIZE;

    #[inline]
    fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
        if from >= to {
            return Err(Error::OutOfBounds);
        }
        let length = to.strict_sub(from);
        let physical_from = Self::physical_offset(from, length.saturating_cast())?;
        self.flash.erase(physical_from, physical_from.strict_add(length))
    }

    #[inline]
    fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
        self.flash.write(Self::physical_offset(offset, bytes.len())?, bytes)
    }
}

/// Main-flash size of this die from `DEVINFO.MSIZE` (ZBT-1: 1 MiB,
/// BRD4183A: 512 KiB).
///
/// Falls back to the smallest supported size, [`FLASH_CAPACITY`], when the
/// field is erased or implausible, so a bad DEVINFO can only shrink the
/// writable range. Products that depend on a specific part size must
/// compare this against their layout at boot.
#[inline]
#[must_use = "the size is only read"]
pub fn device_flash_capacity() -> usize {
    let kib: usize = (DEVINFO_MSIZE.read() & MSIZE_FLASH_MASK).saturating_cast();
    let bytes = kib.strict_mul(1024);
    if (FLASH_CAPACITY..=MAX_FLASH_CAPACITY).contains(&bytes) && bytes.is_multiple_of(FLASH_PAGE_SIZE) {
        bytes
    } else {
        FLASH_CAPACITY
    }
}

/// Volatile read of the flash byte at bus address `address`.
///
/// # Safety
///
/// `address` must be inside the main flash ([`FLASH_BASE`] plus
/// [`device_flash_capacity`]).
unsafe fn read_byte(address: u32) -> u8 {
    let byte = ptr::with_exposed_provenance::<u8>(address.saturating_cast());
    // SAFETY: the caller keeps `address` inside the always-mapped main
    // flash, which lies outside every Rust allocation.
    unsafe { byte.read_volatile() }
}

/// Read back a programmed burst.
fn verify(offset: u32, bytes: &[u8]) -> Result<(), Error> {
    let matches = bytes.iter().zip(FLASH_BASE.strict_add(offset)..).all(|(&expected, address)| {
        // SAFETY: the burst was validated against the flash size and has
        // just been programmed.
        unsafe { read_byte(address) == expected }
    });
    if matches { Ok(()) } else { Err(Error::Controller) }
}

/// Erase the page at flash offset `offset` (runs from RAM).
#[inline(never)]
#[cfg_attr(target_arch = "arm", unsafe(link_section = ".data.ram_code"))]
fn erase_page_ram(offset: u32) -> Result<(), Error> {
    let was_locked = MSC_STATUS.read() & MSC_STATUS_REGLOCK != 0;
    MSC_LOCK.write(MSC_LOCK_LOCKKEY_UNLOCK);
    MSC_WRITECTRL.write(MSC_WRITECTRL.read() | MSC_WRITECTRL_WREN);
    MSC_ADDRB.write(FLASH_BASE.wrapping_add(offset));

    let mut result = if MSC_STATUS.read() & MSC_STATUS_INVADDR != 0 {
        Err(Error::Controller)
    } else {
        MSC_WRITECMD.write(MSC_WRITECMD_ERASEPAGE);
        wait_series2_ready_ram()
    };
    if result.is_ok() {
        result = wait_series2_ready_ram();
    }

    MSC_WRITECTRL.write(MSC_WRITECTRL.read() & !MSC_WRITECTRL_WREN);
    if was_locked {
        MSC_LOCK.write(MSC_LOCK_LOCKKEY_LOCK);
    }
    result
}

/// Program `bytes` (whole words, within one page) at flash offset `offset`
/// in one burst (runs from RAM).
#[inline(never)]
#[cfg_attr(target_arch = "arm", unsafe(link_section = ".data.ram_code"))]
fn program_burst_ram(offset: u32, bytes: &[u8]) -> Result<(), Error> {
    let was_locked = MSC_STATUS.read() & MSC_STATUS_REGLOCK != 0;
    MSC_LOCK.write(MSC_LOCK_LOCKKEY_UNLOCK);
    MSC_WRITECTRL.write(MSC_WRITECTRL.read() | MSC_WRITECTRL_WREN);
    MSC_ADDRB.write(FLASH_BASE.wrapping_add(offset));

    let mut result = if MSC_STATUS.read() & MSC_STATUS_INVADDR != 0 { Err(Error::Controller) } else { Ok(()) };

    let (words, _partial) = bytes.as_chunks::<4>();
    for word in words {
        if result.is_err() {
            break;
        }
        let mut timeout = PROGRAM_TIMEOUT;
        while MSC_STATUS.read() & MSC_STATUS_WDATAREADY == 0 && timeout != 0 {
            timeout = timeout.wrapping_sub(1);
        }
        if timeout == 0 {
            result = Err(Error::Timeout);
            break;
        }
        MSC_WDATA.write(u32::from_le_bytes(*word));
    }

    MSC_WRITECMD.write(MSC_WRITECMD_WRITEEND);
    if result.is_ok() {
        result = wait_series2_ready_ram();
    }
    if result.is_ok() {
        result = wait_series2_ready_ram();
    }

    MSC_WRITECTRL.write(MSC_WRITECTRL.read() & !MSC_WRITECTRL_WREN);
    if was_locked {
        MSC_LOCK.write(MSC_LOCK_LOCKKEY_LOCK);
    }
    result
}

/// Wait until the MSC is idle; its error bits then (runs from RAM).
#[inline(never)]
#[cfg_attr(target_arch = "arm", unsafe(link_section = ".data.ram_code"))]
fn wait_series2_ready_ram() -> Result<(), Error> {
    for _attempt in 0..PROGRAM_TIMEOUT {
        let status = MSC_STATUS.read();
        if status & (MSC_STATUS_BUSY | MSC_STATUS_PENDING) == 0 {
            return if status & (MSC_STATUS_LOCKED | MSC_STATUS_INVADDR | MSC_STATUS_REGLOCK) != 0 {
                Err(Error::Controller)
            } else {
                Ok(())
            };
        }
    }
    Err(Error::Timeout)
}

#[cfg(test)]
mod tests {
    use super::{Error, FlashPartition};
    use embedded_storage::nor_flash::ReadNorFlash as _;

    type Window = FlashPartition<0x000F_4000, 0x4000>;

    #[test]
    fn partition_offsets_stay_inside_their_window() {
        assert_eq!(Window::physical_offset(0, 4), Ok(0x000F_4000), "first word");
        assert_eq!(Window::physical_offset(0x3FFC, 4), Ok(0x000F_7FFC), "last word");
        assert_eq!(Window::physical_offset(0x3FFD, 4), Err(Error::OutOfBounds), "past the end");
        assert_eq!(Window::physical_offset(u32::MAX, 1), Err(Error::OutOfBounds), "far past the end");
        // SAFETY: host test; no MSC access is issued.
        let window = unsafe { Window::new_unchecked() };
        assert_eq!(window.capacity(), 0x4000, "the window's size");
    }
}
