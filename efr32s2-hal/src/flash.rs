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
//!
//! # No DMA
//!
//! The LDMA could feed `MSC_WDATA` (GSDK `MSC_WriteWordDma`, request
//! `LDMAXBAR_CH_REQSEL_SIGSEL_MSCWDATA`) or copy records, but neither helps
//! here: the task waits for every operation (it verifies each burst before
//! it goes on), so a DMA transfer only replaces the CPU's own wait. A word
//! takes the MSC about 10 us to program against some 10 cycles (0.3 us) of
//! the CPU's to hand it over; with the handlers in RAM a handler that runs
//! during a CPU-fed burst only pauses the burst for its own run time (tens
//! of microseconds; `STATUS.TIMEOUT` then starts the next word as a new
//! burst, as above). A RAM-to-RAM or flash-to-RAM copy by the LDMA moves a
//! word in about the bus cycles `memcpy`'s word loop takes, plus its set-up,
//! so no record size (a 2 KiB child or APS record copies in about 40 us
//! either way) makes it faster while the task waits. Channels 0 and 1 stay
//! the host link's only DMA users.
//!
//! # The radio's Imm-Ack
//!
//! An erase or a program burst holds every instruction and data fetch from
//! flash until the MSC is done (milliseconds; interrupts stay enabled).
//! With `isr-ack` the radio sends its Imm-Acks from the `FRC` and `TIMER0`
//! handlers. Two lines of defence keep them on time:
//!
//! 1. The handlers and the vector table are in RAM (the default with `rt`,
//!    [`crate::vectors`]): the radio, host-link and time-base handlers keep
//!    running through the operation, and an ACK chain that is in flight or
//!    starts meanwhile completes on time. The only handler of theirs in flash,
//!    the deferred wake (`SW0`, `waker`), is masked for the operation
//!    (`BASEPRI`, [`crate::vectors::MSC_BASEPRI`]); the task it wakes is the
//!    one running the operation.
//! 2. Each operation first waits, interrupts on, until the radio's ACK path is
//!    quiet ([`crate::radio::ack_idle`]), at most 6 ms; it then checks again
//!    with interrupts masked and issues the MSC command before it unmasks them,
//!    so no ACK can start in between. With the handlers in RAM this gate no
//!    longer protects anything that runs, but it costs at most the rest of one
//!    ACK chain and keeps the guarantee for a handler path that is not in RAM:
//!    the image with the feature `flash-isr` (today's flash-resident handlers,
//!    an A/B fallback), where frames that complete during the operation are
//!    also aged from its start and left unacknowledged (the sender retries)
//!    instead of being acknowledged late.

#[cfg(feature = "efr32mg24")]
use crate::chip::FLASH_SIZE;
#[cfg(ram_isr)] use crate::vectors::MSC_BASEPRI;
use crate::{chip::FLASH_BASE, delay::Deadline, mmio::Register, radio};
use core::{hint, ptr};
#[cfg(ram_isr)] use cortex_m::register::basepri;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::{interrupt, register::primask};
use embedded_storage::nor_flash::{ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash};

/// `CPSIE I` inside a RAM-resident MSC routine: written in place, so no
/// flash code runs once the MSC is busy.
macro_rules! unmask_interrupts_in_ram {
    () => {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        // SAFETY: ends the masked section `mask_when` opened with interrupts
        // enabled before it (the caller passed `unmask`); no memory is
        // touched.
        unsafe {
            core::arch::asm!("cpsie i", options(nostack, preserves_flags));
        }
    };
}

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
/// Longest wait for the radio's interrupt Imm-Ack path to go quiet before an
/// MSC operation ([`radio::ack_idle`]): a maximum-length frame still
/// arriving (4.3 ms), its turnaround and ACK (0.5 ms) and the receiver's
/// restart. The operation then starts anyway.
const RADIO_QUIET_US: u32 = 6_000;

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
pub struct Flash {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// Page-aligned window `[START, START + SIZE)` of the internal flash.
///
/// Offsets are relative to `START` and every access is bounds-checked, so
/// a journal bound to one partition cannot reach the bootloader, the
/// application or another product partition. Products mint partitions from
/// the unique [`Flash`] handle (see [`Self::new_unchecked`]).
pub struct Partition<const START: u32, const SIZE: usize> {
    /// The flash handle the partition was minted from.
    flash: Flash,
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

impl Flash {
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

impl ErrorType for Flash {
    type Error = Error;
}

impl ReadNorFlash for Flash {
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

impl NorFlash for Flash {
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
            radio_quiet(|unmask| erase_page_ram(page, unmask))?;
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
            radio_quiet(|unmask| program_burst_ram(address, burst, unmask))?;
            verify(address, burst)?;
            address = address.strict_add(burst.len().saturating_cast());
            remaining = rest;
        }
        Ok(())
    }
}

impl<const START: u32, const SIZE: usize> Partition<START, SIZE> {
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
    /// partitions minted from one [`Flash`] are pairwise disjoint.
    #[inline]
    #[must_use = "the partition is only minted"]
    pub const unsafe fn new_unchecked() -> Self {
        let () = Self::VALID;
        Self { flash: Flash::new() }
    }

    /// The flash offset of partition offset `offset`, if
    /// `[offset, offset + length)` is inside the partition.
    fn physical_offset(offset: u32, length: usize) -> Result<u32, Error> {
        offset.saturating_cast::<usize>().checked_add(length).filter(|end| *end <= SIZE).ok_or(Error::OutOfBounds)?;
        START.checked_add(offset).ok_or(Error::OutOfBounds)
    }
}

impl<const START: u32, const SIZE: usize> ErrorType for Partition<START, SIZE> {
    type Error = Error;
}

impl<const START: u32, const SIZE: usize> ReadNorFlash for Partition<START, SIZE> {
    const READ_SIZE: usize = Flash::READ_SIZE;

    #[inline]
    fn capacity(&self) -> usize { SIZE }

    #[inline]
    fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.flash.read(Self::physical_offset(offset, bytes.len())?, bytes)
    }
}

impl<const START: u32, const SIZE: usize> NorFlash for Partition<START, SIZE> {
    const ERASE_SIZE: usize = Flash::ERASE_SIZE;
    const WRITE_SIZE: usize = Flash::WRITE_SIZE;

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

/// Run the MSC operation `operation` once the radio's Imm-Ack path is quiet
/// (see the module documentation): wait for [`radio::ack_idle`] with
/// interrupts on, at most [`RADIO_QUIET_US`], then mask interrupts and hand
/// `operation` whether to unmask them once its MSC command is issued
/// (`false` when the caller had them masked already). Frames that complete
/// during the operation are aged from its start.
fn radio_quiet<T>(operation: impl FnOnce(bool) -> T) -> T {
    let unmask = mask_when(radio::ack_idle, RADIO_QUIET_US);
    radio::msc_stall_begin();
    #[cfg(ram_isr)]
    let deferred = mask_deferred_wake();
    let result = operation(unmask);
    // The operation unmasks after its command; an early return (a refused
    // address) has not.
    restore_interrupts(unmask);
    #[cfg(ram_isr)]
    restore_deferred_wake(deferred);
    radio::msc_stall_end();
    result
}

/// Mask the deferred wake (`SW0`, in flash) for an MSC operation: raise
/// `BASEPRI` to [`crate::vectors::MSC_BASEPRI`], so only the handlers in
/// RAM (priority 0) run. The previous `BASEPRI`.
#[cfg(ram_isr)]
fn mask_deferred_wake() -> u8 {
    let previous = basepri::read();
    // SAFETY: raising `BASEPRI` only defers handlers below priority 0 until
    // [`restore_deferred_wake`]; no critical section relies on them running.
    unsafe { basepri::write(MSC_BASEPRI) }
    previous
}

/// Restore the `BASEPRI` [`mask_deferred_wake`] found; a deferred wake
/// pended meanwhile runs now.
#[cfg(ram_isr)]
fn restore_deferred_wake(previous: u8) {
    // SAFETY: the value `mask_deferred_wake` read; the MSC is idle again.
    unsafe { basepri::write(previous) }
}

/// Mask interrupts once `idle` holds, checked with interrupts masked, or
/// once `bound_us` passed; spin with interrupts enabled in between, so the
/// radio's handlers finish what they do. Whether interrupts were enabled
/// before (a caller that masked them cannot wait for handlers: it gets them
/// masked at once).
fn mask_when(mut idle: impl FnMut() -> bool, bound_us: u32) -> bool {
    let deadline = Deadline::after_us(bound_us);
    loop {
        let enabled = disable_interrupts();
        if !enabled || idle() || deadline.expired() {
            return enabled;
        }
        restore_interrupts(enabled);
        hint::spin_loop();
    }
}

/// Mask interrupts (PRIMASK); whether they were enabled before.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn disable_interrupts() -> bool {
    let active = primask::read().is_active();
    interrupt::disable();
    active
}

/// Off the target there are no interrupts to mask: report them enabled, so
/// the host tests run the wait of [`mask_when`].
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn disable_interrupts() -> bool { true }

/// Unmask interrupts again if [`disable_interrupts`] found them enabled.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn restore_interrupts(was_active: bool) {
    if was_active {
        // SAFETY: interrupts were enabled when `disable_interrupts` masked
        // them; this ends that masked section and no other.
        unsafe { interrupt::enable() }
    }
}

/// Off the target there are no interrupts to unmask.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn restore_interrupts(_was_active: bool) {}

/// Read back a programmed burst.
fn verify(offset: u32, bytes: &[u8]) -> Result<(), Error> {
    let matches = bytes.iter().zip(FLASH_BASE.strict_add(offset)..).all(|(&expected, address)| {
        // SAFETY: the burst was validated against the flash size and has
        // just been programmed.
        unsafe { read_byte(address) == expected }
    });
    if matches { Ok(()) } else { Err(Error::Controller) }
}

/// Erase the page at flash offset `offset` (runs from RAM). With `unmask`,
/// interrupts are unmasked right after the erase command ([`radio_quiet`]).
#[inline(never)]
#[cfg_attr(ram_code, unsafe(link_section = ".ram_code"))]
#[cfg_attr(all(target_arch = "arm", not(ram_code)), unsafe(link_section = ".data.ram_code"))]
fn erase_page_ram(offset: u32, unmask: bool) -> Result<(), Error> {
    let was_locked = MSC_STATUS.read() & MSC_STATUS_REGLOCK != 0;
    MSC_LOCK.write(MSC_LOCK_LOCKKEY_UNLOCK);
    MSC_WRITECTRL.write(MSC_WRITECTRL.read() | MSC_WRITECTRL_WREN);
    MSC_ADDRB.write(FLASH_BASE.wrapping_add(offset));

    let mut result = if MSC_STATUS.read() & MSC_STATUS_INVADDR != 0 {
        Err(Error::Controller)
    } else {
        MSC_WRITECMD.write(MSC_WRITECMD_ERASEPAGE);
        if unmask {
            unmask_interrupts_in_ram!();
        }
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
/// in one burst (runs from RAM). With `unmask`, interrupts are unmasked
/// right after the first word started the burst ([`radio_quiet`]).
#[inline(never)]
#[cfg_attr(ram_code, unsafe(link_section = ".ram_code"))]
#[cfg_attr(all(target_arch = "arm", not(ram_code)), unsafe(link_section = ".data.ram_code"))]
fn program_burst_ram(offset: u32, bytes: &[u8], unmask: bool) -> Result<(), Error> {
    let was_locked = MSC_STATUS.read() & MSC_STATUS_REGLOCK != 0;
    MSC_LOCK.write(MSC_LOCK_LOCKKEY_UNLOCK);
    MSC_WRITECTRL.write(MSC_WRITECTRL.read() | MSC_WRITECTRL_WREN);
    MSC_ADDRB.write(FLASH_BASE.wrapping_add(offset));

    let mut result = if MSC_STATUS.read() & MSC_STATUS_INVADDR != 0 { Err(Error::Controller) } else { Ok(()) };

    let (words, _partial) = bytes.as_chunks::<4>();
    let mut masked = unmask;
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
        if masked {
            unmask_interrupts_in_ram!();
            masked = false;
        }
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
#[cfg_attr(ram_code, unsafe(link_section = ".ram_code"))]
#[cfg_attr(all(target_arch = "arm", not(ram_code)), unsafe(link_section = ".data.ram_code"))]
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
    use super::{Error, Partition, RADIO_QUIET_US, mask_when, radio, radio_quiet};
    use crate::delay::{Deadline, cycles_to_us};
    use embedded_storage::nor_flash::ReadNorFlash as _;

    type Window = Partition<0x000F_4000, 0x4000>;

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

    #[test]
    fn an_msc_operation_waits_for_the_ack_path_to_go_quiet() {
        // An ACK in flight for three checks: the operation starts at the
        // fourth, with interrupts masked (to be unmasked after its command).
        let mut busy = 3_u32;
        let mut checks = 0_u32;
        let unmask = mask_when(
            || {
                checks += 1;
                busy = busy.saturating_sub(1);
                busy == 0
            },
            RADIO_QUIET_US,
        );
        assert!(unmask, "the caller had interrupts enabled");
        assert_eq!(checks, 3);
        // Quiet at once: one check.
        checks = 0;
        assert!(mask_when(
            || {
                checks += 1;
                true
            },
            RADIO_QUIET_US
        ));
        assert_eq!(checks, 1);
    }

    #[test]
    fn a_radio_that_never_goes_quiet_delays_the_operation_by_the_bound_only() {
        let waited = Deadline::after_us(0);
        let mut checks = 0_u32;
        assert!(mask_when(
            || {
                checks += 1;
                false
            },
            RADIO_QUIET_US
        ));
        let elapsed = cycles_to_us(waited.elapsed_cycles());
        assert!(elapsed >= RADIO_QUIET_US, "waited the bound: {elapsed} us");
        assert!(elapsed < RADIO_QUIET_US * 2, "and not much longer: {elapsed} us");
        assert!(checks > 1, "checked while waiting");
    }

    #[test]
    fn the_operation_runs_once_with_the_unmask_flag() {
        // The host radio is never up: its ACK path is quiet.
        assert!(radio::ack_idle());
        let mut runs = 0_u32;
        let result = radio_quiet(|unmask| {
            runs += 1;
            assert!(unmask, "the operation unmasks after its command");
            Ok::<u32, Error>(7)
        });
        assert_eq!((result, runs), (Ok(7), 1));
    }
}
