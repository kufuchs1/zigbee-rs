//! Memory protection with the Cortex-M33's MPU (ARMv8-M `PMSAv8`).
//!
//! An image whose interrupt handlers and vector table run from RAM
//! ([`crate::vectors`]) has code in memory the program also writes. Once the
//! start-up code has copied it there, this module's regions make it
//! read-only and executable, and every other byte of RAM read-write and
//! execute-never:
//!
//! | region | memory | access | execute |
//! |---|---|---|---|
//! | flash below the application (a resident bootloader), if any | flash | read-only | never |
//! | the application window: code, read-only data, load images | flash | read-only | yes |
//! | flash above the application (the NV journals) | flash | read-only | never |
//! | RAM below the RAM code (retained records), if any | SRAM | read-write | never |
//! | the RAM code and the vector copy (`__sram_code..__eram_code`) | SRAM | read-only | yes |
//! | RAM above them (`.data`, `.bss`, the stack) | SRAM | read-write | never |
//!
//! A stray write to a handler or a vector then faults instead of corrupting
//! it silently, a jump into data RAM (a corrupted return address or function
//! pointer) faults instead of running it, and so does a write to flash; the
//! NV journals, the only flash the program changes (through the MSC's
//! registers, never by a store), cannot run.
//!
//! # The MPU of the EFR32MG24
//!
//! The Cortex-M33 has the MPU (`__MPU_PRESENT` 1 in the device headers); its
//! number of regions is a build option of the core (0, 4, 8, 12 or 16,
//! `MPU_TYPE.DREGION`). [`program`] reads `DREGION` and leaves the MPU off
//! when it has fewer regions than the plan needs (at most [`MAX_REGIONS`],
//! six). The image runs in the Secure state (no SAU set-up): these are the
//! Secure MPU's registers.
//!
//! * Regions are `[base, limit]` with a 32-byte granule ([`GRANULE`]): the base
//!   is a multiple of 32 and the limit the last byte of a 32-byte block.
//!   Regions must not overlap: an access that hits two regions faults
//!   (`PMSAv8`). The plan's regions are disjoint by construction.
//! * Memory not in any region keeps the default memory map for privileged
//!   accesses (`MPU_CTRL.PRIVDEFENA`): the peripherals (`0x4000_0000..`), the
//!   radio's sequencer RAM (`0xA000_0000..`, external device) and the system
//!   space (`0xE000_0000..`) are execute-never there by the architecture, the
//!   DEVINFO and user-data pages (`0x0FE0_0000..`) readable. The regions only
//!   cover flash and SRAM, where the default map would let code run. The
//!   private peripheral bus (SCB, NVIC, MPU) is never checked by the MPU.
//! * Thread mode stays privileged, as the image always ran: the regions grant
//!   privileged access only (`AP` 0b00 read-write, 0b10 read-only).
//! * `MPU_CTRL.HFNMIENA` stays 0: the `HardFault` and NMI handlers run with the
//!   MPU off, so the handler that records a fault and resets cannot fault again
//!   on the regions.
//! * The memory attributes are those of the default map, so the bus sees the
//!   same memory types with the MPU on: `MAIR0` attribute 0, Normal
//!   write-through non-transient read-allocate (`0xAA`, the default map's code
//!   region `0x0000_0000..0x2000_0000`), for flash; attribute 1, Normal
//!   write-back non-transient read- and write-allocate (`0xFF`, the default
//!   map's SRAM region), for SRAM; both non-shareable (`SH` 0b00).
//! * DMA masters (the LDMA, the RADIOAES's DMA, the Secure Engine) are not
//!   checked by the CPU's MPU: their descriptors and buffers in RAM are not
//!   affected. Nor is the debugger (SWD).
//!
//! # Faults
//!
//! An access the regions forbid raises a `MemManage` fault (`CFSR.MMFSR`:
//! `IACCVIOL`, bit 0, for an instruction fetch from an execute-never
//! region; `DACCVIOL`, bit 1, for a data access, with `MMFAR` valid,
//! bit 7). An image that disables the configurable fault handlers sees it
//! escalate to the `HardFault`, with the `CFSR` bits as they were.
//!
//! # Never a protection the hardware does not hold
//!
//! [`program`] writes the regions with the MPU off, reads every register
//! back, and only then turns it on (and reads `MPU_CTRL` back). If the core
//! has too few regions or any value does not read back, the MPU stays off
//! and [`program`] says so ([`Refused`]). What follows is the image's
//! decision: the PMG24 coordinator NCP (`kufuchs1/pmg24_rust`) records a
//! fatal error and resets, it never runs without the MPU.

#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::mmio::Register;
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::asm::{dsb, isb};

/// The MPU's granule: region bases are multiples of it and limits end one
/// byte before one.
pub const GRANULE: u32 = 32;

/// The most regions a [`Plan`] programs.
pub const MAX_REGIONS: usize = 6;

/// `MPU_TYPE`.
const MPU_TYPE: u32 = 0xE000_ED90;
/// `MPU_CTRL`.
const MPU_CTRL: u32 = 0xE000_ED94;
/// `MPU_RNR`.
const MPU_RNR: u32 = 0xE000_ED98;
/// `MPU_RBAR`.
const MPU_RBAR: u32 = 0xE000_ED9C;
/// `MPU_RLAR`.
const MPU_RLAR: u32 = 0xE000_EDA0;
/// `MPU_MAIR0`.
const MPU_MAIR0: u32 = 0xE000_EDC0;

/// `MPU_TYPE.DREGION`: the number of regions, bits 15..8.
const TYPE_DREGION_SHIFT: u32 = 8;
/// The width of `MPU_TYPE.DREGION`.
const TYPE_DREGION_MASK: u32 = 0xFF;
/// `MPU_CTRL.ENABLE`.
const CTRL_ENABLE: u32 = 1 << 0_u32;
/// `MPU_CTRL.PRIVDEFENA`: the default map for privileged accesses outside
/// every region.
const CTRL_PRIVDEFENA: u32 = 1 << 2_u32;
/// The `MPU_CTRL` value of a programmed plan: on, the default map in the
/// background, `HFNMIENA` clear.
pub const CTRL: u32 = CTRL_PRIVDEFENA | CTRL_ENABLE;

/// `MPU_RBAR.XN`: execute-never.
const RBAR_XN: u32 = 1 << 0_u32;
/// `MPU_RBAR.AP` 0b10 (bits 2..1): read-only, privileged only.
const RBAR_AP_READ_ONLY: u32 = 0b10 << 1_u32;
/// `MPU_RBAR.AP` 0b00: read-write, privileged only.
const RBAR_AP_READ_WRITE: u32 = 0b00 << 1_u32;
/// `MPU_RLAR.EN`.
const RLAR_EN: u32 = 1 << 0_u32;
/// `MPU_RLAR.AttrIndx`: bits 3..1.
const RLAR_ATTR_SHIFT: u32 = 1;
/// The base and limit bits of `MPU_RBAR` and `MPU_RLAR`.
const ADDRESS_MASK: u32 = !(GRANULE - 1);

/// `MAIR0` attribute 0: Normal memory, outer and inner write-through
/// non-transient, read-allocate (the default map's code region).
const FLASH_ATTRIBUTES: u32 = 0xAA;
/// `MAIR0` attribute 1: Normal memory, outer and inner write-back
/// non-transient, read- and write-allocate (the default map's SRAM region).
const SRAM_ATTRIBUTES: u32 = 0xFF;
/// The `MPU_MAIR0` value of every plan: [`Memory::Flash`] is attribute 0,
/// [`Memory::Sram`] attribute 1.
pub const MAIR0: u32 = FLASH_ATTRIBUTES | (SRAM_ATTRIBUTES << 8_u32);

/// A byte range `start..end` of the bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    /// One past the last byte.
    end:   u32,
    /// The first byte.
    start: u32,
}

impl Span {
    /// One past the last byte.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn end(self) -> u32 { self.end }

    /// Whether `inner` lies inside this span.
    #[inline]
    #[must_use = "the span is only tested"]
    pub const fn holds(self, inner: Self) -> bool { self.start <= inner.start && inner.end <= self.end }

    /// Whether the span holds no byte.
    #[inline]
    #[must_use = "the span is only tested"]
    pub const fn is_empty(self) -> bool { self.end <= self.start }

    /// Whether both ends lie on the MPU's granule.
    #[inline]
    #[must_use = "the span is only tested"]
    pub const fn is_granular(self) -> bool { self.start.is_multiple_of(GRANULE) && self.end.is_multiple_of(GRANULE) }

    /// The bytes `start..end` (none when `end <= start`).
    #[inline]
    #[must_use = "the span is only built"]
    pub const fn new(start: u32, end: u32) -> Self { Self { end, start } }

    /// The first byte.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn start(self) -> u32 { self.start }
}

/// Where a region lies, which sets its memory attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Memory {
    /// Main flash ([`MAIR0`] attribute 0).
    Flash,
    /// SRAM ([`MAIR0`] attribute 1).
    Sram,
}

impl Memory {
    /// The region's `MAIR0` attribute index.
    const fn attribute_index(self) -> u32 {
        match self {
            Self::Flash => 0,
            Self::Sram => 1,
        }
    }
}

/// What privileged code may do with a region's data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access {
    /// Read only: a store faults.
    ReadOnly,
    /// Read and write.
    ReadWrite,
}

/// One MPU region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Region {
    /// Read only or read-write.
    pub access:  Access,
    /// Whether code may run from it.
    pub execute: bool,
    /// Flash or SRAM.
    pub memory:  Memory,
    /// Its bytes, on the granule.
    pub span:    Span,
}

impl Region {
    /// A region of `span`.
    const fn new(span: Span, memory: Memory, access: Access, execute: bool) -> Self {
        Self { access, execute, memory, span }
    }

    /// The region's `MPU_RBAR`: base, non-shareable, its access for
    /// privileged code, execute-never unless it holds code.
    #[inline]
    #[must_use = "the value is only computed"]
    pub const fn rbar(self) -> u32 {
        let access = match self.access {
            Access::ReadOnly => RBAR_AP_READ_ONLY,
            Access::ReadWrite => RBAR_AP_READ_WRITE,
        };
        let never = if self.execute { 0 } else { RBAR_XN };
        (self.span.start & ADDRESS_MASK) | access | never
    }

    /// The region's `MPU_RLAR`: its last granule, its attribute index,
    /// enabled.
    #[inline]
    #[must_use = "the value is only computed"]
    pub const fn rlar(self) -> u32 {
        (self.span.end.wrapping_sub(1) & ADDRESS_MASK) | (self.memory.attribute_index() << RLAR_ATTR_SHIFT) | RLAR_EN
    }
}

/// The image's memory, as the regions divide it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Layout {
    /// The application window in flash: its code, read-only data and load
    /// images (read-only, executable).
    pub code:     Span,
    /// The whole main flash (read-only; execute-never outside `code`).
    pub flash:    Span,
    /// The code and vector table copied into RAM (read-only, executable),
    /// inside `sram`; empty when nothing runs from RAM.
    pub ram_code: Span,
    /// The whole SRAM (read-write and execute-never outside `ram_code`).
    pub sram:     Span,
}

impl Layout {
    /// The layout of `flash`, `code`, `sram` and `ram_code`.
    #[inline]
    #[must_use = "the layout is only built"]
    pub const fn new(flash: Span, code: Span, sram: Span, ram_code: Span) -> Self {
        Self { code, flash, ram_code, sram }
    }
}

/// Why a [`Layout`] has no plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayoutError {
    /// The flash, the code window or the SRAM holds no byte.
    Empty,
    /// The code window is not inside the flash, or the RAM code not inside
    /// the SRAM.
    Outside,
    /// A boundary is not on the MPU's 32-byte granule.
    Unaligned,
}

/// The regions of a [`Layout`], disjoint and in address order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Plan {
    /// How many of `regions` are used.
    count:   usize,
    /// The regions; those from `count` on are unused.
    regions: [Region; MAX_REGIONS],
}

impl Plan {
    /// Whether the plan has no region (never: every plan covers flash and
    /// SRAM).
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn is_empty(&self) -> bool { self.count == 0 }

    /// The number of regions.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn len(&self) -> usize { self.count }

    /// The regions that protect `layout` (the table in the module
    /// documentation): every flash and SRAM byte in exactly one region,
    /// executable only in the code window and the RAM code.
    ///
    /// # Errors
    ///
    /// [`LayoutError`] when a span is empty or misplaced, or a boundary is
    /// off the granule.
    #[inline]
    pub const fn new(layout: Layout) -> Result<Self, LayoutError> {
        let Layout { code, flash, ram_code, sram } = layout;
        if flash.is_empty() || code.is_empty() || sram.is_empty() {
            return Err(LayoutError::Empty);
        }
        if !flash.holds(code) || (!ram_code.is_empty() && !sram.holds(ram_code)) {
            return Err(LayoutError::Outside);
        }
        if !flash.is_granular() || !code.is_granular() || !sram.is_granular() || !ram_code.is_granular() {
            return Err(LayoutError::Unaligned);
        }
        let mut plan =
            Self { count: 0, regions: [Region::new(flash, Memory::Flash, Access::ReadOnly, false); MAX_REGIONS] };
        plan.push(Span::new(flash.start, code.start), Memory::Flash, Access::ReadOnly, false);
        plan.push(code, Memory::Flash, Access::ReadOnly, true);
        plan.push(Span::new(code.end, flash.end), Memory::Flash, Access::ReadOnly, false);
        if ram_code.is_empty() {
            plan.push(sram, Memory::Sram, Access::ReadWrite, false);
        } else {
            plan.push(Span::new(sram.start, ram_code.start), Memory::Sram, Access::ReadWrite, false);
            plan.push(ram_code, Memory::Sram, Access::ReadOnly, true);
            plan.push(Span::new(ram_code.end, sram.end), Memory::Sram, Access::ReadWrite, false);
        }
        Ok(plan)
    }

    /// Appends the region of `span` unless it is empty. Six pushes at most,
    /// so the table never overflows.
    const fn push(&mut self, span: Span, memory: Memory, access: Access, execute: bool) {
        if span.is_empty() {
            return;
        }
        if let Some(slot) = self.regions.get_mut(self.count) {
            *slot = Region::new(span, memory, access, execute);
            self.count = self.count.saturating_add(1);
        }
    }

    /// The regions, in address order.
    #[inline]
    #[must_use = "the regions are only read"]
    pub const fn regions(&self) -> &[Region] {
        match self.regions.get(..self.count) {
            Some(regions) => regions,
            None => &[],
        }
    }

    /// The `(MPU_RBAR, MPU_RLAR)` values of region number `index`: those of
    /// the plan's region, or `(0, 0)` (disabled) past the plan.
    #[inline]
    #[must_use = "the values are only computed"]
    pub const fn registers(&self, index: usize) -> (u32, u32) {
        if index >= self.count {
            return (0, 0);
        }
        match self.regions.get(index) {
            Some(region) => (region.rbar(), region.rlar()),
            None => (0, 0),
        }
    }
}

/// Why [`program`] left the MPU off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refused {
    /// A register did not read back what was written.
    Mismatch,
    /// The MPU has fewer regions (`MPU_TYPE.DREGION`) than the plan.
    TooFewRegions {
        /// `MPU_TYPE.DREGION`.
        available: u32,
    },
}

/// Access to the MPU's registers, by bus address: the hardware on the
/// target, a model in the tests.
pub trait Registers {
    /// Orders the register writes before what follows (`DSB`, `ISB`).
    fn barrier(&mut self);
    /// Reads the register at `address`.
    fn read(&mut self, address: u32) -> u32;
    /// Writes `value` to the register at `address`.
    fn write(&mut self, address: u32, value: u32);
}

/// The MPU's registers on the chip.
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct Hardware;

#[cfg(all(target_arch = "arm", target_os = "none"))]
impl Registers for Hardware {
    fn barrier(&mut self) {
        dsb();
        isb();
    }

    fn read(&mut self, address: u32) -> u32 { Register::new(address).read() }

    fn write(&mut self, address: u32, value: u32) { Register::new(address).write(value); }
}

/// Programs `plan` into the MPU and turns it on, or leaves it off.
///
/// The MPU is turned off first; `MAIR0` and every region the MPU has are
/// written (the plan's, then the rest disabled, so nothing a bootloader
/// left stays), read back, and the MPU is turned on ([`CTRL`]) only if all
/// of it reads back as written, and `MPU_CTRL` itself too.
///
/// # Errors
///
/// [`Refused`], with the MPU off.
#[inline]
pub fn program<R>(registers: &mut R, plan: &Plan) -> Result<(), Refused>
where
    R: Registers,
{
    registers.barrier();
    registers.write(MPU_CTRL, 0);
    registers.barrier();
    let available = (registers.read(MPU_TYPE) >> TYPE_DREGION_SHIFT) & TYPE_DREGION_MASK;
    let Ok(needed) = u32::try_from(plan.len()) else {
        return Err(Refused::TooFewRegions { available });
    };
    if available < needed {
        return Err(Refused::TooFewRegions { available });
    }
    registers.write(MPU_MAIR0, MAIR0);
    for number in 0..available {
        let (base, limit) = plan.registers(number.strict_cast());
        registers.write(MPU_RNR, number);
        registers.write(MPU_RBAR, base);
        registers.write(MPU_RLAR, limit);
    }
    registers.barrier();
    let mut held = registers.read(MPU_MAIR0) == MAIR0;
    for number in 0..available {
        let expected = plan.registers(number.strict_cast());
        registers.write(MPU_RNR, number);
        let read = (registers.read(MPU_RBAR), registers.read(MPU_RLAR));
        held &= read == expected;
    }
    if !held {
        return Err(Refused::Mismatch);
    }
    registers.write(MPU_CTRL, CTRL);
    registers.barrier();
    if registers.read(MPU_CTRL) != CTRL {
        registers.write(MPU_CTRL, 0);
        registers.barrier();
        return Err(Refused::Mismatch);
    }
    Ok(())
}

/// Programs `plan` into the chip's MPU and turns it on ([`program`]), or
/// leaves it off.
///
/// # Errors
///
/// [`Refused`], with the MPU off. What follows is the caller's decision: the
/// PMG24 coordinator NCP (`kufuchs1/pmg24_rust`) records a fatal error and
/// resets, it never runs without the MPU.
///
/// # Safety
///
/// From the moment it returns `Ok`, every access the plan forbids faults:
/// the caller guarantees that the running program and every handler only
/// execute from the plan's executable regions and only write its
/// read-write regions, i.e. that the plan's [`Layout`] is the image's
/// (the RAM code already copied, nothing writing it or the vector copy
/// later, nothing executing from data RAM).
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
pub unsafe fn enable(plan: &Plan) -> Result<(), Refused> { program(&mut Hardware, plan) }

/// The image's RAM code region (`__sram_code..__eram_code`).
///
/// The handlers' code and the vector copy (`.ram_isr`, `.ram_vectors`) or,
/// with `flash-isr`, the HAL's RAM routines (`.ram_code`), up to the next
/// granule (the HAL's `efr32s2-ram-isr.x`).
#[cfg(ram_code)]
#[inline]
#[must_use = "the span is only read"]
pub fn linked_ram_code() -> Span {
    unsafe extern "C" {
        /// The start of the RAM code region.
        static __sram_code: u32;
        /// The end of the RAM code region, on the granule.
        static __eram_code: u32;
    }
    let start = u32::try_from((&raw const __sram_code).addr()).unwrap_or_default();
    let end = u32::try_from((&raw const __eram_code).addr()).unwrap_or_default();
    Span::new(start, end)
}

#[cfg(test)] mod tests;
