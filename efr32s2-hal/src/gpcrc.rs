//! The general-purpose CRC unit (GPCRC, feature `efr32mg24`).
//!
//! It computes the two CRCs the coordinator spends cycles on: the CRC-32 of
//! the NV journals (IEEE 802.3, reflected, as zlib: `zigbee-runtime`'s
//! `nv_crc`) and the CRC-CCITT of the host link (polynomial `0x1021`, not
//! reflected, initial value `0xFFFF`: the ASH frames of UG101). Both are
//! offered as streaming functions with the signature of the table CRCs they
//! are checked against (`Gpcrc::crc32_hook`, `Gpcrc::crc16_ccitt_hook`, on
//! the target),
//! which the image installs as hooks; the host tests and the simulator keep
//! the tables.
//!
//! # The unit
//!
//! `GPCRC_S` at `0x4008_8000` (`efr32mg24_gpcrc.h`), bus clock
//! `CMU_CLKEN0.GPCRC`. Its shift register is reflected (least significant
//! bit first), as GSDK's bootloader uses it for zlib's CRC-32
//! (`btl_crc32.c`: `CTRL = POLYSEL_CRC32`, `INIT` the running value,
//! `CMD = INIT`, bytes into `INPUTDATABYTE`, the running value back from
//! `DATA`). The CCITT CRC runs on the same register mirrored: the bits of
//! every input byte reversed (`CTRL.BITREVERSE`), the polynomial bit-reversed
//! in `POLY` (`0x8408`, as GSDK's `GPCRC_Init` writes it), the running value
//! bit-reversed into `INIT`, and the result read from `DATA` bits 15:0 and
//! bit-reversed in software. Every byte goes in through `INPUTDATABYTE`.
//!
//! With a 16-bit polynomial the unit's running value is 16 bits wide, in
//! bits 15:0 of `DATA`; `DATAREV` then reverses bits 15:0 only, leaving the
//! normal-order result in its low half as well (GSDK's `em_gpcrc.h` and
//! `sl_hal_gpcrc.h`, `DATAREV`; the reference manual, GPCRC "Input and Output
//! Specification"). What the upper halves of `DATA` and `DATAREV` hold in
//! 16-bit mode is not documented, so the driver drops them. An earlier
//! driver took the CCITT result from `DATAREV` bits 31:16, as if `DATAREV`
//! reversed all 32 bits in 16-bit mode too; on the documented layout that
//! misses the first CCITT known answer, so `take` refuses the unit; the
//! drivers before it had the same read and fell back silently on every input
//! path they tried. That is the likely cause of the dongle refusing the unit
//! on every boot, not yet confirmed on silicon: PMG24's fatal reset there was
//! `CrcUnitStart` or `CrcUnitRetired`, which its boot word does not tell
//! apart. Reading `DATA` makes the result independent of how wide
//! `DATAREV`'s reversal is.
//!
//! # The self-test
//!
//! [`Gpcrc::take`] checks both CRCs against known answers before anything
//! uses the unit: zlib's and CCITT's check values (`"123456789"`), erased
//! flash (2 036 bytes of `0xFF`, a child or APS record's covered bytes),
//! zeros, a byte ramp, ASH reference frames, and a streamed split. A unit
//! that misses one answer is refused ([`Error::Mismatch`]) and never used:
//! nothing in this driver stands in for it, and the image decides what a
//! refused unit means (the PMG24 NCP records a fatal reset; only an image
//! built to keep the tables, PMG24's feature `table-crc`, never takes the
//! unit). There is one input path, every byte through `INPUTDATABYTE` (as
//! GSDK's bootloader feeds it, `btl_crc32.c`), so no second path is tried
//! when the first fails.
//!
//! # Ownership
//!
//! The hooks exist only on the token of a unit that passed the self-test
//! (`Gpcrc::crc32_hook`, `Gpcrc::crc16_ccitt_hook`): no CRC reaches the
//! unit before [`Gpcrc::take`] succeeded. The unit is shared by the two
//! CRCs, which never run at the same time: both are computed in thread mode
//! only (the NV journals inside the stack's step, the ASH codec in the
//! host-link service), and each call programs the whole configuration,
//! feeds its bytes and reads the result before it returns, keeping no state
//! in the unit between calls. Thread mode is never preempted by another
//! user of the unit: a hook called from an interrupt or exception handler
//! panics before it touches the unit (a broken rule, which the image
//! records as a fatal reset), so no handler can corrupt a CRC in progress
//! and no call is ever answered by a table instead.
//!
//! # Cost
//!
//! Estimated from the bus, not measured on the dongle: a byte store to the
//! unit plus its load from RAM and the loop take about 4 cycles, against
//! about 11 cycles per byte for the 256-entry tables (measured in an
//! emulator, `zigbee-runtime` `nv_crc`); each call adds about 30 cycles of
//! set-up, which on the 1- to 3-byte ASH control frames costs a few dozen
//! cycles more than the table would.

#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::{chip::BusClock, clock::enable_bus};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::{
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::peripheral::{SCB, scb::VectActive};

/// The base address of `GPCRC_S` (`efr32mg24b220f1536im48.h`).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const BASE: u32 = 0x4008_8000;

/// `GPCRC_EN`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const EN: u32 = 0x04;
/// `GPCRC_CTRL`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL: u32 = 0x08;
/// `GPCRC_CMD`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CMD: u32 = 0x0C;
/// `GPCRC_INIT`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const INIT: u32 = 0x10;
/// `GPCRC_POLY`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const POLY: u32 = 0x14;
/// `GPCRC_INPUTDATA`: 32 bits (never written: [`INPUTDATABYTE`] only).
#[cfg(test)]
const INPUTDATA: u32 = 0x18;
/// `GPCRC_INPUTDATABYTE`: 8 bits.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const INPUTDATABYTE: u32 = 0x20;
/// `GPCRC_DATA`: the running value (bits 15:0 with a 16-bit polynomial).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const DATA: u32 = 0x24;
/// `GPCRC_DATAREV`: the running value bit-reversed, bits 31:0 with the
/// 32-bit polynomial, bits 15:0 with a 16-bit one (GSDK). Never read: the
/// driver reverses `DATA` itself (module documentation, "The unit").
#[cfg(test)]
const DATAREV: u32 = 0x28;

/// `EN.EN`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const EN_EN: u32 = 1;
/// `CTRL.POLYSEL` = `CRC16` (`CRC32` is 0).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL_POLYSEL_CRC16: u32 = 1 << 4;
/// `CTRL.BITREVERSE` = `REVERSED`: the bits of each input byte reversed.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL_BITREVERSE: u32 = 1 << 9;
/// `CMD.INIT`: load `INIT` into the running value.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CMD_INIT: u32 = 1;
/// The CCITT polynomial `0x1021`, bit-reversed for the reflected register.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CCITT_POLY_REVERSED: u32 = 0x8408;

/// The running value a CRC-32 starts from (zlib: `!crc32_update(INIT,
/// data)` is the CRC).
pub const CRC32_INIT: u32 = 0xFFFF_FFFF;
/// The running value a CRC-CCITT starts from (ASH).
pub const CRC16_INIT: u16 = 0xFFFF;

/// Set by the first [`Gpcrc::take`]; never cleared.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static TAKEN: AtomicBool = AtomicBool::new(false);

/// The known answers of the self-test: `(input, its CRC-32 as zlib, its
/// CRC-CCITT as ASH)`; the erased-flash case is [`ERASED`].
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const KNOWN_ANSWERS: [(&[u8], u32, u16); 5] = [
    (b"123456789", 0xCBF4_3926, 0x29B1),
    (&[0; 32], 0x190A_55AD, 0xF14C),
    (&RAMP, 0x2905_8C73, 0x3FBD),
    (&[0xC0], 0x4966_2D3D, 0x38BC),
    (&[0xC1, 0x02, 0x02], 0xB314_26CB, 0x9B7B),
];
/// Bytes 0..=255.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RAMP: [u8; 256] = ramp();
/// 2 036 bytes of erased flash (the covered bytes of a 2 KiB child or APS
/// record): their length, zlib's CRC-32 and CCITT's CRC.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const ERASED: (usize, u32, u16) = (2_036, 0xEE24_012E, 0x33BB);

/// Why the unit cannot be taken.
///
/// None of them leaves a substitute behind: the caller has no unit, and
/// what that means is the image's decision (the PMG24 NCP resets with a
/// fatal reason of its own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The unit computed a wrong answer in its self-test.
    Mismatch,
    /// The unit was taken before.
    Taken,
    /// Host build: there is no unit.
    Unavailable,
}

/// The unit, after its self-test passed: the only way to its hooks
/// (`Gpcrc::crc32_hook`, `Gpcrc::crc16_ccitt_hook`, on the target).
#[derive(Debug)]
pub struct Gpcrc {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

/// A CRC-CCITT hook: the running value continued over the bytes.
pub type Crc16Hook = fn(u16, &[u8]) -> u16;
/// A CRC-32 hook: the running value continued over the bytes.
pub type Crc32Hook = fn(u32, &[u8]) -> u32;

/// The registers of the unit (the target's MMIO, or a model in the host
/// tests).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
trait Bus {
    /// Read the register at `offset`.
    fn read(&mut self, offset: u32) -> u32;
    /// Write `value` to the register at `offset`.
    fn write(&mut self, offset: u32, value: u32);
}

/// The unit's registers on the target.
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct Mmio;

/// The unit behind its registers.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct Engine<B> {
    /// The registers.
    bus: B,
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl<B> Engine<B>
where
    B: Bus,
{
    /// Continue the CRC-CCITT running value `crc` over `data`.
    fn crc16(&mut self, crc: u16, data: &[u8]) -> u16 {
        self.bus.write(CTRL, CTRL_POLYSEL_CRC16 | CTRL_BITREVERSE);
        self.bus.write(POLY, CCITT_POLY_REVERSED);
        self.bus.write(INIT, u32::from(crc.reverse_bits()));
        self.bus.write(CMD, CMD_INIT);
        self.input(data);
        // Bits 15:0 hold the running value, mirrored; the upper half is not
        // documented in 16-bit mode and is dropped (module documentation,
        // "The unit").
        let [low, high, ..] = self.bus.read(DATA).to_le_bytes();
        u16::from_le_bytes([low, high]).reverse_bits()
    }

    /// Continue the CRC-32 running value `crc` over `data`.
    fn crc32(&mut self, crc: u32, data: &[u8]) -> u32 {
        self.bus.write(CTRL, 0);
        self.bus.write(INIT, crc);
        self.bus.write(CMD, CMD_INIT);
        self.input(data);
        self.bus.read(DATA)
    }

    /// Feed `data`, byte by byte.
    fn input(&mut self, data: &[u8]) {
        for byte in data {
            self.bus.write(INPUTDATABYTE, u32::from(*byte));
        }
    }

    /// Whether the engine reproduces every known answer of both CRCs.
    fn passes(&mut self) -> bool {
        let known = KNOWN_ANSWERS.iter().all(|&(input, crc32, crc16)| {
            !self.crc32(CRC32_INIT, input) == crc32 && self.crc16(CRC16_INIT, input) == crc16
        });
        let (erased_len, erased32, erased16) = ERASED;
        let erased = [0xFF_u8; 64];
        let (mut crc32, mut crc16) = (CRC32_INIT, CRC16_INIT);
        let mut left = erased_len;
        while left > 0 {
            let piece = erased.get(..left.min(erased.len())).unwrap_or_default();
            crc32 = self.crc32(crc32, piece);
            crc16 = self.crc16(crc16, piece);
            left = left.saturating_sub(piece.len());
        }
        // A streamed split at an odd offset: the running values carry over.
        let (head, tail) = b"123456789".split_at(5);
        let head32 = self.crc32(CRC32_INIT, head);
        let split32 = !self.crc32(head32, tail) == 0xCBF4_3926;
        let head16 = self.crc16(CRC16_INIT, head);
        let split16 = self.crc16(head16, tail) == 0x29B1;
        known && !crc32 == erased32 && crc16 == erased16 && split32 && split16
    }
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
impl Bus for Mmio {
    fn read(&mut self, offset: u32) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(BASE.strict_add(offset).saturating_cast());
        // SAFETY: a GPCRC register (mapped, its clock runs); only the
        // self-test, then thread-mode calls that never overlap (`unit`),
        // touch the unit.
        unsafe { address.read_volatile() }
    }

    fn write(&mut self, offset: u32, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(BASE.strict_add(offset).saturating_cast());
        // SAFETY: as in `read`.
        unsafe { address.write_volatile(value) }
    }
}

impl Gpcrc {
    /// The CRC-CCITT hook (polynomial `0x1021`, not reflected; ASH starts
    /// from [`CRC16_INIT`]): continue the running value `crc` over `data` on
    /// the unit, for every length. Panics as [`Gpcrc::crc32_hook`]'s.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    #[must_use = "the hook is only returned"]
    pub const fn crc16_ccitt_hook(&self) -> Crc16Hook { crc16_ccitt_update }

    /// The CRC-32 hook: continue the running value `crc` over `data` on the
    /// unit, for every length.
    ///
    /// IEEE 802.3, reflected, as zlib: `!hook(CRC32_INIT, data)` is zlib's
    /// CRC. The hook panics when it is called from an interrupt or exception
    /// handler (module documentation, "Ownership").
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    #[must_use = "the hook is only returned"]
    pub const fn crc32_hook(&self) -> Crc32Hook { crc32_update }

    /// Take the unit: enable its clock and run the self-test (module
    /// documentation).
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] after the first call, [`Error::Mismatch`] when the
    /// unit misses a known answer. Either way the caller has no unit and no
    /// hook; nothing stands in for it.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn take() -> Result<Self, Error> {
        if TAKEN.swap(true, Ordering::AcqRel) {
            return Err(Error::Taken);
        }
        enable_bus(BusClock::GPCRC);
        if start(Mmio) { Ok(Self { _private: () }) } else { Err(Error::Mismatch) }
    }

    /// Host build: there is no unit.
    ///
    /// # Errors
    ///
    /// Always [`Error::Unavailable`].
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    #[inline]
    pub const fn take() -> Result<Self, Error> { Err(Error::Unavailable) }
}

/// Enable the unit behind `bus` and run the self-test: whether every known
/// answer of both CRCs comes out.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn start<B>(mut bus: B) -> bool
where
    B: Bus,
{
    bus.write(EN, EN_EN);
    Engine { bus }.passes()
}

/// [`Gpcrc::crc32_hook`].
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline(never)]
fn crc32_update(crc: u32, data: &[u8]) -> u32 { unit().crc32(crc, data) }

/// [`Gpcrc::crc16_ccitt_hook`].
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline(never)]
fn crc16_ccitt_update(crc: u16, data: &[u8]) -> u16 { unit().crc16(crc, data) }

/// The unit for one call, in thread mode only.
///
/// Only a hook reaches here, and a hook exists only after the self-test
/// passed ([`Gpcrc::take`]). Thread mode is never preempted by another user
/// of the unit, so the call has it to itself; a call from a handler is a
/// broken rule and panics before it touches the unit, instead of handing
/// the CRC to a table.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn unit() -> Engine<Mmio> {
    assert!(
        SCB::vect_active() == VectActive::ThreadMode,
        "the GPCRC is used from thread mode only (efr32s2_hal::gpcrc, Ownership)"
    );
    Engine { bus: Mmio }
}

/// Bytes 0..=255.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const fn ramp() -> [u8; 256] {
    let mut bytes = [0_u8; 256];
    let mut value = 0_u8;
    let mut rest = bytes.as_mut_slice();
    while let Some((slot, tail)) = rest.split_first_mut() {
        *slot = value;
        value = value.wrapping_add(1);
        rest = tail;
    }
    bytes
}

#[cfg(test)] mod tests;
