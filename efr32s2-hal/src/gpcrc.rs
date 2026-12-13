//! The general-purpose CRC unit (GPCRC, feature `efr32mg24`).
//!
//! It computes the two CRCs the coordinator spends cycles on: the CRC-32 of
//! the NV journals (IEEE 802.3, reflected, as zlib: `zigbee-runtime`'s
//! `nv_crc`) and the CRC-CCITT of the host link (polynomial `0x1021`, not
//! reflected, initial value `0xFFFF`: the ASH frames of UG101). Both are
//! offered as streaming functions with the signature of the table CRCs they
//! stand in for ([`crc32_update`], [`crc16_ccitt_update`]), which the image
//! installs as hooks; the host tests and the simulator keep the tables.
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
//! bit-reversed into `INIT` and out of `DATAREV`. Words go in through
//! `INPUTDATA` (least significant byte first, which is the order of the
//! bytes in memory), the tail through `INPUTDATABYTE`.
//!
//! # The self-test
//!
//! [`Gpcrc::take`] checks both CRCs against known answers before anything
//! uses the unit: zlib's and CCITT's check values (`"123456789"`), erased
//! flash (2 036 bytes of `0xFF`, a child or APS record's covered bytes),
//! zeros, a byte ramp, ASH reference frames, and a streamed split. It tries
//! word input first and byte input if that fails; if neither reproduces
//! every answer, the unit is never used and both hooks answer `None` for the
//! whole run, so the callers keep their tables. The image checks the unit
//! against its own tables as well before it installs the hooks.
//!
//! # Ownership
//!
//! The unit is shared by the two CRCs, which never run at the same time:
//! both are computed in thread mode only (the NV journals inside the
//! stack's step, the ASH codec in the host-link service), and each call
//! programs the whole configuration, feeds its bytes and reads the result
//! before it returns, keeping no state in the unit between calls. A call
//! from an interrupt handler, a nested call or a short input (where the
//! table is as cheap) gets `None`, and the caller uses its table; no
//! interrupt handler uses the unit, so no handler can corrupt a CRC in
//! progress.
//!
//! # Cost
//!
//! Estimated from the bus, not measured on the dongle: a word store to the
//! unit plus its load from RAM and the loop take about 6 cycles per 4
//! bytes (1.5 cycles per byte), a byte about 4 cycles, against about 11
//! cycles per byte for the 256-entry tables (measured in an emulator,
//! `zigbee-runtime` `nv_crc`); each call adds about 30 cycles of set-up.

#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::{chip::BusClock, clock::enable_bus};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::{
    ptr,
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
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
/// `GPCRC_INPUTDATA`: 32 bits.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const INPUTDATA: u32 = 0x18;
/// `GPCRC_INPUTDATABYTE`: 8 bits.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const INPUTDATABYTE: u32 = 0x20;
/// `GPCRC_DATA`: the running value.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const DATA: u32 = 0x24;
/// `GPCRC_DATAREV`: the running value, bit-reversed.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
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

/// Inputs shorter than this go to the caller's table.
///
/// The unit's set-up (about 30 cycles) costs as much as the table on a few
/// bytes. ASH's short control frames stay on the table; data frames and NV
/// records take the unit.
pub const MIN_LEN: usize = 16;

/// The running value a CRC-32 starts from (zlib: `!crc32_update(INIT,
/// data)` is the CRC).
pub const CRC32_INIT: u32 = 0xFFFF_FFFF;
/// The running value a CRC-CCITT starts from (ASH).
pub const CRC16_INIT: u16 = 0xFFFF;

/// [`FEED`]: the unit was not taken, or failed its self-test.
#[cfg(all(target_arch = "arm", target_os = "none"))]
const FEED_NONE: u8 = 0;
/// [`FEED`]: words through `INPUTDATA`, the tail as bytes.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const FEED_WORDS: u8 = 1;
/// [`FEED`]: every byte through `INPUTDATABYTE`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const FEED_BYTES: u8 = 2;

/// How the unit takes its input, once [`Gpcrc::take`] passed; never
/// changes after that.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static FEED: AtomicU8 = AtomicU8::new(FEED_NONE);
/// A call is using the unit (a nested call takes the table).
#[cfg(all(target_arch = "arm", target_os = "none"))]
static BUSY: AtomicBool = AtomicBool::new(false);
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

/// Why the unit is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The unit computed a wrong answer in its self-test, with word and with
    /// byte input: the tables stay in use.
    Mismatch,
    /// The unit was taken before.
    Taken,
    /// Host build: there is no unit.
    Unavailable,
}

/// The unit, after its self-test passed: the hooks [`crc32_update`] and
/// [`crc16_ccitt_update`] use it from then on.
#[derive(Debug)]
pub struct Gpcrc {
    /// Keeps the token from being built outside the crate.
    _private: (),
}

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

/// The unit with its input mode.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct Engine<B> {
    /// The registers.
    bus:  B,
    /// [`FEED_WORDS`] or [`FEED_BYTES`].
    feed: u8,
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
        let [_, _, low, high] = self.bus.read(DATAREV).to_le_bytes();
        u16::from_le_bytes([low, high])
    }

    /// Continue the CRC-32 running value `crc` over `data`.
    fn crc32(&mut self, crc: u32, data: &[u8]) -> u32 {
        self.bus.write(CTRL, 0);
        self.bus.write(INIT, crc);
        self.bus.write(CMD, CMD_INIT);
        self.input(data);
        self.bus.read(DATA)
    }

    /// Feed `data` in the engine's input mode.
    fn input(&mut self, data: &[u8]) {
        let (words, tail) = if self.feed == FEED_WORDS { data.as_chunks::<4>() } else { (&[][..], data) };
        for word in words {
            self.bus.write(INPUTDATA, u32::from_le_bytes(*word));
        }
        for byte in tail {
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
        // SAFETY: a GPCRC register (mapped, its clock runs); only the call
        // that holds `BUSY`, or the self-test before any call, touches the
        // unit.
        unsafe { address.read_volatile() }
    }

    fn write(&mut self, offset: u32, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(BASE.strict_add(offset).saturating_cast());
        // SAFETY: as in `read`.
        unsafe { address.write_volatile(value) }
    }
}

impl Gpcrc {
    /// Take the unit: enable its clock, run the self-test (module
    /// documentation) with word input, then with byte input, and keep the
    /// first that passes for the run.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] after the first call, [`Error::Mismatch`] when the
    /// unit fails its self-test with both input modes (the hooks then answer
    /// `None` for the whole run).
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn take() -> Result<Self, Error> {
        if TAKEN.swap(true, Ordering::AcqRel) {
            return Err(Error::Taken);
        }
        enable_bus(BusClock::GPCRC);
        let feed = start(Mmio).ok_or(Error::Mismatch)?;
        FEED.store(feed, Ordering::Release);
        Ok(Self { _private: () })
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

/// Enable the unit behind `bus` and find the input mode that passes the
/// self-test (`None`: neither does).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn start<B>(mut bus: B) -> Option<u8>
where
    B: Bus,
{
    bus.write(EN, EN_EN);
    let mut engine = Engine { bus, feed: FEED_WORDS };
    [FEED_WORDS, FEED_BYTES].into_iter().find(|&feed| {
        engine.feed = feed;
        engine.passes()
    })
}

/// Continue the CRC-32 running value `crc` over `data` on the unit.
///
/// IEEE 802.3, reflected, as zlib: `!crc32_update(CRC32_INIT, data)` is
/// zlib's CRC. `None` when the caller must use its table: the unit is not
/// taken or failed its self-test, the call comes from an interrupt handler
/// or while another call uses the unit, or `data` is shorter than
/// [`MIN_LEN`].
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the checksum is only computed"]
pub fn crc32_update(crc: u32, data: &[u8]) -> Option<u32> { with_unit(data, |engine| engine.crc32(crc, data)) }

/// Host build: there is no unit; the caller uses its table.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
#[must_use = "the checksum is only computed"]
pub const fn crc32_update(_crc: u32, _data: &[u8]) -> Option<u32> { None }

/// Continue the CRC-CCITT (polynomial `0x1021`, not reflected; ASH starts
/// from [`CRC16_INIT`]) running value `crc` over `data` on the unit. `None`
/// as for [`crc32_update`].
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the checksum is only computed"]
pub fn crc16_ccitt_update(crc: u16, data: &[u8]) -> Option<u16> { with_unit(data, |engine| engine.crc16(crc, data)) }

/// Host build: there is no unit; the caller uses its table.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
#[must_use = "the checksum is only computed"]
pub const fn crc16_ccitt_update(_crc: u16, _data: &[u8]) -> Option<u16> { None }

/// Run `compute` on the unit for `data` if the module's rules allow it.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn with_unit<T>(data: &[u8], compute: impl FnOnce(&mut Engine<Mmio>) -> T) -> Option<T> {
    let feed = FEED.load(Ordering::Acquire);
    if feed == FEED_NONE || data.len() < MIN_LEN || SCB::vect_active() != VectActive::ThreadMode {
        return None;
    }
    if BUSY.swap(true, Ordering::Acquire) {
        return None;
    }
    let result = compute(&mut Engine { bus: Mmio, feed });
    BUSY.store(false, Ordering::Release);
    Some(result)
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
