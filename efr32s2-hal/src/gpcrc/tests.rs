//! The GPCRC driver against a model of the unit: a reflected shift
//! register with the register interface of `efr32mg24_gpcrc.h`, checked
//! bit for bit against zlib's CRC-32 and UG101's CRC-CCITT computed bit by
//! bit here.
//!
//! The model follows what GSDK and the reference manual document and
//! nothing more. With a 16-bit polynomial the running value is 16 bits wide,
//! in bits 15:0 of `DATA`, and `DATAREV` reverses bits 15:0 only (`em_gpcrc.h`
//! and `sl_hal_gpcrc.h`, `DATAREV`), so the normal-order result is in its low
//! half; `CMD.INIT` copies the 32-bit `INIT` to the running value (reference
//! manual, GPCRC "Initialization"). What the upper halves of `DATA` and
//! `DATAREV` hold in 16-bit mode is not documented: the model can fill them
//! with noise, and it can reverse all 32 bits of `DATAREV` instead, so the
//! driver is checked against every unit the documentation allows. An earlier
//! model only reversed all 32 bits, which let a driver reading the CCITT
//! result from `DATAREV` bits 31:16 pass here and fail on a unit that works
//! as documented.

extern crate alloc;
extern crate std;

use super::{
    Bus,
    CMD,
    CMD_INIT,
    CRC16_INIT,
    CRC32_INIT,
    CTRL,
    CTRL_BITREVERSE,
    CTRL_POLYSEL_CRC16,
    DATA,
    DATAREV,
    EN,
    EN_EN,
    ERASED,
    Engine,
    INIT,
    INPUTDATA,
    INPUTDATABYTE,
    KNOWN_ANSWERS,
    POLY,
    start,
};
use alloc::vec::Vec;
use core::iter;

/// The upper half of `DATA` (and of `DATAREV` read as [`Datarev::Low16`])
/// with a 16-bit polynomial, which no document gives: zeros, or noise.
const UPPER_HALVES: [u16; 2] = [0, 0x5A3C];

/// How a model departs from the unit as documented: the faults the
/// self-test must catch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quirk {
    /// `INPUTDATABYTE` shifts the byte with its lowest bit flipped, while
    /// `INPUTDATA` works: the input path the driver uses is broken.
    ByteInputBroken,
    /// `CTRL.BITREVERSE` has no effect: the CCITT CRC is wrong.
    NoBitReverse,
    /// As documented.
    None,
}

/// What `DATAREV` holds with a 16-bit polynomial.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Datarev {
    /// All 32 bits of `DATA` reversed: the result in bits 31:16 (not
    /// documented; the reading an earlier model took).
    Full32,
    /// As GSDK documents it: bits 15:0 of `DATA` reversed, in bits 15:0.
    Low16,
}

/// The unit: a 32- or 16-bit reflected register.
struct Model {
    /// `CTRL`.
    ctrl:          u32,
    /// What `DATAREV` holds with a 16-bit polynomial.
    datarev:       Datarev,
    /// Reads of `DATAREV`.
    datarev_reads: usize,
    /// `EN`.
    enabled:       bool,
    /// `INIT`.
    init:          u32,
    /// `POLY` (16-bit mode).
    poly:          u32,
    /// The model's fault.
    quirk:         Quirk,
    /// Register accesses the driver made that the unit does not have.
    unexpected:    usize,
    /// The upper half of `DATA` in 16-bit mode (not documented).
    upper:         u16,
    /// The running value (bits 15:0 with a 16-bit polynomial).
    value:         u32,
    /// Writes to `INPUTDATA`, the word input the driver never uses.
    word_input:    usize,
    /// Register writes so far.
    writes:        usize,
}

impl Model {
    /// Whether a 16-bit polynomial is selected.
    const fn crc16(&self) -> bool { self.ctrl & CTRL_POLYSEL_CRC16 != 0 }

    /// `DATA` as the bus reads it.
    fn data(&self) -> u32 {
        if self.crc16() { (u32::from(self.upper) << 16_u32) | (self.value & 0xFFFF) } else { self.value }
    }

    /// `DATAREV` as the bus reads it.
    fn data_reversed(&self) -> u32 {
        let data = self.data();
        if !self.crc16() || self.datarev == Datarev::Full32 {
            return data.reverse_bits();
        }
        let [low, high, ..] = data.to_le_bytes();
        (u32::from(self.upper) << 16_u32) | u32::from(u16::from_le_bytes([low, high]).reverse_bits())
    }

    /// The unit as documented, with zeros in the undocumented upper halves.
    const fn new(quirk: Quirk) -> Self { Self::with(quirk, Datarev::Low16, 0) }

    /// Shift `byte` through the register, least significant bit first; a
    /// 16-bit polynomial shifts bits 15:0 only.
    fn shift(&mut self, input: u8) {
        let reverse = self.ctrl & CTRL_BITREVERSE != 0 && self.quirk != Quirk::NoBitReverse;
        let byte = if reverse { input.reverse_bits() } else { input };
        let (polynomial, mask) = if self.crc16() { (self.poly & 0xFFFF, 0xFFFF) } else { (0xEDB8_8320, u32::MAX) };
        let mut value = (self.value ^ u32::from(byte)) & mask;
        for _ in 0..8_u8 {
            value = if value & 1 != 0 { (value >> 1_u32) ^ polynomial } else { value >> 1_u32 };
        }
        self.value = (self.value & !mask) | value;
    }

    /// The unit with `datarev` and `upper` in the undocumented upper halves.
    const fn with(quirk: Quirk, datarev: Datarev, upper: u16) -> Self {
        Self {
            ctrl: 0,
            datarev,
            datarev_reads: 0,
            enabled: false,
            init: 0,
            poly: 0,
            quirk,
            unexpected: 0,
            upper,
            value: 0,
            word_input: 0,
            writes: 0,
        }
    }
}

impl Bus for &mut Model {
    fn read(&mut self, offset: u32) -> u32 {
        assert!(self.enabled, "read before EN");
        match offset {
            DATA => self.data(),
            DATAREV => {
                self.datarev_reads = self.datarev_reads.strict_add(1);
                self.data_reversed()
            },
            _ => {
                self.unexpected = self.unexpected.strict_add(1);
                0
            },
        }
    }

    fn write(&mut self, offset: u32, value: u32) {
        self.writes = self.writes.strict_add(1);
        if offset == EN {
            self.enabled = value & EN_EN != 0;
            return;
        }
        assert!(self.enabled, "write before EN");
        match offset {
            CTRL => self.ctrl = value,
            POLY => self.poly = value,
            INIT => self.init = value,
            // The 32-bit INIT, unmasked (reference manual, "Initialization").
            CMD if value & CMD_INIT != 0 => self.value = self.init,
            INPUTDATA => {
                self.word_input = self.word_input.strict_add(1);
                for byte in value.to_le_bytes() {
                    self.shift(byte);
                }
            },
            INPUTDATABYTE => {
                let [byte, ..] = value.to_le_bytes();
                self.shift(if self.quirk == Quirk::ByteInputBroken { byte ^ 1 } else { byte });
            },
            _ => self.unexpected = self.unexpected.strict_add(1),
        }
    }
}

/// zlib's CRC-32, bit by bit.
fn zlib(data: &[u8]) -> u32 { !zlib_update(CRC32_INIT, data) }

/// The CRC-32 running value, bit by bit.
fn zlib_update(mut crc: u32, data: &[u8]) -> u32 {
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8_u8 {
            crc = if crc & 1 != 0 { (crc >> 1_u32) ^ 0xEDB8_8320 } else { crc >> 1_u32 };
        }
    }
    crc
}

/// UG101's CRC-CCITT running value, bit by bit (not reflected).
fn ccitt_update(mut crc: u16, data: &[u8]) -> u16 {
    for byte in data {
        crc ^= u16::from(*byte) << 8_u16;
        for _ in 0..8_u8 {
            crc = if crc & 0x8000 != 0 { (crc << 1_u16) ^ 0x1021 } else { crc << 1_u16 };
        }
    }
    crc
}

/// Deterministic pseudo-random bytes (xorshift32).
fn noise(len: usize, mut state: u32) -> Vec<u8> {
    iter::repeat_with(|| {
        state ^= state << 13_u32;
        state ^= state >> 17_u32;
        state ^= state << 5_u32;
        state.to_le_bytes()[0]
    })
    .take(len)
    .collect()
}

#[test]
fn the_known_answers_are_zlib_and_ccitt() {
    for &(input, crc32, crc16) in &KNOWN_ANSWERS {
        assert_eq!(zlib(input), crc32, "zlib of {input:02X?}");
        assert_eq!(ccitt_update(CRC16_INIT, input), crc16, "CCITT of {input:02X?}");
    }
    let (len, crc32, crc16) = ERASED;
    let erased = alloc::vec![0xFF_u8; len];
    assert_eq!(zlib(&erased), crc32);
    assert_eq!(ccitt_update(CRC16_INIT, &erased), crc16);
    assert_eq!(ccitt_update(CRC16_INIT, b"123456789"), 0x29B1, "CRC-16/CCITT-FALSE check value");
    assert_eq!(zlib(b"123456789"), 0xCBF4_3926, "zlib check value");
}

/// The model lays out a 16-bit result as GSDK documents it: after
/// CRC-CCITT("123456789") from `0xFFFF` (`0x29B1`), `DATA` bits 15:0 hold it
/// mirrored (`0x8D94`) and `DATAREV` holds it in normal order in bits 15:0
/// (`0x0000_29B1`), not in bits 31:16. These are also the raw values to
/// expect from the unit on the dongle.
#[test]
fn the_model_puts_a_16_bit_result_in_the_low_halves() {
    assert_eq!(ccitt_check_value(Model::new(Quirk::None)), (0x0000_8D94, 0x0000_29B1));
    assert_eq!(
        ccitt_check_value(Model::with(Quirk::None, Datarev::Full32, 0)),
        (0x0000_8D94, 0x29B1_0000),
        "the undocumented reading"
    );
}

/// `DATA` and `DATAREV` after CRC-CCITT("123456789") from `0xFFFF`, fed to
/// `model` register by register.
fn ccitt_check_value(mut model: Model) -> (u32, u32) {
    let mut bus = &mut model;
    bus.write(EN, EN_EN);
    bus.write(CTRL, CTRL_POLYSEL_CRC16 | CTRL_BITREVERSE);
    bus.write(POLY, 0x8408);
    bus.write(INIT, 0xFFFF);
    bus.write(CMD, CMD_INIT);
    for byte in b"123456789" {
        bus.write(INPUTDATABYTE, u32::from(*byte));
    }
    (bus.read(DATA), bus.read(DATAREV))
}

/// The driver passes on every unit the documentation allows: `DATAREV`
/// reversing bits 15:0 (as documented) or all 32, zeros or noise in the
/// undocumented upper halves; it takes the CCITT result from `DATA` and
/// never reads `DATAREV`.
#[test]
fn the_driver_does_not_depend_on_undocumented_bits() {
    let data = noise(600, 0x0BAD_CAFE);
    for datarev in [Datarev::Low16, Datarev::Full32] {
        for upper in UPPER_HALVES {
            let mut model = Model::with(Quirk::None, datarev, upper);
            assert!(start(&mut model), "{datarev:?}, upper half {upper:#06X}");
            let mut engine = Engine { bus: &mut model };
            for len in [0, 1, 3, 9, 64, 600] {
                let input = data.get(..len).unwrap_or_default();
                assert_eq!(engine.crc16(CRC16_INIT, input), ccitt_update(CRC16_INIT, input), "{datarev:?}, {len}");
                assert_eq!(engine.crc16(0x1234, input), ccitt_update(0x1234, input), "{datarev:?}, {len} from 0x1234");
                assert_eq!(engine.crc32(CRC32_INIT, input), zlib_update(CRC32_INIT, input), "{datarev:?}, {len}");
            }
            assert_eq!(model.datarev_reads, 0, "the result comes from DATA");
            assert_eq!(model.unexpected, 0, "only the unit's registers");
        }
    }
}

#[test]
fn a_unit_as_documented_passes_on_byte_input_alone() {
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model));
    assert!(model.enabled);
    assert_eq!(model.word_input, 0, "the self-test never writes INPUTDATA");
    assert_eq!(model.unexpected, 0, "only the unit's registers");
}

/// A unit whose byte input is broken fails, even though its word input
/// would pass: there is one input path, and no second one is tried when it
/// fails (an earlier driver tried word input, then byte input, and kept
/// whichever passed, silently).
#[test]
fn a_broken_input_path_is_not_replaced_by_another() {
    let mut model = Model::new(Quirk::ByteInputBroken);
    assert!(!start(&mut model), "the unit is refused");
    assert_eq!(model.word_input, 0, "word input is never tried");
}

#[test]
fn a_unit_that_computes_a_wrong_crc_is_refused() {
    let mut model = Model::new(Quirk::NoBitReverse);
    assert!(!start(&mut model), "nothing stands in for it");
}

/// Every length up to a 4 KiB Trust Center slot plus a little, at every
/// alignment of the start, on random data, erased flash and zeros: the
/// unit's CRCs are zlib's and UG101's bit for bit, the 1- to 3-byte ASH
/// control frames included (the unit computes every length).
#[test]
fn both_crcs_are_bit_identical_to_the_references_on_every_length() {
    let random = noise(4200, 0x1234_5678);
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model));
    let mut engine = Engine { bus: &mut model };
    for len in (0..=300).chain([1012, 2036, 2048, 4084, 4096]) {
        for offset in 0..4_usize {
            let data = random.get(offset..offset.strict_add(len)).unwrap_or_default();
            assert_eq!(engine.crc32(CRC32_INIT, data), zlib_update(CRC32_INIT, data), "CRC-32, {len} at +{offset}");
            assert_eq!(engine.crc16(CRC16_INIT, data), ccitt_update(CRC16_INIT, data), "CCITT, {len} at +{offset}");
        }
    }
    for fill in [0x00_u8, 0xFF, 0x7E] {
        let data = alloc::vec![fill; 4096];
        for len in [1, 3, 16, 259, 2036, 4084] {
            let covered = data.get(..len).unwrap_or_default();
            assert_eq!(engine.crc32(CRC32_INIT, covered), zlib_update(CRC32_INIT, covered));
            assert_eq!(engine.crc16(CRC16_INIT, covered), ccitt_update(CRC16_INIT, covered));
        }
    }
    assert_eq!(model.word_input, 0, "byte input only");
}

/// The running value carries over any split, and the two CRCs interleave
/// without disturbing each other (each call programs the whole unit).
#[test]
fn streaming_and_interleaving_keep_both_crcs_exact() {
    let data = noise(5000, 0xCAFE_F00D);
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model));
    let mut engine = Engine { bus: &mut model };
    for split in [0, 1, 3, 5, 1234, 4084, 4999, 5000] {
        let (head, tail) = data.split_at(split);
        let crc32 = engine.crc32(CRC32_INIT, head);
        let crc16 = engine.crc16(CRC16_INIT, head);
        // An NV pass and an ASH frame alternate.
        assert_eq!(engine.crc32(crc32, tail), zlib_update(CRC32_INIT, &data), "CRC-32 split at {split}");
        assert_eq!(engine.crc16(crc16, tail), ccitt_update(CRC16_INIT, &data), "CCITT split at {split}");
    }
}

/// One write per byte after the three set-up writes.
#[test]
fn byte_input_writes_each_byte_once() {
    let data = noise(2036, 3);
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model));
    let before = model.writes;
    let _crc = Engine { bus: &mut model }.crc32(CRC32_INIT, &data);
    assert_eq!(model.writes.strict_sub(before), 3 + 2036, "set-up plus one write per byte");
    assert_eq!(model.unexpected, 0, "only the unit's registers");
}

/// Host build: there is no unit, so there is no token and no hook.
#[test]
fn the_host_build_has_no_unit() {
    assert_eq!(super::Gpcrc::take().err(), Some(super::Error::Unavailable));
}
