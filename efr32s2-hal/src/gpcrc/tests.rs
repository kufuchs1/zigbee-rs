//! The GPCRC driver against a model of the unit: a reflected shift
//! register with the register interface of `efr32mg24_gpcrc.h`, checked
//! bit for bit against zlib's CRC-32 and UG101's CRC-CCITT computed bit by
//! bit here.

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
    FEED_BYTES,
    FEED_WORDS,
    INIT,
    INPUTDATA,
    INPUTDATABYTE,
    KNOWN_ANSWERS,
    POLY,
    start,
};
use alloc::vec::Vec;
use core::iter;

/// How a model departs from the unit as documented: the faults the
/// self-test must catch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quirk {
    /// `CTRL.BITREVERSE` has no effect: the CCITT CRC is wrong in either
    /// input mode.
    NoBitReverse,
    /// As documented.
    None,
    /// `INPUTDATA` takes its bytes most significant first: word input is
    /// wrong, byte input right.
    WordsBigEndian,
}

/// The unit: a 32- or 16-bit reflected register.
struct Model {
    /// `CTRL`.
    ctrl:       u32,
    /// `EN`.
    enabled:    bool,
    /// `INIT`.
    init:       u32,
    /// `POLY` (16-bit mode).
    poly:       u32,
    /// The model's fault.
    quirk:      Quirk,
    /// Register accesses the driver made that the unit does not have.
    unexpected: usize,
    /// The running value.
    value:      u32,
    /// Register writes so far.
    writes:     usize,
}

impl Model {
    const fn new(quirk: Quirk) -> Self {
        Self { ctrl: 0, enabled: false, init: 0, poly: 0, quirk, unexpected: 0, value: 0, writes: 0 }
    }

    /// Shift `byte` through the register, least significant bit first.
    fn shift(&mut self, input: u8) {
        let reverse = self.ctrl & CTRL_BITREVERSE != 0 && self.quirk != Quirk::NoBitReverse;
        let byte = if reverse { input.reverse_bits() } else { input };
        let (polynomial, mask) =
            if self.ctrl & CTRL_POLYSEL_CRC16 != 0 { (self.poly & 0xFFFF, 0xFFFF) } else { (0xEDB8_8320, u32::MAX) };
        let mut value = (self.value ^ u32::from(byte)) & mask;
        for _ in 0..8_u8 {
            value = if value & 1 != 0 { (value >> 1_u32) ^ polynomial } else { value >> 1_u32 };
        }
        self.value = value;
    }
}

impl Bus for &mut Model {
    fn read(&mut self, offset: u32) -> u32 {
        assert!(self.enabled, "read before EN");
        match offset {
            DATA => self.value,
            DATAREV => self.value.reverse_bits(),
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
            CMD if value & CMD_INIT != 0 => {
                let mask = if self.ctrl & CTRL_POLYSEL_CRC16 != 0 { 0xFFFF } else { u32::MAX };
                self.value = self.init & mask;
            },
            INPUTDATA => {
                let bytes = if self.quirk == Quirk::WordsBigEndian { value.to_be_bytes() } else { value.to_le_bytes() };
                for byte in bytes {
                    self.shift(byte);
                }
            },
            INPUTDATABYTE => {
                let [byte, ..] = value.to_le_bytes();
                self.shift(byte);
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

#[test]
fn a_unit_as_documented_passes_with_word_input() {
    let mut model = Model::new(Quirk::None);
    assert_eq!(start(&mut model), Some(FEED_WORDS));
    assert!(model.enabled);
}

#[test]
fn word_input_in_the_wrong_order_falls_back_to_bytes() {
    let mut model = Model::new(Quirk::WordsBigEndian);
    assert_eq!(start(&mut model), Some(FEED_BYTES));
    // And the byte mode computes both CRCs right.
    let data = noise(777, 7);
    let mut engine = Engine { bus: &mut model, feed: FEED_BYTES };
    assert_eq!(engine.crc32(CRC32_INIT, &data), zlib_update(CRC32_INIT, &data));
    assert_eq!(engine.crc16(CRC16_INIT, &data), ccitt_update(CRC16_INIT, &data));
}

#[test]
fn a_unit_that_computes_a_wrong_crc_is_never_used() {
    let mut model = Model::new(Quirk::NoBitReverse);
    assert_eq!(start(&mut model), None, "the tables stay in use");
}

/// Every length up to a 4 KiB Trust Center slot plus a little, at every
/// alignment of the start, on random data, erased flash and zeros: the
/// unit's CRCs are zlib's and UG101's bit for bit, in both input modes.
#[test]
fn both_crcs_are_bit_identical_to_the_references_on_every_length() {
    let random = noise(4200, 0x1234_5678);
    for feed in [FEED_WORDS, FEED_BYTES] {
        let mut model = Model::new(Quirk::None);
        assert!(start(&mut model).is_some());
        let mut engine = Engine { bus: &mut model, feed };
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
    }
}

/// The running value carries over any split, and the two CRCs interleave
/// without disturbing each other (each call programs the whole unit).
#[test]
fn streaming_and_interleaving_keep_both_crcs_exact() {
    let data = noise(5000, 0xCAFE_F00D);
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model).is_some());
    let mut engine = Engine { bus: &mut model, feed: FEED_WORDS };
    for split in [0, 1, 3, 5, 1234, 4084, 4999, 5000] {
        let (head, tail) = data.split_at(split);
        let crc32 = engine.crc32(CRC32_INIT, head);
        let crc16 = engine.crc16(CRC16_INIT, head);
        // An NV pass and an ASH frame alternate.
        assert_eq!(engine.crc32(crc32, tail), zlib_update(CRC32_INIT, &data), "CRC-32 split at {split}");
        assert_eq!(engine.crc16(crc16, tail), ccitt_update(CRC16_INIT, &data), "CCITT split at {split}");
    }
}

/// Word input writes the unit about a quarter as often as byte input.
#[test]
fn word_input_writes_a_word_per_four_bytes() {
    let data = noise(2036, 3);
    let mut model = Model::new(Quirk::None);
    assert!(start(&mut model).is_some());
    let before = model.writes;
    let _crc = Engine { bus: &mut model, feed: FEED_WORDS }.crc32(CRC32_INIT, &data);
    assert_eq!(model.writes.strict_sub(before), 3 + 509, "set-up plus one write per word (2036 = 4 x 509)");
    assert_eq!(model.unexpected, 0, "only the unit's registers");
}

/// Host build: the hooks always hand the CRC back to the tables.
#[test]
fn the_host_build_has_no_unit() {
    assert_eq!(super::Gpcrc::take().err(), Some(super::Error::Unavailable));
    assert_eq!(super::crc32_update(CRC32_INIT, &[0; 64]), None);
    assert_eq!(super::crc16_ccitt_update(CRC16_INIT, &[0; 64]), None);
}
