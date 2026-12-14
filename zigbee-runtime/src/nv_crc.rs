//! The CRC-32 of every NV journal.
//!
//! IEEE 802.3 as zlib computes it (reflected polynomial `0xEDB8_8320`,
//! initial value and final XOR `0xFFFF_FFFF`), one byte per step through a
//! 256-entry table, or on the platform's CRC unit ([`install`]).
//!
//! Every journal (child table, APS tables, Green Power, reporting, settings,
//! security, the Trust Center record and its streamed snapshot) checks its
//! records with this one function. The table (1 KiB of flash) replaces the
//! bit-serial loop each journal had: the result is the same for every input
//! (tests below, against the bit-serial form and zlib's check values), so
//! records written by earlier firmware read unchanged and the records this
//! firmware writes stay readable by it. Byte for byte the table costs about
//! an eighth of the bit-serial loop's cycles on the Cortex-M33, which every
//! store and every boot scan pays over whole slots (2 KiB child and APS
//! records, 4 KiB Trust Center stream slots, three passes per Trust Center
//! store: the stream CRC, the chunk CRCs written and the chunk CRCs
//! verified).
//!
//! # A hardware engine
//!
//! A platform with a CRC unit installs it once at start-up, before the
//! first CRC ([`install`]): from then on [`crc32_update`] computes every CRC
//! on the engine, whatever its length, and nothing hands a CRC back to the
//! table. The engine must compute exactly this CRC, the running value in
//! and out as [`crc32_update`] takes and returns it; the platform proves
//! that before it installs the engine (the EFR32MG24 image checks its GPCRC
//! against [`table_crc32_update`] on known vectors at every start, and
//! resets instead of running without it). Without an engine (the host
//! tests, the simulator, an image built to keep the table) the table
//! computes every CRC; that is the build's choice, never a reaction to a
//! fault.
//!
//! What a journal writes never depends on the engine: a record's CRC is
//! computed for a store with [`crc32_for_store`] (or, streamed,
//! [`crc32_update_for_store`]), which takes the table's value and checks
//! the engine against it on the same bytes. An engine that disagrees even
//! once is a failed unit: the store calls the engine's
//! [`disagreed`](Engine::disagreed), which never returns (the EFR32MG24
//! image records a fatal reset). The record is not written, and no later
//! CRC is computed by anything else in the unit's place. A misbehaving unit
//! can therefore never write a record that an earlier image (which reads
//! with the table) could not read.

use core::{
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

/// Initial value of a streamed CRC: `!crc32_update(CRC_INIT, data)` equals
/// `crc32(data)`, however `data` is split between the calls.
pub const CRC_INIT: u32 = 0xFFFF_FFFF;
/// The installed engine ([`install`]); null until then.
static ENGINE: AtomicPtr<Engine> = AtomicPtr::new(ptr::null_mut());
/// The reflected IEEE 802.3 polynomial.
const POLYNOMIAL: u32 = 0xEDB8_8320;
/// `TABLE[n]` is the CRC register after shifting the byte `n` through it
/// eight times (no initial value, no final XOR). A `static`, so the image
/// holds exactly one copy.
static TABLE: [u32; 256] = table();

/// A CRC-32 engine of the platform (a hardware CRC unit).
#[derive(Debug)]
#[non_exhaustive]
pub struct Engine {
    /// The engine computed another CRC than the table on bytes about to be
    /// stored ([`crc32_update_for_store`]): the platform's end of the run
    /// (a fatal reset). It never returns.
    pub disagreed: fn() -> !,
    /// Continue the running value over the bytes, as [`crc32_update`]: every
    /// length, no exceptions.
    pub update:    fn(u32, &[u8]) -> u32,
}

impl Engine {
    /// The engine whose running value `update` continues, and what a
    /// disagreement with the table ends in (`disagreed`).
    #[inline]
    #[must_use = "the engine is only built"]
    pub const fn new(update: fn(u32, &[u8]) -> u32, disagreed: fn() -> !) -> Self { Self { disagreed, update } }
}

/// The 256 entries of [`TABLE`].
const fn table() -> [u32; 256] {
    let mut table = [0_u32; 256];
    let mut entry = 0_u32;
    let mut rest = table.as_mut_slice();
    while let Some((slot, tail)) = rest.split_first_mut() {
        let mut crc = entry;
        let mut bit = 0_u8;
        while bit < 8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1_u32) ^ (POLYNOMIAL & mask);
            bit = bit.wrapping_add(1);
        }
        *slot = crc;
        entry = entry.wrapping_add(1);
        rest = tail;
    }
    table
}

/// Install `engine` for every later [`crc32_update`] (and [`crc32`]), for
/// the rest of the run: it is never uninstalled.
///
/// The engine must compute this module's CRC bit for bit: the platform
/// checks it against [`table_crc32_update`] first, and installs it before
/// the first CRC.
#[inline]
pub fn install(engine: &'static Engine) { ENGINE.store(ptr::from_ref(engine).cast_mut(), Ordering::Release); }

/// Continue the CRC register `crc` over `data` (start from [`CRC_INIT`]).
///
/// The final XOR is the caller's. On the installed engine, else (a build
/// without one) through the table. One copy in the image for the dozen
/// journal call sites (`inline(never)`): a call costs a few cycles against
/// hundreds per record.
#[inline(never)]
#[must_use = "the checksum is only computed"]
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    installed().map_or_else(|| table_crc32_update(crc, data), |engine| (engine.update)(crc, data))
}

/// The installed engine ([`install`]), if any.
fn installed() -> Option<&'static Engine> {
    // SAFETY: `ENGINE` is null or was stored from a `&'static Engine` by
    // `install`, and is never written through.
    unsafe { ENGINE.load(Ordering::Acquire).as_ref() }
}

/// [`crc32_update`] through the table only: the reference an engine must
/// reproduce before it is installed.
#[inline]
#[must_use = "the checksum is only computed"]
pub fn table_crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for byte in data {
        let [low, ..] = crc.to_le_bytes();
        // A `u8` index into a 256-entry table: never `None`, and the bound
        // check folds away.
        let step = TABLE.get(usize::from(low ^ *byte)).copied().unwrap_or_default();
        crc = (crc >> 8_u32) ^ step;
    }
    crc
}

/// CRC-32 (IEEE 802.3, reflected, as zlib) of `data`.
#[inline]
#[must_use = "the checksum is only computed"]
pub fn crc32(data: &[u8]) -> u32 { !crc32_update(CRC_INIT, data) }

/// [`crc32`] of a record about to be written: the table's value, whatever
/// the engine computes ([`crc32_update_for_store`]).
#[inline]
#[must_use = "the checksum is only computed"]
pub fn crc32_for_store(data: &[u8]) -> u32 { !crc32_update_for_store(CRC_INIT, data) }

/// [`crc32_update`] for bytes about to be written: the table's value.
///
/// The installed engine computes the same bytes as a check; if it disagrees,
/// its [`disagreed`](Engine::disagreed) ends the run before the caller can
/// write anything. One pass of each per store, against the milliseconds of
/// the flash write.
#[inline(never)]
#[must_use = "the checksum is only computed"]
pub fn crc32_update_for_store(crc: u32, data: &[u8]) -> u32 {
    let value = table_crc32_update(crc, data);
    if let Some(engine) = installed()
        && !agrees(engine, crc, data, value)
    {
        (engine.disagreed)()
    }
    value
}

/// Whether `engine` continues `crc` over `data` to `table`, the table's
/// value.
fn agrees(engine: &Engine, crc: u32, data: &[u8], table: u32) -> bool { (engine.update)(crc, data) == table }

#[cfg(test)]
mod tests {
    use super::{
        CRC_INIT,
        ENGINE,
        Engine,
        TABLE,
        agrees,
        crc32,
        crc32_for_store,
        crc32_update,
        crc32_update_for_store,
        install,
        table_crc32_update,
    };
    use alloc::vec::Vec;
    use core::{
        iter,
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };
    use std::process;

    /// Calls the test engine took.
    static TAKEN: AtomicUsize = AtomicUsize::new(0);
    /// Short inputs (under 16 bytes) the test engine took.
    static SHORT: AtomicUsize = AtomicUsize::new(0);
    /// The engine.
    static ENGINE_UNDER_TEST: Engine = Engine::new(engine_update, engine_disagreed);
    /// The engine that disagrees: checked without installing it (the other
    /// tests run meanwhile).
    static WRONG: Engine = Engine::new(wrong_update, engine_disagreed);

    /// The bit-serial CRC-32 every journal used before the table: the
    /// reference the table must reproduce bit for bit.
    fn bit_serial(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for byte in data {
            crc ^= u32::from(*byte);
            for _ in 0_u8..8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1_u32) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    /// Deterministic pseudo-random bytes (xorshift32).
    fn noise(len: usize, mut state: u32) -> Vec<u8> {
        iter::repeat_with(|| {
            state ^= state << 13_u32;
            state ^= state >> 17_u32;
            state ^= state << 5_u32;
            let [low, ..] = state.to_le_bytes();
            low
        })
        .take(len)
        .collect()
    }

    /// zlib's `crc32` of the same inputs (`python3 -c 'import zlib; ...'`).
    #[test]
    fn matches_zlib() {
        assert_eq!(crc32(b""), 0);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
        assert_eq!(crc32(&[0_u8; 32]), 0x190A_55AD);
        assert_eq!(crc32(&[0xFF_u8; 32]), 0xFF6C_AB0B);
        assert_eq!(crc32(&[0xFF_u8; 2036]), 0xEE24_012E);
        let ramp: Vec<u8> = (0..=255_u8).collect();
        assert_eq!(crc32(&ramp), 0x2905_8C73);
        // The CRC of data followed by its own little-endian CRC is zlib's
        // residue.
        let mut framed = b"123456789".to_vec();
        framed.extend_from_slice(&crc32(b"123456789").to_le_bytes());
        assert_eq!(crc32(&framed), 0x2144_DF1C);
    }

    #[test]
    fn table_is_the_bit_serial_register_of_each_byte() {
        for (byte, entry) in (0..=255_u8).zip(TABLE.iter()) {
            let mut crc = u32::from(byte);
            for _ in 0_u8..8 {
                let mask = 0_u32.wrapping_sub(crc & 1);
                crc = (crc >> 1_u32) ^ (0xEDB8_8320 & mask);
            }
            assert_eq!(*entry, crc, "entry {byte:#04X}");
        }
        assert_eq!(TABLE.get(1).copied(), Some(0x7707_3096));
        assert_eq!(TABLE.get(255).copied(), Some(0x2D02_EF8D));
    }

    #[test]
    fn every_single_byte_matches_the_bit_serial_form() {
        for byte in 0..=255_u8 {
            assert_eq!(crc32(&[byte]), bit_serial(&[byte]), "byte {byte:#04X}");
        }
    }

    /// Every length a journal record or chunk can cover (up to a 4 KiB Trust
    /// Center stream slot), on random data, erased flash and zeros.
    #[test]
    fn every_length_up_to_a_stream_slot_matches_the_bit_serial_form() {
        let random = noise(4096, 0x1234_5678);
        for len in 0..=4096_usize {
            let data = random.get(..len).unwrap_or_default();
            assert_eq!(crc32(data), bit_serial(data), "random, {len} bytes");
        }
        for fill in [0x00_u8, 0xFF, 0x5A] {
            let data = [fill; 4096];
            for len in [1_usize, 12, 20, 116, 1012, 2036, 4084, 4096] {
                let covered = data.get(..len).unwrap_or_default();
                assert_eq!(crc32(covered), bit_serial(covered), "{fill:#04X} x {len}");
            }
        }
    }

    #[test]
    fn streaming_in_any_split_matches_one_pass() {
        let data = noise(5000, 0xCAFE_F00D);
        let whole = crc32(&data);
        for split in [0_usize, 1, 3, 4, 7, 1234, 4084, 4999, 5000] {
            let (head, tail) = data.split_at(split);
            assert_eq!(!crc32_update(crc32_update(CRC_INIT, head), tail), whole, "split at {split}");
        }
        // Three pieces, as the Trust Center stream feeds its chunks.
        let (first, rest) = data.split_at(1700);
        let (second, third) = rest.split_at(1800);
        let streamed = crc32_update(crc32_update(crc32_update(CRC_INIT, first), second), third);
        assert_eq!(!streamed, whole);
    }

    /// An engine as a hardware unit behaves: exact on every input, the
    /// shortest included.
    fn engine_update(crc: u32, data: &[u8]) -> u32 {
        TAKEN.fetch_add(1, Ordering::SeqCst);
        if data.len() < 16 {
            SHORT.fetch_add(1, Ordering::SeqCst);
        }
        // The bit-serial register, continued from `crc`.
        let mut register = crc;
        for byte in data {
            register ^= u32::from(*byte);
            for _ in 0_u8..8 {
                let mask = 0_u32.wrapping_sub(register & 1);
                register = (register >> 1_u32) ^ (0xEDB8_8320 & mask);
            }
        }
        register
    }

    /// What a platform does when its engine disagrees with the table: here,
    /// end the test run (no test lets an installed engine disagree).
    fn engine_disagreed() -> ! { process::abort() }

    /// An installed engine computes what the table does, on every input:
    /// none is handed back to the table, however short; records written
    /// either way read back either way. (The only test that installs an
    /// engine: the others see the table, which equals the engine anyway.)
    #[test]
    fn an_installed_engine_computes_every_crc() {
        let data = noise(5000, 0x0BAD_CAFE);
        let lengths = [0_usize, 1, 15, 16, 2036, 4096];
        let before: Vec<u32> = lengths.iter().map(|&len| crc32(data.get(..len).unwrap_or_default())).collect();
        install(&ENGINE_UNDER_TEST);
        let taken = TAKEN.load(Ordering::SeqCst);
        for (&len, &expected) in lengths.iter().zip(&before) {
            let covered = data.get(..len).unwrap_or_default();
            assert_eq!(crc32(covered), expected, "{len} bytes");
            assert_eq!(!table_crc32_update(CRC_INIT, covered), expected, "{len} bytes, table");
        }
        let (head, tail) = data.split_at(1234);
        assert_eq!(!crc32_update(crc32_update(CRC_INIT, head), tail), crc32(&data));
        assert!(TAKEN.load(Ordering::SeqCst) >= taken + lengths.len() + 3, "the engine computed every input");
        assert!(SHORT.load(Ordering::SeqCst) >= 3, "the short ones too");
        // The store CRC checks the agreeing engine and stays the table's.
        assert_eq!(!crc32_update_for_store(CRC_INIT, &data), crc32(&data));
        ENGINE.store(ptr::null_mut(), Ordering::Release);
    }

    /// An engine that is wrong on long inputs (a misbehaving unit).
    fn wrong_update(crc: u32, data: &[u8]) -> u32 {
        let value = table_crc32_update(crc, data);
        if data.len() >= 16 { value ^ 1 } else { value }
    }

    /// A record about to be written gets the table's CRC, which an installed
    /// engine must reproduce; without an engine, the table's. Streamed or
    /// not.
    #[test]
    fn a_store_crc_is_the_tables() {
        let data = noise(2036, 0x5EED_1234);
        let expected = !table_crc32_update(CRC_INIT, &data);
        assert_eq!(crc32_for_store(&data), expected);
        let (head, tail) = data.split_at(700);
        assert_eq!(!crc32_update_for_store(crc32_update_for_store(CRC_INIT, head), tail), expected);
        assert_eq!(crc32(&data), expected);
    }

    /// The store's check: an engine that computes another CRC than the
    /// table on the bytes of a record disagrees (and the store then ends the
    /// run through its `disagreed` instead of writing; an earlier version
    /// uninstalled it and went on with the table for the rest of the run),
    /// on every length; a correct one agrees.
    #[test]
    fn the_store_check_finds_a_disagreeing_engine() {
        let data = noise(2036, 0x5EED_1234);
        let table = table_crc32_update(CRC_INIT, &data);
        assert!(!agrees(&WRONG, CRC_INIT, &data, table), "wrong on a record");
        assert!(agrees(&ENGINE_UNDER_TEST, CRC_INIT, &data, table));
        for len in [0_usize, 1, 8, 15] {
            let short = data.get(..len).unwrap_or_default();
            let short_table = table_crc32_update(CRC_INIT, short);
            assert!(agrees(&WRONG, CRC_INIT, short, short_table), "right on {len} bytes");
            assert!(!agrees(&WRONG, CRC_INIT, short, short_table ^ 1), "and checked on {len} bytes");
        }
    }
}
