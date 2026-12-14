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
//! first CRC ([`install`]): from then on the engine computes every CRC a
//! read checks, whatever its length. The engine must compute exactly this
//! CRC, the running value in and out as [`crc32_update`] takes and returns
//! it; the platform proves that before it installs the engine (the
//! EFR32MG24 image checks its GPCRC against [`table_crc32_update`] on known
//! vectors at every start, and resets instead of running without it).
//! Without an engine (the host tests, the simulator, an image built to keep
//! the table) the table computes every CRC; that is the build's choice,
//! never a reaction to a fault.
//!
//! The table is the engine's check, never its substitute, on every path:
//!
//! * a value that is written or remembered (a record's CRC about to be stored,
//!   an identity tag inside a record, a change fingerprint, a duplicate key) is
//!   the table's, and the engine computes the same bytes alike
//!   ([`crc32_checked`], streamed [`crc32_update_checked`]). A misbehaving unit
//!   can therefore never write a record that an earlier image (which reads with
//!   the table) could not read, nor skip a store;
//! * a read is checked on the engine alone ([`crc32_matches`]); only a mismatch
//!   is computed again by the table ([`confirm_mismatch`]), which decides: the
//!   bytes are corrupt when the table agrees with the engine, the engine is
//!   wrong when it does not. A failing unit can therefore never make a journal
//!   pass over an intact record.
//!
//! An engine that disagrees with the table even once is a failed unit: the
//! engine's [`disagreed`](Engine::disagreed) ends the run (the EFR32MG24
//! image records a fatal reset). No CRC is computed by anything else in the
//! unit's place.

use core::{
    ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

/// Initial value of a streamed CRC: `!crc32_update(CRC_INIT, data)` equals
/// `crc32_checked(data)`, however `data` is split between the calls.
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
    /// The engine computed another CRC than the table on the same bytes
    /// ([`crc32_update_checked`], [`crc32_matches`], [`confirm_mismatch`]):
    /// the platform's end of the run (a fatal reset). It never returns.
    pub disagreed: fn() -> !,
    /// Continue the running value over the bytes, as [`table_crc32_update`]:
    /// every length, no exceptions.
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

/// Install `engine` for every later CRC, for the rest of the run: it is
/// never uninstalled.
///
/// The engine must compute this module's CRC bit for bit: the platform
/// checks it against [`table_crc32_update`] first, and installs it before
/// the first CRC.
#[inline]
pub fn install(engine: &'static Engine) { ENGINE.store(ptr::from_ref(engine).cast_mut(), Ordering::Release); }

/// Whether an engine is installed ([`install`]): only then can a read's
/// mismatch be the engine's ([`confirm_mismatch`]).
#[inline]
#[must_use = "the state is only read"]
pub fn engine_installed() -> bool { installed().is_some() }

/// Continue the CRC register `crc` over `data` (start from [`CRC_INIT`]):
/// the running value of a streamed read.
///
/// The final XOR is the caller's. On the installed engine, else (a build
/// without one) through the table. Its value only ever decides a read: a
/// streamed value that does not match the stored one goes to
/// [`confirm_mismatch`] with the table's value of the same bytes, before
/// the caller judges the bytes corrupt. One copy in the image
/// (`inline(never)`): a call costs a few cycles against hundreds per
/// record.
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
/// reproduce before it is installed, and the judge of a read's mismatch.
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

/// Whether `data` carries `stored`, the CRC-32 (IEEE 802.3, reflected, as
/// zlib) read with it from flash: a read's check.
///
/// Computed on the installed engine (else the table). A mismatch is
/// decided by the table ([`confirm_mismatch`]): if the table computes
/// another value than the engine, the engine is wrong and its
/// [`disagreed`](Engine::disagreed) ends the run, so a failing unit never
/// makes a journal skip an intact record (and fall back to an older
/// generation, or to none). If both agree, the bytes really are corrupt (a
/// torn write, foreign bytes): `false`. The table runs only on a mismatch,
/// which an intact journal never has.
#[inline(never)]
#[must_use = "the check is only computed"]
pub fn crc32_matches(data: &[u8], stored: u32) -> bool {
    let value = crc32_update(CRC_INIT, data);
    if !value == stored {
        return true;
    }
    if let Some(engine) = installed() {
        judge(engine, value, table_crc32_update(CRC_INIT, data));
    }
    false
}

/// Confirm a streamed read's mismatch: `computed` ([`crc32_update`]) did
/// not match the stored CRC.
///
/// `table` is [`table_crc32_update`]'s value of the same bytes from the
/// same start. If they differ, the installed engine is wrong: its
/// [`disagreed`](Engine::disagreed) ends the run. Without an engine,
/// `computed` is the table's and nothing is to be confirmed (the caller may
/// skip computing `table`: [`engine_installed`]).
#[inline]
pub fn confirm_mismatch(computed: u32, table: u32) {
    if let Some(engine) = installed() {
        judge(engine, computed, table);
    }
}

/// End the run through `engine` if `computed` is not the table's value.
fn judge(engine: &Engine, computed: u32, table: u32) {
    if computed != table {
        (engine.disagreed)()
    }
}

/// CRC-32 (IEEE 802.3, reflected, as zlib) of `data`, for a value that is
/// stored or compared with a remembered one: the table's value, checked
/// against the engine ([`crc32_update_checked`]).
///
/// A record's CRC about to be written, an identity tag written into a
/// record, a fingerprint that decides whether a store is due, a key that
/// decides whether a frame is a duplicate: none may depend on a unit that
/// computes wrong, so each is the table's and the engine must agree.
#[inline]
#[must_use = "the checksum is only computed"]
pub fn crc32_checked(data: &[u8]) -> u32 { !crc32_update_checked(CRC_INIT, data) }

/// [`crc32_checked`], streamed: the table's value.
///
/// The installed engine computes the same bytes as a check; if it disagrees,
/// its [`disagreed`](Engine::disagreed) ends the run before the caller can
/// write or decide anything. One pass of each, against the milliseconds of
/// a flash write.
#[inline(never)]
#[must_use = "the checksum is only computed"]
pub fn crc32_update_checked(crc: u32, data: &[u8]) -> u32 {
    let value = table_crc32_update(crc, data);
    if let Some(engine) = installed() {
        judge(engine, (engine.update)(crc, data), value);
    }
    value
}

/// Installing an engine in a test: one test at a time, the engine
/// removed again afterwards, and a `disagreed` that unwinds to the test.
#[cfg(test)]
pub(crate) mod testing {
    use super::{ENGINE, Engine, install, table_crc32_update};
    use alloc::boxed::Box;
    use core::{panic::AssertUnwindSafe, ptr, sync::atomic::Ordering};
    use std::{
        panic,
        sync::{Mutex, PoisonError},
    };

    /// Held while a test's engine is installed.
    static INSTALLED: Mutex<()> = Mutex::new(());
    /// Bytes that make [`WRONG_ON_MARKED`] (anywhere in the input) and
    /// [`WRONG_ON_LEADING_MARKER`] (at its start) compute a wrong CRC. No
    /// other test's input holds them, so a test running meanwhile on the
    /// installed engine gets exact CRCs.
    pub const MARKER: [u8; 8] = *b"\xC2\x5C!unit!";
    /// A unit that is exact on every input that does not hold [`MARKER`].
    pub static WRONG_ON_MARKED: Engine = Engine::new(wrong_on_marked, disagreed);
    /// A unit that is exact on every input that does not start with
    /// [`MARKER`] (a slot starts with its magic; a stream payload may start
    /// with anything).
    pub static WRONG_ON_LEADING_MARKER: Engine = Engine::new(wrong_on_leading_marker, disagreed);

    /// What a test engine's `disagreed` unwinds with.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Disagreed;

    /// The test engines' end of the run: unwind to [`with_engine`].
    pub fn disagreed() -> ! { panic::resume_unwind(Box::new(Disagreed)) }

    /// The table's register, wrong in its lowest bit when `wrong`.
    fn exact_unless(wrong: bool, crc: u32, data: &[u8]) -> u32 {
        let value = table_crc32_update(crc, data);
        if wrong { value ^ 1 } else { value }
    }

    /// [`WRONG_ON_MARKED`]'s update.
    fn wrong_on_marked(crc: u32, data: &[u8]) -> u32 {
        exact_unless(data.windows(MARKER.len()).any(|window| *window == MARKER), crc, data)
    }

    /// [`WRONG_ON_LEADING_MARKER`]'s update.
    fn wrong_on_leading_marker(crc: u32, data: &[u8]) -> u32 { exact_unless(data.starts_with(&MARKER), crc, data) }

    /// Run `run` with `engine` installed; `Err` if it ended through the
    /// engine's `disagreed`.
    pub fn with_engine<R>(engine: &'static Engine, run: impl FnOnce() -> R) -> Result<R, Disagreed> {
        installed_while(Some(engine), run)
    }

    /// Run `run` with no engine installed, on the table alone: a test's
    /// computations on [`MARKER`]ed bytes outside [`with_engine`] (another
    /// test may have a wrong engine installed meanwhile).
    pub fn without_engine<R>(run: impl FnOnce() -> R) -> R {
        match installed_while(None, run) {
            Ok(value) => value,
            Err(Disagreed) => panic::resume_unwind(Box::new(Disagreed)),
        }
    }

    /// Run `run` with `engine` (or none) installed, one test at a time.
    fn installed_while<R>(engine: Option<&'static Engine>, run: impl FnOnce() -> R) -> Result<R, Disagreed> {
        let _installed = INSTALLED.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(installed) = engine {
            install(installed);
        }
        let outcome = panic::catch_unwind(AssertUnwindSafe(run));
        ENGINE.store(ptr::null_mut(), Ordering::Release);
        outcome.or_else(|payload| match payload.downcast::<Disagreed>() {
            Ok(_disagreed) => Err(Disagreed),
            Err(other) => panic::resume_unwind(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CRC_INIT,
        Engine,
        TABLE,
        confirm_mismatch,
        crc32_checked,
        crc32_matches,
        crc32_update,
        crc32_update_checked,
        engine_installed,
        table_crc32_update,
        testing::{self, Disagreed, MARKER, WRONG_ON_LEADING_MARKER, WRONG_ON_MARKED, with_engine, without_engine},
    };
    use alloc::vec::Vec;
    use core::{
        iter,
        sync::atomic::{AtomicUsize, Ordering},
    };

    /// Calls the test engine took.
    static TAKEN: AtomicUsize = AtomicUsize::new(0);
    /// Short inputs (under 16 bytes) the test engine took.
    static SHORT: AtomicUsize = AtomicUsize::new(0);
    /// The engine.
    static ENGINE_UNDER_TEST: Engine = Engine::new(engine_update, testing::disagreed);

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

    /// `data` with [`MARKER`] at `at`.
    fn marked(mut data: Vec<u8>, at: usize) -> Vec<u8> {
        if let Some(target) = data.get_mut(at..at.saturating_add(MARKER.len())) {
            target.copy_from_slice(&MARKER);
        }
        data
    }

    /// zlib's `crc32` of the same inputs (`python3 -c 'import zlib; ...'`).
    #[test]
    fn matches_zlib() {
        assert_eq!(crc32_checked(b""), 0);
        assert_eq!(crc32_checked(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_checked(b"a"), 0xE8B7_BE43);
        assert_eq!(crc32_checked(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
        assert_eq!(crc32_checked(&[0_u8; 32]), 0x190A_55AD);
        assert_eq!(crc32_checked(&[0xFF_u8; 32]), 0xFF6C_AB0B);
        assert_eq!(crc32_checked(&[0xFF_u8; 2036]), 0xEE24_012E);
        let ramp: Vec<u8> = (0..=255_u8).collect();
        assert_eq!(crc32_checked(&ramp), 0x2905_8C73);
        // The CRC of data followed by its own little-endian CRC is zlib's
        // residue.
        let mut framed = b"123456789".to_vec();
        framed.extend_from_slice(&crc32_checked(b"123456789").to_le_bytes());
        assert_eq!(crc32_checked(&framed), 0x2144_DF1C);
        assert!(crc32_matches(b"123456789", 0xCBF4_3926));
        assert!(!crc32_matches(b"123456789", 0xCBF4_3927));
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
            assert_eq!(crc32_checked(&[byte]), bit_serial(&[byte]), "byte {byte:#04X}");
        }
    }

    /// Every length a journal record or chunk can cover (up to a 4 KiB Trust
    /// Center stream slot), on random data, erased flash and zeros.
    #[test]
    fn every_length_up_to_a_stream_slot_matches_the_bit_serial_form() {
        let random = noise(4096, 0x1234_5678);
        for len in 0..=4096_usize {
            let data = random.get(..len).unwrap_or_default();
            assert_eq!(crc32_checked(data), bit_serial(data), "random, {len} bytes");
            assert!(crc32_matches(data, bit_serial(data)), "random, {len} bytes, read");
        }
        for fill in [0x00_u8, 0xFF, 0x5A] {
            let data = [fill; 4096];
            for len in [1_usize, 12, 20, 116, 1012, 2036, 4084, 4096] {
                let covered = data.get(..len).unwrap_or_default();
                assert_eq!(crc32_checked(covered), bit_serial(covered), "{fill:#04X} x {len}");
            }
        }
    }

    #[test]
    fn streaming_in_any_split_matches_one_pass() {
        let data = noise(5000, 0xCAFE_F00D);
        let whole = crc32_checked(&data);
        for split in [0_usize, 1, 3, 4, 7, 1234, 4084, 4999, 5000] {
            let (head, tail) = data.split_at(split);
            assert_eq!(!crc32_update(crc32_update(CRC_INIT, head), tail), whole, "split at {split}");
            assert_eq!(!crc32_update_checked(crc32_update_checked(CRC_INIT, head), tail), whole, "split at {split}");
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

    /// An installed engine computes every read's CRC: none is handed back
    /// to the table, however short; records written either way read back
    /// either way. A checked CRC stays the table's, and a corrupt record
    /// (the engine and the table agree it is) reads as corrupt.
    #[test]
    fn an_installed_engine_computes_every_crc() {
        let data = noise(5000, 0x0BAD_CAFE);
        let lengths = [0_usize, 1, 15, 16, 2036, 4096];
        let stored: Vec<u32> = lengths.iter().map(|&len| crc32_checked(data.get(..len).unwrap_or_default())).collect();
        let outcome = with_engine(&ENGINE_UNDER_TEST, || {
            assert!(engine_installed());
            let taken = TAKEN.load(Ordering::SeqCst);
            let short = SHORT.load(Ordering::SeqCst);
            for (&len, &crc) in lengths.iter().zip(&stored) {
                let covered = data.get(..len).unwrap_or_default();
                assert!(crc32_matches(covered, crc), "{len} bytes");
                assert_eq!(!table_crc32_update(CRC_INIT, covered), crc, "{len} bytes, table");
            }
            let (head, tail) = data.split_at(1234);
            let streamed = crc32_update(crc32_update(CRC_INIT, head), tail);
            // At least: tests running meanwhile compute on the engine too.
            assert!(TAKEN.load(Ordering::SeqCst) >= taken + lengths.len() + 2, "the engine computed every input");
            assert!(SHORT.load(Ordering::SeqCst) >= short + 3, "the short ones too");
            assert_eq!(!streamed, crc32_checked(&data));
            // A corrupt record: both compute the same wrong value.
            let whole = crc32_checked(&data);
            assert!(!crc32_matches(&data, whole ^ 1), "corrupt, not a disagreement");
            confirm_mismatch(streamed, table_crc32_update(CRC_INIT, &data));
        });
        assert_eq!(outcome, Ok(()));
    }

    /// A record about to be written gets the table's CRC, which an installed
    /// engine must reproduce; without an engine, the table's. Streamed or
    /// not.
    #[test]
    fn a_checked_crc_is_the_tables() {
        let data = noise(2036, 0x5EED_1234);
        let expected = !table_crc32_update(CRC_INIT, &data);
        assert_eq!(crc32_checked(&data), expected);
        let (head, tail) = data.split_at(700);
        assert_eq!(!crc32_update_checked(crc32_update_checked(CRC_INIT, head), tail), expected);
        assert!(crc32_matches(&data, expected));
    }

    /// The test engines are what they claim: wrong only where the marker is.
    #[test]
    fn the_wrong_test_engine_is_wrong_only_on_the_marker() {
        let data = noise(2036, 0x5EED_1234);
        let table = table_crc32_update(CRC_INIT, &data);
        assert_eq!((WRONG_ON_MARKED.update)(CRC_INIT, &data), table);
        assert_eq!((WRONG_ON_LEADING_MARKER.update)(CRC_INIT, &data), table);
        for at in [0_usize, 1, 700, 2028] {
            let bad = marked(data.clone(), at);
            let bad_table = table_crc32_update(CRC_INIT, &bad);
            assert_ne!((WRONG_ON_MARKED.update)(CRC_INIT, &bad), bad_table, "at {at}");
            assert_eq!((WRONG_ON_LEADING_MARKER.update)(CRC_INIT, &bad) == bad_table, at != 0, "leading, at {at}");
        }
    }

    /// A unit that computes wrong on bytes about to be written ends the run
    /// before the caller writes; an earlier version uninstalled it and went
    /// on with the table.
    #[test]
    fn a_checked_crc_ends_the_run_on_a_disagreement() {
        let data = marked(noise(2036, 0x5EED_1234), 100);
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_checked(&data)), Err(Disagreed));
        let (head, tail) = data.split_at(50);
        let streamed =
            with_engine(&WRONG_ON_MARKED, || crc32_update_checked(crc32_update_checked(CRC_INIT, head), tail));
        assert_eq!(streamed, Err(Disagreed));
        // Short inputs are checked alike.
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_checked(&MARKER)), Err(Disagreed));
    }

    /// A read the unit miscomputes is not judged corrupt: the table finds
    /// the record intact, and the unit's disagreement ends the run (an
    /// earlier version returned "corrupt" and the journal passed over an
    /// intact record). A corrupt record the unit miscomputes as well
    /// disagrees alike; a corrupt record it computes right stays corrupt.
    #[test]
    fn a_read_the_unit_miscomputes_ends_the_run() {
        let intact = marked(noise(2036, 0x0DD5_EED5), 512);
        let crc = without_engine(|| crc32_checked(&intact));
        assert!(without_engine(|| crc32_matches(&intact, crc)), "the table alone finds it intact");
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_matches(&intact, crc)), Err(Disagreed));
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_matches(&intact, crc ^ 0x100)), Err(Disagreed));
        let marker_crc = !table_crc32_update(CRC_INIT, &MARKER);
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_matches(&MARKER, marker_crc)), Err(Disagreed));
        let unmarked = noise(2036, 0x0DD5_EED5);
        let unmarked_crc = crc32_checked(&unmarked);
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_matches(&unmarked, unmarked_crc)), Ok(true));
        assert_eq!(with_engine(&WRONG_ON_MARKED, || crc32_matches(&unmarked, unmarked_crc ^ 1)), Ok(false));
    }

    /// A streamed read's mismatch: the table's value decides, and without
    /// an engine there is nothing to confirm.
    #[test]
    fn a_streamed_mismatch_is_confirmed_by_the_table() {
        let data = marked(noise(4060, 0xFACE_0FF5), 0);
        let table = table_crc32_update(CRC_INIT, &data);
        without_engine(|| confirm_mismatch(table ^ 1, table));
        let streamed = with_engine(&WRONG_ON_MARKED, || {
            let computed = crc32_update(CRC_INIT, &data);
            confirm_mismatch(computed, table);
        });
        assert_eq!(streamed, Err(Disagreed));
        assert_eq!(with_engine(&WRONG_ON_MARKED, || confirm_mismatch(table, table)), Ok(()));
    }
}
