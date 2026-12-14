//! AES-128 on the EFR32MG24's RADIOAES (feature `efr32mg24`).
//!
//! The xG24's radio AES block is a BA411E AES core with its own
//! scatter/gather fetcher and pusher DMA (`AES_TypeDef` at
//! `RADIOAES_S_BASE`, GSDK `efr32mg24_aes.h`), the engine stock `EmberZNet`
//! runs Zigbee's CCM* on (`sli_protocol_crypto_radioaes.c`). One forward
//! (encrypt) ECB block per request, as GSDK's `sli_aes_crypt_ecb_radio`:
//!
//! ```text
//! fetch list (to the core):
//!   key     16 B  tag BA411E | CONFIG | offset 8
//!   config   4 B  tag BA411E | CONFIG | offset 0   (ECB | AES-128 | encrypt = 0x100)
//!   block   16 B  tag BA411E | DATA | LAST         (next = STOP)
//! push list (from the core):
//!   block   16 B  tag BA411E | LAST               (next = STOP)
//! CTRL = FETCHERSCATTERGATHER | PUSHERSCATTERGATHER, FETCHADDR, PUSHADDR,
//! CMD = STARTPUSHER | STARTFETCHER, wait while STATUS.FETCHERBSY | PUSHERBSY
//! ```
//!
//! The descriptors, the configuration word and the key, input and output
//! blocks live in one static area in RAM (`.bss`): the descriptors are
//! written once when the engine is taken (their addresses never change),
//! each request copies the key and the block in and the result out, and
//! wipes all three. Nothing waits on an interrupt: a block takes a few
//! microseconds, and the wait is a bounded poll. No interrupt handler uses
//! the engine, so its owner ([`RadioAes`], a singleton) needs no lock.
//!
//! Side-channel masking: every MG24 header sets
//! `RADIOAES_SIDECHANNEL_COUNTERMEASURES`, but GSDK prepends its mask
//! descriptor only under `SLI_RADIOAES_REQUIRES_MASKING`, which no MG24
//! build of the SDK defines, and the core's `BA411E_HW_CFG_1` reset value
//! (`0x05010127`) has `g_UseMasking` clear. No mask is loaded here; the
//! known answers the engine must reproduce when it is taken (and the MAC's
//! full known-answer suite, `zigbee-mac`'s EFR32 backend) decide on the
//! silicon.
//!
//! Faults: a request that does not finish within a bounded number of status
//! reads, or
//! that raises a fetcher or pusher error, is reported ([`Error`]) after a
//! software reset of the block; a block that does not leave its reset is
//! never used again ([`Error::Poisoned`]). The owner decides what follows:
//! the MAC backend (`zigbee-mac`'s EFR32 backend) re-checks the engine with
//! the known-answer suite before its next use and, when it fails,
//! [retires](RadioAes::retire) it. Nothing stands in for a retired engine (no
//! software AES); [`is_retired`] reports it, and the product turns it into a
//! reset, as it does a poisoned Secure Engine mailbox (the EFR32MG24
//! coordinator NCP of `kufuchs1/pmg24_rust`, `products/pmg24/src/fatal.rs`).

#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::{chip::BusClock, clock};
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::{cell::UnsafeCell, ptr};
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use core::{hint, mem::offset_of, sync::atomic};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::asm;

/// `AES_FETCHADDR`: the first fetch descriptor.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const FETCHADDR: u32 = 0x00;
/// `AES_PUSHADDR`: the first push descriptor.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const PUSHADDR: u32 = 0x10;
/// `AES_IF`: the fetcher's and pusher's flags.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF: u32 = 0x28;
/// `AES_IF_CLR`: clears flags.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_CLR: u32 = 0x30;
/// `AES_CTRL`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL: u32 = 0x34;
/// `AES_CMD`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CMD: u32 = 0x38;
/// `AES_STATUS`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const STATUS: u32 = 0x3C;
/// `AES_BA411E_HW_CFG_1`: what the core was built with.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const HW_CFG_1: u32 = 0x404;

/// `CTRL.FETCHERSCATTERGATHER | CTRL.PUSHERSCATTERGATHER`: both DMAs walk
/// descriptor lists.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL_SCATTER_GATHER: u32 = 0b11;
/// `CTRL.SWRESET`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CTRL_SWRESET: u32 = 1 << 4;
/// `CMD.STARTFETCHER | CMD.STARTPUSHER`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CMD_START: u32 = 0b11;
/// `STATUS.FETCHERBSY | STATUS.PUSHERBSY`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const STATUS_BUSY: u32 = 0b11;
/// `STATUS.SOFTRSTBSY`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const STATUS_SOFTRSTBSY: u32 = 1 << 6;
/// `IF.FETCHERERROR | IF.PUSHERERROR`: a DMA bus error.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_ERRORS: u32 = (1 << 2) | (1 << 5);
/// Every flag of `IF`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_ALL: u32 = 0x3F;
/// `BA411E_HW_CFG_1.g_AesModesPoss` ECB (bit 0) and `g_Keysize` 128
/// (bit 24).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const HW_CFG_ECB_AES128: u32 = 1 | (1 << 24);

/// `DMA_AXI_DESCR_NEXT_STOP`: the last descriptor of a list.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const NEXT_STOP: u32 = 1;
/// `DMA_SG_ENGINESELECT_BA411E`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TAG_BA411E: u32 = 0x01;
/// `DMA_SG_TAG_ISCONFIG`: the bytes go to the core's parameters.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TAG_CONFIG: u32 = 0x10;
/// `DMA_SG_TAG_ISLAST`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TAG_LAST: u32 = 0x20;
/// `DMA_SG_TAG_SETCFGOFFSET(AES_OFFSET_KEY)`: the key's parameter offset.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TAG_OFFSET_KEY: u32 = 8 << 8;
/// `AES_MODEID_ECB | AES_MODEID_NO_CX | AES_MODEID_AES128 |
/// AES_MODEID_ENCRYPT`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const MODE_ECB_128_ENCRYPT: u32 = 0x0000_0100;

/// Status reads before a request counts as hung. A block takes well under
/// a hundred core cycles of the engine plus the DMA's 52 bytes; each read
/// is a peripheral bus access, so this bounds the wait at well under a
/// millisecond.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const POLLS: u32 = 4_000;

/// FIPS-197 Appendix C.1: key, plaintext and ciphertext. Checked whenever
/// the engine is taken.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const SELF_TEST: [[u8; 16]; 3] = [
    [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F],
    [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
    [0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4, 0xC5, 0x5A],
];

/// `RADIOAES_S_BASE` (`efr32mg24b220f1536im48.h`).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const BASE: u32 = 0x4400_0000;

/// The engine's DMA area, in RAM for the program's life.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static AREA: AreaCell = AreaCell(UnsafeCell::new(Area::ZERO));
/// Set by the first [`RadioAes::take`]; never cleared.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static TAKEN: AtomicBool = AtomicBool::new(false);
/// Set when the engine's owner retired it ([`RadioAes::retire`]); never
/// cleared.
static RETIRED: AtomicBool = AtomicBool::new(false);

/// Why the engine refused or failed a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The fetcher or the pusher raised a bus error (`IF.FETCHERERROR` /
    /// `IF.PUSHERERROR`).
    Bus,
    /// The engine computed a wrong block for the FIPS-197 known answer.
    Mismatch,
    /// The block did not leave its software reset: the engine is not used
    /// again.
    Poisoned,
    /// The engine was retired ([`RadioAes::retire`]): nothing serves the
    /// request until the next reset.
    Retired,
    /// The engine was taken before.
    Taken,
    /// The request did not finish within the bounded status poll.
    Timeout,
    /// Host build: there is no RADIOAES.
    Unavailable,
    /// The core lacks AES-128 ECB (`BA411E_HW_CFG_1`).
    Unsupported,
}

/// The RAM the fetcher and the pusher read and write: the descriptors, the
/// configuration word and the three blocks.
#[repr(C, align(16))]
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct Area {
    /// The configuration word (`MODE_ECB_128_ENCRYPT`).
    config: u32,
    /// The fetch list: key, configuration, input block.
    fetch:  [Descriptor; 3],
    /// The input block.
    input:  [u8; 16],
    /// The key.
    key:    [u8; 16],
    /// The output block the pusher writes.
    output: [u8; 16],
    /// The push list: the output block.
    push:   Descriptor,
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const _: () = assert!(
    offset_of!(Area, key) == offset_of!(Area, input).strict_add(16)
        && offset_of!(Area, output) == offset_of!(Area, key).strict_add(16),
    "one wipe covers the input, the key and the output"
);

/// The [`AREA`] cell.
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct AreaCell(UnsafeCell<Area>);

/// `sli_radioaes_dma_descr_t`, in the order the DMA reads it: the bus
/// address of the bytes, the bus address of the next descriptor (or
/// [`NEXT_STOP`]), the byte count with the DMA flags, and the tag (where the
/// bytes go, `DMA_SG_*`).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
type Descriptor = [u32; 4];

/// The block's registers and clocks: MMIO on the target, a model in the
/// host tests.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
trait Bus {
    /// Bus address of `pointer` as the engine's DMA sees it.
    fn bus_address(&self, pointer: *const u8) -> u32;
    /// Open the block's clocks (`CMU_CLKEN0.RADIOAES`,
    /// `CMU_RADIOCLKCTRL.EN`).
    fn enable_clocks(&mut self);
    /// Read the register at `offset`.
    fn read(&mut self, offset: u32) -> u32;
    /// Write `value` to the register at `offset`.
    fn write(&mut self, offset: u32, value: u32);
}

/// The engine over a [`Bus`] and an [`Area`].
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct Engine<B: Bus> {
    /// The DMA area, owned by this engine (see [`Engine::new`]).
    area:     *mut Area,
    /// The registers.
    bus:      B,
    /// The block did not leave a software reset.
    poisoned: bool,
}

/// The RADIOAES registers on the target.
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct Mmio;

/// The EFR32MG24's RADIOAES, the only one ([`RadioAes::take`]).
pub struct RadioAes {
    /// The engine.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    engine:   Engine<Mmio>,
    /// Host builds have no engine.
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    _private: (),
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl Area {
    /// The area before the engine is taken.
    #[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
    const ZERO: Self =
        Self { config: 0, fetch: [[0; 4]; 3], input: [0; 16], key: [0; 16], output: [0; 16], push: [0; 4] };
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl<B: Bus> Engine<B> {
    /// Encrypt `block` in place under `key` (one ECB block). On an error
    /// `block` is unchanged and the block was reset.
    fn encrypt(&mut self, key: &[u8; 16], block: &mut [u8; 16]) -> Result<(), Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let area = self.area;
        // SAFETY: the area is this engine's (`new`); no transfer is in
        // flight (each one ended or the block was reset).
        unsafe { store(area, offset_of!(Area, key), &words(key)) }
        // SAFETY: as for the key.
        unsafe { store(area, offset_of!(Area, input), &words(block)) }
        // SAFETY: as for the key.
        unsafe { store(area, offset_of!(Area, output), &[0; 4]) }
        let fetch = self.bus.bus_address(field::<Descriptor>(area, offset_of!(Area, fetch)).cast_const().cast());
        let push = self.bus.bus_address(field::<Descriptor>(area, offset_of!(Area, push)).cast_const().cast());
        dma_fence();
        self.bus.write(IF_CLR, IF_ALL);
        self.bus.write(CTRL, CTRL_SCATTER_GATHER);
        self.bus.write(FETCHADDR, fetch);
        self.bus.write(PUSHADDR, push);
        self.bus.write(CMD, CMD_START);
        let bus = &mut self.bus;
        let finished = poll(|| bus.read(STATUS) & STATUS_BUSY == 0);
        dma_fence();
        let flags = self.bus.read(IF);
        self.bus.write(IF_CLR, IF_ALL);
        let result = if !finished {
            Err(Error::Timeout)
        } else if flags & IF_ERRORS != 0 {
            Err(Error::Bus)
        } else {
            Ok(())
        };
        if result.is_err() {
            self.reset()?;
        } else {
            // SAFETY: the transfer ended; the pusher wrote the output.
            *block = unsafe { load(area, offset_of!(Area, output)) };
        }
        // SAFETY: as above: no transfer is in flight.
        // The input, the key and the output, which follow each other.
        unsafe { store(area, offset_of!(Area, input), &[0; 12]) }
        result
    }

    /// The engine over `bus` with the DMA area at `area`: clocks open, the
    /// descriptor lists written, the core checked for AES-128 ECB and the
    /// FIPS-197 known answer.
    ///
    /// # Safety
    ///
    /// `area` is valid for the whole life of the engine and of any transfer
    /// it starts, and nothing else accesses it.
    unsafe fn new(mut bus: B, area: *mut Area) -> Result<Self, Error> {
        bus.enable_clocks();
        let address = |offset: usize| bus.bus_address(area.cast_const().cast::<u8>().wrapping_byte_add(offset));
        let fetch = offset_of!(Area, fetch);
        let descriptor = size_of::<Descriptor>();
        let key = [
            address(offset_of!(Area, key)),
            address(fetch.strict_add(descriptor)),
            16,
            TAG_BA411E | TAG_CONFIG | TAG_OFFSET_KEY,
        ];
        let config = [
            address(offset_of!(Area, config)),
            address(fetch.strict_add(descriptor.strict_mul(2))),
            4,
            TAG_BA411E | TAG_CONFIG,
        ];
        let input = [address(offset_of!(Area, input)), NEXT_STOP, 16, TAG_BA411E | TAG_LAST];
        let output = [address(offset_of!(Area, output)), NEXT_STOP, 16, TAG_BA411E | TAG_LAST];
        // SAFETY: the caller hands the area to this engine; nothing
        // transfers yet.
        unsafe { store(area, offset_of!(Area, config), &[MODE_ECB_128_ENCRYPT]) }
        // SAFETY: as for the configuration word.
        unsafe { store(area, fetch, [key, config, input].as_flattened()) }
        // SAFETY: as for the configuration word.
        unsafe { store(area, offset_of!(Area, push), &output) }
        let mut engine = Self { area, bus, poisoned: false };
        if engine.bus.read(HW_CFG_1) & HW_CFG_ECB_AES128 != HW_CFG_ECB_AES128 {
            return Err(Error::Unsupported);
        }
        let [self_test_key, plaintext, ciphertext] = SELF_TEST;
        let mut block = plaintext;
        engine.encrypt(&self_test_key, &mut block)?;
        if block != ciphertext {
            return Err(Error::Mismatch);
        }
        Ok(engine)
    }

    /// Software-reset the block (bounded); one that stays in reset poisons
    /// the engine.
    fn reset(&mut self) -> Result<(), Error> {
        self.bus.write(CTRL, CTRL_SWRESET);
        self.bus.write(CTRL, 0);
        let bus = &mut self.bus;
        if poll(|| bus.read(STATUS) & (STATUS_SOFTRSTBSY | STATUS_BUSY) == 0) {
            Ok(())
        } else {
            self.poisoned = true;
            Err(Error::Poisoned)
        }
    }
}

impl RadioAes {
    /// Encrypt `block` in place under `key`: one AES-128 forward block (the
    /// only direction CCM* and AES-MMO use). About 52 bytes of DMA and a
    /// handful of register accesses; no software key schedule.
    ///
    /// # Errors
    ///
    /// [`Error::Timeout`] or [`Error::Bus`] for a request that failed (the
    /// block was reset; `block` is unchanged), [`Error::Poisoned`] once the
    /// block stayed in reset.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn encrypt_block(&mut self, key: &[u8; 16], block: &mut [u8; 16]) -> Result<(), Error> {
        self.engine.encrypt(key, block)
    }

    /// Host builds have no engine: [`Error::Unavailable`].
    ///
    /// # Errors
    ///
    /// Always [`Error::Unavailable`].
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    #[inline]
    pub const fn encrypt_block(&mut self, _key: &[u8; 16], _block: &mut [u8; 16]) -> Result<(), Error> {
        let Self { _private: () } = *self;
        Err(Error::Unavailable)
    }

    /// Retire the engine for the rest of the program.
    ///
    /// Its owner found it failing (the MAC backend: a re-check with the
    /// known-answer suite after a failed request). The engine is gone with
    /// it, nothing takes it again ([`Self::take`] answers [`Error::Taken`])
    /// and [`is_retired`] says so until the next reset.
    #[inline]
    pub fn retire(self) {
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        let Self { engine: _ } = self;
        #[cfg(not(all(target_arch = "arm", target_os = "none")))]
        let Self { _private: () } = self;
        mark_retired();
    }

    /// Take the RADIOAES: open its clocks, write the DMA descriptor lists
    /// and check the core (AES-128 ECB built in, the FIPS-197 C.1 known
    /// answer). Once per program.
    ///
    /// # Errors
    ///
    /// [`Error::Taken`] after the first call, [`Error::Unsupported`],
    /// [`Error::Mismatch`] and the errors of [`Self::encrypt_block`] for a
    /// core that failed the check.
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    #[inline]
    pub fn take() -> Result<Self, Error> {
        TAKEN.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).or(Err(Error::Taken))?;
        // SAFETY: `TAKEN` makes this the only engine, and with it the only
        // user of `AREA`, for the rest of the program.
        let engine = unsafe { Engine::new(Mmio, AREA.0.get()) }?;
        Ok(Self { engine })
    }

    /// Host builds have no RADIOAES.
    ///
    /// # Errors
    ///
    /// Always [`Error::Unavailable`].
    #[cfg(not(all(target_arch = "arm", target_os = "none")))]
    #[inline]
    pub const fn take() -> Result<Self, Error> { Err(Error::Unavailable) }
}

// SAFETY: the engine owns its area exclusively (`Engine::new`), so moving
// it to another context moves the only access to the area with it.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe impl<B> Send for Engine<B> where B: Bus + Send {}

#[cfg(all(target_arch = "arm", target_os = "none"))]
impl Bus for Mmio {
    fn bus_address(&self, pointer: *const u8) -> u32 { pointer.expose_provenance().saturating_cast() }

    fn enable_clocks(&mut self) {
        clock::enable_radio_clocks();
        clock::enable_bus(BusClock::RADIOAES);
    }

    fn read(&mut self, offset: u32) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(BASE.strict_add(offset).saturating_cast());
        // SAFETY: a RADIOAES register; the singleton engine owns the block.
        unsafe { address.read_volatile() }
    }

    fn write(&mut self, offset: u32, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(BASE.strict_add(offset).saturating_cast());
        // SAFETY: a RADIOAES register; the singleton engine owns the block.
        unsafe { address.write_volatile(value) }
    }
}

// SAFETY: only the singleton engine (`TAKEN`) touches the area, from
// thread mode, never while another access to it runs.
#[cfg(all(target_arch = "arm", target_os = "none"))]
unsafe impl Sync for AreaCell {}

/// Order the CPU's stores to the area before the register write that starts
/// the DMA, and the DMA's writes before the CPU reads them.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn dma_fence() {
    atomic::compiler_fence(Ordering::SeqCst);
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    asm::dsb();
}

/// The field of type `T` at byte `offset` of the area at `area`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const fn field<T>(area: *mut Area, offset: usize) -> *mut T { area.wrapping_byte_add(offset).cast() }

/// Whether the engine's owner retired it ([`RadioAes::retire`]).
///
/// AES-128 on the RADIOAES is then unavailable until the next reset, and
/// nothing stands in for it. The product decides what follows (the PMG24
/// coordinator NCP resets).
#[inline]
#[must_use = "the state is only read"]
pub fn is_retired() -> bool { RETIRED.load(Ordering::Acquire) }

/// The block at byte `offset` of the area at `area`, read a volatile word at
/// a time.
///
/// # Safety
///
/// The 16 bytes are inside the area, and no transfer is in flight.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe fn load(area: *mut Area, offset: usize) -> [u8; 16] {
    let mut block = [0_u8; 16];
    let (chunks, _) = block.as_chunks_mut::<4>();
    for (chunk, at) in chunks.iter_mut().zip((offset..).step_by(4)) {
        // SAFETY: inside the area (the caller's contract).
        *chunk = unsafe { field::<u32>(area, at).read_volatile() }.to_le_bytes();
    }
    block
}

/// Record that the engine was retired ([`RadioAes::retire`]).
fn mark_retired() { RETIRED.store(true, Ordering::Release); }

/// Write `values` from byte `offset` of the area at `area`, a volatile word
/// at a time (the DMA reads them).
///
/// # Safety
///
/// The words are inside the area, and no transfer is in flight.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe fn store(area: *mut Area, offset: usize, values: &[u32]) {
    for (&value, at) in values.iter().zip((offset..).step_by(4)) {
        // SAFETY: inside the area (the caller's contract).
        unsafe { field::<u32>(area, at).write_volatile(value) }
    }
}

/// `block` as the four words the DMA reads, in memory order (the core is
/// little-endian).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn words(block: &[u8; 16]) -> [u32; 4] {
    let (chunks, _) = block.as_chunks::<4>();
    let mut out = [0_u32; 4];
    for (word, chunk) in out.iter_mut().zip(chunks) {
        *word = u32::from_le_bytes(*chunk);
    }
    out
}

/// Whether `done` holds within [`POLLS`] tries.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn poll(mut done: impl FnMut() -> bool) -> bool {
    (0..POLLS).any(|_poll| {
        let finished = done();
        hint::spin_loop();
        finished
    })
}

#[cfg(test)] mod tests;
