//! Secure Engine mailbox (xG24 HSE): the TRNG.
//!
//! The application core asks the Secure Engine for random bytes over the
//! SEMAILBOX host interface (GSDK 4.5.0 `em_se.c` `SE_executeCommand`,
//! `sl_se_manager_entropy.c` `sl_se_get_random`):
//!
//! 1. wait for `TX_STATUS.TXINT` (mailbox free);
//! 2. `TX_HEADER` = message size in bytes, `4 * (4 + parameters)`;
//! 3. FIFO ← command word, input descriptor (0: none), output descriptor
//!    address, parameters (here the byte count);
//! 4. wait for `RX_STATUS.RXINT`; the result code is `RX_HEADER & 0x000F_0000`
//!    (0 = OK). The SE has written the output through the descriptor (`{data,
//!    next = STOP, length | REALIGN}`) by DMA into our RAM.
//!
//! `SLI_SE_COMMAND_TRNG_GET_RANDOM` = `0x0700_0000`. The SE's TRNG passes
//! its own health tests; a non-OK result is reported, never replaced by a
//! weaker source. Not yet run on hardware.
//!
//! DMA memory and mailbox ownership: the SE reads the output descriptor and
//! writes the random bytes by DMA, possibly *after* our bounded wait gave
//! up. Both therefore live in a `static` area (`TrngDma`) that only the
//! holder of the mailbox lock touches, never on the caller's stack. A
//! command that was submitted but not answered in time (or rejected with
//! `TX_STATUS.TXERROR`) poisons the mailbox: no client sends another
//! command and nobody reads or reuses the DMA area until reset, so a late
//! completion only writes memory nobody uses, and its response cannot be
//! taken for the answer to a later command. Nothing is published from a
//! failed request: the caller's buffer is zeroed.
//!
//! Waiting for the answer is a bounded busy-wait (`poll`: at most
//! `TIMEOUT_POLLS` reads of `RX_STATUS`, about 50 ms at 39 MHz; a TRNG
//! request of [`CHUNK`] bytes is answered within microseconds, not yet
//! measured on silicon), not a sleep on the mailbox's `SEMBRX` interrupt.
//! The only caller is the MAC's `PlatformServices::fill_random`, which the
//! MAC trait declares synchronous and the NWK, APS and BDB layers call from
//! synchronous code (frame counters' nonces, key and PAN ID generation, a
//! few bytes per call): an asynchronous variant would change every layer's
//! API for a wait of microseconds. A timeout poisons the mailbox (below), so
//! the spin never repeats.
//!
//! Recovery is the product's decision, not this driver's: a poisoned
//! mailbox ([`is_poisoned`]) only comes back with a reset, and the
//! EFR32MG24 coordinator NCP of `kufuchs1/pmg24_rust` turns it into a
//! reported, controlled reset (`products/pmg24/src/fatal.rs` there).

#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::{chip::BusClock, clock};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::ptr;
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
use core::sync::atomic::{AtomicBool as HostAtomicBool, Ordering as HostOrdering};
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use core::{
    hint,
    mem::offset_of,
    sync::atomic::{self, AtomicBool, Ordering},
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::asm;

/// `SEMAILBOX_HOST.FIFO` (`efr32mg24_semailbox.h`): the command words.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const FIFO: u32 = 0x00;
/// `SEMAILBOX_HOST.TX_STATUS`: the state of the command side.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TX_STATUS: u32 = 0x40;
/// `SEMAILBOX_HOST.RX_STATUS`: the state of the response side.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RX_STATUS: u32 = 0x44;
/// `SEMAILBOX_HOST.TX_HEADER`: the size of the next command.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TX_HEADER: u32 = 0x50;
/// `SEMAILBOX_HOST.RX_HEADER`: the response; reading it takes it.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RX_HEADER: u32 = 0x54;

/// `SEMAILBOX_S_HOST_BASE` (efr32mg24a410f1536im48.h).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const SEMAILBOX_HOST_BASE: u32 = 0x4C00_0000;
/// `TX_STATUS.TXINT`: the mailbox can take a new command.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TX_STATUS_TXINT: u32 = 1 << 20;
/// `TX_STATUS.TXERROR`: the command was not accepted.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const TX_STATUS_TXERROR: u32 = 1 << 23;
/// `RX_STATUS.RXINT`: a response is available.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RX_STATUS_RXINT: u32 = 1 << 20;
/// `RX_STATUS.RXERROR`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RX_STATUS_RXERROR: u32 = 1 << 23;
/// The result code in `RX_HEADER` (0 = OK).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RESPONSE_MASK: u32 = 0x000F_0000;

/// `SLI_SE_COMMAND_TRNG_GET_RANDOM`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const COMMAND_TRNG_GET_RANDOM: u32 = 0x0700_0000;
/// `SE_DataTransfer_t.next`: the last descriptor of the list.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const DATATRANSFER_STOP: u32 = 0x0000_0001;
/// `SE_DataTransfer_t.length` flag: realign the transfer.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const DATATRANSFER_REALIGN: u32 = 0x2000_0000;

/// Bytes per mailbox command (a multiple of four; the stack asks for at
/// most 18 at a time).
pub const CHUNK: usize = 64;
/// Words per mailbox command.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const CHUNK_WORDS: usize = CHUNK.div_euclid(4);
/// Bounded polls of the mailbox status (the SE answers in microseconds;
/// this is about 50 ms at 39 MHz).
#[cfg(all(target_arch = "arm", target_os = "none"))]
const TIMEOUT_POLLS: u32 = 2_000_000;

/// The image's only SE mailbox. Thread mode only.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static MAILBOX: MailboxLock = MailboxLock::new();

/// The host's stand-in for the mailbox's poisoned flag: never set.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
static HOST_POISONED: HostAtomicBool = HostAtomicBool::new(false);

/// DMA area of the TRNG. Accessed only by [`fill_random`] while it holds
/// [`MAILBOX`]; after a poisoning timeout never again, so a late SE write
/// cannot reach live data.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static mut TRNG_DMA: TrngDma = TrngDma::ZERO;

/// Why a TRNG request failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Another caller holds the mailbox.
    Busy,
    /// The mailbox reported `TX_STATUS.TXERROR` / `RX_STATUS.RXERROR`.
    MailboxError,
    /// An earlier command was not answered (or not accepted); the mailbox
    /// is unusable until reset.
    Poisoned,
    /// The SE answered with this non-OK result code (`RX_HEADER` bits
    /// 19:16, shifted down).
    Response(u8),
    /// The mailbox did not become free or the SE did not answer.
    Timeout,
    /// Host build: there is no Secure Engine.
    Unavailable,
}

/// `SE_DataTransfer_t`.
#[repr(C)]
#[derive(Clone, Copy)]
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct DataTransfer {
    /// Bus address of the data.
    data:   u32,
    /// Bus address of the next descriptor, or [`DATATRANSFER_STOP`].
    next:   u32,
    /// Bytes to transfer, with the `DATATRANSFER_*` flags.
    length: u32,
}

/// How a TRNG command failed ([`request`]).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
struct Fault {
    /// The error reported to the caller.
    error:     Error,
    /// The command was submitted and its completion is unknown.
    in_flight: bool,
}

/// Ownership of the SE mailbox and of every DMA area a client hands to the
/// SE: one request at a time; a submitted command that was not answered
/// poisons it for good.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(crate) struct MailboxLock {
    /// A request holds the mailbox.
    busy:     AtomicBool,
    /// A command was left in flight: no request may run again.
    poisoned: AtomicBool,
}

/// The mailbox registers on the target.
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct Mmio;

/// RAM shared with the SE DMA for one TRNG command: the output descriptor
/// and the buffer it points to.
#[repr(C, align(4))]
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(crate) struct TrngDma {
    /// The output descriptor.
    descriptor: DataTransfer,
    /// The random words the SE writes.
    words:      [u32; CHUNK_WORDS],
}

/// Mailbox register access: MMIO on the target, a model in host tests.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
pub(crate) trait SeBus {
    /// Bus address of `ptr` as the SE DMA sees it.
    fn bus_address(&self, ptr: *const u8) -> u32;
    /// Open the mailbox bus clock (`CMU_CLKEN1.SEMAILBOXHOST`).
    fn enable_clock(&mut self) {}
    /// Read the mailbox register at `offset`.
    fn read(&mut self, offset: u32) -> u32;
    /// Write `value` to the mailbox register at `offset`.
    fn write(&mut self, offset: u32, value: u32);
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl Fault {
    /// A failure before the command was submitted.
    const fn before_submit(error: Error) -> Self { Self { error, in_flight: false } }

    /// A failure after the SE answered.
    const fn completed(error: Error) -> Self { Self { error, in_flight: false } }

    /// A failure while the command may still run.
    const fn in_flight(error: Error) -> Self { Self { error, in_flight: true } }
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl MailboxLock {
    /// Whether a command was left in flight.
    pub(crate) fn is_poisoned(&self) -> bool { self.poisoned.load(Ordering::Acquire) }

    /// Take the mailbox for one request.
    pub(crate) fn lock(&self) -> Result<(), Error> {
        if self.poisoned.load(Ordering::Acquire) {
            return Err(Error::Poisoned);
        }
        if self.busy.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_ok() {
            Ok(())
        } else {
            Err(Error::Busy)
        }
    }

    /// A free, unpoisoned mailbox.
    pub(crate) const fn new() -> Self { Self { busy: AtomicBool::new(false), poisoned: AtomicBool::new(false) } }

    /// Refuse every later request of every client (until reset).
    pub(crate) fn poison(&self) { self.poisoned.store(true, Ordering::Release); }

    /// Release the mailbox after [`Self::lock`].
    pub(crate) fn unlock(&self) { self.busy.store(false, Ordering::Release); }
}

#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl TrngDma {
    /// The area before any command.
    pub(crate) const ZERO: Self =
        Self { descriptor: DataTransfer { data: 0, next: 0, length: 0 }, words: [0; CHUNK_WORDS] };
}

#[cfg(all(target_arch = "arm", target_os = "none"))]
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
impl SeBus for Mmio {
    fn bus_address(&self, ptr: *const u8) -> u32 { ptr.expose_provenance().saturating_cast() }

    fn enable_clock(&mut self) { clock::enable_bus(BusClock::SEMAILBOXHOST); }

    fn read(&mut self, offset: u32) -> u32 {
        let address = ptr::with_exposed_provenance::<u32>(SEMAILBOX_HOST_BASE.strict_add(offset).saturating_cast());
        // SAFETY: SEMAILBOX_HOST register; the caller holds the mailbox.
        unsafe { address.read_volatile() }
    }

    fn write(&mut self, offset: u32, value: u32) {
        let address = ptr::with_exposed_provenance_mut::<u32>(SEMAILBOX_HOST_BASE.strict_add(offset).saturating_cast());
        // SAFETY: SEMAILBOX_HOST register; the caller holds the mailbox.
        unsafe { address.write_volatile(value) }
    }
}

/// The message words of one TRNG request, in FIFO order after the header.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const fn trng_message(descriptor: u32, length: u32) -> (u32, [u32; 4]) {
    (4 * (4 + 1), [COMMAND_TRNG_GET_RANDOM, 0, descriptor, length])
}

/// Order the CPU's DMA-area stores before the MMIO write that starts the
/// SE, and the SE's DMA writes before the CPU reads them.
#[inline]
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn dma_fence() {
    atomic::compiler_fence(Ordering::SeqCst);
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    asm::dsb();
}

/// Poll `done` up to `iterations` times.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn poll(iterations: u32, mut done: impl FnMut() -> bool) -> Result<(), Error> {
    for _ in 0..iterations {
        if done() {
            return Ok(());
        }
        hint::spin_loop();
    }
    Err(Error::Timeout)
}

/// The descriptor of the DMA area at `dma`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const fn descriptor_of(dma: *mut TrngDma) -> *mut DataTransfer {
    dma.wrapping_byte_add(offset_of!(TrngDma, descriptor)).cast()
}

/// The first random word of the DMA area at `dma`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const fn words_of(dma: *mut TrngDma) -> *mut u32 { dma.wrapping_byte_add(offset_of!(TrngDma, words)).cast() }

/// Zero the random words of the DMA area at `dma` (volatile writes).
///
/// # Safety
///
/// `dma` is valid and only the caller, who holds the mailbox lock, uses
/// it.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe fn wipe(dma: *mut TrngDma) {
    let words = words_of(dma);
    for index in 0..CHUNK_WORDS {
        // SAFETY: inside the area (`index < CHUNK_WORDS`); the caller owns
        // it.
        unsafe { words.wrapping_add(index).write_volatile(0) }
    }
}

/// Fill `output` with Secure Engine TRNG bytes. On error `output` is
/// zeroed.
///
/// # Errors
///
/// [`Error::Busy`] while another caller holds the mailbox,
/// [`Error::Poisoned`] after an unanswered command,
/// [`Error::Timeout`], [`Error::MailboxError`] and
/// [`Error::Response`] for a command that failed.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
pub fn fill_random(output: &mut [u8]) -> Result<(), Error> {
    // SAFETY: `TRNG_DMA` is a static used only here, under `MAILBOX`.
    unsafe { fill_random_with(&mut Mmio, &MAILBOX, &raw mut TRNG_DMA, TIMEOUT_POLLS, output) }
}

/// Host build: no Secure Engine; fails explicitly, never fakes entropy.
///
/// # Errors
///
/// Always [`Error::Unavailable`]; `output` is zeroed.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
pub fn fill_random(output: &mut [u8]) -> Result<(), Error> {
    output.fill(0);
    Err(Error::Unavailable)
}

/// Whether an unanswered (or refused) command has poisoned the SE
/// mailbox: every later request fails with [`Error::Poisoned`] until
/// the chip resets. A cheap flag read, meant for the product's main loop.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
#[must_use = "the state is only read"]
pub fn is_poisoned() -> bool { MAILBOX.is_poisoned() }

/// Host build: there is no mailbox to poison, so the flag stays clear. It is
/// still read like the target's, so callers see one signature everywhere.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
#[inline]
#[must_use = "the state is only read"]
pub fn is_poisoned() -> bool { HOST_POISONED.load(HostOrdering::Acquire) }

/// Fill `output` through `bus` and the DMA area `dma` under `lock`.
///
/// # Safety
///
/// `dma` must stay valid for the rest of the program (a timed-out command
/// may still be completed by the SE) and be accessed only by holders of
/// `lock`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe fn fill_random_with<B>(
    bus: &mut B,
    lock: &MailboxLock,
    dma: *mut TrngDma,
    timeout: u32,
    output: &mut [u8],
) -> Result<(), Error>
where
    B: SeBus,
{
    if let Err(error) = lock.lock() {
        output.fill(0);
        return Err(error);
    }
    bus.enable_clock();
    let mut result = Ok(());
    for chunk in output.chunks_mut(CHUNK) {
        let length = chunk.len().next_multiple_of(4).saturating_cast();
        // SAFETY: we hold `lock`; see the function contract.
        match unsafe { request(bus, dma, timeout, length) } {
            Ok(()) => {
                let words = words_of(dma);
                for (index, bytes) in chunk.chunks_mut(4).enumerate() {
                    // SAFETY: the command completed and we hold `lock`; in
                    // bounds (`index < CHUNK_WORDS`), written by the SE.
                    let word = unsafe { words.wrapping_add(index).read_volatile() };
                    for (byte, value) in bytes.iter_mut().zip(word.to_le_bytes()) {
                        *byte = value;
                    }
                }
                // Wipe the copy of the random bytes.
                // SAFETY: as above.
                unsafe { wipe(dma) }
            },
            Err(fault) => {
                if fault.in_flight {
                    // The SE may still answer and write the DMA area: no
                    // client may use the mailbox or the area again.
                    lock.poison();
                }
                result = Err(fault.error);
                break;
            },
        }
    }
    if result.is_err() {
        output.fill(0);
    }
    lock.unlock();
    result
}

/// One TRNG command of `length` bytes into `(*dma).words`.
///
/// # Safety
///
/// As [`fill_random_with`]; the caller holds the mailbox lock.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
unsafe fn request<B>(bus: &mut B, dma: *mut TrngDma, timeout: u32, length: u32) -> Result<(), Fault>
where
    B: SeBus,
{
    // Nothing is submitted yet: a busy mailbox is a plain timeout.
    poll(timeout, || bus.read(TX_STATUS) & TX_STATUS_TXINT != 0).map_err(Fault::before_submit)?;
    // A response nobody read would be taken for ours: drain it. A foreign
    // command in flight cannot exist: clients are serialized by the lock and
    // an unanswered command poisons it.
    if bus.read(RX_STATUS) & RX_STATUS_RXINT != 0 {
        let _: u32 = bus.read(RX_HEADER);
    }
    // No command is in flight and we hold the lock, so the area is ours
    // alone until the SE gets the descriptor address below.
    // SAFETY: as above.
    unsafe { wipe(dma) }
    let descriptor = descriptor_of(dma);
    let fields = [
        (offset_of!(DataTransfer, data), bus.bus_address(words_of(dma).cast())),
        (offset_of!(DataTransfer, next), DATATRANSFER_STOP),
        (offset_of!(DataTransfer, length), length | DATATRANSFER_REALIGN),
    ];
    for (offset, value) in fields {
        // SAFETY: as above; a field of the descriptor inside the area.
        unsafe { descriptor.wrapping_byte_add(offset).cast::<u32>().write_volatile(value) }
    }
    let (header, message) = trng_message(bus.bus_address(descriptor.cast()), length);
    dma_fence();
    bus.write(TX_HEADER, header);
    for word in message {
        bus.write(FIFO, word);
    }
    if bus.read(TX_STATUS) & TX_STATUS_TXERROR != 0 {
        // Whether the SE will still run the command is unknown.
        return Err(Fault::in_flight(Error::MailboxError));
    }
    poll(timeout, || bus.read(RX_STATUS) & RX_STATUS_RXINT != 0).map_err(Fault::in_flight)?;
    let rx_status = bus.read(RX_STATUS);
    let response = (bus.read(RX_HEADER) & RESPONSE_MASK) >> 16_u32;
    dma_fence();
    if rx_status & RX_STATUS_RXERROR != 0 {
        return Err(Fault::completed(Error::MailboxError));
    }
    if response != 0 {
        return Err(Fault::completed(Error::Response(response.truncate())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::{
        CHUNK,
        CHUNK_WORDS,
        COMMAND_TRNG_GET_RANDOM,
        DATATRANSFER_REALIGN,
        DATATRANSFER_STOP,
        DataTransfer,
        Error,
        FIFO,
        MailboxLock,
        RX_HEADER,
        RX_STATUS,
        RX_STATUS_RXERROR,
        RX_STATUS_RXINT,
        SeBus,
        TX_HEADER,
        TX_STATUS,
        TX_STATUS_TXERROR,
        TX_STATUS_TXINT,
        TrngDma,
        fill_random,
        fill_random_with,
        is_poisoned,
        trng_message,
    };
    use alloc::{boxed::Box, vec::Vec};

    /// Fake bus address of the host DMA area.
    const FAKE_RAM: u32 = 0x2000_1000;

    /// Fake 32-bit bus addresses for the host DMA area: the model only sees
    /// `u32` words, as the SE does, and fails the test on any address
    /// outside it.
    struct AddressMap {
        /// The start of the DMA area.
        base: *mut u8,
        /// Its size in bytes.
        len:  usize,
    }

    /// How the model SE answers a command.
    #[derive(Clone, Copy, PartialEq)]
    enum Answer {
        /// Never: the command stays in flight.
        Never,
        /// At once, with the OK result.
        Now,
        /// At once, with this result code.
        Response(u8),
        /// At once, with `RX_STATUS.RXERROR`.
        RxError,
        /// Not at all: `TX_STATUS.TXERROR`.
        TxError,
    }

    /// Behavioural SE mailbox: collects one command from the FIFO, follows
    /// the output descriptor through the fake bus addresses and writes a
    /// byte pattern by "DMA".
    struct Model {
        /// How the next command is answered.
        answer:        Answer,
        /// `enable_clock` calls.
        clock_enables: u32,
        /// Commands received.
        commands:      u32,
        /// The words of the command being received.
        fifo:          Vec<u32>,
        /// `TX_HEADER` of the command being received.
        header:        Option<u32>,
        /// The DMA area's bus addresses.
        map:           AddressMap,
        /// The next byte the "DMA" writes.
        next_byte:     u8,
        /// The descriptor address and length of the command in flight.
        pending:       Option<(u32, u32)>,
        /// The response's `RX_HEADER`.
        rx_header:     u32,
        /// A response is waiting (`RX_STATUS.RXINT`).
        rx_ready:      bool,
        /// The mailbox refuses commands (`TX_STATUS.TXINT` clear).
        tx_busy:       bool,
        /// `TX_STATUS.TXERROR`.
        tx_error:      bool,
    }

    impl AddressMap {
        /// The fake bus address of `ptr`.
        fn to_bus(&self, ptr: *const u8) -> u32 {
            let offset = ptr.addr().checked_sub(self.base.addr()).filter(|&offset| offset < self.len);
            assert!(offset.is_some(), "DMA pointer outside the TRNG DMA area");
            FAKE_RAM.strict_add(offset.unwrap_or_default().saturating_cast())
        }

        /// The host pointer of `len` bytes at the fake bus address
        /// `address`.
        fn to_host(&self, address: u32, len: usize) -> *mut u8 {
            let offset = address
                .checked_sub(FAKE_RAM)
                .map(u32::saturating_cast::<usize>)
                .filter(|&offset| offset.strict_add(len) <= self.len);
            assert!(offset.is_some(), "SE DMA access outside the TRNG DMA area");
            self.base.wrapping_add(offset.unwrap_or_default())
        }
    }

    impl Model {
        /// Run the pending command's DMA: read the descriptor, write the
        /// pattern, post the response (also used for a late completion).
        fn complete(&mut self, response: u8) {
            let pending = self.pending.take();
            assert!(pending.is_some(), "no command in flight");
            let (descriptor, length) = pending.unwrap_or_default();
            // SAFETY: `to_host` checked the range against the DMA area.
            let transfer = unsafe {
                self.map.to_host(descriptor, size_of::<DataTransfer>()).cast::<DataTransfer>().read_unaligned()
            };
            assert_eq!(transfer.next, DATATRANSFER_STOP, "one descriptor");
            assert_eq!(transfer.length, length | DATATRANSFER_REALIGN, "the command's length");
            let bytes = length.saturating_cast();
            let out = self.map.to_host(transfer.data, bytes);
            for index in 0..bytes {
                // SAFETY: range checked by `to_host`.
                unsafe { out.wrapping_add(index).write(self.next_byte) }
                self.next_byte = self.next_byte.wrapping_add(1);
            }
            self.rx_ready = true;
            self.rx_header = u32::from(response) << 16_u32;
        }

        /// A free mailbox over the DMA area at `dma` that answers at once.
        fn new(dma: *mut TrngDma) -> Self {
            Self {
                map:           AddressMap { base: dma.cast(), len: size_of::<TrngDma>() },
                answer:        Answer::Now,
                tx_busy:       false,
                header:        None,
                fifo:          Vec::new(),
                pending:       None,
                rx_ready:      false,
                rx_header:     0,
                tx_error:      false,
                commands:      0,
                next_byte:     1,
                clock_enables: 0,
            }
        }
    }

    impl SeBus for Model {
        fn bus_address(&self, ptr: *const u8) -> u32 { self.map.to_bus(ptr) }

        fn enable_clock(&mut self) { self.clock_enables = self.clock_enables.strict_add(1); }

        fn read(&mut self, offset: u32) -> u32 {
            assert!(matches!(offset, TX_STATUS | RX_STATUS | RX_HEADER), "unexpected read {offset:#x}");
            match offset {
                TX_STATUS => {
                    let mut value = if self.tx_busy { 0 } else { TX_STATUS_TXINT };
                    if self.tx_error {
                        value |= TX_STATUS_TXERROR;
                    }
                    value
                },
                RX_STATUS => {
                    let mut value = if self.rx_ready { RX_STATUS_RXINT } else { 0 };
                    if self.rx_ready && self.answer == Answer::RxError {
                        value |= RX_STATUS_RXERROR;
                    }
                    value
                },
                RX_HEADER => {
                    self.rx_ready = false;
                    self.rx_header
                },
                _ => 0,
            }
        }

        fn write(&mut self, offset: u32, value: u32) {
            assert!(matches!(offset, TX_HEADER | FIFO), "unexpected write {offset:#x}");
            if offset == TX_HEADER {
                assert!(self.pending.is_none(), "command while one is in flight");
                self.header = Some(value);
                self.fifo.clear();
                return;
            }
            self.fifo.push(value);
            assert!(self.header.is_some(), "FIFO before TX_HEADER");
            let words = self.header.unwrap_or_default().div_euclid(4).strict_sub(1);
            if self.fifo.len() != words.saturating_cast::<usize>() {
                return;
            }
            assert_eq!(self.fifo.len(), 4, "command, input, output descriptor, length");
            if let [command, input, descriptor, length] = *self.fifo.as_slice() {
                assert_eq!((command, input), (COMMAND_TRNG_GET_RANDOM, 0), "a TRNG command without input");
                self.commands = self.commands.strict_add(1);
                self.pending = Some((descriptor, length));
            }
            match self.answer {
                Answer::Now | Answer::RxError => self.complete(0),
                Answer::Response(code) => self.complete(code),
                Answer::TxError => self.tx_error = true,
                Answer::Never => {},
            }
        }
    }

    /// A DMA area that, like the static one, outlives every command.
    fn leaked_dma() -> *mut TrngDma { Box::leak(Box::new(TrngDma::ZERO)) }

    /// [`fill_random_with`] on the model with a short timeout.
    fn fill(model: &mut Model, lock: &MailboxLock, dma: *mut TrngDma, out: &mut [u8]) -> Result<(), Error> {
        // SAFETY: `dma` is leaked (lives forever) and only used under `lock`.
        unsafe { fill_random_with(model, lock, dma, 50, out) }
    }

    /// The random words of the DMA area at `dma`.
    fn dma_words(dma: *mut TrngDma) -> [u32; CHUNK_WORDS] {
        // SAFETY: test-owned area, no command in flight in the model.
        unsafe { (*dma).words }
    }

    #[test]
    fn message_matches_em_se_layout() {
        // TX_HEADER counts the header word, command, two descriptors and
        // one parameter: 4 * (4 + 1) bytes.
        let (header, message) = trng_message(0x2000_1000, 16);
        assert_eq!(header, 20);
        assert_eq!(message, [0x0700_0000, 0, 0x2000_1000, 16]);
        assert_eq!(size_of::<DataTransfer>(), 12);
        assert_eq!(size_of::<TrngDma>(), 12 + CHUNK);
        assert_eq!((TX_STATUS, RX_HEADER), (0x40, 0x54));
    }

    #[test]
    fn output_comes_from_the_owned_dma_area_in_chunks() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        let mut out = [0_u8; 70];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Ok(()));
        // 64 bytes, then 6 rounded up to 8.
        assert_eq!(model.commands, 2);
        let expected: Vec<u8> = (1..=64_u8).chain(65..=70).collect();
        assert_eq!(out.as_slice(), expected.as_slice());
        // The DMA copy of the random bytes is wiped; the mailbox is free.
        assert_eq!(dma_words(dma), [0; CHUNK_WORDS]);
        assert_eq!(model.clock_enables, 1);
        assert_eq!(lock.lock(), Ok(()));
        assert!(!lock.is_poisoned());
    }

    #[test]
    fn late_completion_after_timeout_lands_only_in_the_owned_buffer() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        model.answer = Answer::Never;
        let mut out = [0xAA_u8; 16];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Err(Error::Timeout));
        // Nothing published, the mailbox is poisoned and released.
        assert_eq!(out, [0; 16]);
        assert!(lock.is_poisoned());
        assert_eq!(model.commands, 1);

        // The SE completes the abandoned command now. `Model::complete`
        // resolves the descriptor and output addresses through the DMA
        // area's address map, so the write provably stays inside it.
        model.complete(0);
        let words = dma_words(dma);
        assert_eq!(words.get(..4), Some([0x0403_0201, 0x0807_0605, 0x0C0B_0A09, 0x100F_0E0D].as_slice()));
        assert_eq!(out, [0; 16]);

        // Every later request is refused before it touches the mailbox or
        // the DMA area, and the stale response is never consumed.
        model.answer = Answer::Now;
        let mut again = [0x55_u8; 8];
        assert_eq!(fill(&mut model, &lock, dma, &mut again), Err(Error::Poisoned));
        assert_eq!(again, [0; 8]);
        assert_eq!(model.commands, 1);
        assert!(model.rx_ready);
        assert_eq!(dma_words(dma), words);
        assert_eq!(lock.lock(), Err(Error::Poisoned));
    }

    #[test]
    fn rejected_command_poisons_the_mailbox() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        model.answer = Answer::TxError;
        let mut out = [0xAA_u8; 4];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Err(Error::MailboxError));
        assert_eq!(out, [0; 4]);
        assert!(lock.is_poisoned());
    }

    #[test]
    fn busy_mailbox_before_submit_is_a_plain_timeout() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        model.tx_busy = true;
        let mut out = [0xAA_u8; 4];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Err(Error::Timeout));
        assert_eq!(out, [0; 4]);
        assert_eq!(model.commands, 0);
        // Nothing was submitted, so nothing can complete late.
        assert!(!lock.is_poisoned());
        model.tx_busy = false;
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Ok(()));
    }

    #[test]
    fn se_errors_publish_nothing_and_keep_the_mailbox_usable() {
        for (answer, error) in [(Answer::Response(5), Error::Response(5)), (Answer::RxError, Error::MailboxError)] {
            let dma = leaked_dma();
            let lock = MailboxLock::new();
            let mut model = Model::new(dma);
            model.answer = answer;
            let mut out = [0xAA_u8; 70];
            assert_eq!(fill(&mut model, &lock, dma, &mut out), Err(error));
            assert_eq!(out, [0; 70]);
            // The first chunk failed; no second command was sent.
            assert_eq!(model.commands, 1);
            assert!(!lock.is_poisoned());
            model.answer = Answer::Now;
            let (first, _) = out.split_at_mut(4);
            assert_eq!(fill(&mut model, &lock, dma, first), Ok(()));
        }
    }

    #[test]
    fn stale_response_is_drained_before_a_command() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        model.rx_ready = true;
        model.rx_header = 7 << 16_u32;
        let mut out = [0_u8; 4];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Ok(()));
        assert_eq!(out, [1, 2, 3, 4]);
    }

    #[test]
    fn held_mailbox_is_busy() {
        let dma = leaked_dma();
        let lock = MailboxLock::new();
        let mut model = Model::new(dma);
        assert_eq!(lock.lock(), Ok(()));
        let mut out = [0xAA_u8; 4];
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Err(Error::Busy));
        assert_eq!(out, [0; 4]);
        assert_eq!(model.commands, 0);
        lock.unlock();
        assert_eq!(fill(&mut model, &lock, dma, &mut out), Ok(()));
    }

    #[test]
    fn host_build_has_no_entropy() {
        let mut out = [0xAA_u8; 8];
        assert_eq!(fill_random(&mut out), Err(Error::Unavailable));
        assert_eq!(out, [0; 8]);
        assert!(!is_poisoned());
    }

    #[test]
    fn only_an_unanswered_or_refused_command_poisons() {
        for (answer, result, poisons) in [
            (Answer::Never, Err(Error::Timeout), true),
            (Answer::TxError, Err(Error::MailboxError), true),
            (Answer::Response(5), Err(Error::Response(5)), false),
            (Answer::RxError, Err(Error::MailboxError), false),
            (Answer::Now, Ok(()), false),
        ] {
            let dma = leaked_dma();
            let lock = MailboxLock::new();
            let mut model = Model::new(dma);
            model.answer = answer;
            assert_eq!(fill(&mut model, &lock, dma, &mut [0_u8; 4]), result);
            assert_eq!(lock.is_poisoned(), poisons);
        }
    }
}
