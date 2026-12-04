//! USART0 host link (feature `usart0-host`): LDMA receiver,
//! interrupt-driven transmitter.
//!
//! Network co-processor images talk to their host over USART0 without
//! RTS/CTS.
//!
//! Receive: LDMA channel [`HOST_RX_CHANNEL`] copies every byte from
//! `RXDATA` into an 8 KiB ring, with no interrupt per byte, so nothing that
//! holds the CPU or its interrupts off (the radio's Imm-Ack interrupt, an
//! MSC page erase that stalls instruction fetches for ~12 ms) can overrun
//! the two-byte USART buffer. The ring is four 2 KiB quarters, each filled by
//! one transfer descriptor behind a SYNC "gate" descriptor (`S0 T0 S1 T1 S2
//! T2 S3 T3`, back to `S0`): `S_k` closes the gate of quarter `k - 1` and
//! waits until the gate of quarter `k` is open; the reader reopens quarter
//! `k - 1` when it has read all of quarter `k`. Three gates start open, so
//! the DMA leads the reader by at most [`RX_LEAD`] bytes (at least eight
//! 656-byte ZRHP frames, spec 4.4) and never overwrites unread bytes. A
//! reader that falls that far behind stalls the DMA instead; the USART then
//! overruns and `IF.RXOF` counts it, as framing and parity errors are
//! counted (`IF.FERR`/`PERR`, polled by [`Uart::read`]). The ZRHP link
//! layer retransmits a damaged frame.
//!
//! Waking the reader ([`Uart::readable`]): the DMA itself raises no
//! interrupt per byte. Two interrupts wake the task that waits for bytes:
//! the USART's timer compare 1, which ends [`RX_IDLE_BAUDS`] baud-times
//! after the last byte of a burst (restarted by every byte, stopped by the
//! next start bit), and the LDMA's done interrupt of each quarter, which
//! bounds the wait during a burst without a pause at one quarter (2 KiB).
//! The task registers its waker before it looks at the DMA's position, and
//! every byte is followed by one of the two interrupts, so a waiting reader
//! never sleeps on unread bytes.
//!
//! Transmit: the `USART0_TX` handler feeds the transmitter from a 2 KiB
//! single-producer/single-consumer ring; a late handler only delays output.
//!
//! Status: hardware-proven on the BRD4187A (EFR32MG24, WSTK VCOM at
//! 115 200) against a ZRHP host: a 35-minute soak with ZCL bursts and a
//! leave/rejoin had no overrun and no framing error. xG21/xG22 only build
//! and host-test it (no image uses it there). The register sequence follows
//! GSDK 4.5.0 `em_usart.c` / `em_ldma.c`.

use super::{
    CLKDIV,
    CMD,
    CMD_CLEARRX,
    CMD_CLEARTX,
    CMD_RXDIS,
    CMD_TXEN,
    CTRL,
    EN,
    FRAME,
    FRAME_8N1,
    Instance,
    PCLK_HZ,
    ROUTEEN,
    ROUTEEN_TXPEN,
    Register,
    Route,
    STATUS,
    STATUS_TXC,
    TXROUTE,
    Usart,
    clkdiv,
    route_value,
};
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
use super::{STATUS_TXBL, TXDATA};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use crate::{
    chip::BusClock,
    ldma::{
        CH_CFG,
        CH_DST,
        CH_LINK,
        CH_LOOP,
        CHBUSY,
        CHDIS,
        CHDONE,
        DBGHALT,
        IEN as LDMA_IEN,
        IF as LDMA_IF,
        LINKLOAD,
    },
    ldma::{REQDIS, REQSEL_USART0_RXDATAV, SYNCHWEN, SYNCSWCLR, SYNCSWSET, channel},
    vectors::Interrupt,
};
use crate::{
    clock,
    delay::Deadline,
    gpio::{Input, Pin, PushPull},
    ldma::{self, Ldma},
    waker::{IrqWaker, until},
};
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
use core::array;
use core::{
    cell::UnsafeCell,
    future::Future,
    sync::atomic::{self, AtomicU32, AtomicUsize, Ordering},
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::{asm, peripheral::NVIC};

/// The LDMA channel of the receiver.
pub const HOST_RX_CHANNEL: u32 = ldma::HOST_RX_CHANNEL;
/// Receive ring size (power of two, four LDMA transfers).
pub const RX_RING: usize = 8192;
/// Bytes per receive quarter (one LDMA transfer descriptor).
const QUARTER: usize = RX_RING.div_euclid(4);
/// Most bytes the DMA writes ahead of the reader (three open quarters).
pub const RX_LEAD: usize = QUARTER.strict_mul(3);
/// Transmit ring size (power of two).
pub const TX_RING: usize = 2048;
const _: () = assert!(RX_RING.is_power_of_two() && TX_RING.is_power_of_two(), "the rings wrap by masking");
const _: () = assert!(QUARTER <= ldma::MAX_XFER, "one descriptor fills a quarter");

/// The USART of the host link.
const INSTANCE: Instance = Instance::Usart0;

/// `USART_RXDATA`: the oldest received byte (the LDMA's source).
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const RXDATA: Register = Register(0x24);
/// `USART_IF`: the interrupt flags.
const IF: Register = Register(0x48);
/// `USART_TIMECMP1`: timer compare 1, the receiver's idle detector.
const TIMECMP1: Register = Register(0x64);
/// `USART_IEN`: the interrupt enables.
const IEN: Register = Register(0x4C);
/// Set alias of the Series 2 register blocks.
const SET: u32 = 0x1000;
/// Clear alias of the Series 2 register blocks.
const CLR: u32 = 0x2000;
/// `USART_IEN` through its set alias.
const IEN_SET: Register = Register(IEN.0.strict_add(SET));
/// `USART_IEN` through its clear alias.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
const IEN_CLR: Register = Register(IEN.0.strict_add(CLR));
/// `USART_IF` through its clear alias.
const IF_CLR: Register = Register(IF.0.strict_add(CLR));

/// Baud-times of silence after the last received byte before the reader
/// wakes: four 8N1 characters (0.35 ms at 115 200 Bd).
pub const RX_IDLE_BAUDS: u32 = 40;
/// `TIMECMP1.TSTART` RXEOF: start the timer at the end of every received
/// frame.
const TSTART_RXEOF: u32 = 4 << 16;
/// `TIMECMP1.TSTOP` RXACT: stop it when the receiver sees the next start
/// bit.
const TSTOP_RXACT: u32 = 2 << 20;
/// `TIMECMP1.RESTARTEN`: a new start condition restarts a running timer.
const RESTARTEN: u32 = 1 << 24;
/// `USART_TIMECMP1` of the idle detector: `IF.TCMP1` [`RX_IDLE_BAUDS`]
/// baud-times after the last byte of a burst.
const TIMECMP1_IDLE: u32 = RX_IDLE_BAUDS | TSTART_RXEOF | TSTOP_RXACT | RESTARTEN;
const _: () = assert!(RX_IDLE_BAUDS <= 0xFF, "TCMPVAL is 8 bits");
/// `USART_IF.TCMP1`/`IEN.TCMP1`: timer compare 1 matched.
const IF_TCMP1: u32 = 1 << 15;

/// `USART_CMD.RXEN`: enable the receiver.
const CMD_RXEN: u32 = 1 << 0;
/// `USART_IEN.TXBL`: interrupt while the transmit buffer has room.
const IEN_TXBL: u32 = 1 << 1;
/// `USART_IF.RXOF`: receive overflow.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_RXOF: u32 = 1 << 4;
/// `USART_IF.PERR`: parity error.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_PERR: u32 = 1 << 8;
/// `USART_IF.FERR`: framing error.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const IF_FERR: u32 = 1 << 9;
/// GPIO `USARTn_ROUTEEN.RXPEN`: route the RX signal from its pin.
const ROUTEEN_RXPEN: u32 = 1 << 2;
/// GPIO `USARTn_RXROUTE`: port and pin of the RX signal.
const RXROUTE: Route = Route(0x10);

/// Lowest line rate the 16x-oversampled USART reaches within 1 % at the
/// board's PCLK (spec rates: 115 200, 460 800, 921 600).
pub const MIN_BAUD: u32 = 9_600;
/// Highest line rate the 16x-oversampled USART reaches within 1 % at the
/// board's PCLK.
pub const MAX_BAUD: u32 = 1_000_000;

/// `SYNCTRIG` bits of the four receive gates.
#[cfg(all(target_arch = "arm", target_os = "none"))]
const GATES: u32 = 0x0F;
/// Gates open at start: quarters 0..=2.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
const GATES_OPEN: u32 = 0x07;

/// The transmit ring the `USART0_TX` handler drains.
static TX: Ring<TX_RING> = Ring::new();
/// The task waiting for received bytes ([`Uart::readable`]).
static RX_WAKER: IrqWaker = IrqWaker::new();
/// Hardware overruns (`IF.RXOF`): the DMA was stalled at a closed gate.
static RX_OVERRUNS: AtomicU32 = AtomicU32::new(0);
/// Framing or parity errors (`IF.FERR`/`PERR` seen by a read).
static RX_LINE_ERRORS: AtomicU32 = AtomicU32::new(0);
/// The receive ring the LDMA writes.
static RX_BUFFER: RxBuffer = RxBuffer(UnsafeCell::new([0; RX_RING]));
/// The gated descriptor chain of the receiver.
#[cfg(all(target_arch = "arm", target_os = "none"))]
static RX_CHAIN: RxChain = RxChain(UnsafeCell::new([[0; 4]; 8]));

/// The opened USART0 host link. Owns the USART, both pins and the LDMA.
pub struct Uart {
    /// The LDMA, whose channel [`HOST_RX_CHANNEL`] runs the receiver.
    _ldma:  Ldma,
    /// The RX pin, owned while it is routed to the USART.
    _rx:    Pin<Input>,
    /// The TX pin, owned while it is routed to the USART.
    _tx:    Pin<PushPull>,
    /// USART0.
    _usart: Usart,
    /// The current line rate.
    baud:   u32,
    /// Where the reader is in the receive ring.
    reader: RxReader,
}

/// Why the host UART refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Rate outside [`MIN_BAUD`]..=[`MAX_BAUD`].
    Baud,
    /// The transmitter did not drain in time; retry.
    Busy,
}

/// Single-producer/single-consumer byte ring with free-running indices.
pub struct Ring<const N: usize> {
    /// The bytes; index `i` holds every byte whose free-running index is
    /// `i` modulo `N`.
    buf:  [UnsafeCell<u8>; N],
    /// Free-running index of the next byte the producer writes.
    head: AtomicUsize,
    /// Free-running index of the next byte the consumer reads.
    tail: AtomicUsize,
}

/// The receive ring the LDMA writes.
#[repr(C, align(4))]
struct RxBuffer(UnsafeCell<[u8; RX_RING]>);

/// The gated descriptor chain (`S0 T0 .. S3 T3`).
#[repr(C, align(16))]
#[cfg(all(target_arch = "arm", target_os = "none"))]
struct RxChain(UnsafeCell<[ldma::Descriptor; 8]>);

/// Reader side of the gated ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RxReader {
    /// Bytes read from it.
    offset:  usize,
    /// Quarter being read.
    quarter: usize,
}

impl Uart {
    /// Current line rate.
    #[inline]
    #[must_use = "the rate is only read"]
    pub const fn baud(&self) -> u32 { self.baud }

    /// Open USART0 as an 8N1 UART on `tx`/`rx` (no flow control): the
    /// receiver through the LDMA (see the module documentation), the
    /// transmitter interrupt unmasked.
    ///
    /// # Errors
    ///
    /// [`Error::Baud`] for a rate outside
    /// [`MIN_BAUD`]..=[`MAX_BAUD`] or a USART other than USART0 (the only
    /// one with handlers here); [`Error::Busy`] when the LDMA
    /// channel does not stop.
    #[inline]
    pub fn open(usart: Usart, ldma: Ldma, tx: Pin<PushPull>, rx: Pin<Input>, baud: u32) -> Result<Self, Error> {
        let instance = usart.instance();
        if instance != INSTANCE {
            // Only USART0 has handlers here (it is the only USART on xG24).
            return Err(Error::Baud);
        }
        if !(MIN_BAUD..=MAX_BAUD).contains(&baud) {
            return Err(Error::Baud);
        }
        clock::enable_bus(instance.clock());
        TX.clear();
        instance.write(EN, 1);
        instance.write(CMD, CMD_RXDIS | CMD_CLEARTX | CMD_CLEARRX);
        // Asynchronous mode, 16x oversampling.
        instance.write(CTRL, 0);
        instance.write(FRAME, FRAME_8N1);
        instance.write(CLKDIV, clkdiv(PCLK_HZ, baud));
        instance.route_write(TXROUTE, route_value(&tx));
        instance.route_write(RXROUTE, route_value(&rx));
        instance.route_write(ROUTEEN, instance.route_read(ROUTEEN) | ROUTEEN_TXPEN | ROUTEEN_RXPEN);
        instance.write(IF_CLR, u32::MAX);
        // No interrupt per byte (RXDATAV requests the LDMA): only the idle
        // detector wakes the reader.
        instance.write(TIMECMP1, TIMECMP1_IDLE);
        instance.write(IEN, IF_TCMP1);
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        start_rx_dma(instance.address(RXDATA))?;
        instance.write(CMD, CMD_RXEN | CMD_TXEN);
        #[cfg(all(target_arch = "arm", target_os = "none"))]
        {
            NVIC::unpend(Interrupt::USART0_RX);
            NVIC::unpend(Interrupt::USART0_TX);
            NVIC::unpend(Interrupt::LDMA);
            // SAFETY: the `USART0_RX` handler only clears the idle flag and
            // wakes the reader; no critical section relies on it staying
            // masked.
            unsafe { NVIC::unmask(Interrupt::USART0_RX) }
            // SAFETY: the `USART0_TX` handler shares only the transmit ring
            // (single producer, single consumer) and this USART's registers
            // with the rest of the program; no critical section relies on
            // it staying masked.
            unsafe { NVIC::unmask(Interrupt::USART0_TX) }
            // SAFETY: the `LDMA` handler only clears the receive channel's
            // done flag and wakes the reader.
            unsafe { NVIC::unmask(Interrupt::LDMA) }
        }
        Ok(Self { _usart: usart, _ldma: ldma, _tx: tx, _rx: rx, baud, reader: RxReader::new() })
    }

    /// Received bytes into `buf`; 0 when none. Never blocks. Also counts
    /// the USART's overrun and framing/parity flags.
    #[inline]
    pub fn read(&mut self, buf: &mut [u8]) -> usize {
        poll_line_flags();
        let Some(head) = dma_head() else {
            return 0;
        };
        let count = self.reader.available(head).min(buf.len());
        if count == 0 {
            return 0;
        }
        // The bytes below `head` were written before the DMA advanced it.
        atomic::fence(Ordering::Acquire);
        let ring = RX_BUFFER.0.get().cast::<u8>();
        for (position, slot) in (self.reader.position()..).zip(buf.iter_mut().take(count)) {
            let byte = ring.wrapping_add(position.rem_euclid(RX_RING));
            // SAFETY: inside the ring; the DMA does not write unread bytes.
            *slot = unsafe { byte.read_volatile() };
        }
        let reopen = self.reader.advance(count);
        if reopen != 0 {
            reopen_gates(reopen);
        }
        count
    }

    /// Resolves once [`Self::read`] has bytes, woken by the receiver's idle
    /// line ([`RX_IDLE_BAUDS`] after a burst) or the receive DMA finishing
    /// a quarter of the ring. Cancel-safe: it only waits.
    #[inline]
    pub fn readable(&self) -> impl Future<Output = ()> + '_ {
        until(&RX_WAKER, || dma_head().is_some_and(|head| self.reader.available(head) != 0).then_some(()))
    }

    /// Reads that found a framing or parity error flagged (wrapping).
    #[inline]
    #[must_use = "the count is only read"]
    pub fn rx_line_errors(&self) -> u32 { RX_LINE_ERRORS.load(Ordering::Relaxed) }

    /// Hardware overruns since boot (wrapping).
    #[inline]
    #[must_use = "the count is only read"]
    pub fn rx_overruns(&self) -> u32 { RX_OVERRUNS.load(Ordering::Relaxed) }

    /// Change the line rate once the transmitter has drained (bounded
    /// wait); bytes in flight towards us at the switch may be lost.
    ///
    /// # Errors
    ///
    /// [`Error::Baud`] for a rate outside
    /// [`MIN_BAUD`]..=[`MAX_BAUD`]; [`Error::Busy`] when the
    /// transmitter does not drain within 50 ms.
    #[inline]
    pub fn set_baud(&mut self, baud: u32) -> Result<(), Error> {
        if !(MIN_BAUD..=MAX_BAUD).contains(&baud) {
            return Err(Error::Baud);
        }
        let deadline = Deadline::after_us(50_000);
        while !self.tx_idle() {
            if deadline.expired() {
                return Err(Error::Busy);
            }
        }
        INSTANCE.write(CLKDIV, clkdiv(PCLK_HZ, baud));
        self.baud = baud;
        Ok(())
    }

    /// Queue as much of `data` as fits; 0 when the ring is full. Never
    /// blocks.
    #[inline]
    pub fn try_write(&mut self, data: &[u8]) -> usize {
        let count = TX.push_slice(data);
        if count != 0 {
            INSTANCE.write(IEN_SET, IEN_TXBL);
        }
        count
    }

    /// Nothing queued and the shift register empty.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn tx_idle(&self) -> bool { TX.is_empty() && INSTANCE.read(STATUS) & STATUS_TXC != 0 }

    /// Bytes waiting in the transmit ring (not counting the USART's
    /// two-byte buffer).
    #[inline]
    #[must_use = "the count is only read"]
    pub fn tx_pending(&self) -> usize { TX.len() }
}

impl<const N: usize> Ring<N> {
    /// Drop everything (only while the producer is stopped).
    fn clear(&self) { self.tail.store(self.head.load(Ordering::Acquire), Ordering::Release); }

    /// Whether the ring holds no byte.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Bytes in the ring.
    #[inline]
    #[must_use = "the count is only read"]
    pub fn len(&self) -> usize { self.head.load(Ordering::Acquire).wrapping_sub(self.tail.load(Ordering::Acquire)) }

    /// An empty ring.
    #[inline]
    #[must_use = "the ring is only built"]
    pub const fn new() -> Self {
        Self { buf: [const { UnsafeCell::new(0) }; N], head: AtomicUsize::new(0), tail: AtomicUsize::new(0) }
    }

    /// Consumer side: take one byte.
    #[inline]
    pub fn pop(&self) -> Option<u8> {
        let tail = self.tail.load(Ordering::Relaxed);
        if self.head.load(Ordering::Acquire) == tail {
            return None;
        }
        let slot = self.slot(tail)?;
        // SAFETY: the slot is below the published head, and the producer
        // does not write it until the tail below has passed it.
        let byte = unsafe { slot.get().read() };
        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Some(byte)
    }

    /// Consumer side: move up to `out.len()` bytes out.
    #[inline]
    pub fn pop_slice(&self, out: &mut [u8]) -> usize {
        out.iter_mut()
            .map_while(|slot| {
                let byte = self.pop()?;
                *slot = byte;
                Some(())
            })
            .count()
    }

    /// Producer side: append one byte; `false` when full.
    #[inline]
    pub fn push(&self, byte: u8) -> bool {
        let head = self.head.load(Ordering::Relaxed);
        if head.wrapping_sub(self.tail.load(Ordering::Acquire)) >= N {
            return false;
        }
        if let Some(slot) = self.slot(head) {
            // SAFETY: the slot is outside the consumer's readable range
            // until the head below is published.
            unsafe { slot.get().write(byte) }
        }
        self.head.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Producer side: append as much of `data` as fits.
    #[inline]
    pub fn push_slice(&self, data: &[u8]) -> usize { data.iter().take_while(|&&byte| self.push(byte)).count() }

    /// The slot of the free-running index `index` (`None` only for an
    /// empty ring, `N == 0`).
    const fn slot(&self, index: usize) -> Option<&UnsafeCell<u8>> { self.buf.get(index.checked_rem(N)?) }
}

impl RxReader {
    /// Account `n` bytes read; the `SYNCTRIG` bits to set: finishing quarter
    /// `q` reopens quarter `q - 1`, whose gate the DMA closed when it
    /// entered `q`.
    const fn advance(&mut self, n: usize) -> u32 {
        let mut reopen = 0;
        self.offset = self.offset.strict_add(n);
        while self.offset >= QUARTER {
            self.offset = self.offset.strict_sub(QUARTER);
            reopen |= gate_bit(self.quarter.strict_add(3));
            self.quarter = self.quarter.strict_add(1).rem_euclid(4);
        }
        reopen
    }

    /// Unread bytes with the DMA at ring offset `head` (the lead is at most
    /// [`RX_LEAD`] < [`RX_RING`], so the difference is unambiguous).
    const fn available(&self, head: usize) -> usize {
        head.strict_add(RX_RING).strict_sub(self.position()).rem_euclid(RX_RING)
    }

    /// A reader at the start of the ring.
    const fn new() -> Self { Self { quarter: 0, offset: 0 } }

    /// Ring offset of the next unread byte.
    const fn position(&self) -> usize { self.quarter.strict_mul(QUARTER).strict_add(self.offset) }
}

impl<const N: usize> Default for Ring<N> {
    #[inline]
    fn default() -> Self { Self::new() }
}

// SAFETY: one producer writes only `buf[head]` then publishes `head`; one
// consumer reads only `buf[tail]` below the published `head`, then
// publishes `tail`. The two never touch the same byte concurrently.
unsafe impl<const N: usize> Sync for Ring<N> {}

// SAFETY: only the [`Uart`] owner reads the ring, by volatile reads of
// bytes the DMA has published.
unsafe impl Sync for RxBuffer {}

// SAFETY: only the [`Uart`] owner writes the chain, once, at open.
#[cfg(all(target_arch = "arm", target_os = "none"))]
unsafe impl Sync for RxChain {}

/// The `SYNCTRIG` bit of the gate of quarter `quarter` (modulo 4).
const fn gate_bit(quarter: usize) -> u32 { 1 << quarter.rem_euclid(4) }

/// The gated ring for a chain at `chain` and a ring at `ring`: `S_k`
/// closes the gate of quarter `k - 1` (its `SYNCTRIG` bit) and waits for
/// the gate of quarter `k`; `T_k` copies one quarter from `rxdata`.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn rx_chain(chain: u32, ring: u32, rxdata: u32) -> [ldma::Descriptor; 8] {
    let quarter_bytes: u32 = QUARTER.saturating_cast();
    // The bus address of descriptor `index` (the chain is circular).
    let at = |index: usize| chain.strict_add(index.rem_euclid(8).saturating_cast::<u32>().strict_mul(16));
    array::from_fn(|i| {
        let quarter = i.div_euclid(2);
        if i.is_multiple_of(2) {
            let gate: u8 = gate_bit(quarter).truncate();
            ldma::sync(0, gate_bit(quarter.strict_add(3)).truncate(), gate, gate, at(i.strict_add(1)))
        } else {
            let start = ring.strict_add(quarter.saturating_cast::<u32>().strict_mul(quarter_bytes));
            ldma::with_done_interrupt(ldma::p2m_bytes(rxdata, start, QUARTER, at(i.strict_add(1))))
        }
    })
}

/// Ring offset the DMA writes next, from the channel's `DST` and `LINK`:
/// `DST` while it points into the ring; on a gate (a SYNC descriptor
/// carries no destination) the start of the quarter `LINK` names.
#[cfg(any(test, all(target_arch = "arm", target_os = "none")))]
fn rx_head(dst: u32, link: u32, chain: u32, ring: u32) -> Option<usize> {
    if (ring..=ring.strict_add(RX_RING.saturating_cast())).contains(&dst) {
        return Some(dst.strict_sub(ring).saturating_cast::<usize>().rem_euclid(RX_RING));
    }
    let descriptor = link & !3;
    let index = descriptor.wrapping_sub(chain).div_euclid(16);
    (descriptor >= chain && index < 8 && !index.is_multiple_of(2))
        .then(|| index.div_euclid(2).saturating_cast::<usize>().strict_mul(QUARTER))
}

/// Count and clear the USART's overrun and framing/parity flags.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn poll_line_flags() {
    let flags = INSTANCE.read(IF) & (IF_RXOF | IF_FERR | IF_PERR);
    if flags != 0 {
        INSTANCE.write(IF_CLR, flags);
        if flags & IF_RXOF != 0 {
            RX_OVERRUNS.fetch_add(1, Ordering::Relaxed);
        }
        if flags & (IF_FERR | IF_PERR) != 0 {
            RX_LINE_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Count and clear the USART's line flags: off the target there is no
/// USART.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn poll_line_flags() {}

/// Reopen the receive gates `gates` (`SYNCTRIG` bits), those of quarters
/// the reader has finished ([`RxReader::advance`]).
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn reopen_gates(gates: u32) {
    // SAFETY: the reopened quarters were read to the end: the DMA refills
    // only bytes the reader is done with.
    unsafe { ldma::write(SYNCSWSET, gates) }
}

/// Reopen the receive gates: off the target there is no LDMA.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn reopen_gates(_gates: u32) {}

/// Ring offset the LDMA writes next (`None`: channel state not readable).
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn dma_head() -> Option<usize> {
    let (chain, ring) = (bus_address(RX_CHAIN.0.get()), bus_address(RX_BUFFER.0.get()));
    let (dst, link) = (channel(HOST_RX_CHANNEL, CH_DST), channel(HOST_RX_CHANNEL, CH_LINK));
    (0..4_u32).find_map(|_| rx_head(ldma::read(dst), ldma::read(link), chain, ring))
}

/// Ring offset the LDMA writes next: off the target there is no LDMA.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
const fn dma_head() -> Option<usize> { None }

/// The bus address of `pointer`, as the LDMA takes it.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn bus_address<T>(pointer: *mut T) -> u32 { pointer.expose_provenance().saturating_cast() }

/// Build the gated chain and start the receive channel (USART receiver
/// still off). Follows GSDK `LDMA_Init` / `LDMA_StartTransfer`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn start_rx_dma(rxdata: u32) -> Result<(), Error> {
    let bit = 1_u32 << HOST_RX_CHANNEL;
    let (chain, ring) = (bus_address(RX_CHAIN.0.get()), bus_address(RX_BUFFER.0.get()));
    clock::enable_bus(BusClock::LDMA);
    clock::enable_bus(BusClock::LDMAXBAR);
    let words = RX_CHAIN.0.get().cast::<u32>();
    for (index, &word) in rx_chain(chain, ring, rxdata).as_flattened().iter().enumerate() {
        // SAFETY: the chain is this module's and only the `Uart` owner
        // writes it; the LDMA has not loaded it yet.
        unsafe { words.wrapping_add(index).write_volatile(word) }
    }
    // SAFETY: enabling the controller and disabling the channel start no
    // transfer.
    unsafe { ldma::write_each(&[(ldma::EN, 1), (CHDIS, bit)]) }
    let deadline = Deadline::after_us(1_000);
    while ldma::read(CHBUSY) & bit != 0 {
        if deadline.expired() {
            return Err(Error::Busy);
        }
    }
    let setup = [
        (LDMA_IF.clear(), bit),
        // Each quarter's transfer raises `DONE` (`CTRL.DONEIEN`).
        (LDMA_IEN.set(), bit),
        (REQDIS.clear(), bit),
        (DBGHALT.clear(), bit),
        // Software gates only (no PRS on the four bits).
        (SYNCHWEN.clear(), GATES | (GATES << 16_u32)),
        (SYNCSWCLR, GATES),
        (SYNCSWSET, GATES_OPEN),
    ];
    // SAFETY: the channel is idle: these writes configure it and its gates
    // but load no descriptor.
    unsafe { ldma::write_each(&setup) }
    // SAFETY: the channel is idle; `RXDATAV` paces it once it runs.
    unsafe { ldma::select_request(HOST_RX_CHANNEL, REQSEL_USART0_RXDATAV) }
    let link = [
        (channel(HOST_RX_CHANNEL, CH_LOOP), 0),
        (channel(HOST_RX_CHANNEL, CH_CFG), 0),
        (channel(HOST_RX_CHANNEL, CH_LINK), chain),
        (CHDONE.clear(), bit),
    ];
    // SAFETY: the channel is idle; its `LINK` names the chain written above.
    unsafe { ldma::write_each(&link) }
    // The descriptors are in RAM before the channel loads them.
    asm::dsb();
    // SAFETY: the chain only copies `RXDATA` into the receive ring, which
    // the program reads only through the `Uart` behind the gates.
    unsafe { ldma::write(LINKLOAD, bit) }
    Ok(())
}

/// TX handler body: refill the transmitter, stop when the ring is empty.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
fn service_tx() {
    while INSTANCE.read(STATUS) & STATUS_TXBL != 0 {
        if let Some(byte) = TX.pop() {
            INSTANCE.write(TXDATA, u32::from(byte));
        } else {
            INSTANCE.write(IEN_CLR, IEN_TXBL);
            break;
        }
    }
}

/// Wake the reader when the idle detector matched (`IF.TCMP1`). Runs in
/// both USART handlers: whichever line the flag raises, it is cleared.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
fn service_rx_idle() {
    if INSTANCE.read(IF) & IF_TCMP1 != 0 {
        INSTANCE.write(IF_CLR, IF_TCMP1);
        RX_WAKER.wake();
    }
}

/// The `USART0_RX` interrupt handler: the receiver's idle line.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
extern "C" fn USART0_RX() { service_rx_idle(); }

/// The `USART0_TX` interrupt handler.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
extern "C" fn USART0_TX() {
    service_tx();
    service_rx_idle();
}

/// The `LDMA` interrupt handler: the receive channel finished a quarter.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
extern "C" fn LDMA() {
    let done = ldma::read(LDMA_IF) & (1_u32 << HOST_RX_CHANNEL);
    if done != 0 {
        // SAFETY: clearing the channel's done flag starts no transfer.
        unsafe { ldma::write(LDMA_IF.clear(), done) }
        RX_WAKER.wake();
    }
}

#[cfg(test)]
mod tests {
    use super::{
        GATES_OPEN,
        IEN,
        IF,
        IF_FERR,
        IF_PERR,
        IF_RXOF,
        IF_TCMP1,
        QUARTER,
        RX_IDLE_BAUDS,
        RX_LEAD,
        RX_RING,
        RXDATA,
        RXROUTE,
        Register,
        Ring,
        Route,
        RxReader,
        TIMECMP1,
        TIMECMP1_IDLE,
        gate_bit,
        ldma,
        rx_chain,
        rx_head,
    };
    use core::sync::atomic::Ordering;

    /// Bus address of the chain in the chain tests.
    const CHAIN: u32 = 0x2000_0100;
    /// Bus address of the ring in the chain tests.
    const RING: u32 = 0x2000_1000;
    /// `USART0_RXDATA` on the xG24.
    const RXDATA_ADDR: u32 = 0x4005_C024;

    /// The gated DMA as the reference manual describes it: a SYNC
    /// descriptor sets/clears its bits when loaded, then waits for the match.
    struct GatedDma {
        /// `Ok(k)`: at gate `S_k`; `Err((k, n))`: `n` bytes into `T_k`.
        at:      Result<usize, (usize, usize)>,
        /// The `SYNCTRIG` bits.
        gates:   u32,
        /// The receive ring.
        ring:    [u8; RX_RING],
        /// Bytes refused at a closed gate.
        stalls:  usize,
        /// Bytes written into the ring.
        written: usize,
    }

    impl GatedDma {
        /// Load `S_k`: close the gate of quarter `k - 1`, then wait for the
        /// gate of quarter `k`.
        fn enter_gate(&mut self, quarter: usize) {
            self.gates &= !gate_bit(quarter.strict_add(3));
            self.at = Ok(quarter);
        }

        /// The channel's DST: the next byte's ring offset.
        const fn head(&self) -> usize {
            match self.at {
                Ok(quarter) => quarter.strict_mul(QUARTER),
                Err((quarter, filled)) => quarter.strict_mul(QUARTER).strict_add(filled),
            }
        }

        /// The DMA after the channel loaded `S0`.
        fn new() -> Self {
            let mut dma = Self { gates: GATES_OPEN, at: Ok(0), ring: [0; RX_RING], written: 0, stalls: 0 };
            dma.enter_gate(0);
            dma
        }

        /// One byte from the USART; `false`: stalled at a closed gate.
        fn receive(&mut self, byte: u8) -> bool {
            let (quarter, filled) = match self.at {
                Ok(quarter) => {
                    if self.gates & gate_bit(quarter) == 0 {
                        self.stalls = self.stalls.strict_add(1);
                        return false;
                    }
                    (quarter, 0)
                },
                Err(position) => position,
            };
            let index = quarter.strict_mul(QUARTER).strict_add(filled);
            assert!(index < RX_RING, "the DMA writes inside the ring");
            if let Some(slot) = self.ring.get_mut(index) {
                *slot = byte;
            }
            self.written = self.written.strict_add(1);
            if filled.strict_add(1) == QUARTER {
                self.enter_gate(quarter.strict_add(1).rem_euclid(4));
            } else {
                self.at = Err((quarter, filled.strict_add(1)));
            }
            true
        }
    }

    #[test]
    fn ring_wraps_and_reports_full() {
        let ring: Ring<8> = Ring::new();
        assert_eq!(ring.push_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9]), 8);
        assert!(!ring.push(10));
        let mut out = [0_u8; 5];
        assert_eq!(ring.pop_slice(&mut out), 5);
        assert_eq!(out, [1, 2, 3, 4, 5]);
        assert_eq!(ring.push_slice(&[9, 10, 11, 12, 13, 14]), 5);
        let mut rest = [0_u8; 16];
        assert_eq!(ring.pop_slice(&mut rest), 8);
        assert_eq!(rest.get(..8), Some([6, 7, 8, 9, 10, 11, 12, 13].as_slice()));
        assert!(ring.is_empty());
        assert_eq!(ring.pop(), None);
    }

    #[test]
    fn ring_indices_survive_wraparound() {
        let ring: Ring<4> = Ring::new();
        ring.head.store(usize::MAX - 1, Ordering::Relaxed);
        ring.tail.store(usize::MAX - 1, Ordering::Relaxed);
        assert_eq!(ring.push_slice(&[1, 2, 3, 4, 5]), 4);
        assert_eq!(ring.len(), 4);
        let mut out = [0_u8; 4];
        assert_eq!(ring.pop_slice(&mut out), 4);
        assert_eq!(out, [1, 2, 3, 4]);
    }

    #[test]
    fn register_offsets_match_gsdk() {
        // offsetof(USART_TypeDef, RXDATA/IF/IEN) in efr32mg2{1,2,4}_usart.h.
        assert_eq!((RXDATA, IF, IEN), (Register(0x24), Register(0x48), Register(0x4C)));
        // USART_IF_RXOF/PERR/FERR.
        assert_eq!((IF_RXOF, IF_PERR, IF_FERR), (0x10, 0x100, 0x200));
        // GPIO USARTROUTE: RXROUTE - ROUTEEN = 0x10 on every die.
        assert_eq!(RXROUTE, Route(0x10));
    }

    #[test]
    fn the_idle_detector_runs_from_each_byte_to_the_next_start_bit() {
        // offsetof(USART_TypeDef, TIMECMP1) and USART_IF_TCMP1.
        assert_eq!((TIMECMP1, IF_TCMP1), (Register(0x64), 1_u32 << 15_u32));
        // TCMPVAL [7:0], TSTART [18:16] = RXEOF (4), TSTOP [22:20] = RXACT
        // (2), RESTARTEN bit 24.
        assert_eq!(TIMECMP1_IDLE & 0xFF, RX_IDLE_BAUDS);
        assert_eq!((TIMECMP1_IDLE >> 16_u32) & 7, 4);
        assert_eq!((TIMECMP1_IDLE >> 20_u32) & 7, 2);
        assert_eq!(TIMECMP1_IDLE >> 24_u32, 1);
    }

    #[test]
    fn every_quarter_and_no_gate_raises_the_done_interrupt() {
        // LDMA_CH_CTRL_DONEIEN (bit 20): the reader wakes once per quarter.
        for (index, descriptor) in rx_chain(CHAIN, RING, RXDATA_ADDR).iter().enumerate() {
            let done = descriptor.first().is_some_and(|&ctrl| ctrl & (1_u32 << 20_u32) != 0);
            assert_eq!(done, !index.is_multiple_of(2), "descriptor {index}");
        }
    }

    #[test]
    fn the_chain_gates_each_quarter() {
        let chain = rx_chain(CHAIN, RING, RXDATA_ADDR);
        let quarter: u32 = QUARTER.saturating_cast();
        let (pairs, rest) = chain.as_chunks::<2>();
        assert_eq!((pairs.len(), rest.len()), (4, 0));
        for (quarter_index, &[gate_descriptor, transfer]) in (0..4_u32).zip(pairs) {
            // S_k closes the gate of quarter k - 1, waits for gate k, then T_k.
            let gate = 1_u8 << quarter_index;
            let closes = 1_u8 << (quarter_index + 3).rem_euclid(4);
            assert_eq!(gate_descriptor, ldma::sync(0, closes, gate, gate, CHAIN + 32 * quarter_index + 16));
            let next = CHAIN + (32 * (quarter_index + 1)).rem_euclid(128);
            assert_eq!(
                transfer,
                ldma::with_done_interrupt(ldma::p2m_bytes(RXDATA_ADDR, RING + quarter_index * quarter, QUARTER, next))
            );
        }
        // T3 links back to S0.
        assert_eq!(chain.last().and_then(|t3| t3.last()), Some(&(CHAIN | 2)));
    }

    #[test]
    fn the_head_comes_from_dst_or_the_gate_link() {
        assert_eq!(rx_head(RING, 0, CHAIN, RING), Some(0));
        assert_eq!(rx_head(RING + 100, 0, CHAIN, RING), Some(100));
        assert_eq!(rx_head(RING + RX_RING.saturating_cast::<u32>(), 0, CHAIN, RING), Some(0));
        // On a gate: DST carries no ring address; LINK names T_k.
        for quarter in 0..4_u32 {
            let link = (CHAIN + 32 * quarter + 16) | 2;
            assert_eq!(rx_head(0x0101, link, CHAIN, RING), Some(quarter.saturating_cast::<usize>() * QUARTER));
        }
        // LINK at a gate (inside a transfer) or outside the chain: unknown.
        assert_eq!(rx_head(0x0101, CHAIN | 2, CHAIN, RING), None);
        assert_eq!(rx_head(0x0101, 0x2000_0000, CHAIN, RING), None);
    }

    #[test]
    fn the_reader_never_loses_or_repeats_a_byte() {
        let mut dma = GatedDma::new();
        let mut reader = RxReader::new();
        let (mut sent, mut read_total) = (0_usize, 0_usize);
        let mut seed = 0x1234_5678_u32;
        let mut rand = |modulus: u32| {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 8_u32).rem_euclid(modulus)
        };
        let mut out = [0_u8; 900];
        for round in 0..20_000_u32 {
            // Bursts up to 7 KiB arrive while the reader is busy elsewhere.
            let burst = rand(if round.rem_euclid(97) == 0 { 7_000 } else { 400 });
            for _ in 0..burst {
                if dma.receive(sent.truncate()) {
                    sent += 1;
                }
            }
            assert!(dma.written - read_total <= RX_LEAD, "lead");
            let want = 1 + rand(out.len().saturating_cast()).saturating_cast::<usize>();
            let n = reader.available(dma.head()).min(want);
            let start = reader.position();
            for (slot, &byte) in out.iter_mut().zip(dma.ring.iter().cycle().skip(start)).take(n) {
                *slot = byte;
            }
            for (index, &byte) in (read_total..).zip(out.iter().take(n)) {
                assert_eq!(byte, index.truncate(), "byte {index}");
            }
            read_total += n;
            dma.gates |= reader.advance(n);
        }
        assert!(read_total > 1_000_000 && dma.stalls > 0, "the bursts outran the reader");
        // Drain: everything that was not refused arrives.
        loop {
            let n = reader.available(dma.head());
            if n == 0 {
                break;
            }
            read_total += n;
            dma.gates |= reader.advance(n);
        }
        assert_eq!(read_total, sent);
    }

    #[test]
    fn reading_quarters_reopens_the_one_behind() {
        let mut reader = RxReader::new();
        assert_eq!(reader.advance(QUARTER - 1), 0);
        // Finishing quarter 0 reopens quarter 3 (closed by S0 at start).
        assert_eq!(reader.advance(1), 1 << 3_u32);
        // Two quarters at once: 1 and 2 done, reopen 0 and 1.
        assert_eq!(reader.advance(2 * QUARTER), 0b0011);
        assert_eq!(reader.position(), 3 * QUARTER);
        assert_eq!(reader.advance(QUARTER), 1 << 2_u32);
        assert_eq!(reader.position(), 0);
    }
}
