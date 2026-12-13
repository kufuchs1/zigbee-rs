//! Interrupt-driven Imm-Ack with a HAL-owned Frame Pending table
//! (`isr-ack` feature, parent/router images).
//!
//! The `FRC` RX-done interrupt examines every newly completed frame in the
//! RX buffer, in order, and
//!
//! * acknowledges a frame addressed to this node that requests an ACK
//!   ([`super::needs_ack`]), with the Frame Pending bit set only for a MAC Data
//!   Request whose source is in the source-match table armed through
//!   [`super::Radio::set_frame_pending`] (IEEE 802.15.4-2006 7.2.2.3.1 /
//!   7.5.6.3; Zigbee R22/R23 parents). The bit is decided here, before the ACK
//!   is built. An ACK to any other frame, data frames included, carries FP = 0.
//!   A Data Request acknowledged with FP = 0 is queued with that fact
//!   ([`super::RxFrame::acked_without_frame_pending`]): the child has then
//!   turned its receiver off, so the stack must not answer that poll with a
//!   frame it queued after the ACK. The bit travels with the poll itself, so
//!   any number of children is covered and nothing outlives the poll;
//! * drops ACK frames, frames for another node or PAN, and frames whose ACK can
//!   no longer be sent within the turnaround window: the sender did not get its
//!   ACK and retransmits, so the frame must not be delivered twice;
//! * moves every other frame out of BUFC into a 1 KiB queue the task reads
//!   ([`pop`]). BUFC is emptied on every interrupt, so the foreign traffic of a
//!   busy channel never accumulates while the stack is blocked elsewhere (NWK
//!   broadcast jitter, RREQ relay retries, flash writes): the queue only holds
//!   frames for this node, and when it is full a frame is dropped
//!   unacknowledged instead of overflowing the hardware buffer.
//!
//! # Sending the ACK without waiting in an interrupt
//!
//! The CPU is the radio sequencer (see the driver docs): the RSM holds
//! `TXWARM` until the driver has locked the synthesizer and ramped the PA
//! up, and `TXPD` until it has ramped the PA down. Those steps are short;
//! the waits between them are not (warm-state settling, the PA pre-stage,
//! 352 us of ACK airtime, the RX warm-up). The Imm-Ack is therefore a
//! sequence of short steps, each run by the `TIMER0` interrupt at a cycle
//! stamp (compare channel 2 of the time base, [`crate::delay::alarm`]), and
//! no handler waits through the gaps. The alarm fires [`ALARM_LEAD_US`]
//! before a step is due and the handler waits out the rest, so a step runs
//! at its stamp despite the interrupt latency:
//!
//! | step | due | work |
//! |---|---|---|
//! | `FRC` RX done | frame end + latency | classify, Frame Pending, RX off, ACK into the TX buffer, `TXEN`: RSM held in `TXWARM` |
//! | `TxSynth` | + [`WARM_SETTLE_US`] | lock the synthesizer |
//! | `TxPrestage` (xG24) | TX start - PA pre-stage - ramp - margin | PA regulators up, slices in reset |
//! | `TxRamp` | TX start - ramp - margin | start the PA ramp |
//! | `TxStart` | TX start - [`START_MARGIN_US`] | steady PA, release `TXWARM` at the TX start: the ACK goes on air |
//! | `TxEnd` | TX start + 352 us | PA ramp-down in the held `TXPD`, RSM off, RX on: RSM held in `RXWARM` |
//! | `Queue` | + [`QUEUE_AFTER_US`] | queue the frame for the stack, examine the frames behind it |
//! | `RxSynth` | RX on + [`WARM_SETTLE_US`] | lock the synthesizer for RX, release `RXWARM` |
//!
//! The TX start is [`ACK_START_US`] after the `FRC` interrupt's entry,
//! which puts the ACK's first symbol aTurnaroundTime (12 symbols, 192 us)
//! after the frame's last symbol, unless the warm-up chain takes longer
//! (the chain is fixed: `FRC` part, settle, synthesizer, PA pre-stage and
//! ramp; on the 20 dBm xG24 PA it ends a few microseconds after that
//! stamp). `TXWARM` is released by one register write, timed by the CPU
//! inside `TxStart` against the time base. No hardware event can release
//! the held state: the RSM waits for `RAC.SEQIF` to be cleared, which RAIL's
//! sequencer microcode would do and this driver does not load. The frame
//! stays at the head of BUFC until `TxEnd` has seen `TXDONE`, and is only
//! then queued for the stack: a frame whose ACK failed is never delivered.
//!
//! Every task-side radio operation runs with the `FRC` and `TIMER0` NVIC
//! lines masked (`Radio`'s operation lock), so neither interrupt sees the
//! radio mid-operation. The lock first steps an ACK in flight to its end
//! in the task (at most one ACK, about 0.6 ms). Its release hands over the
//! RX state, channel, TX power and ACK filter, and re-pends `FRC` when a
//! frame completed meanwhile. A frame that completed while the radio was
//! locked may have ended anywhere in the lock: it is aged from the lock's
//! start (decided within [`ACK_DEADLINE_US`], started within
//! [`ACK_LATEST_US`], or left unacknowledged), and its ACK starts
//! [`ACK_START_US`] after the interrupt's entry ([`ack_start`]), so never
//! before aTurnaroundTime. [`pop`], the Frame
//! Pending table and the counters only mask the lines around the access,
//! so they never wait for an ACK. The two handlers share this state
//! without further locking, so they must not preempt each other: [`init`]
//! gives `TIMER0` the `FRC` priority.
//!
//! The task only delivers queued frames, so an ACK decision always precedes
//! delivery.

use super::{
    AckFilter,
    AckStats,
    BUF_CMD,
    BUF_CMD_CLEAR,
    BUF_OFFSET_MASK,
    BUF_READOFFSET,
    BUF_STATUS,
    BUF_STATUS_BYTES,
    BUF_WRITEDATA,
    CLR,
    FP_TABLE_LEN,
    FRC_CMD,
    FRC_CMD_RXABORT,
    FRC_IF,
    FRC_IF_RXDONE,
    FRC_IF_TXABORTED,
    FRC_IF_TXDONE,
    FRC_IF_TXUF,
    FpAddress,
    FpError,
    MAX_FRAME,
    NVIC_ISER1,
    RAC_CMD,
    RAC_CMD_CLEARTXEN,
    RAC_CMD_RXDIS,
    RAC_CMD_TXDIS,
    RAC_CMD_TXEN,
    RAC_RXENSRCEN,
    RAC_SWRXEN,
    REGS,
    RX_TRAILER_LEN,
    RacState,
    Radio,
    SYNTH_CMD,
    SYNTH_CMD_STOP,
    WARM_SETTLE_US,
    Warm,
    apply_state,
    buf,
    chip,
    enter_warm,
    needs_ack,
    rac_state_raw,
    read,
    release_warm,
    rx_ram_byte,
    rx_ram_runs,
    start_synth,
    tx_power_down,
    wait_off_releasing,
    write,
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use super::{FRC_IEN, FRC_IF_RXOF, RAC_CMD_CLEARRXOVERFLOW, service_sequencer};
use crate::delay::{Deadline, alarm, cycles, cycles_to_us, us_to_cycles};
use core::{
    cell::UnsafeCell,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use cortex_m::asm;

/// Bytes of the queue of received frames for the stack.
pub(super) const RX_QUEUE_LEN: usize = 1024;

/// Latest ACK decision after the end of a frame. The sender waits
/// macAckWaitDuration (864 us) for the ACK; past this the frame is
/// dropped unacknowledged.
const ACK_DEADLINE_US: u32 = 400;
/// Latest ACK start after the end of a frame: macAckWaitDuration (54
/// symbols) less the ACK's own 22 symbols (aTurnaroundTime +
/// aUnitBackoffPeriod). An ACK that would start later is not sent.
const ACK_LATEST_US: u32 = 512;
/// TX start (the `TXWARM` release) of the Imm-Ack after the `FRC`
/// interrupt's entry: puts the ACK's first symbol aTurnaroundTime (192 us)
/// after the frame's last symbol on the air. Calibrated with the nRF
/// sniffer: the interrupt's latency after the frame plus the RSM's and
/// modem's start after the release add about 11 us (EK2703A: ACKs
/// 191..195 us after the frame).
const ACK_START_US: u32 = 181;
/// `TxStart` is due this much before the TX start: it first sets the PA
/// steady.
const START_MARGIN_US: u32 = 2;
/// The step alarm fires this much before the step is due. A handler fetched
/// from flash reaches its step about 8 us after the compare match (BRD4187A
/// and EK2703A); it waits out the rest.
const ALARM_LEAD_US: u32 = 10;
/// `Queue` follows the end of the ACK this much later, inside the RX
/// settle time ([`WARM_SETTLE_US`]): the frame copy runs in a handler of
/// its own.
const QUEUE_AFTER_US: u32 = 15;
/// 5-byte ACK airtime: SHR, PHR and PSDU, 11 bytes.
const ACK_AIRTIME_US: u32 = 352;
/// `TxEnd` polls this often for `TXDONE` past the expected end.
const TX_END_POLL_US: u32 = 4;
/// `TXDONE` must come this long after the TX start.
const ACK_TX_TIMEOUT_US: u32 = 1_000;
/// MHR bytes the interrupt reads (the longest Data Request MHR is 23).
const HEADER_LEN: usize = 24;
/// Grace for BUFC to store a frame the FRC already reported done (the
/// interrupt waits only until the bytes are there).
const BUFC_CATCH_UP_US: u32 = 40;
/// A step of the ACK's transmit chain that runs this much after the planned
/// TX start was stalled (an MSC erase or program burst holds instruction
/// fetches from flash, where the handlers live, for milliseconds): the ACK
/// is given up instead of going on air late. Well above the chain's own
/// overrun (the 20 dBm PA's warm-up ends a few microseconds after the
/// planned start) and the handler latency (about 8 us).
const STALL_TOLERANCE_US: u32 = 40;

/// `FRC` IRQ number per die (`chip::FRC_IRQN`: 34 on xG21/xG22, 33 on xG24).
const FRC_IRQ_BIT: u32 = 1 << chip::FRC_IRQN.strict_sub(32);
/// `TIMER0` IRQ (`chip::TIMER0_IRQN`: 6 on xG21, 7 on xG22, 4 on xG24).
const TIMER0_IRQ_BIT: u32 = 1 << chip::TIMER0_IRQN;
/// `NVIC_ISER0`: enables IRQs 0..=31.
const NVIC_ISER0: u32 = 0xE000_E100;
/// `NVIC_ICER0`: disables IRQs 0..=31.
const NVIC_ICER0: u32 = 0xE000_E180;
/// `NVIC_ICER1`: disables IRQs 32..=63.
const NVIC_ICER1: u32 = 0xE000_E184;
/// `NVIC_ISPR1`: pends IRQs 32..=63.
const NVIC_ISPR1: u32 = 0xE000_E204;
/// `NVIC_ICPR0`: unpends IRQs 0..=31.
const NVIC_ICPR0: u32 = 0xE000_E280;
/// `NVIC_IPR`: one priority byte per IRQ.
const NVIC_IPR: u32 = 0xE000_E400;

/// Record flag: the frame is a MAC Data Request the interrupt acknowledged
/// with Frame Pending = 0.
const ACKED_WITHOUT_FP: u8 = 0x80;
/// Bits of a record's length byte that are flags, not length.
const RECORD_FLAGS: u8 = ACKED_WITHOUT_FP;
const _: () = {
    let len: u8 = MAX_FRAME.truncate();
    assert!(len & RECORD_FLAGS == 0 && MAX_FRAME < 0x80, "a record's length byte keeps its flag bits free");
};

/// Queue bytes kept free for ACK-requested frames: two maximum-length
/// records. A broadcast storm then cannot fill the queue and leave
/// unicasts to this node (child polls and data) unacknowledged.
const ACKED_RESERVE: usize = record_len(MAX_FRAME).strict_mul(2);

/// The state of the Imm-Ack path ([`Shared`]).
static SHARED: SharedCell = SharedCell(UnsafeCell::new(INITIAL));

/// [`SHARED`] at reset: no ACK in flight, an empty table, no counts.
const INITIAL: Shared = Shared {
    depth:        0,
    rx_armed:     false,
    channel:      11,
    power_ddbm:   0,
    fcal:         [0; 2],
    filter:       AckFilter { pan_id: None, short_address: None, extended_address: None },
    oldest:       0,
    oldest_valid: false,
    table:        FpTable::EMPTY,
    stats:        AckStats {
        isr_runs:           0,
        acks:               0,
        fp_acks:            0,
        late:               0,
        filtered:           0,
        overflows:          0,
        queue_full:         0,
        queue_full_unacked: 0,
        resyncs:            0,
        ack_tx_fail:        0,
        rx_restart_fail:    0,
        max_turnaround_us:  0,
        max_isr_us:         0,
    },
    ack:          InFlight::IDLE,
};

/// Set by the interrupt when it could not restart the receiver after an
/// ACK; read without the lock by `Radio::is_rx_on`.
static RX_LOST: AtomicBool = AtomicBool::new(false);

/// The received frames for the stack ([`RxQueue`]).
static QUEUE: QueueCell = QueueCell(UnsafeCell::new(RxQueue { bytes: [0; RX_QUEUE_LEN], head: 0, used: 0 }));

/// Frame Pending source-match table: short and extended child addresses
/// with queued indirect data (or a pending Association Response).
#[derive(Clone, Copy)]
struct FpTable {
    /// `0` = free.
    extended: [u64; FP_TABLE_LEN],
    /// `0xFFFF` = free.
    short:    [u16; FP_TABLE_LEN],
}

/// The frame being acknowledged, still at the head of BUFC.
#[derive(Clone, Copy)]
struct Held {
    /// Its record flags once queued.
    flags:         u8,
    /// The ACK carries Frame Pending = 1.
    frame_pending: bool,
    /// Bytes it occupies in BUFC.
    needed:        u32,
    /// BUFC read offset of its PHR.
    offset:        u32,
    /// MPDU bytes without FCS.
    stored:        u8,
}

/// The Imm-Ack in flight.
#[derive(Clone, Copy)]
struct InFlight {
    /// Cycle stamp the step is due at.
    at:    u32,
    /// Aging base of the frame: the interrupt entry, or the start of the
    /// lock it completed in.
    base:  u32,
    /// The frame being acknowledged.
    frame: Held,
    /// Cycle stamp of the PA ramp's start.
    ramp:  u32,
    /// When `RxSynth` is due (with `rx_on`).
    rx_at: u32,
    /// The receiver is warming up after the ACK; `RxSynth` is due at
    /// `rx_at`.
    rx_on: bool,
    /// The ACK went on air (`Queue` delivers the frame).
    sent:  bool,
    /// Cycle stamp of the TX start (the actual one from `TxStart` on).
    start: u32,
    /// The next step.
    step:  Step,
}

/// The [`QUEUE`] cell.
struct QueueCell(UnsafeCell<RxQueue>);

/// Received frames for the stack, as `[len | flags, MPDU without FCS, raw
/// RSSI]` records in a byte ring. A stored MPDU is at most 125 bytes, so
/// bit 7 of the length byte is free for [`ACKED_WITHOUT_FP`].
struct RxQueue {
    /// The ring.
    bytes: [u8; RX_QUEUE_LEN],
    /// Index of the oldest record.
    head:  u16,
    /// Bytes in use.
    used:  u16,
}

/// State shared by the task (only while the `FRC` and `TIMER0` lines are
/// masked) and those two interrupts.
struct Shared {
    /// The Imm-Ack in flight.
    ack:          InFlight,
    /// The radio's channel.
    channel:      u8,
    /// Operation lock nesting depth.
    depth:        u8,
    /// `VCOTUNING` cache of `channel`, `[rx, tx]`.
    fcal:         [u16; 2],
    /// Which frames are for this node.
    filter:       AckFilter,
    /// Start of the oldest lock a frame may have completed in.
    oldest:       u32,
    /// `oldest` holds a lock start.
    oldest_valid: bool,
    /// The TX power, in 0.1 dBm.
    power_ddbm:   i16,
    /// Receiver on (from `Radio::rx_enabled` at the last lock release).
    rx_armed:     bool,
    /// The counters.
    stats:        AckStats,
    /// The Frame Pending table.
    table:        FpTable,
}

/// The [`SHARED`] cell.
struct SharedCell(UnsafeCell<Shared>);

/// Step of the Imm-Ack in flight (see the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// No ACK in flight.
    Idle,
    /// Queue the frame for the stack, examine the frames behind it.
    Queue,
    /// Lock the synthesizer for RX, release `RXWARM`.
    RxSynth,
    /// PA ramp-down in the held `TXPD`, RSM off, RX on.
    TxEnd,
    /// PA regulators up, slices in reset (xG24).
    TxPrestage,
    /// Start the PA ramp.
    TxRamp,
    /// Steady PA, release `TXWARM` at the TX start.
    TxStart,
    /// Lock the synthesizer for TX.
    TxSynth,
}

/// What the interrupt does with one complete frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Deliver after an Imm-Ack with this Frame Pending bit; `poll` is the
    /// source of a MAC Data Request.
    Ack {
        /// The ACK's Frame Pending bit.
        frame_pending: bool,
        /// The source of a MAC Data Request.
        poll:          Option<FpAddress>,
    },
    /// ACK frame or a frame for another node/PAN.
    Filter,
    /// Deliver; no ACK needed.
    Keep,
}

impl FpTable {
    /// No address armed.
    const EMPTY: Self = Self { short: [0xFFFF; FP_TABLE_LEN], extended: [0; FP_TABLE_LEN] };

    /// Whether `address` is armed.
    fn contains(&self, address: FpAddress) -> bool {
        match address {
            FpAddress::Short(short) => short < 0xFFFE && self.short.contains(&short),
            FpAddress::Extended(extended) => extended != 0 && self.extended.contains(&extended),
        }
    }

    /// Arm (`pending`) or clear `address`.
    fn set(&mut self, address: FpAddress, pending: bool) -> Result<(), FpError> {
        match address {
            FpAddress::Short(short) if short >= 0xFFFE => Err(FpError::InvalidAddress),
            FpAddress::Short(short) => table_set(&mut self.short, short, 0xFFFF, pending),
            FpAddress::Extended(extended) if extended == 0 || extended == u64::MAX => Err(FpError::InvalidAddress),
            FpAddress::Extended(extended) => table_set(&mut self.extended, extended, 0, pending),
        }
    }
}

impl InFlight {
    /// No ACK in flight.
    const IDLE: Self = Self {
        step:  Step::Idle,
        at:    0,
        start: 0,
        ramp:  0,
        base:  0,
        frame: Held { offset: 0, needed: 0, stored: 0, flags: 0, frame_pending: false },
        sent:  false,
        rx_on: false,
        rx_at: 0,
    };
}

impl RxQueue {
    /// Index one past the newest byte.
    const fn end(&self) -> usize { usize::from(self.head).strict_add(usize::from(self.used)).rem_euclid(RX_QUEUE_LEN) }

    /// Free bytes.
    const fn free(&self) -> usize { RX_QUEUE_LEN.strict_sub(usize::from(self.used)) }

    /// Remove the oldest record into `out`: `(len, raw RSSI, flags)`.
    const fn pop(&mut self, out: &mut [u8; MAX_FRAME]) -> Option<(usize, i8, u8)> {
        if self.used == 0 {
            return None;
        }
        let first = self.take();
        let len = usize::from(first & !RECORD_FLAGS);
        let mut copied = 0;
        while copied < len {
            let at = usize::from(self.head);
            let run = len.strict_sub(copied).min(RX_QUEUE_LEN.strict_sub(at));
            let destination = out.get_mut(copied..copied.strict_add(run));
            if let (Some(target), Some(source)) = (destination, self.bytes.get(at..at.strict_add(run))) {
                target.copy_from_slice(source);
            }
            self.head = at.strict_add(run).rem_euclid(RX_QUEUE_LEN).truncate();
            self.used = self.used.strict_sub(run.truncate());
            copied = copied.strict_add(run);
        }
        Some((len, self.take().cast_signed(), first & RECORD_FLAGS))
    }

    /// Append a record whose MPDU is `mpdu[0]` then `mpdu[1]` (a frame
    /// that wraps around the end of BUFC); the caller checked
    /// [`free`](Self::free).
    #[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
    fn push(&mut self, mpdu: [&[u8]; 2], rssi: u8, flags: u8) {
        let [first, second] = mpdu;
        let len: u8 = first.len().strict_add(second.len()).truncate();
        self.put(len | flags);
        for mut rest in mpdu {
            while let Some((chunk, after_chunk)) =
                rest.split_at_checked(rest.len().min(RX_QUEUE_LEN.strict_sub(self.end())))
                && !chunk.is_empty()
            {
                let at = self.end();
                if let Some(target) = self.bytes.get_mut(at..at.strict_add(chunk.len())) {
                    target.copy_from_slice(chunk);
                }
                self.used = self.used.strict_add(chunk.len().truncate());
                rest = after_chunk;
            }
        }
        self.put(rssi);
        // The record is complete: wake the task waiting for it
        // (`Radio::receive_until`).
        super::op::wake();
    }

    /// Append one byte.
    const fn put(&mut self, byte: u8) {
        let at = self.end();
        if let Some(slot) = self.bytes.get_mut(at) {
            *slot = byte;
        }
        self.used = self.used.strict_add(1);
    }

    /// Remove the oldest byte.
    const fn take(&mut self) -> u8 {
        let byte = self.bytes.get(usize::from(self.head)).copied().unwrap_or_default();
        self.head = usize::from(self.head).strict_add(1).rem_euclid(RX_QUEUE_LEN).truncate();
        self.used = self.used.strict_sub(1);
        byte
    }
}

// SAFETY: same discipline as `SharedCell`.
unsafe impl Sync for QueueCell {}

// SAFETY: accessed only from the `FRC` and `TIMER0` handlers (same NVIC
// priority, so they never preempt each other) and from task code that has
// masked both lines first (`lock`, `with_lines_masked`), or before the
// lines are ever enabled (`Token::init`); these never overlap.
unsafe impl Sync for SharedCell {}

/// Arm (`pending`) or clear `address` in `table`, whose free slots hold
/// `free`.
fn table_set<T>(table: &mut [T; FP_TABLE_LEN], address: T, free: T, pending: bool) -> Result<(), FpError>
where
    T: Copy + PartialEq,
{
    if let Some(slot) = table.iter_mut().find(|slot| **slot == address) {
        if !pending {
            *slot = free;
        }
        return Ok(());
    }
    if !pending {
        return Ok(());
    }
    let slot = table.iter_mut().find(|slot| **slot == free).ok_or(FpError::TableFull)?;
    *slot = address;
    Ok(())
}

/// Record flags of a frame the interrupt keeps after `verdict` (its ACK, if
/// any, was sent).
const fn record_flags(verdict: Verdict) -> u8 {
    match verdict {
        Verdict::Ack { frame_pending: false, poll: Some(_) } => ACKED_WITHOUT_FP,
        Verdict::Ack { frame_pending: _, poll: _ } | Verdict::Filter | Verdict::Keep => 0,
    }
}

/// Bytes a queued frame of `len` MPDU bytes occupies.
const fn record_len(len: usize) -> usize { len.strict_add(2) }

/// Whether a frame of `len` MPDU bytes fits into `free` queue bytes; a frame
/// without an ACK request must also leave [`ACKED_RESERVE`] free.
const fn admits(free: usize, len: usize, acked: bool) -> bool {
    let reserve = if acked { 0 } else { ACKED_RESERVE };
    free >= record_len(len).strict_add(reserve)
}

/// The queue of received frames.
///
/// # Safety
///
/// As [`shared`].
unsafe fn queue() -> &'static mut RxQueue {
    // SAFETY: the caller's contract makes this the only reference.
    unsafe { &mut *QUEUE.0.get() }
}

/// The shared state.
///
/// # Safety
///
/// Caller is the `FRC` or `TIMER0` handler, or task code with both lines
/// masked (or running before they are first enabled).
unsafe fn shared() -> &'static mut Shared {
    // SAFETY: the caller's contract makes this the only reference.
    unsafe { &mut *SHARED.0.get() }
}

/// Volatile writes of each `(address, value)` of `writes`, in order.
///
/// # Safety
///
/// As [`write`], for every pair.
unsafe fn write_each(writes: &[(u32, u32)]) {
    for &(address, value) in writes {
        // SAFETY: the caller's contract covers every write.
        unsafe { write(address, value) }
    }
}

/// Bytes waiting in the RX buffer (BUFC buffer 1, `STATUS.BYTES`).
fn rx_available() -> u32 {
    // SAFETY: the RX buffer's status register; reading it has no side
    // effect.
    unsafe { read(buf(1).strict_add(BUF_STATUS)) & BUF_STATUS_BYTES }
}

/// The RX buffer's read offset (BUFC buffer 1, `READOFFSET`).
fn rx_read_offset() -> u32 {
    // SAFETY: the RX buffer's read offset; reading it has no side effect.
    unsafe { read(buf(1).strict_add(BUF_READOFFSET)) & BUF_OFFSET_MASK }
}

/// Hand the RX buffer's bytes before `offset` back to BUFC.
fn release_rx_until(offset: u32) {
    // SAFETY: the RX buffer's read offset; the bytes before it were copied
    // or dropped, and nothing reads them again.
    unsafe { write(buf(1).strict_add(BUF_READOFFSET), offset & BUF_OFFSET_MASK) }
}

/// Issue the RAC command(s) `command`.
fn rac_command(command: u32) {
    // SAFETY: the RAC's command register; the handlers and the lock holder
    // own the radio.
    unsafe { write(REGS.rac.strict_add(RAC_CMD), command) }
}

/// Clear the `FRC` interrupt flags `flags`.
fn clear_frc_flags(flags: u32) {
    // SAFETY: the clear alias of `FRC_IF`; clearing flags has no other
    // effect.
    unsafe { write(REGS.frc.strict_add(FRC_IF).strict_add(CLR), flags) }
}

/// The raised `FRC` interrupt flags.
fn frc_flags() -> u32 {
    // SAFETY: `FRC_IF`; reading it has no side effect.
    unsafe { read(REGS.frc.strict_add(FRC_IF)) }
}

/// Mask both lines.
fn mask() {
    // SAFETY: the NVIC's clear-enable registers; masking a line only defers
    // its handler.
    unsafe { write_each(&[(NVIC_ICER1, FRC_IRQ_BIT), (NVIC_ICER0, TIMER0_IRQ_BIT)]) }
    #[cfg(all(target_arch = "arm", target_os = "none"))]
    {
        asm::dsb();
        asm::isb();
    }
}

/// Unmask both lines.
///
/// # Safety
///
/// The lock is not held (`depth == 0`).
unsafe fn unmask() {
    // SAFETY: the NVIC's set-enable registers; the caller vouches that the
    // handlers may run.
    unsafe { write_each(&[(NVIC_ISER0, TIMER0_IRQ_BIT), (NVIC_ISER1, FRC_IRQ_BIT)]) }
}

/// `TIMER0` takes the `FRC` priority: the handlers share [`Shared`]
/// without locking, so neither may preempt the other.
pub(super) fn init() {
    let frc = ptr::with_exposed_provenance::<u8>(NVIC_IPR.strict_add(chip::FRC_IRQN).saturating_cast());
    let timer0 = ptr::with_exposed_provenance_mut::<u8>(NVIC_IPR.strict_add(chip::TIMER0_IRQN).saturating_cast());
    // SAFETY: the `FRC` line's priority byte in the NVIC.
    let priority = unsafe { frc.read_volatile() };
    // SAFETY: the `TIMER0` line's priority byte; both lines are still
    // disabled.
    unsafe { timer0.write_volatile(priority) }
}

/// Run `access` with both lines masked, without waiting for an ACK in
/// flight: for the queue, the Frame Pending table and the counters, which
/// the steps of an ACK leave consistent between handler runs. Only masks
/// around `access`: the task never holds the operation lock across these.
fn with_lines_masked<T>(access: impl FnOnce(&mut Shared) -> T) -> T {
    mask();
    // SAFETY: both lines are masked.
    let state = unsafe { shared() };
    let result = access(state);
    if state.depth == 0 {
        // SAFETY: the lock is not held.
        unsafe { unmask() }
    }
    result
}

/// Operation lock: masks both lines and steps an ACK in flight to its end,
/// so the task finds the radio as the last release left it (plus RX
/// restarted after the ACK).
pub(super) fn lock(radio: &mut Radio) {
    mask();
    // SAFETY: both lines are masked.
    let state = unsafe { shared() };
    if state.depth == 0 {
        if state.ack.step != Step::Idle {
            advance(state, true);
            // SAFETY: the NVIC's clear-pending register: the steps the
            // alarm would have run are done.
            unsafe { write(NVIC_ICPR0, TIMER0_IRQ_BIT) }
        }
        if !state.oldest_valid {
            state.oldest = cycles();
            state.oldest_valid = true;
        }
        if RX_LOST.swap(false, Ordering::Relaxed) {
            radio.rx_enabled = false;
        }
        if let Some(fcal) = radio.fcal.get_mut(usize::from(state.channel.strict_sub(11))) {
            *fcal = state.fcal;
        }
    }
    state.depth = state.depth.strict_add(1);
}

/// Release the operation lock: hand the radio's settings to the handlers
/// and unmask both lines once the outermost lock ends.
pub(super) fn unlock(radio: &Radio) {
    // SAFETY: both lines are still masked.
    let state = unsafe { shared() };
    state.depth = state.depth.strict_sub(1);
    if state.depth != 0 {
        return;
    }
    state.rx_armed = radio.rx_enabled;
    state.channel = radio.channel;
    state.power_ddbm = radio.power_ddbm;
    if let Some(&fcal) = radio.fcal.get(usize::from(radio.channel.strict_sub(11))) {
        state.fcal = fcal;
    }
    state.filter = radio.ack_filter;
    if complete_frame_at_head() {
        // SAFETY: the NVIC's set-pending register: the handler runs once
        // the lines are unmasked.
        unsafe { write(NVIC_ISPR1, FRC_IRQ_BIT) }
    } else {
        state.oldest_valid = false;
    }
    // SAFETY: the outermost lock ended.
    unsafe { unmask() }
}

/// Whether the interrupt could not restart the receiver after an ACK.
pub(super) fn rx_lost() -> bool { RX_LOST.load(Ordering::Relaxed) }

/// No Imm-Ack is in flight or about to start (`super::ack_idle`): no step
/// is pending, no completed frame waits for the `FRC` interrupt's ACK
/// decision (`FRC.IF.RXDONE`), and the receiver is not inside a frame
/// (`RXFRAME`), whose end may need an ACK.
pub(super) fn idle() -> bool {
    let quiet = with_lines_masked(|state| state.ack.step == Step::Idle);
    quiet && frc_flags() & FRC_IF_RXDONE == 0 && rac_state_raw() != RacState::RxFrame
}

/// An MSC operation starts and stalls both handlers (they are fetched from
/// flash): a frame that completes meanwhile is aged from now, as one that
/// completes while the operation lock is held, so its ACK is never sent
/// late.
#[cfg(any(test, not(ram_isr)))]
pub(super) fn stall_begin() {
    with_lines_masked(|state| {
        if !state.oldest_valid {
            state.oldest = cycles();
            state.oldest_valid = true;
        }
    });
}

/// The MSC operation of [`stall_begin`] ended. A frame that completed
/// during it is still at the head of BUFC (and its `FRC` interrupt pending),
/// so the interrupt ages it from the operation's start; otherwise the mark
/// goes, as at the release of the operation lock.
#[cfg(any(test, not(ram_isr)))]
pub(super) fn stall_end() {
    with_lines_masked(|state| {
        if state.depth == 0 && !complete_frame_at_head() {
            state.oldest_valid = false;
        }
    });
}

/// Arm (`pending`) or clear `address` in the Frame Pending table.
pub(super) fn set_frame_pending(address: FpAddress, pending: bool) -> Result<(), FpError> {
    with_lines_masked(|state| state.table.set(address, pending))
}

/// Clear the Frame Pending table.
pub(super) fn clear_frame_pending() { with_lines_masked(|state| state.table = FpTable::EMPTY); }

/// Snapshot of the counters.
pub(super) fn stats() -> AckStats { with_lines_masked(|state| state.stats) }

/// Next queued frame (MPDU without FCS): its length, raw RSSI and whether
/// it is a Data Request acknowledged with Frame Pending = 0.
pub(super) fn pop(out: &mut [u8; MAX_FRAME]) -> Option<(usize, i8, bool)> {
    let (len, rssi, flags) = with_lines_masked(|_| {
        // SAFETY: the queue is only touched with both lines masked.
        unsafe { queue() }.pop(out)
    })?;
    Some((len, rssi, flags & ACKED_WITHOUT_FP != 0))
}

/// Bytes `phr` occupies in the RX buffer (PHR, MPDU without FCS, trailer).
const fn stored_len(phr: u32) -> u32 {
    let trailer: u32 = RX_TRAILER_LEN.saturating_cast();
    phr.strict_sub(2).strict_add(1).strict_add(trailer)
}

/// Whether a complete frame (or a corrupt length to resynchronise) waits
/// at the head of BUFC.
fn complete_frame_at_head() -> bool {
    let available = rx_available();
    if available == 0 {
        return false;
    }
    let phr = u32::from(rx_ram_byte(rx_read_offset())) & 0x7F;
    phr < 5 || stored_len(phr) <= available
}

/// `FRC` interrupt body.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub(super) fn on_frc_interrupt() {
    let entry = cycles();
    // SAFETY: this is the `FRC` handler.
    let state = unsafe { shared() };
    state.stats.isr_runs = state.stats.isr_runs.wrapping_add(1);
    // SAFETY: `FRC_IEN`; reading it has no side effect.
    let flags = frc_flags() & unsafe { read(REGS.frc.strict_add(FRC_IEN)) };
    clear_frc_flags(flags);
    service_sequencer();
    // While an ACK is in flight the receiver is off and the frame holds
    // the head of BUFC; its last step examines what follows it.
    if state.ack.step == Step::Idle {
        if flags & FRC_IF_RXOF != 0 || rac_state_raw() == RacState::RxOverflow {
            // Same recovery as `Radio::service_overflow`; the receiver
            // stays enabled through `RXENSRCEN`.
            let recovery = [
                (REGS.frc.strict_add(FRC_CMD), FRC_CMD_RXABORT),
                (buf(1).strict_add(BUF_CMD), BUF_CMD_CLEAR),
                (REGS.rac.strict_add(RAC_CMD), RAC_CMD_CLEARRXOVERFLOW),
                (REGS.frc.strict_add(FRC_IF).strict_add(CLR), FRC_IF_RXOF),
            ];
            // SAFETY: radio registers this handler owns; the RX buffer is
            // cleared before anything reads it again.
            unsafe { write_each(&recovery) }
            state.stats.overflows = state.stats.overflows.wrapping_add(1);
        }
        examine(state, entry, flags & FRC_IF_RXDONE != 0);
        advance(state, false);
    }
    state.oldest_valid = false;
    note_isr(state, entry);
}

/// `TIMER0` interrupt body: the steps of the ACK in flight that are due.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub(super) fn on_timer_interrupt() {
    let entry = cycles();
    alarm::acknowledge();
    // SAFETY: this is the `TIMER0` handler.
    let state = unsafe { shared() };
    advance(state, false);
    note_isr(state, entry);
}

/// Record the run time of a handler that started at `entry`.
#[cfg(all(target_arch = "arm", target_os = "none"))]
fn note_isr(state: &mut Shared, entry: u32) {
    let us = cycles_to_us(cycles().wrapping_sub(entry));
    if us > state.stats.max_isr_us {
        state.stats.max_isr_us = us;
    }
}

/// Whether cycle stamp `at` lies after `now` (within half the counter
/// range).
const fn after(at: u32, now: u32) -> bool { at.wrapping_sub(now).cast_signed() > 0 }

/// The later of two cycle stamps.
const fn later(first: u32, second: u32) -> u32 { if after(second, first) { second } else { first } }

/// TX start of the ACK for a frame that ended between the cycle stamps
/// `earliest` (the start of the lock that delayed the interrupt, or its
/// entry) and `latest`: [`ACK_START_US`] after the latest end, so the ACK
/// never starts before aTurnaroundTime. `None` when that is more than
/// [`ACK_LATEST_US`] after the earliest end: the frame is then left
/// unacknowledged and the sender retries.
const fn ack_start(earliest: u32, latest: u32) -> Option<u32> {
    let start = latest.wrapping_add(us_to_cycles(ACK_START_US));
    (start.wrapping_sub(earliest) <= us_to_cycles(ACK_LATEST_US)).then_some(start)
}

/// `TxRamp` of an ACK starting at `start`: the ramp ends
/// [`START_MARGIN_US`] before the TX start. `TxPrestage` (xG24) is due
/// [`chip::PA_PRESTAGE_US`] earlier.
const fn ramp_at(start: u32) -> u32 {
    start.wrapping_sub(us_to_cycles(chip::PA_RAMP_LEAD_US.strict_add(START_MARGIN_US)))
}

/// `TxStart` of an ACK starting at `start` whose PA ramp started at cycle
/// stamp `ramp`: [`START_MARGIN_US`] before the start, or once the ramp
/// is steady if it started late. A chip without a CPU ramp (xG22) does not
/// look at `ramp`.
const fn tx_start_due(ramp: u32, start: u32) -> u32 {
    let margin = start.wrapping_sub(us_to_cycles(START_MARGIN_US));
    if chip::PA_RAMP_LEAD_US == 0 {
        return margin;
    }
    later(ramp.wrapping_add(us_to_cycles(chip::PA_RAMP_LEAD_US)), margin)
}

/// Whether a step of the transmit chain of an ACK planned to start at
/// `start` runs at `now` so late that a stall held it
/// ([`STALL_TOLERANCE_US`]).
const fn stalled(start: u32, now: u32) -> bool { after(now, start.wrapping_add(us_to_cycles(STALL_TOLERANCE_US))) }

/// Give up the Imm-Ack in flight from the held `TXWARM`: ramp the PA down
/// if it was ramped up (`ramped`), switch it off if its regulators were up
/// (`powered`), release `TXWARM` so the RSM can be disabled, and leave the
/// radio off. The frame stays unacknowledged (the sender retries) and
/// counts as a failed ACK; the receiver restarts as after any ACK.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn abandon_ack(state: &mut Shared, powered: bool, ramped: bool) {
    if ramped {
        chip::pa_ramp_down();
    }
    if powered {
        chip::tx_done();
    }
    // As `warm_up`: release the warm state so the RSM can be disabled.
    release_warm(RacState::TxWarm, Warm::Tx);
    rac_command(RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS);
    radio_off();
    end_ack(state, false, cycles());
}

/// Run the steps that are due and arm the alarm for the next one (disarm
/// once the ACK is done). With `wait` (task, lines masked) wait for every
/// step instead, so the ACK in flight is over when this returns.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn advance(state: &mut Shared, wait: bool) {
    while state.ack.step != Step::Idle {
        let at = state.ack.at;
        if !wait && after(at, cycles().wrapping_add(us_to_cycles(ALARM_LEAD_US))) {
            alarm::set(at.wrapping_sub(us_to_cycles(ALARM_LEAD_US)));
            return;
        }
        while after(at, cycles()) {}
        step(state);
    }
    alarm::clear();
}

/// Run the step that is due.
fn step(state: &mut Shared) {
    match state.ack.step {
        Step::Idle => {},
        Step::TxSynth => {
            let [_, tx_fcal] = state.fcal.each_mut();
            if stalled(state.ack.start, cycles()) || start_synth(false, tx_fcal).is_err() {
                abandon_ack(state, false, false);
                return;
            }
            let ramp = ramp_at(state.ack.start);
            if chip::PA_PRESTAGE_US != 0 {
                state.ack.step = Step::TxPrestage;
                state.ack.at = ramp.wrapping_sub(us_to_cycles(chip::PA_PRESTAGE_US));
            } else {
                state.ack.step = Step::TxRamp;
                state.ack.at = ramp;
            }
        },
        Step::TxPrestage => {
            if stalled(state.ack.start, cycles()) {
                abandon_ack(state, false, false);
                return;
            }
            chip::pa_prestage();
            state.ack.step = Step::TxRamp;
            let settled = cycles().wrapping_add(us_to_cycles(chip::PA_PRESTAGE_US));
            state.ack.at = later(settled, ramp_at(state.ack.start));
        },
        Step::TxRamp => {
            if stalled(state.ack.start, cycles()) {
                abandon_ack(state, chip::PA_PRESTAGE_US != 0, false);
                return;
            }
            state.ack.ramp = cycles();
            chip::pa_ramp_start();
            state.ack.step = Step::TxStart;
            state.ack.at = tx_start_due(state.ack.ramp, state.ack.start);
        },
        Step::TxStart => {
            // A stall after the ramp: never put the ACK on air late.
            if stalled(state.ack.start, cycles()) {
                abandon_ack(state, true, true);
                return;
            }
            chip::pa_ramp_finish(state.ack.ramp);
            while after(state.ack.start, cycles()) {}
            release_warm(RacState::TxWarm, Warm::Tx);
            let now = cycles();
            let turnaround = cycles_to_us(now.wrapping_sub(state.ack.base));
            state.stats.max_turnaround_us = state.stats.max_turnaround_us.max(turnaround);
            state.ack.start = now;
            state.ack.step = Step::TxEnd;
            state.ack.at = now.wrapping_add(us_to_cycles(ACK_AIRTIME_US));
        },
        Step::TxEnd => {
            let flags = frc_flags();
            let sent = if flags & FRC_IF_TXDONE != 0 {
                true
            } else if flags & (FRC_IF_TXABORTED | FRC_IF_TXUF) != 0
                || cycles().wrapping_sub(state.ack.start) >= us_to_cycles(ACK_TX_TIMEOUT_US)
            {
                false
            } else {
                state.ack.at = cycles().wrapping_add(us_to_cycles(TX_END_POLL_US));
                return;
            };
            tx_power_down();
            clear_frc_flags(FRC_IF_TXDONE | FRC_IF_TXABORTED | FRC_IF_TXUF);
            rac_command(RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS);
            wait_off_releasing(200);
            // The frame is queued while the receiver settles, in a step of
            // its own.
            end_ack(state, sent, cycles().wrapping_add(us_to_cycles(QUEUE_AFTER_US)));
        },
        Step::Queue => {
            queue_frame(state);
            if state.ack.rx_on {
                state.ack.step = Step::RxSynth;
                state.ack.at = state.ack.rx_at;
            } else {
                state.ack.step = Step::Idle;
            }
        },
        Step::RxSynth => {
            let [rx_fcal, _] = state.fcal.each_mut();
            let locked = start_synth(true, rx_fcal);
            release_warm(RacState::RxWarm, Warm::Rx);
            state.ack.step = Step::Idle;
            if locked.is_err() {
                lose_rx(state);
            }
        },
    }
}

/// What the interrupt does with the frame whose MHR starts `header` and
/// whose MPDU without FCS has `stored` bytes.
fn classify(header: &[u8], stored: usize, filter: &AckFilter, table: &FpTable) -> Verdict {
    if header.first().is_some_and(|&fcf| fcf & 0x07 == 0x02) || foreign(header, filter) {
        return Verdict::Filter;
    }
    if !needs_ack(header, filter) {
        return Verdict::Keep;
    }
    let poll = data_request_source(header, stored);
    let frame_pending = poll.is_some_and(|source| table.contains(source));
    Verdict::Ack { frame_pending, poll }
}

/// Examine the complete frames in BUFC, in order, until one needs an ACK:
/// that one starts the ACK and stays at the head of BUFC.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn examine(state: &mut Shared, entry: u32, rx_done: bool) {
    // SAFETY: called by the handlers or under the lock.
    let rx_queue = unsafe { queue() };
    // Frames inside the buffer at entry completed no later than `entry`
    // (or than the start of the lock that delayed this interrupt); later
    // ones no earlier than `entry` minus the BUFC catch-up.
    let readoff_at_entry = rx_read_offset();
    let available_at_entry = rx_available();
    let old_base = if state.oldest_valid { state.oldest } else { entry };
    let mut waited = !rx_done;
    loop {
        let available = rx_available();
        if available == 0 {
            return;
        }
        let offset = rx_read_offset();
        let phr = u32::from(rx_ram_byte(offset)) & 0x7F;
        if phr < 5 {
            // Shorter than an ACK: corrupt length, resynchronise.
            // SAFETY: the RX buffer's command register: clearing drops the
            // corrupt bytes, which nothing reads.
            unsafe { write(buf(1).strict_add(BUF_CMD), BUF_CMD_CLEAR) }
            state.stats.resyncs = state.stats.resyncs.wrapping_add(1);
            return;
        }
        let needed = stored_len(phr);
        if needed > available {
            if waited {
                return;
            }
            waited = true;
            let grace = Deadline::after_us(BUFC_CATCH_UP_US);
            while rx_available() < needed {
                if grace.expired() {
                    break;
                }
            }
            continue;
        }
        let stored_bytes = phr.strict_sub(2);
        let stored: usize = stored_bytes.saturating_cast();
        let mut header_bytes = [0_u8; HEADER_LEN];
        let len = stored.min(HEADER_LEN);
        for (at, byte) in (offset.strict_add(1)..).zip(header_bytes.iter_mut().take(len)) {
            *byte = rx_ram_byte(at);
        }
        let header = header_bytes.get(..len).unwrap_or_default();
        let existed = offset.wrapping_sub(readoff_at_entry) & BUF_OFFSET_MASK < available_at_entry;
        // The frame ended between `earliest` and `latest`: in the buffer at
        // entry, between the start of the lock that delayed this
        // interrupt (or the entry) and the entry; otherwise since the entry.
        let (earliest, latest) = if existed { (old_base, entry) } else { (entry, cycles()) };
        let start = ack_start(earliest, latest);
        let verdict = classify(header, stored, &state.filter, &state.table);
        let room = admits(rx_queue.free(), stored, matches!(verdict, Verdict::Ack { frame_pending: _, poll: _ }));
        let keep = match verdict {
            Verdict::Filter => {
                state.stats.filtered = state.stats.filtered.wrapping_add(1);
                false
            },
            Verdict::Keep => {
                if !room {
                    state.stats.queue_full = state.stats.queue_full.wrapping_add(1);
                }
                room
            },
            // Behind an ACK (`queue_frame`), an ACK request is always late.
            Verdict::Ack { frame_pending: _, poll: _ }
                if state.ack.step != Step::Idle
                    || !state.rx_armed
                    || start.is_none()
                    || cycles().wrapping_sub(earliest) > us_to_cycles(ACK_DEADLINE_US) =>
            {
                state.stats.late = state.stats.late.wrapping_add(1);
                false
            },
            Verdict::Ack { frame_pending: _, poll: _ } if !room => {
                // Unacknowledged: the sender retries once the stack has
                // read the queue.
                state.stats.queue_full_unacked = state.stats.queue_full_unacked.wrapping_add(1);
                false
            },
            Verdict::Ack { frame_pending, poll: _ } => {
                let frame = Held {
                    offset,
                    needed,
                    stored: stored_bytes.truncate(),
                    flags: record_flags(verdict),
                    frame_pending,
                };
                let sequence = header.get(2).copied().unwrap_or_default();
                if !start_ack(state, sequence, frame, earliest, start.unwrap_or(latest)) {
                    end_ack(state, false, cycles());
                }
                // The frame and the rest of BUFC now belong to the ACK.
                return;
            },
        };
        if keep {
            let rssi = rx_ram_byte(offset.strict_add(1).strict_add(stored_bytes));
            rx_queue.push(rx_ram_runs(offset.strict_add(1), stored), rssi, record_flags(verdict));
        }
        // The frame is copied (or dropped): hand its bytes back to BUFC.
        release_rx_until(offset.wrapping_add(needed));
    }
}

/// Start the Imm-Ack `[FCF, seq]` for `frame` (aged from `base`, TX start
/// at `start`, see [`ack_start`]): receiver off, the ACK into the TX
/// buffer, `TXEN`; the RSM then waits in the held `TXWARM` for the
/// `TxSynth` step. `false` (RSM not off, or not in `TXWARM`) leaves the
/// radio idle.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn start_ack(state: &mut Shared, sequence: u8, frame: Held, base: u32, start: u32) -> bool {
    state.ack = InFlight { step: Step::Idle, at: 0, start, ramp: 0, base, frame, ..InFlight::IDLE };
    receiver_off();
    if !wait_off_releasing(60) {
        // SAFETY: the FRC's command register: the receiver is being
        // stopped anyway.
        unsafe { write(REGS.frc.strict_add(FRC_CMD), FRC_CMD_RXABORT) }
        if !wait_off_releasing(100) {
            return false;
        }
    }
    let tx = buf(0);
    let ack = [
        (tx.strict_add(BUF_CMD), BUF_CMD_CLEAR),
        (tx.strict_add(BUF_WRITEDATA), 5),
        (tx.strict_add(BUF_WRITEDATA), 0x02 | (u32::from(frame.frame_pending) << 4_u32)),
        (tx.strict_add(BUF_WRITEDATA), 0x00),
        (tx.strict_add(BUF_WRITEDATA), u32::from(sequence)),
        (REGS.frc.strict_add(FRC_IF).strict_add(CLR), FRC_IF_TXDONE | FRC_IF_TXABORTED | FRC_IF_TXUF),
    ];
    // SAFETY: the TX buffer (BUFC buffer 0) and the FRC flags; the RSM is
    // off, so nothing transmits the buffer while it is written.
    unsafe { write_each(&ack) }
    apply_state(&chip::TX);
    chip::tx_state_power(state.power_ddbm);
    chip::seq_arm(Warm::Tx);
    chip::seq_arm(Warm::TxPd);
    rac_command(RAC_CMD_TXEN);
    if enter_warm(RacState::TxWarm, Warm::Tx).is_err() {
        rac_command(RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS);
        radio_off();
        return false;
    }
    state.ack.step = Step::TxSynth;
    state.ack.at = cycles().wrapping_add(us_to_cycles(WARM_SETTLE_US));
    true
}

/// The ACK for the held frame is over (`sent`: it went on air) and the RSM
/// is off: restart the receiver and queue the frame in the `Queue` step at
/// `queue_at`.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn end_ack(state: &mut Shared, sent: bool, queue_at: u32) {
    state.ack.sent = sent;
    begin_rx(state);
    state.ack.step = Step::Queue;
    state.ack.at = queue_at;
}

/// Deliver the held frame if its ACK went out (count a failure otherwise),
/// hand its bytes back to BUFC and examine the frames behind it.
fn queue_frame(state: &mut Shared) {
    let frame = state.ack.frame;
    if state.ack.sent {
        state.stats.acks = state.stats.acks.wrapping_add(1);
        if frame.frame_pending {
            state.stats.fp_acks = state.stats.fp_acks.wrapping_add(1);
        }
        let rssi = rx_ram_byte(frame.offset.strict_add(1).strict_add(u32::from(frame.stored)));
        let mpdu = rx_ram_runs(frame.offset.strict_add(1), usize::from(frame.stored));
        // SAFETY: called by the handlers or under the lock. The room was
        // checked when the ACK started; only the task took frames since.
        unsafe { queue() }.push(mpdu, rssi, frame.flags);
    } else {
        state.stats.ack_tx_fail = state.stats.ack_tx_fail.wrapping_add(1);
    }
    release_rx_until(frame.offset.wrapping_add(frame.needed));
    examine(state, state.ack.base, false);
}

/// Stop the receiver and the transmitter (`RXENSRCEN` cleared, RSM told to
/// go off).
fn receiver_off() {
    let off = [
        (REGS.rac.strict_add(RAC_RXENSRCEN), 0),
        (REGS.rac.strict_add(RAC_CMD), RAC_CMD_RXDIS | RAC_CMD_TXDIS | RAC_CMD_CLEARTXEN),
    ];
    // SAFETY: RAC registers the handlers and the lock holder own.
    unsafe { write_each(&off) }
}

/// Stop the synthesizer and park the analog front end (`Radio::idle`).
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn radio_off() {
    receiver_off();
    wait_off_releasing(200);
    // SAFETY: the synthesizer's command register; the RSM is off.
    unsafe { write(REGS.synth.strict_add(SYNTH_CMD), SYNTH_CMD_STOP) }
    apply_state(&chip::IDLE);
}

/// Re-enter RX after an ACK: the RSM waits in the held `RXWARM` for the
/// `RxSynth` step (`rx_on`, due at `rx_at`). On failure leave the radio
/// idle and report the receiver lost to the task.
fn begin_rx(state: &mut Shared) {
    state.ack.rx_on = false;
    if state.rx_armed && (rac_state_raw() == RacState::Off || wait_off_releasing(200)) {
        apply_state(&chip::RX);
        chip::seq_arm(Warm::Rx);
        // SAFETY: the RAC's RX enable sources; the receiver restarts as
        // before the ACK.
        unsafe { write(REGS.rac.strict_add(RAC_RXENSRCEN), RAC_SWRXEN) }
        if enter_warm(RacState::RxWarm, Warm::Rx).is_ok() {
            state.ack.rx_on = true;
            state.ack.rx_at = cycles().wrapping_add(us_to_cycles(WARM_SETTLE_US));
            return;
        }
    }
    lose_rx(state);
}

/// Leave the radio idle and report the receiver lost to the task.
fn lose_rx(state: &mut Shared) {
    radio_off();
    state.rx_armed = false;
    RX_LOST.store(true, Ordering::Relaxed);
    state.stats.rx_restart_fail = state.stats.rx_restart_fail.wrapping_add(1);
}

/// The little-endian `u16` at `at` of `header`.
const fn le_u16(header: &[u8], at: usize) -> Option<u16> {
    let (&bytes, _) = header.get(at..)?.split_first_chunk()?;
    Some(u16::from_le_bytes(bytes))
}

/// The little-endian `u64` at `at` of `header`.
const fn le_u64(header: &[u8], at: usize) -> Option<u64> {
    let (&bytes, _) = header.get(at..)?.split_first_chunk()?;
    Some(u64::from_le_bytes(bytes))
}

/// Whether a frame drops out as foreign: an MHR whose destination PAN or
/// address differs from the (known) local one. Beacons and other frames
/// without a destination are kept; so are 2015 frames (frame version 2),
/// whose PAN ID compression rules this check does not implement.
fn foreign(header: &[u8], filter: &AckFilter) -> bool {
    if header.len() < 3 {
        return true;
    }
    let Some(fcf) = le_u16(header, 0) else {
        return true;
    };
    if (fcf >> 12_u32) & 0x3 == 2 {
        return false;
    }
    let dst_mode = (fcf >> 10_u32) & 0x3;
    if dst_mode == 0 {
        return false;
    }
    let Some(pan) = le_u16(header, 3) else {
        return true;
    };
    if pan != 0xFFFF && filter.pan_id.is_some_and(|own| own != pan) {
        return true;
    }
    match dst_mode {
        2 => le_u16(header, 5)
            .is_none_or(|short| short != 0xFFFF && filter.short_address.is_some_and(|own| own != short)),
        3 => le_u64(header, 5).is_none_or(|extended| filter.extended_address.is_some_and(|own| own != extended)),
        // Reserved addressing mode.
        _ => true,
    }
}

/// Source of a MAC Data Request command (2003/2006 frame), `None` for any
/// other frame. Mirrors the strict parse of the TLSR8258 HAL: unsecured
/// command frame with an ACK request, short or extended destination and
/// source, one PAN, and exactly the command identifier as payload.
const fn data_request_source(header: &[u8], stored: usize) -> Option<FpAddress> {
    if header.len() < 3 {
        return None;
    }
    let fcf = le_u16(header, 0)?;
    let version = (fcf >> 12_u32) & 0x3;
    if fcf & 0x07 != 3 || fcf & (1 << 3_u32) != 0 || fcf & (1 << 5_u32) == 0 || version > 1 {
        return None;
    }
    let dst_len: usize = match (fcf >> 10_u32) & 0x3 {
        2 => 2,
        3 => 8,
        _ => return None,
    };
    let src_len: usize = match (fcf >> 14_u32) & 0x3 {
        2 => 2,
        3 => 8,
        _ => return None,
    };
    let dst_pan = le_u16(header, 3)?;
    let mut index = dst_len.strict_add(5);
    if fcf & (1 << 6_u32) == 0 {
        if le_u16(header, index)? != dst_pan {
            return None;
        }
        index = index.strict_add(2);
    }
    if dst_pan == 0xFFFF {
        return None;
    }
    let source = if src_len == 2 {
        FpAddress::Short(le_u16(header, index)?)
    } else {
        FpAddress::Extended(le_u64(header, index)?)
    };
    index = index.strict_add(src_len);
    if stored != index.strict_add(1) || header.get(index) != Some(&0x04) {
        return None;
    }
    Some(source)
}

#[cfg(test)]
mod tests {
    use super::{
        ACK_LATEST_US,
        ACK_START_US,
        ACKED_RESERVE,
        ACKED_WITHOUT_FP,
        AckFilter,
        FP_TABLE_LEN,
        FpAddress,
        FpError,
        FpTable,
        HEADER_LEN,
        INITIAL,
        InFlight,
        MAX_FRAME,
        RAC_CMD_CLEARTXEN,
        RAC_CMD_TXDIS,
        REGS,
        RX_QUEUE_LEN,
        RxQueue,
        STALL_TOLERANCE_US,
        START_MARGIN_US,
        Step,
        Verdict,
        ack_start,
        admits,
        after,
        chip,
        classify,
        cycles,
        data_request_source,
        foreign,
        idle,
        later,
        le_u16,
        ramp_at,
        record_flags,
        record_len,
        stall_begin,
        stall_end,
        stalled,
        tx_start_due,
        us_to_cycles,
        with_lines_masked,
    };
    use crate::radio::{BUF_STATUS, FRC_IF, FRC_IF_RXDONE, RAC_CMD, RAC_STATUS, buf, mock};
    use core::{
        array,
        sync::atomic::{AtomicUsize, Ordering},
    };

    extern crate alloc;

    use alloc::{sync::Arc, task::Wake};

    /// The node's PAN.
    const PAN: u16 = 0x1A62;
    /// The node's short address.
    const OWN_SHORT: u16 = 0x0000;
    /// The node's extended address.
    const OWN_EXT: u64 = 0x842E_14FF_FE10_1112;
    /// An associating child's extended address.
    const CHILD_EXT: u64 = 0x086B_D7FF_FE44_5566;
    /// A broadcast data frame without an ACK request.
    const BROADCAST: [u8; 10] = [0x41, 0x88, 0x01, 0x62, 0x1A, 0xFF, 0xFF, 0x01, 0x7C, 0x08];

    /// A waker that counts its wakes.
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) { self.wake_by_ref(); }

        fn wake_by_ref(self: &Arc<Self>) { self.0.fetch_add(1, Ordering::SeqCst); }
    }

    /// The joined node's filter.
    const fn filter() -> AckFilter {
        AckFilter { pan_id: Some(PAN), short_address: Some(OWN_SHORT), extended_address: Some(OWN_EXT) }
    }

    /// `frame` with byte `index` passed through `edit`.
    fn edited<const N: usize>(mut frame: [u8; N], index: usize, edit: impl FnOnce(u8) -> u8) -> [u8; N] {
        let byte = frame.get_mut(index);
        assert!(byte.is_some(), "the edited byte lies inside the frame");
        if let Some(byte_ref) = byte {
            *byte_ref = edit(*byte_ref);
        }
        frame
    }

    /// The concatenated `fields` in a header buffer, with their length.
    fn assembled(fields: &[&[u8]]) -> ([u8; HEADER_LEN], usize) {
        let mut frame = [0_u8; HEADER_LEN];
        let len = fields.iter().map(|field| field.len()).sum();
        assert!(len <= HEADER_LEN, "the fields fit a header");
        for (slot, &byte) in frame.iter_mut().zip(fields.iter().copied().flatten()) {
            *slot = byte;
        }
        (frame, len)
    }

    /// The first `len` bytes of `frame`.
    fn head(frame: &[u8], len: usize) -> &[u8] {
        let bytes = frame.get(..len);
        assert!(bytes.is_some(), "the frame holds {len} bytes");
        bytes.unwrap_or_default()
    }

    /// Data Request, PAN-compressed, short dst / short src.
    fn poll_short(source: u16) -> [u8; 10] {
        let [p0, p1] = PAN.to_le_bytes();
        let [d0, d1] = OWN_SHORT.to_le_bytes();
        let [s0, s1] = source.to_le_bytes();
        [0x63, 0x88, 0x42, p0, p1, d0, d1, s0, s1, 0x04]
    }

    /// Data Request from an associating child: short dst, extended src,
    /// no PAN compression (src PAN equals dst PAN).
    fn poll_ext(source: u64, compressed: bool) -> ([u8; HEADER_LEN], usize) {
        let fcf: u16 = 0x0003 | (1 << 5_u32) | (u16::from(compressed) << 6_u32) | (2 << 10_u32) | (3 << 14_u32);
        let fcf_bytes = fcf.to_le_bytes();
        let pan = PAN.to_le_bytes();
        let destination = OWN_SHORT.to_le_bytes();
        let source_pan: &[u8] = if compressed { &[] } else { &pan };
        let source_bytes = source.to_le_bytes();
        assembled(&[&fcf_bytes, &[0x17], &pan, &destination, source_pan, &source_bytes, &[0x04]])
    }

    /// Classify `frame` and queue it as the interrupt does once its ACK
    /// (if any) was sent.
    fn interrupt_keeps(rx_queue: &mut RxQueue, frame: &[u8], own: &AckFilter, table: &FpTable) -> Verdict {
        let verdict = classify(frame, frame.len(), own, table);
        rx_queue.push([frame, &[]], 0xC4, record_flags(verdict));
        verdict
    }

    /// A queue without records.
    const fn empty_queue() -> RxQueue { RxQueue { bytes: [0; RX_QUEUE_LEN], head: 0, used: 0 } }

    /// `(source, acked without FP)` of the next queued record.
    fn next_poll(rx_queue: &mut RxQueue) -> Option<(u16, bool)> {
        let mut out = [0_u8; MAX_FRAME];
        let (len, _, flags) = rx_queue.pop(&mut out)?;
        assert_eq!(len, 10, "a short-source poll");
        Some((le_u16(&out, 7)?, flags == ACKED_WITHOUT_FP))
    }

    /// The step stamps keep their order across the 32-bit counter wrap
    /// (every ~110 s), and the PA steps finish before the TX start.
    #[test]
    fn step_stamps_across_the_counter_wrap() {
        for start in [10_000_u32, 3, u32::MAX - 5] {
            let ramp = ramp_at(start);
            assert!(after(start, ramp));
            // The ramp itself ends before the TX start.
            let ramp_end = ramp.wrapping_add(us_to_cycles(chip::PA_RAMP_LEAD_US));
            assert!(after(start, ramp_end));
            // A pre-stage that started late pushes the ramp, never the
            // other way round.
            let prestage = ramp.wrapping_sub(us_to_cycles(chip::PA_PRESTAGE_US));
            let late = prestage.wrapping_add(100);
            let settled = late.wrapping_add(us_to_cycles(chip::PA_PRESTAGE_US));
            assert_eq!(later(settled, ramp), settled);
            assert_eq!(later(ramp, settled), settled);
            assert_eq!(later(prestage, ramp), ramp);
        }
        assert!(!after(5, 5));
        assert!(after(2, u32::MAX - 2));
        assert!(!after(u32::MAX - 2, 2));
    }

    /// `TxStart` is due before the TX start in either half of the counter.
    /// A chip without a CPU ramp (xG22) ignores the ramp stamp: zero there
    /// once scheduled `TxStart` at stamp 0, half a counter period (about
    /// 56 s) ahead when the counter was in its upper half, with the RSM held
    /// in `TXWARM` and a task-side lock spinning on it.
    #[test]
    fn tx_start_is_due_before_the_tx_start_in_either_counter_half() {
        let margin = us_to_cycles(START_MARGIN_US);
        for start in [10_000_u32, (1 << 31_u32) + 1_000, u32::MAX - 5] {
            let due = tx_start_due(ramp_at(start), start);
            assert!(!after(due, start));
            assert!(start.wrapping_sub(due) <= margin + 1);
            // A ramp that started late delays `TxStart` until it is steady.
            let late = start.wrapping_sub(margin);
            let lead = us_to_cycles(chip::PA_RAMP_LEAD_US);
            assert_eq!(tx_start_due(late, start), later(late.wrapping_add(lead), start.wrapping_sub(margin)));
            if chip::PA_RAMP_LEAD_US == 0 {
                assert_eq!(tx_start_due(0, start), start.wrapping_sub(margin));
            }
        }
    }

    /// A frame that completed while the task held the radio may have ended
    /// just before the lock's release: its ACK starts [`ACK_START_US`] after
    /// the interrupt's entry, not after the lock's start (which is already
    /// past and would put the ACK on air early), and is not sent when that
    /// is later than [`ACK_LATEST_US`] after the lock's start.
    #[test]
    fn a_lock_aged_frame_is_acknowledged_from_its_latest_end() {
        let turnaround = us_to_cycles(ACK_START_US);
        for entry in [50_000_u32, (1 << 31_u32) + 1_000, 7] {
            // No lock: the frame ended at the entry.
            assert_eq!(ack_start(entry, entry), Some(entry.wrapping_add(turnaround)));
            // It completed during a 300 us lock.
            let lock = entry.wrapping_sub(us_to_cycles(300));
            assert_eq!(ack_start(lock, entry), Some(entry.wrapping_add(turnaround)));
            // A lock so long that the ACK would start too late for a frame
            // that ended at its start: no ACK.
            let long = entry.wrapping_sub(us_to_cycles(ACK_LATEST_US - ACK_START_US + 2));
            assert_eq!(ack_start(long, entry), None);
        }
    }

    #[test]
    fn a_stall_is_a_step_well_past_its_planned_start() {
        for start in [0_u32, 0x7FFF_FFF0, u32::MAX - 3] {
            let tolerance = us_to_cycles(STALL_TOLERANCE_US);
            assert!(!stalled(start, start.wrapping_sub(100)), "early");
            assert!(!stalled(start, start), "on time");
            assert!(!stalled(start, start.wrapping_add(tolerance)), "within the chain's overrun");
            assert!(stalled(start, start.wrapping_add(tolerance + 1)), "stalled");
            assert!(stalled(start, start.wrapping_add(us_to_cycles(12_000))), "an erase later");
        }
    }

    #[test]
    fn a_stalled_ack_is_abandoned_instead_of_sent_late() {
        for step in [Step::TxSynth, Step::TxPrestage, Step::TxRamp, Step::TxStart] {
            mock::reset();
            let mut state = INITIAL;
            let now = cycles();
            // Planned 181 us after a frame 12 ms ago: an erase held the
            // handler.
            let start = now.wrapping_sub(us_to_cycles(12_000));
            state.ack =
                InFlight { step, at: start, start, base: start.wrapping_sub(us_to_cycles(181)), ..InFlight::IDLE };
            super::step(&mut state);
            assert_eq!(state.ack.step, Step::Queue, "{step:?}");
            assert!(!state.ack.sent, "{step:?}: no ACK on air");
            assert!(
                mock::writes_to(REGS.rac + RAC_CMD).contains(&(RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS)),
                "{step:?}: the transmitter is disabled"
            );
        }
        // On time, `TxStart` releases the ACK.
        mock::reset();
        let mut state = INITIAL;
        let start = cycles().wrapping_add(us_to_cycles(5));
        state.ack = InFlight { step: Step::TxStart, at: start, start, base: start, ..InFlight::IDLE };
        super::step(&mut state);
        assert_eq!(state.ack.step, Step::TxEnd);
    }

    /// An erase (12 ms, a page) starts once the synthesizer of an Imm-Ack
    /// locked. With the handlers in RAM (the default, `crate::vectors`) each
    /// later step of the chain (PA pre-stage, ramp, TX start) still runs when
    /// it is due and the ACK goes on air on time; with the handlers in flash
    /// (`flash-isr`) every step waits for the end of the erase, and the
    /// chain gives the ACK up instead of sending it late.
    #[test]
    fn an_erase_during_an_ack_chain_holds_only_flash_resident_handlers() {
        for handlers_in_ram in [true, false] {
            mock::reset();
            let mut state = INITIAL;
            let entry = cycles();
            let start = entry.wrapping_add(us_to_cycles(ACK_START_US));
            let (step, at) = if chip::PA_PRESTAGE_US == 0 {
                (Step::TxRamp, ramp_at(start))
            } else {
                (Step::TxPrestage, ramp_at(start).wrapping_sub(us_to_cycles(chip::PA_PRESTAGE_US)))
            };
            state.ack = InFlight { step, at, start, base: entry, ..InFlight::IDLE };
            let erase_end = entry.wrapping_add(us_to_cycles(12_000));
            let mut on_air = false;
            for _ in 0..8_u8 {
                if !matches!(state.ack.step, Step::TxPrestage | Step::TxRamp | Step::TxStart) {
                    break;
                }
                // The handler runs when its step is due, or once the erase
                // releases the flash it is fetched from.
                let runs_at = if handlers_in_ram { state.ack.at } else { later(state.ack.at, erase_end) };
                while after(runs_at, cycles()) {}
                let was = state.ack.step;
                super::step(&mut state);
                on_air |= was == Step::TxStart && state.ack.step == Step::TxEnd;
            }
            if handlers_in_ram {
                assert!(on_air, "the ACK went on air during the erase");
                assert!(
                    state.stats.max_turnaround_us <= ACK_LATEST_US,
                    "on time: {} us after the frame",
                    state.stats.max_turnaround_us
                );
            } else {
                assert!(!on_air, "no ACK on air after the erase");
                assert_eq!(state.ack.step, Step::Queue, "the chain gave the ACK up");
                assert!(!state.ack.sent);
            }
        }
    }

    #[test]
    fn the_ack_path_is_idle_without_a_frame_to_acknowledge() {
        mock::reset();
        assert!(idle(), "nothing received, receiver searching");
        // A frame whose `FRC` interrupt has not decided its ACK yet.
        mock::preset(REGS.frc + FRC_IF, FRC_IF_RXDONE);
        assert!(!idle());
        mock::reset();
        // The receiver inside a frame (`RXFRAME`), then searching again.
        mock::preset(REGS.rac + RAC_STATUS, 3 << 24_u32);
        assert!(!idle());
        mock::preset(REGS.rac + RAC_STATUS, 2 << 24_u32);
        assert!(idle());
    }

    #[test]
    fn frames_completed_during_an_msc_operation_are_aged_from_its_start() {
        mock::reset();
        let before = cycles();
        stall_begin();
        let (marked, oldest) = with_lines_masked(|state| (state.oldest_valid, state.oldest));
        assert!(marked && oldest.wrapping_sub(before) < us_to_cycles(10), "aged from the operation's start");
        // A second operation before the interrupt ran keeps the older mark.
        stall_begin();
        assert_eq!(with_lines_masked(|state| state.oldest), oldest);
        // A frame waits at the head of BUFC: the mark stays for its
        // interrupt.
        mock::preset(buf(1) + BUF_STATUS, 40);
        stall_end();
        assert!(with_lines_masked(|state| state.oldest_valid));
        // Nothing completed: the mark goes, as at a lock release.
        mock::reset();
        stall_end();
        assert!(!with_lines_masked(|state| state.oldest_valid));
    }

    #[test]
    fn data_request_sources() {
        let poll = poll_short(0x7C01);
        assert_eq!(data_request_source(&poll, poll.len()), Some(FpAddress::Short(0x7C01)));
        for compressed in [true, false] {
            let (ext_poll, len) = poll_ext(CHILD_EXT, compressed);
            assert_eq!(data_request_source(head(&ext_poll, len), len), Some(FpAddress::Extended(CHILD_EXT)));
        }
    }

    #[test]
    fn non_data_requests_have_no_source() {
        let poll = poll_short(0x7C01);
        // Trailing payload byte, or a different command.
        assert_eq!(data_request_source(&poll, poll.len() + 1), None);
        let other = edited(poll, 9, |_| 0x07);
        assert_eq!(data_request_source(&other, other.len()), None);
        // Data frame with the same addressing.
        let data = edited(poll, 0, |_| 0x61);
        assert_eq!(data_request_source(&data, data.len()), None);
        // Secured, no ACK request, 2015 frame version.
        for (index, value) in [(0, 0x6B), (0, 0x43), (1, 0xA8)] {
            let frame = edited(poll, index, |_| value);
            assert_eq!(data_request_source(&frame, frame.len()), None);
        }
        // Mismatched source PAN.
        let (ext_poll, len) = poll_ext(CHILD_EXT, false);
        let mismatched = edited(ext_poll, 7, |byte| byte ^ 1);
        assert_eq!(data_request_source(head(&mismatched, len), len), None);
        // Truncated header.
        assert_eq!(data_request_source(head(&poll, 6), poll.len()), None);
    }

    #[test]
    fn frame_pending_table() {
        let mut table = FpTable::EMPTY;
        assert!(!table.contains(FpAddress::Short(0x1234)));
        assert_eq!(table.set(FpAddress::Short(0x1234), true), Ok(()));
        assert_eq!(table.set(FpAddress::Short(0x1234), true), Ok(()));
        assert!(table.contains(FpAddress::Short(0x1234)));
        assert!(!table.contains(FpAddress::Extended(0x1234)));
        assert_eq!(table.set(FpAddress::Short(0x1234), false), Ok(()));
        assert!(!table.contains(FpAddress::Short(0x1234)));
        // Clearing an absent address is not an error.
        assert_eq!(table.set(FpAddress::Short(0x1234), false), Ok(()));
        for extended in (1_u64..).take(FP_TABLE_LEN) {
            assert_eq!(table.set(FpAddress::Extended(extended), true), Ok(()));
        }
        assert_eq!(table.set(FpAddress::Extended(100), true), Err(FpError::TableFull));
        // A full table still accepts an armed address and a clear.
        assert_eq!(table.set(FpAddress::Extended(3), true), Ok(()));
        assert_eq!(table.set(FpAddress::Extended(3), false), Ok(()));
        assert_eq!(table.set(FpAddress::Extended(100), true), Ok(()));
        assert!(table.contains(FpAddress::Extended(100)));
        // Sentinels are rejected and never match.
        assert_eq!(table.set(FpAddress::Short(0xFFFF), true), Err(FpError::InvalidAddress));
        assert_eq!(table.set(FpAddress::Short(0xFFFE), true), Err(FpError::InvalidAddress));
        assert_eq!(table.set(FpAddress::Extended(0), true), Err(FpError::InvalidAddress));
        assert!(!table.contains(FpAddress::Short(0xFFFF)));
    }

    #[test]
    fn verdicts() {
        let mut table = FpTable::EMPTY;
        let own = filter();
        let poll = poll_short(0x7C01);
        assert_eq!(classify(&poll, poll.len(), &own, &table), Verdict::Ack {
            frame_pending: false,
            poll:          Some(FpAddress::Short(0x7C01)),
        });
        assert_eq!(table.set(FpAddress::Short(0x7C01), true), Ok(()));
        assert_eq!(classify(&poll, poll.len(), &own, &table), Verdict::Ack {
            frame_pending: true,
            poll:          Some(FpAddress::Short(0x7C01)),
        });
        // A data frame from the same pending child: ACK with FP = 0.
        let mut addressed = [0_u8; 12];
        for (slot, &byte) in addressed.iter_mut().zip(&poll).take(9) {
            *slot = byte;
        }
        let data = edited(addressed, 0, |_| 0x61);
        assert_eq!(classify(&data, data.len(), &own, &table), Verdict::Ack {
            frame_pending: false,
            poll:          None,
        });
        // Associating child, extended source armed by the association.
        let (assoc, len) = poll_ext(CHILD_EXT, false);
        assert_eq!(table.set(FpAddress::Extended(CHILD_EXT), true), Ok(()));
        assert_eq!(classify(head(&assoc, len), len, &own, &table), Verdict::Ack {
            frame_pending: true,
            poll:          Some(FpAddress::Extended(CHILD_EXT)),
        });
        // ACK frames are dropped.
        assert_eq!(classify(&[0x02, 0x00, 0x42], 3, &own, &table), Verdict::Filter);
        // Broadcast data, no ACK request: delivered.
        assert_eq!(classify(&BROADCAST, BROADCAST.len(), &own, &table), Verdict::Keep);
        // Beacon (no destination): delivered.
        let beacon = [0x00, 0x80, 0x07, 0x62, 0x1A, 0x00, 0x00, 0xFF, 0xCF];
        assert_eq!(classify(&beacon, beacon.len(), &own, &table), Verdict::Keep);
        // Unicast to another node, and to another PAN: dropped.
        let other = edited(poll, 5, |_| 0x99);
        assert_eq!(classify(&other, other.len(), &own, &table), Verdict::Filter);
        let other_pan = edited(poll, 3, |byte| byte ^ 0x01);
        assert_eq!(classify(&other_pan, other_pan.len(), &own, &table), Verdict::Filter);
        // Promiscuous (unjoined) filter keeps and never ACKs.
        let none = AckFilter::default();
        assert_eq!(classify(&other, other.len(), &none, &table), Verdict::Keep);
    }

    /// The hardware sequence of a sleepy child's secured rejoin: it polls
    /// before its parent queued the Rejoin Response (ACK with FP = 0, the
    /// child turns its receiver off), the response is queued and armed,
    /// and the child's next poll is acknowledged with FP = 1. Each poll
    /// reaches the stack with its own ACK's decision.
    #[test]
    fn each_queued_poll_carries_its_ack_decision() {
        let own = filter();
        let mut table = FpTable::EMPTY;
        let mut rx_queue = empty_queue();
        let child = FpAddress::Short(0x3C5B);
        interrupt_keeps(&mut rx_queue, &poll_short(0x3C5B), &own, &table);
        // The response is queued after that ACK, before the stack reads
        // the stale poll.
        assert_eq!(table.set(child, true), Ok(()));
        interrupt_keeps(&mut rx_queue, &poll_short(0x3C5B), &own, &table);
        assert_eq!(next_poll(&mut rx_queue), Some((0x3C5B, true)));
        assert_eq!(next_poll(&mut rx_queue), Some((0x3C5B, false)));
        // Address 0 is a valid child.
        interrupt_keeps(&mut rx_queue, &poll_short(0x0000), &own, &table);
        assert_eq!(next_poll(&mut rx_queue), Some((0x0000, true)));
        // An extended-source poll (an Association Response fetch) carries
        // its decision too.
        let (ext, len) = poll_ext(CHILD_EXT, true);
        interrupt_keeps(&mut rx_queue, head(&ext, len), &own, &table);
        assert_eq!(table.set(FpAddress::Extended(CHILD_EXT), true), Ok(()));
        interrupt_keeps(&mut rx_queue, head(&ext, len), &own, &table);
        let mut out = [0_u8; MAX_FRAME];
        assert_eq!(rx_queue.pop(&mut out), Some((len, 0xC4_u8.cast_signed(), ACKED_WITHOUT_FP)));
        assert_eq!(rx_queue.pop(&mut out), Some((len, 0xC4_u8.cast_signed(), 0)));
        // Frames that are not polls never carry the flag: a data frame
        // (ACKed with FP = 0) and a broadcast (no ACK).
        let data = edited(poll_short(0x3C5B), 0, |_| 0x61);
        interrupt_keeps(&mut rx_queue, &data, &own, &table);
        interrupt_keeps(&mut rx_queue, &BROADCAST, &own, &table);
        assert_eq!(rx_queue.pop(&mut out).map(|(_, _, flags)| flags), Some(0));
        assert_eq!(rx_queue.pop(&mut out).map(|(_, _, flags)| flags), Some(0));
        assert_eq!(rx_queue.pop(&mut out), None);
    }

    /// More children than the Frame Pending table holds, sleepy children
    /// that never get data, and children that changed address: the ACK
    /// decision lives in the poll's own record, so none of them can use
    /// up shared state (a per-source record table filled with the first
    /// eight children that polled without data and lost every later one).
    #[test]
    fn every_child_keeps_its_ack_decision_beyond_the_table_size() {
        let own = filter();
        let mut table = FpTable::EMPTY;
        let mut rx_queue = empty_queue();
        let table_len: u16 = FP_TABLE_LEN.truncate();
        let children = 0x1000_u16..0x1000 + 3 * table_len;
        // Every child polls without data, twice (each round read before the
        // next, as the stack drains the queue: three tables' worth of polls
        // is more than the receive queue holds at once).
        for _ in 0..2_u8 {
            for child in children.clone() {
                interrupt_keeps(&mut rx_queue, &poll_short(child), &own, &table);
                assert_eq!(next_poll(&mut rx_queue), Some((child, true)));
            }
        }
        // Data queued for the last table's worth of children fills the
        // table.
        for child in children.clone().skip(2 * FP_TABLE_LEN) {
            assert_eq!(table.set(FpAddress::Short(child), true), Ok(()));
        }
        for child in children {
            interrupt_keeps(&mut rx_queue, &poll_short(child), &own, &table);
            let armed = child >= 0x1000 + 2 * table_len;
            assert_eq!(next_poll(&mut rx_queue), Some((child, !armed)));
        }
        // Child 0x1003 rejoined as 0x7A01 and the first child with data left
        // with its data dropped: the new address's polls carry their own
        // decisions, and nothing of the old addresses is left to release.
        assert_eq!(table.set(FpAddress::Short(0x1000 + 2 * table_len), false), Ok(()));
        interrupt_keeps(&mut rx_queue, &poll_short(0x7A01), &own, &table);
        assert_eq!(table.set(FpAddress::Short(0x7A01), true), Ok(()));
        interrupt_keeps(&mut rx_queue, &poll_short(0x7A01), &own, &table);
        assert_eq!(next_poll(&mut rx_queue), Some((0x7A01, true)));
        assert_eq!(next_poll(&mut rx_queue), Some((0x7A01, false)));
        assert_eq!(next_poll(&mut rx_queue), None);
    }

    #[test]
    fn a_queued_frame_wakes_the_receiving_task() {
        // `Radio::receive_until` registered and sleeps; the interrupt then
        // completes a record: the task is woken, after the record is whole.
        let counter = Arc::new(Counter(AtomicUsize::new(0)));
        super::super::op::register(&Arc::clone(&counter).into());
        let mut rx_queue = empty_queue();
        rx_queue.push([&BROADCAST, &[]], 0x40, 0);
        // Other tests' queues share the waker slot: at least this wake.
        assert!(counter.0.load(Ordering::SeqCst) >= 1, "the receiving task was woken");
        let mut out = [0_u8; MAX_FRAME];
        assert_eq!(rx_queue.pop(&mut out), Some((BROADCAST.len(), 0x40, 0)));
    }

    #[test]
    fn rx_queue_wraps_in_order_and_reports_room() {
        let mut rx_queue = empty_queue();
        let mut out = [0_u8; MAX_FRAME];
        assert_eq!(rx_queue.pop(&mut out), None);
        // Fill with 125-byte frames (127-byte records) until no room.
        let mut pushed = 0_u8;
        while rx_queue.free() >= record_len(125) {
            let frame: [u8; 125] = array::from_fn(|index| {
                let low: u8 = index.truncate();
                low ^ pushed
            });
            // Split like a frame that wraps around the end of BUFC.
            rx_queue.push(frame.split_at(40).into(), pushed, 0);
            pushed += 1;
        }
        assert_eq!(usize::from(pushed), RX_QUEUE_LEN.div_euclid(record_len(125)));
        // Drain two, then refill across the end of the ring.
        for n in 0..2_u8 {
            assert_eq!(rx_queue.pop(&mut out), Some((125, n.cast_signed(), 0)));
            assert!(out.iter().take(125).zip(0_u8..).all(|(&byte, index)| byte == index ^ n));
        }
        rx_queue.push([&[0x41, 0x88, 0x07], &[]], 0xC4, ACKED_WITHOUT_FP);
        let mut next = 2_u8;
        while next < pushed {
            assert_eq!(rx_queue.pop(&mut out), Some((125, next.cast_signed(), 0)));
            assert_eq!(out.get(124), Some(&(0x7C ^ next)));
            next += 1;
        }
        assert_eq!(rx_queue.pop(&mut out), Some((3, 0xC4_u8.cast_signed(), ACKED_WITHOUT_FP)));
        assert!(out.starts_with(&[0x41, 0x88, 0x07]));
        assert_eq!(rx_queue.pop(&mut out), None);
        assert_eq!(rx_queue.free(), RX_QUEUE_LEN);
    }

    #[test]
    fn queue_reserves_room_for_acked_frames() {
        let max = MAX_FRAME;
        assert_eq!(ACKED_RESERVE, 2 * record_len(max));
        // Broadcasts stop at the reserve; unicasts may use it.
        let free = ACKED_RESERVE + record_len(max) - 1;
        assert!(!admits(free, max, false));
        assert!(admits(free, max, true));
        assert!(admits(free, 10, false));
        // Two maximum-length unicasts always fit after broadcasts stopped.
        let mut left = ACKED_RESERVE;
        for _ in 0..2_u8 {
            assert!(admits(left, max, true));
            left -= record_len(max);
        }
        assert!(!admits(left, 3, true));
    }

    #[test]
    fn extended_destination_filter() {
        let own = filter();
        let fcf: u16 = 0x0003 | (1 << 5_u32) | (1 << 6_u32) | (3 << 10_u32) | (3 << 14_u32);
        let fcf_bytes = fcf.to_le_bytes();
        let pan = PAN.to_le_bytes();
        let destination = OWN_EXT.to_le_bytes();
        let (buffer, _) = assembled(&[&fcf_bytes, &[0], &pan, &destination, &[0, 0]]);
        let frame = head(&buffer, 15);
        assert!(!foreign(frame, &own));
        let mut own_frame = [0_u8; 15];
        own_frame.copy_from_slice(frame);
        let other = edited(own_frame, 5, |byte| byte ^ 1);
        assert!(foreign(&other, &own));
        // Truncated destination.
        assert!(foreign(head(&other, 9), &own));
    }
}
