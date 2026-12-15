//! Pure-Rust EFR32 Series 2 IEEE 802.15.4 (2.4 GHz O-QPSK) radio driver.
//!
//! # How the radio is driven
//!
//! On Series 2, RAIL normally runs microcode on the radio sequencer (a
//! Cortex-M0 inside the radio) that rewrites analog RAC/SYNTH registers on
//! every state transition. That microcode is a binary blob and is **not**
//! used here. Instead `RAC.CTRL.SEQCLKDIS` gates the sequencer clock and the
//! application CPU takes over the sequencer's duties:
//!
//! - **State hand-shake.** The radio state machine (RSM) stops in every state
//!   it enters (including the post-reset `SHUTDOWN`) until the matching
//!   `RAC.SEQIF.STATE*` bit is cleared. Hardware-verified on xG22: with the bit
//!   pending, `RXWARM` never reaches `RXSEARCH`, `RXSEARCH` detects no frames
//!   and `RX2RX` never re-arms. [`service_sequencer`] clears those bits; it
//!   runs from the `RAC_RSM` interrupt (`RAC.IF.STATECHANGE`, with the `rt`
//!   feature) and from every busy-wait in this driver. `RXWARM` and `TXWARM`
//!   are held instead: only there does the RSM power the LO path, so the driver
//!   calibrates and locks the synthesizer while the RSM waits and then releases
//!   the warm state itself.
//! - **Analog state.** The CPU writes the per-state analog values itself (see
//!   `AnalogState`) before commanding RX or TX.
//! - **VCO calibration.** The synthesizer's hardware capacitor calibration
//!   (`SYNTH.CMD.CAPCALSTART`) does not converge without the sequencer (it ends
//!   at `VCOTUNING = 0x400` with `IF.VCOLOW`). The driver instead
//!   binary-searches `SYNTH.VCOTUNING` with the LO counter (`SYNTH.LOCNT*`)
//!   against `(FREQ ± IFFREQ) >> 13`, which reproduces the `LOCNTTARGET` the
//!   RAIL reference computes, then closes the loop with `SYNTHSTART` and
//!   verifies lock by counting again. The search runs with the VCDAC pinning
//!   the VCO control voltage (`VCDACCTRL.VCDACEN`) so the result does not
//!   depend on the previous lock (see `search_vco`).
//!
//! The hardware radio state machine (RSM), FRC framing, MODEM, AGC, RFCRC and
//! BUFC still do all bit-level work.
//!
//! - TX: the PSDU is written to BUFC buffer 0 behind a PHR; FRC appends the CRC
//!   (`FCD1.CALCCRC`).
//! - RX: FRC drops frames with a bad CRC and stores `[PHR][PSDU - FCS]` in BUFC
//!   buffer 1, followed by a one-byte RSSI trailer (`TRAILRXDATA`).
//! - ACKs are generated and checked in software. By default [`Radio::receive`]
//!   acknowledges matching frames, so turnaround depends on the caller polling
//!   `receive`. With the `isr-ack` feature (parent images) the `FRC` RX-done
//!   interrupt decides every Imm-Ack instead, with a Frame Pending bit from a
//!   source-match table, and timer interrupts send it at the turnaround time
//!   (see `isr_ack.rs`).
//!
//! # Waiting
//!
//! The operations that wait for the air are futures woken by interrupts
//! (`radio/op.rs`): the `RAC_RSM` handler wakes the waiting task on every
//! state change of the radio state machine (the end of a transmission, the
//! start and end of a received frame), the `isr-ack` interrupt wakes it
//! when it queued a frame, and every wait ends at an `embassy-time`
//! deadline. The transmission ([`Radio::transmit`]), the ACK wait
//! ([`Radio::transmit_cca`]), CSMA-CA backoffs ([`Radio::transmit_csma`]),
//! energy detection ([`Radio::energy_detect`], sampled every
//! [`ED_SAMPLE_US`]) and the receive window ([`Radio::receive_until`]) never
//! spin. What stays a busy-wait is short and bounded: the warm-up of the
//! synthesizer and the PA (`warm_up`: `WARM_SETTLE_US`, the VCO search
//! and lock within `SYNTH_TIMEOUT_US`, the PA ramp of at most 100 us), the
//! RSM's state hand-shakes (each bounded at 20..=200 us, normally a few
//! microseconds), the 8-symbol energy measurement of a CCA
//! ([`Radio::cca`], at most 2 x [`CCA_US`]), and, without `isr-ack`, the
//! software Imm-Ack [`Radio::receive`] transmits (at most
//! `TX_TIMEOUT_US`, 0.4 ms in practice). Without the `rt` feature no
//! handler wakes the futures: they wake themselves on every poll instead.
//!
//! The per-chip tables and the radio state hand-shake live in one module per
//! die, included as `chip` by its chip feature: `xg24.rs`. Another xG2x die
//! adds its own (`xg21.rs`/`xg22.rs` at commit 09c8223 are templates).

// The per-die tables.
#[cfg(feature = "efr32mg24")]
#[path = "radio/xg24.rs"]
mod chip;

#[cfg(feature = "isr-ack")] mod isr_ack;
// Off the target: the register model the host tests drive.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
mod mock;
mod op;
// The `FRC` handler only reaches the vector table through `rt`.
#[cfg(all(feature = "isr-ack", not(feature = "rt"), target_os = "none"))]
compile_error!("efr32s2-hal: `isr-ack` firmware needs the `rt` feature");

use crate::{
    clock::{HFXO_HZ, enable_radio_clocks},
    delay::{Deadline, cycles, enable_cycle_counter, spin_cycles, us_to_cycles},
    power::die_temperature_centi_celsius,
};
#[cfg(all(target_arch = "arm", target_os = "none"))]
use core::ptr::{with_exposed_provenance, with_exposed_provenance_mut, write_volatile};
use core::{
    cell::UnsafeCell,
    hint::black_box,
    ptr::read_volatile,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
};
#[cfg(feature = "isr-ack")]
use core::{slice::from_raw_parts, sync::atomic::compiler_fence};
use embassy_time::{Duration, Instant, Timer};
use op::Op;

/// The body of a public radio operation. With `isr-ack` it runs with the
/// `FRC` interrupt masked, so the interrupt never sees the radio
/// mid-operation; on release it picks up the RX state, channel, TX power
/// and ACK filter.
#[cfg(feature = "isr-ack")]
macro_rules! radio_op {
    ($this:ident, $body:block) => {{
        isr_ack::lock($this);
        let result = run_scoped(|| $body);
        isr_ack::unlock($this);
        result
    }};
}

/// The body of a public radio operation. Without `isr-ack` the body is
/// emitted unchanged, which keeps end-device images byte-identical to the
/// plain driver.
#[cfg(not(feature = "isr-ack"))]
macro_rules! radio_op {
    ($this:ident, $body:block) => {
        $body
    };
}

/// Maximum PSDU length including the 2-byte FCS.
pub const MAX_PSDU: usize = 127;

/// Maximum frame length handed to [`Radio::transmit`] (FCS added by FRC).
pub const MAX_FRAME: usize = MAX_PSDU - 2;

/// Calibrated transmit-power range of this chip in whole dBm `(min, max)`;
/// `(0, 0)` when the chip has no validated PA table or the radio is not
/// supported in this build (`Token::init` returns `Unsupported`).
pub const TX_POWER_RANGE_DBM: (i8, i8) = match (chip::TX_POWER.first(), chip::TX_POWER.last()) {
    (Some(first), Some(last)) if chip::SUPPORTED => {
        (i32::from(first.0).strict_div(10).truncate(), i32::from(last.0).strict_div(10).truncate())
    },
    _ => (0, 0),
};

/// Default clear-channel threshold (IEEE 802.15.4 ED mode; RAIL default).
pub const DEFAULT_CCA_THRESHOLD_DBM: i8 = -75;

/// Chip RSSI adjustment added to the AGC reading (see `chip::RSSI_ADJUST_DBM`).
pub const RSSI_ADJUST_DBM: i8 = chip::RSSI_ADJUST_DBM;

/// 802.15.4 2.4 GHz timing (us).
pub const SYMBOL_US: u32 = 16;

/// `aUnitBackoffPeriod` (20 symbols).
pub const UNIT_BACKOFF_US: u32 = 20 * SYMBOL_US;

/// CCA duration (8 symbols).
pub const CCA_US: u32 = 8 * SYMBOL_US;

/// macAckWaitDuration for O-QPSK 2.4 GHz (54 symbols).
pub const ACK_WAIT_US: u32 = 54 * SYMBOL_US;

/// The interval between the RSSI samples of [`Radio::energy_detect`]: one
/// CCA measurement period (8 symbols), the averaging window of the AGC's
/// RSSI.
pub const ED_SAMPLE_US: u32 = CCA_US;

/// The interval [`Radio::receive_until`] looks at the RX buffer again while
/// a frame is still arriving (without `isr-ack`, whose interrupt queues
/// only complete frames): its end may become visible just after the state
/// change that woke the task.
const RX_RECHECK_US: u64 = 64;

/// The register layout of the die built for.
const REGS: Layout = chip::LAYOUT;

// Offsets identical on xG21 and xG22.
/// `FRC.STATUS` offset.
const FRC_STATUS: u32 = 0x08;

/// `FRC.CMD` offset.
const FRC_CMD: u32 = 0x2C;

/// `FRC.TRAILRXDATA` offset: what FRC appends to each received frame.
const FRC_TRAILRXDATA: u32 = 0x54;

/// `FRC.IF` offset: the interrupt flags.
const FRC_IF: u32 = 0x68;

/// `FRC.IEN` (offset confirmed from RAIL's `FRC_IRQHandler`, which masks
/// `IF` 0x68 with `IEN` 0x6C).
#[cfg(feature = "isr-ack")]
const FRC_IEN: u32 = 0x6C;

/// `FRC.IF.TXDONE`.
const FRC_IF_TXDONE: u32 = 1 << 0;

/// `FRC.IF.TXABORTED`.
const FRC_IF_TXABORTED: u32 = 1 << 2;

/// `FRC.IF.TXUF`: TX buffer underflow.
const FRC_IF_TXUF: u32 = 1 << 3;

/// `FRC.IF.RXDONE`.
#[cfg(feature = "isr-ack")]
const FRC_IF_RXDONE: u32 = 1 << 4;

/// `FRC.IF.RXOF`: RX buffer overflow.
const FRC_IF_RXOF: u32 = 1 << 8;

/// `FRC.CMD.RXABORT`.
const FRC_CMD_RXABORT: u32 = 1 << 0;

/// `RAC.RXENSRCEN` offset: the RX enable sources.
const RAC_RXENSRCEN: u32 = 0x08;

/// `RAC.STATUS` offset; the RSM state is in `[27:24]`.
const RAC_STATUS: u32 = 0x0C;

/// `RAC.CMD` offset.
const RAC_CMD: u32 = 0x10;

/// `RAC.CMD.TXEN`.
const RAC_CMD_TXEN: u32 = 1 << 0;

/// `RAC.CMD.CLEARTXEN`.
const RAC_CMD_CLEARTXEN: u32 = 1 << 3;

/// `RAC.CMD.TXDIS`.
const RAC_CMD_TXDIS: u32 = 1 << 5;

/// `RAC.CMD.CLEARRXOVERFLOW`.
const RAC_CMD_CLEARRXOVERFLOW: u32 = 1 << 6;

/// `RAC.CMD.RXDIS`.
const RAC_CMD_RXDIS: u32 = 1 << 8;

/// `RAC.RXENSRCEN.SWRXEN`: software RX enable.
const RAC_SWRXEN: u32 = 1 << 1;

/// `RAC.IF` offset.
const RAC_IF: u32 = 0x1C;

/// `RAC.IEN` offset.
const RAC_IEN: u32 = 0x20;

/// `RAC.IF.STATECHANGE`.
const RAC_IF_STATECHANGE: u32 = 1 << 0;

/// NVIC set-enable register holding `RAC_RSM` (IRQ 37) and `FRC` (IRQ 34)
/// on xG21 and xG22.
#[cfg(any(feature = "rt", feature = "isr-ack"))]
const NVIC_ISER1: u32 = 0xE000_E104;

/// The `RAC_RSM` line in [`NVIC_ISER1`].
#[cfg(feature = "rt")]
const RAC_RSM_IRQ_BIT: u32 = 1 << (chip::RAC_RSM_IRQN - 32);

/// `SYNTH.STATUS` offset.
const SYNTH_STATUS: u32 = 0x08;

/// `SYNTH.CMD` offset.
const SYNTH_CMD: u32 = 0x0C;

/// `SYNTH.FREQ` offset: the channel frequency word.
const SYNTH_FREQ: u32 = 0x34;

/// `SYNTH.IFFREQ` offset.
const SYNTH_IFFREQ: u32 = 0x38;

/// `SYNTH.CHCTRL` offset: the channel number.
const SYNTH_CHCTRL: u32 = 0x40;

/// `SYNTH.VCOTUNING` offset.
const SYNTH_VCOTUNING: u32 = 0x4C;

/// `SYNTH.VCDACCTRL` offset.
const SYNTH_VCDACCTRL: u32 = 0x2C;

/// `VCDACCTRL.VCDACEN`: the VCDAC drives the VCO control voltage.
const VCDACCTRL_VCDACEN: u32 = 1 << 6;

/// `SYNTH.IF` offset.
const SYNTH_IF: u32 = 0x78;

/// `SYNTH.LOCNTCTRL` offset: the LO counter.
const SYNTH_LOCNTCTRL: u32 = 0x88;

/// `SYNTH.LOCNTSTATUS` offset.
const SYNTH_LOCNTSTATUS: u32 = 0x8C;

/// `SYNTH.CMD.SYNTHSTART`.
const SYNTH_CMD_START: u32 = 1 << 0;

/// `SYNTH.CMD.SYNTHSTOP`.
const SYNTH_CMD_STOP: u32 = 1 << 1;

/// `SYNTH.CMD.ENABLEIF`: tune with the RX IF offset.
const SYNTH_CMD_ENABLEIF: u32 = 1 << 2;

/// `SYNTH.CMD.DISABLEIF`: tune to the channel (TX).
const SYNTH_CMD_DISABLEIF: u32 = 1 << 3;

/// `SYNTH.IF.LOCNTDONE`.
const SYNTH_IF_LOCNTDONE: u32 = 1 << 9;

/// `LOCNTCTRL`: [FCALRUNCLKEN] | NUMCYCLE=4 | ENABLE, plus CLEAR/RUN/READ.
const LOCNT_BASE: u32 = chip::LOCNT_FCALRUNCLKEN | (4 << 4) | (1 << 0);

/// `LOCNTCTRL.CLEAR`.
const LOCNT_CLEAR: u32 = 1 << 1;

/// `LOCNTCTRL.RUN`.
const LOCNT_RUN: u32 = 1 << 2;

/// `LOCNTCTRL.READ`: latch the count.
const LOCNT_READ: u32 = 1 << 3;

/// `LOCNTSTATUS.LOCOUNT`.
const LOCNT_COUNT_MASK: u32 = 0x7_FFFF;

/// `LOCNTSTATUS.BUSY`.
const LOCNT_BUSY: u32 = 1 << 19;

/// VCOTUNING.VCAPSEL used by the RAIL reference on xG22 (also the reset
/// value); the fine 11-bit `VCOTUNING` field alone spans 2.40-2.48 GHz.
const VCAPSEL_DEFAULT: u32 = 16 << 11;

/// Largest 11-bit `VCOTUNING` fine code.
const VCOTUNING_MAX: u32 = 0x7FF;

/// Closed-loop LO count must be within this many counts of the target.
const LOCK_TOLERANCE: u32 = 2;

/// Open-loop settling after each `VCOTUNING` step.
const VCO_SETTLE_US: u32 = 5;

/// Closed-loop settling allowed for a cached tuning code before searching.
const CACHED_LOCK_US: u32 = 40;

/// Settling of the LO path after the RSM reached a warm state.
const WARM_SETTLE_US: u32 = 50;

/// Die-temperature change (0.01 °C) after which the cached `VCOTUNING`
/// codes are searched again ([`vco_codes_stale`]).
///
/// RAIL's sequencer calibrates the VCO capacitor bank at every warm-up; this
/// driver reuses the code it found last on a channel while the closed loop
/// still locks with it, which keeps the Imm-Ack turnaround short. The loop
/// absorbs the VCO's temperature drift with its control voltage, so a code
/// found at another temperature still locks but leaves the loop off the
/// middle of its range. A fresh search once the die has moved by this much
/// keeps the operating point where RAIL's per-warm-up calibration puts it,
/// at the cost of one search per channel and direction (a binary search of
/// up to 11 steps of [`VCO_SETTLE_US`] plus an LO count each; estimated, not
/// measured). Each direction ages on its own warm-up ([`age_vco_direction`]),
/// so an RX warm-up never takes away the TX code the interrupt-driven Imm-Ack
/// uses within `aTurnaroundTime`.
const VCO_RECAL_CENTI_C: u16 = 500;

/// The power of an RSSI reading at the reference of an [`EnergyMean`]: 2^16.
const POWER_UNIT: u64 = 1 << 16;

/// 10^(-1/40), the power ratio of a quarter dB, in Q32.
const QUARTER_DB_RATIO_Q32: u64 = 0xF1AD_F93D;

/// `QUARTER_DB_POWER[i]`: the power of a reading `i` quarter-dB below the
/// reference, `2^16 * 10^(-i / 40)` rounded: one decade of quarter dBs.
const QUARTER_DB_POWER: [u32; 40] = quarter_db_powers();

/// `BUFC.EN` offset.
const BUFC_EN: u32 = 0x04;

/// `BUFC.BUFn_CTRL` offset in a buffer: the size code.
const BUF_CTRL: u32 = 0x00;

/// `BUFC.BUFn_ADDR` offset: the buffer's RAM address.
const BUF_ADDR: u32 = 0x04;

/// `BUFC.BUFn_READOFFSET` offset.
const BUF_READOFFSET: u32 = 0x0C;

/// `BUFC.BUFn_WRITEDATA` offset.
const BUF_WRITEDATA: u32 = 0x18;

/// `BUFC.BUFn_STATUS` offset.
const BUF_STATUS: u32 = 0x20;

/// `BUFC.BUFn_CMD` offset.
const BUF_CMD: u32 = 0x28;

/// `BUFn_CMD.CLEAR`: empty the buffer.
const BUF_CMD_CLEAR: u32 = 1 << 0;

/// `BUFn_STATUS.BYTES`: bytes in the buffer.
const BUF_STATUS_BYTES: u32 = 0x1FFF;

/// TX buffer: 256 B (size code 2). RX buffer: 512 B (size code 3), or
/// 1 KiB (size code 4) with `isr-ack`, whose interrupt empties it into a
/// separate 1 KiB queue of frames for the stack (`isr_ack::RX_QUEUE_LEN`);
/// BUFC then only has to absorb the radio lock and interrupt latency.
const TX_BUF_SIZE_CODE: u32 = 2;

/// RX buffer size code (see [`TX_BUF_SIZE_CODE`]).
#[cfg(not(feature = "isr-ack"))]
const RX_BUF_SIZE_CODE: u32 = 3;

/// RX buffer size code (see [`TX_BUF_SIZE_CODE`]).
#[cfg(feature = "isr-ack")]
const RX_BUF_SIZE_CODE: u32 = 4;

/// Bytes of the RX buffer (`64 << RX_BUF_SIZE_CODE`).
const RX_BUF_LEN: u32 = 64 << RX_BUF_SIZE_CODE;

/// [`RX_BUF_LEN`] as the length of the RX buffer's array.
const RX_BUF_BYTES: usize = 64 << RX_BUF_SIZE_CODE;

/// READOFFSET counts modulo 8 KiB; the buffer wraps at `RX_BUF_LEN`.
const BUF_OFFSET_MASK: u32 = 0x1FFF;

/// `TRAILRXDATA.RSSI`: the RSSI byte.
const FRC_TRAILRXDATA_RSSI: u32 = 1 << 0;

/// RX trailer appended by FRC after each PSDU (RSSI byte).
const RX_TRAILER_BYTES: u32 = 1;

/// [`RX_TRAILER_BYTES`] as a length.
#[cfg(feature = "isr-ack")]
const RX_TRAILER_LEN: usize = RX_TRAILER_BYTES.saturating_cast();

/// Offset of a register's clear alias.
const CLR: u32 = 0x2000;

/// DEVINFO's word with the low half of the EUI-64.
const DEVINFO_EUI64_LOW: u32 = 0x0FE0_8048;

/// Bound on reaching a warm state and on the synthesizer lock.
const SYNTH_TIMEOUT_US: u32 = 200;

/// Worst-case 127-byte frame (4.3 ms) plus warm-up margin.
const TX_TIMEOUT_US: u32 = 6_000;

/// The RSM enters `TXPD` right after the last symbol.
const TXPD_WAIT_US: u32 = 100;

/// Whether this build acknowledges frames from the `FRC` interrupt
/// (`isr-ack` feature) and supports the Frame Pending source-match table.
pub const ISR_ACK: bool = cfg!(feature = "isr-ack");

/// Whether this build turns every rebuilt RAIL run-time behaviour off
/// (feature `rail-runtime-off`, an A/B build), so that an image can name
/// the variant it is.
pub const RAIL_RUNTIME_OFF: bool = cfg!(feature = "rail-runtime-off");

/// Capacity of each Frame Pending source-match table (short and extended).
///
/// The children with queued indirect data at once: 32, as many as a
/// coordinator NCP's indirect queue holds frames (zigbee-nwk `MAX_INDIRECT`
/// with `ncp-capacity`), so with many sleepy children the table never
/// refuses a frame the queue would take. The `FRC` interrupt's look-up of a
/// polling child scans it (32 compares of a short address).
pub const FP_TABLE_LEN: usize = 32;

/// BUFC buffer 0 (TX).
static TX_RAM: TxRam = TxRam(UnsafeCell::new([0; 256]));
/// Set once [`Token::init`] clocked and programmed the radio: only then are
/// its registers readable ([`ack_idle`]).
#[cfg(feature = "isr-ack")]
static RADIO_UP: AtomicBool = AtomicBool::new(false);

/// BUFC buffer 1 (RX).
static RX_RAM: RxRam = RxRam(UnsafeCell::new([0; RX_BUF_BYTES]));

/// [`RacState::from_raw`] of every 4-bit state code, in RAM with the
/// handlers that decode the state (`crate::vectors`): the `match` would
/// compile to a lookup table in flash.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static RAC_STATES: [RacState; 16] = rac_states();

/// The PA table (`chip::TX_POWER`, which const items read) in RAM: an ACK
/// sets its TX power from the `FRC` handler, which runs from RAM
/// (`crate::vectors`).
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr.data"))]
static TX_POWER_IN_RAM: [(i16, u8, u16); chip::TX_POWER.len()] = copied_table(chip::TX_POWER);

/// The last calibration's [`SynthDiag`].
static SYNTH_DIAG: DiagCell = DiagCell {
    cached: AtomicBool::new(false),
    count:  AtomicU32::new(0),
    stage:  AtomicU8::new(0),
    target: AtomicU32::new(0),
    tuning: AtomicU32::new(0),
};

/// BUFC buffer 0, which holds the frame to send.
const TX_BUF: u32 = buf(0);

/// BUFC buffer 1, which receives frames.
const RX_BUF: u32 = buf(1);

/// Per-chip register placement that differs between xG21 and xG22.
pub(crate) struct Layout {
    /// AGC base.
    agc:             u32,
    /// Offset of `AGC.RSSI`.
    agc_rssi:        u32,
    /// BUFC base.
    bufc:            u32,
    /// Offset of buffer 0's registers in BUFC.
    bufc_buf0:       u32,
    /// Distance between two buffers' registers.
    bufc_buf_stride: u32,
    /// FRC base.
    frc:             u32,
    /// MODEM base.
    modem:           u32,
    /// RAC base.
    rac:             u32,
    /// SYNTH base.
    synth:           u32,
}

/// Transition state the driver holds: the warm states while it locks the
/// synthesizer (and ramps the PA up), `TxPd` while it ramps the PA down.
#[derive(Clone, Copy)]
pub(crate) enum Warm {
    /// `RXWARM`.
    Rx,
    /// `TXWARM`.
    Tx,
    /// `TXPD`, the TX power-down state.
    TxPd,
}

/// One analog state written by the CPU in place of sequencer microcode.
pub(crate) struct AnalogState {
    /// Further `(address, value)` writes of the state (SYNTH VCO DAC/range,
    /// and on xG21 the AGC TX overrides), applied after `regs`.
    extra:     &'static [(u32, u32)],
    /// The registers the sequencer would switch.
    regs:      &'static [u32; chip::STATE_REGS],
    /// The state transmits: on the xG24 20 dBm PA the crystal takes RAIL's
    /// TX setting while it is applied (`chip::hfxo_tx`).
    transmits: bool,
    /// Their values in this state, in the order of `regs`.
    values:    [u32; chip::STATE_REGS],
}

/// RAC radio-state-machine states (`RAC.STATUS.STATE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RacState {
    /// `OFF` (0).
    Off,
    /// `RX2RX` (5): back to RX search after a frame.
    Rx2Rx,
    /// `RX2TX` (7).
    Rx2Tx,
    /// `RXFRAME` (3): receiving a frame.
    RxFrame,
    /// `RXOVERFLOW` (6): the RX buffer overflowed.
    RxOverflow,
    /// `RXPD` (4): RX power-down.
    RxPowerDown,
    /// `RXSEARCH` (2): listening for a preamble.
    RxSearch,
    /// `RXWARM` (1).
    RxWarm,
    /// `SHUTDOWN` (13): after reset.
    Shutdown,
    /// `TX` (9): sending.
    Tx,
    /// `TX2RX` (11).
    Tx2Rx,
    /// `TX2TX` (12).
    Tx2Tx,
    /// `TXPD` (10): TX power-down.
    TxPowerDown,
    /// `TXWARM` (8).
    TxWarm,
    /// A state code without a name (14, 15).
    Unknown(u8),
}

impl RacState {
    /// The state of a `STATUS.STATE` code.
    const fn from_raw(raw: u8) -> Self {
        match raw {
            0 => Self::Off,
            1 => Self::RxWarm,
            2 => Self::RxSearch,
            3 => Self::RxFrame,
            4 => Self::RxPowerDown,
            5 => Self::Rx2Rx,
            6 => Self::RxOverflow,
            7 => Self::Rx2Tx,
            8 => Self::TxWarm,
            9 => Self::Tx,
            10 => Self::TxPowerDown,
            11 => Self::Tx2Rx,
            12 => Self::Tx2Tx,
            13 => Self::Shutdown,
            other => Self::Unknown(other),
        }
    }
}

/// Why a radio operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// CSMA-CA gave up (`CHANNEL_ACCESS_FAILURE`).
    ChannelBusy,
    /// The frame is longer than [`MAX_FRAME`].
    FrameTooLong,
    /// Not an O-QPSK channel (11..=26).
    InvalidChannel,
    /// No matching acknowledgement within `macAckWaitDuration`.
    NoAck,
    /// The radio state machine did not leave `SHUTDOWN` after init.
    Shutdown,
    /// The synthesizer did not finish capacitor calibration / lock in time.
    SynthLock,
    /// FRC did not report TX completion in time (or aborted/underflowed).
    TxTimeout,
    /// No validated register tables for this die and crystal.
    Unsupported,
}

/// A received frame, without FCS.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct RxFrame {
    /// The frame is a MAC Data Request that the `isr-ack` interrupt
    /// acknowledged with Frame Pending = 0. The child turned its receiver
    /// off after that ACK, so this poll must not be answered with a frame
    /// queued since (IEEE 802.15.4-2015 6.7.3: data follows only an ACK with
    /// Frame Pending); the frame waits for the child's next poll. Always
    /// `false` without `isr-ack`.
    pub acked_without_frame_pending: bool,
    /// Length of the MPDU without FCS, in bytes.
    pub len: usize,
    /// Link quality, from the RSSI ([`lqi_from_rssi`]).
    pub lqi: u8,
    /// The frame's RSSI in dBm.
    pub rssi_dbm: i8,
}

/// Unslotted CSMA-CA parameters (IEEE 802.15.4-2015 6.2.5.1).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct CsmaConfig {
    /// `macMaxCSMABackoffs`.
    pub max_backoffs: u8,
    /// `macMaxBE`.
    pub max_be:       u8,
    /// `macMinBE`.
    pub min_be:       u8,
}

impl Default for CsmaConfig {
    #[inline]
    fn default() -> Self { Self { max_be: 5, max_backoffs: 4, min_be: 3 } }
}

/// Outcome of an acknowledged transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TxOutcome {
    /// `Some(frame_pending)` when an ACK was requested and received.
    pub ack_frame_pending: Option<bool>,
}

/// Local addressing used for software auto-ACK of received frames.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct AckFilter {
    /// Our extended address, as `u64::from_le_bytes` of the over-the-air
    /// bytes.
    pub extended_address: Option<u64>,
    /// Our PAN ID.
    pub pan_id:           Option<u16>,
    /// Our short address.
    pub short_address:    Option<u16>,
}

impl AckFilter {
    /// A filter that acknowledges frames for `extended_address`, or for
    /// `short_address` in `pan_id`; `None` leaves that address out.
    #[inline]
    #[must_use = "the filter is only built"]
    pub const fn new(extended_address: Option<u64>, pan_id: Option<u16>, short_address: Option<u16>) -> Self {
        Self { extended_address, pan_id, short_address }
    }
}

/// A child address in the Frame Pending source-match table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FpAddress {
    /// Extended address as `u64::from_le_bytes` of the over-the-air bytes.
    Extended(u64),
    /// Short address.
    Short(u16),
}

/// Why [`Radio::set_frame_pending`] refused an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FpError {
    /// Broadcast/reserved short address or all-zero/all-ones extended
    /// address.
    InvalidAddress,
    /// The table for this address mode already holds [`FP_TABLE_LEN`]
    /// other addresses.
    TableFull,
    /// This build has no source-match table (no `isr-ack`).
    Unsupported,
}

/// Counters of the interrupt-driven Imm-Ack path (`isr-ack`); all zero
/// otherwise.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct AckStats {
    /// Imm-Ack transmissions that failed (frame dropped like a late one).
    pub ack_tx_fail:        u32,
    /// Imm-Acks sent from the interrupt.
    pub acks:               u32,
    /// Frames for another node or PAN, and ACKs, dropped by the interrupt.
    pub filtered:           u32,
    /// Of those, with Frame Pending set (Data Request from a pending child).
    pub fp_acks:            u32,
    /// `FRC` interrupt runs (RX done, RX overflow or re-pended work).
    pub isr_runs:           u32,
    /// Frames that requested our ACK but were examined too late (or while
    /// the receiver was off): dropped unacknowledged so the sender retries.
    pub late:               u32,
    /// Longest run of a radio interrupt handler (`FRC` or the Imm-Ack step
    /// timer), in microseconds.
    pub max_isr_us:         u32,
    /// Longest frame-end-to-ACK-TX-start latency seen, in microseconds
    /// (measured from interrupt entry, so it excludes interrupt latency).
    pub max_turnaround_us:  u32,
    /// BUFC RX overflows handled by the interrupt (frames lost in
    /// hardware: the interrupt could not run for a whole buffer's worth of
    /// traffic).
    pub overflows:          u32,
    /// Frames without an ACK request (broadcasts, mostly relayed copies)
    /// dropped because the queue for the stack was full (the stack did not
    /// read for a whole queue's worth of frames).
    pub queue_full:         u32,
    /// Frames that requested our ACK but found the queue full: left
    /// unacknowledged, so the sender retries.
    pub queue_full_unacked: u32,
    /// Corrupt PHR lengths that made the interrupt clear BUFC.
    pub resyncs:            u32,
    /// Receiver restarts after an ACK that failed (RX off until the next
    /// radio call).
    pub rx_restart_fail:    u32,
}

/// The RAM behind BUFC buffer 0 (TX).
#[repr(C, align(256))]
struct TxRam(UnsafeCell<[u8; 256]>);

/// The RAM behind BUFC buffer 1 (RX).
#[repr(C, align(512))]
struct RxRam(UnsafeCell<[u8; RX_BUF_BYTES]>);

// SAFETY: BUFC writes these through DMA; the CPU writes TX_RAM only via BUFC
// WRITEDATA and reads RX_RAM only (volatile) for bytes that BUFC STATUS has
// already reported available. The singleton `Token` guarantees a single
// owner.
unsafe impl Sync for TxRam {}

// SAFETY: as for `TxRam`.
unsafe impl Sync for RxRam {}

/// Exclusive ownership of the radio blocks (RAC/FRC/MODEM/AGC/SYNTH/BUFC).
pub struct Token {
    /// Only [`crate::peripherals::Peripherals::take`] makes one.
    _private: (),
}

impl Token {
    /// Program the 802.15.4 PHY and return an idle radio on channel 11.
    ///
    /// Requires the HFXO to be running (radio reference clock).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] without validated tables for this die
    /// and crystal, [`Error::Shutdown`] when the radio state machine
    /// does not start, and the errors of [`Radio::set_channel`].
    #[inline]
    pub fn init(self) -> Result<Radio, Error> {
        // `black_box`: an unsupported die must fail at run time without
        // letting the optimiser prune everything downstream of radio init,
        // so the image still links (and is sized) like a working one.
        if !black_box(chip::SUPPORTED) {
            return Err(Error::Unsupported);
        }
        enable_cycle_counter();
        let lo_delay = startup_lo_delay();
        program_phy();
        leave_shutdown()?;
        let mut radio = Radio {
            _token:            self,
            ack_filter:        AckFilter::default(),
            cca_threshold_dbm: DEFAULT_CCA_THRESHOLD_DBM,
            channel:           11,
            fcal:              [[0; 2]; 16],
            fcal_centi_c:      [die_temperature_centi_celsius(); 2],
            lo_delay_base:     lo_delay,
            pga_cal_due:       true,
            power_ddbm:        0,
            rng:               seed(),
            rx_enabled:        false,
            stats:             Stats::default(),
            tx_open:           false,
        };
        apply_state(&chip::IDLE);
        #[cfg(feature = "isr-ack")]
        isr_ack::init();
        #[cfg(feature = "isr-ack")]
        RADIO_UP.store(true, Ordering::Release);
        radio.set_tx_power_ddbm(0);
        radio.set_channel(11)?;
        Ok(radio)
    }

    /// The token; [`crate::peripherals::Peripherals`] holds the only one.
    pub(crate) const fn new() -> Self { Self { _private: () } }
}

/// Debug counters.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct Stats {
    /// Software ACKs sent.
    pub acks_sent:      u32,
    /// Frames received.
    pub rx_frames:      u32,
    /// RX buffer overflows recovered.
    pub rx_overflows:   u32,
    /// RX buffer cleared after an implausible PHR.
    pub rx_resyncs:     u32,
    /// Warm-ups whose synthesizer did not lock.
    pub synth_failures: u32,
    /// Transmissions that failed.
    pub tx_failures:    u32,
    /// Frames sent.
    pub tx_frames:      u32,
}

/// Initialized 802.15.4 radio.
pub struct Radio {
    /// The radio's ownership.
    _token:            Token,
    /// Addresses the software auto-ACK answers.
    ack_filter:        AckFilter,
    /// CCA reports a busy channel at this RSSI and above.
    cca_threshold_dbm: i8,
    /// The O-QPSK channel, 11..=26.
    channel:           u8,
    /// Last good `VCOTUNING` per channel, `[rx, tx]`; 0 = not calibrated.
    fcal:              [[u16; 2]; 16],
    /// The die temperature (0.01 °C) since which each direction of
    /// [`Self::fcal`], `[rx, tx]`, has been filled ([`Radio::age_vco_codes`]);
    /// `None` while the sensor had no reading yet.
    fcal_centi_c:      [Option<i16>; 2],
    /// The die's 20 dBm LO delay at start-up, the base of RAIL's
    /// temperature bands (`chip::lo_delay`).
    lo_delay_base:     u8,
    /// RAIL's PGA DC-offset calibration is due at the next RX warm-up: set
    /// whenever the PHY is programmed (init, resume).
    pga_cal_due:       bool,
    /// The applied TX power in deci-dBm.
    power_ddbm:        i16,
    /// xorshift state of [`Radio::next_random`].
    rng:               u32,
    /// RX search is on.
    rx_enabled:        bool,
    /// Debug counters ([`Radio::stats`]).
    stats:             Stats,
    /// A transmission was started and not finished: only a dropped
    /// transmit future leaves it set, and its guard (`op::Op`) stops it.
    tx_open:           bool,
}

impl Radio {
    /// Counters of the interrupt-driven Imm-Ack path.
    #[inline]
    #[must_use = "the counters are only read"]
    pub fn ack_stats(&self) -> AckStats {
        #[cfg(feature = "isr-ack")]
        {
            isr_ack::stats()
        }
        #[cfg(not(feature = "isr-ack"))]
        AckStats::default()
    }

    /// Drop the cached `VCOTUNING` codes of `direction` (0 RX, 1 TX) once the
    /// die temperature has moved by [`VCO_RECAL_CENTI_C`] since they were
    /// found: the next warm-up in that direction on each channel searches
    /// again, as RAIL calibrates the VCO at every warm-up. `now` is the die
    /// temperature (0.01 °C), read once per warm-up.
    fn age_vco_codes(&mut self, direction: usize, now: i16) {
        age_vco_direction(&mut self.fcal, &mut self.fcal_centi_c, direction, now);
    }

    /// Load `frame` (at most [`MAX_FRAME`] bytes) and start transmitting it
    /// from `OFF`: on success the transmission is open
    /// (`tx_open`) until [`Self::finish_tx`].
    fn begin_tx(&mut self, frame: &[u8]) -> Result<(), Error> {
        // Leave RX without discarding already stored frames; a frame
        // still arriving is aborted since the caller decided to transmit.
        if !self.force_off() {
            self.idle();
            self.stats.tx_failures = self.stats.tx_failures.wrapping_add(1);
            return Err(Error::TxTimeout);
        }

        // The PHR: the PSDU length, with the FCS that FRC appends.
        let Ok(phr) = u8::try_from(frame.len().strict_add(2)) else { return Err(Error::FrameTooLong) };
        // SAFETY: BUFC buffer 0's `CMD`, a radio register.
        unsafe { write(TX_BUF + BUF_CMD, BUF_CMD_CLEAR) }
        // SAFETY: its `WRITEDATA`; BUFC stores the byte in `TX_RAM`.
        unsafe { write(TX_BUF + BUF_WRITEDATA, u32::from(phr)) }
        for &byte in frame {
            // SAFETY: as for the PHR.
            unsafe { write(TX_BUF + BUF_WRITEDATA, u32::from(byte)) }
        }
        // SAFETY: the clear alias of `FRC.IF`, a radio register.
        unsafe { write(REGS.frc + FRC_IF + CLR, FRC_IF_TXDONE | FRC_IF_TXABORTED | FRC_IF_TXUF) }
        apply_state(&chip::TX);
        chip::tx_state_power(self.power_ddbm);
        chip::seq_arm(Warm::Tx);
        chip::seq_arm(Warm::TxPd);
        // SAFETY: `RAC.CMD`, a radio register.
        unsafe { write(REGS.rac + RAC_CMD, RAC_CMD_TXEN) }
        self.follow_temperature(1, die_temperature_centi_celsius());
        let warmed = self
            .fcal_slot(1)
            .map_or(Err(Error::InvalidChannel), |slot| warm_up(RacState::TxWarm, Warm::Tx, false, slot, false));
        if let Err(error) = warmed {
            self.stats.synth_failures = self.stats.synth_failures.wrapping_add(1);
            self.stats.tx_failures = self.stats.tx_failures.wrapping_add(1);
            // SAFETY: `RAC.CMD`, a radio register.
            unsafe { write(REGS.rac + RAC_CMD, RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS) }
            self.idle();
            return Err(error);
        }
        self.tx_open = true;
        Ok(())
    }

    /// RAIL's temperature calibration (`RAIL_EVENT_CAL_NEEDED`, which the
    /// stock NCP answers by calibrating the current channel): when the
    /// receiver has stayed on while the die temperature moved by
    /// 5 °C since its VCO code was found, restart it, which searches the code
    /// again and moves the 20 dBm LO delay to the new temperature
    /// (`rx_recal_due`, `chip::lo_delay`). The temperature is read once and
    /// both use that reading, so the restart re-stamps the codes and is not
    /// repeated at the next call. Only while the radio state machine is
    /// searching (checked again under the radio lock just before it is
    /// stopped): a frame already past its sync word is never cut, but one
    /// whose preamble has started and whose sync word is not yet detected is
    /// lost, as on any restart of the receiver. The restart costs one RX
    /// warm-up (normally under 0.5 ms). Every TX already re-warms RX, so this
    /// only acts on a receiver left on without transmitting. Cheap when
    /// nothing is due: one temperature read, no radio lock. With
    /// `no-temp-restart` it never restarts, for an A/B comparison.
    ///
    /// Returns whether the receiver was restarted.
    ///
    /// # Errors
    ///
    /// The errors of [`Radio::rx_on`]; the receiver is then off.
    #[inline]
    pub fn calibrate_temperature(&mut self) -> Result<bool, Error> {
        if cfg!(feature = "no-temp-restart") {
            return Ok(false);
        }
        // Without a reading on either side (the sensor's first conversion
        // after reset, or a receiver started before it) nothing is due: the
        // next warm-up stamps the codes with the first reading.
        let (Some(&Some(stamp)), Some(now)) = (self.fcal_centi_c.first(), die_temperature_centi_celsius()) else {
            return Ok(false);
        };
        if !rx_recal_due(self.is_rx_on(), stamp, now) {
            return Ok(false);
        }
        radio_op!(self, {
            if rac_state_raw() != RacState::RxSearch {
                return Ok(false);
            }
            self.rx_enabled = false;
            self.start_rx_at(Some(now))?;
            self.rx_enabled = true;
            Ok(true)
        })
    }

    /// Energy-above-threshold CCA over 8 symbols. `true` = channel clear.
    ///
    /// As RAIL's 802.15.4 CCA ("average RSSI energy" over the CCA duration):
    /// the channel is busy when the mean power of the RSSI readings over
    /// [`CCA_US`] reaches the threshold (`cca_rssi`); a burst inside the
    /// window counts by its energy share (a quarter of the window at
    /// -50 dBm over a -100 dBm floor is about -56 dBm: busy). With
    /// `peak-cca` the peak reading decides instead (the earlier rule, for
    /// an A/B comparison).
    ///
    /// As RAIL's CSMA ("busy if the radio is actively receiving"), the
    /// channel is also busy while the receiver is inside a frame: the radio
    /// state machine is in `RXFRAME` (sync word detected) when the window
    /// opens or closes. A frame from a weak neighbour below the threshold is
    /// then left to end instead of being cut off by our transmission. The
    /// window is shorter than any frame after its sync word (at least the
    /// PHR and a 5-byte ACK, 192 us), so a frame whose sync word comes
    /// inside the window is still arriving when it closes.
    ///
    /// A busy-wait of [`CCA_US`], at most twice that while the AGC has no
    /// valid RSSI yet after the receiver started: too short to sleep
    /// through (four ticks of the 32 kHz time base).
    ///
    /// # Errors
    ///
    /// The errors of [`Radio::rx_on`].
    #[inline]
    pub fn cca(&mut self) -> Result<bool, Error> {
        radio_op!(self, {
            self.rx_on()?;
            // The AGC needs a few us after RX entry before RSSI is valid.
            let deadline = Deadline::after_us(CCA_US * 2);
            loop {
                match cca_window(self.cca_threshold_dbm) {
                    Some(clear) => return Ok(clear),
                    None if deadline.expired() => return Ok(false),
                    None => {},
                }
            }
        })
    }

    /// The O-QPSK channel the radio is tuned to.
    #[inline]
    #[must_use = "the channel is only read"]
    pub const fn channel(&self) -> u8 { self.channel }

    /// Empty the Frame Pending table (MLME-RESET).
    #[inline]
    #[cfg_attr(
        not(feature = "isr-ack"),
        expect(clippy::missing_const_for_fn, reason = "const only without `isr-ack`, whose table is not const")
    )]
    pub fn clear_frame_pending(&mut self) {
        #[cfg(feature = "isr-ack")]
        isr_ack::clear_frame_pending();
    }

    /// Peak RSSI over `duration_us`, with the receiver turned on first: the
    /// energy detection of a scan. Samples the RSSI every [`ED_SAMPLE_US`]
    /// (at least once) and sleeps in between.
    ///
    /// # Errors
    ///
    /// The errors of [`Radio::rx_on`].
    #[inline]
    pub async fn energy_detect(&mut self, duration_us: u32) -> Result<Option<i8>, Error> {
        let mut op = Op::begin(self);
        op.radio().rx_on()?;
        let deadline = after_us(u64::from(duration_us));
        let mut peak: Option<i8> = None;
        loop {
            service_sequencer();
            if let Some(rssi) = op.radio().rssi_dbm() {
                peak = Some(peak.map_or(rssi, |previous| previous.max(rssi)));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(peak);
            }
            let sample = now.saturating_add(Duration::from_micros(u64::from(ED_SAMPLE_US)));
            Timer::at(sample.min(deadline)).await;
        }
    }

    /// The cached `VCOTUNING` of the current channel, for RX (`0`) or TX
    /// (`1`); `None` off the O-QPSK channels.
    const fn fcal_slot(&mut self, direction: usize) -> Option<&mut u16> {
        self.fcal.get_mut(usize::from(self.channel.checked_sub(11)?))?.get_mut(direction)
    }

    /// Finish the transmission [`Self::begin_tx`] started (`sent`: `FRC`
    /// reported its end): ramp the PA down, disable the transmitter, wait
    /// for `OFF` (at most 200 us of RSM hand-shake, normally a few us) and
    /// count it.
    fn finish_tx(&mut self, sent: bool) {
        self.tx_open = false;
        tx_power_down();
        // SAFETY: the clear alias of `FRC.IF`, a radio register.
        unsafe { write(REGS.frc + FRC_IF + CLR, FRC_IF_TXDONE | FRC_IF_TXABORTED | FRC_IF_TXUF) }
        // SAFETY: `RAC.CMD`, a radio register.
        unsafe { write(REGS.rac + RAC_CMD, RAC_CMD_CLEARTXEN | RAC_CMD_TXDIS) }
        let off_deadline = Deadline::after_us(200);
        while self.rac_state() != RacState::Off && !off_deadline.expired() {
            service_sequencer();
        }
        if sent {
            self.stats.tx_frames = self.stats.tx_frames.wrapping_add(1);
        } else {
            self.stats.tx_failures = self.stats.tx_failures.wrapping_add(1);
        }
    }

    /// RAIL's temperature rules at a warm-up in `direction` (0 RX, 1 TX)
    /// with the die temperature `reading`: the 20 dBm LO delay of its band
    /// (`chip::set_lo_delay`) and the ageing of that direction's VCO codes.
    /// Without a reading (`None`: the sensor's first conversion after reset
    /// is not done; `EMU_TEMP` would say -273 °C) the LO delay stays as it
    /// is and the codes wait for the first reading.
    fn follow_temperature(&mut self, direction: usize, reading: Option<i16>) {
        if let Some(now) = reading {
            chip::set_lo_delay(self.lo_delay_base, now);
            self.age_vco_codes(direction, now);
        }
    }

    /// Bring the RSM to `OFF` (bounded). `RXDIS` alone only takes effect at
    /// the end of a frame being received, and `RXOVERFLOW` is only left
    /// through `CLEARRXOVERFLOW`; a RSM left in either state ignores the
    /// next `SWRXEN`/`TXEN` and the following warm-up stalls (hardware-
    /// observed on xG22 as a permanent `SynthLock` after an RX overflow).
    /// Frames already stored in the RX buffer are kept unless it overflowed.
    fn force_off(&mut self) -> bool {
        self.rx_enabled = false;
        // SAFETY: `RAC.RXENSRCEN`, a radio register.
        unsafe { write(REGS.rac + RAC_RXENSRCEN, 0) }
        // SAFETY: `RAC.CMD`, a radio register.
        unsafe { write(REGS.rac + RAC_CMD, RAC_CMD_RXDIS | RAC_CMD_TXDIS | RAC_CMD_CLEARTXEN) }
        self.service_overflow();
        if wait_off_releasing(200) {
            return true;
        }
        // SAFETY: `FRC.CMD`, a radio register.
        unsafe { write(REGS.frc + FRC_CMD, FRC_CMD_RXABORT) }
        self.service_overflow();
        wait_off_releasing(200)
    }

    /// FRC status (debug).
    #[inline]
    #[must_use = "the status is only read"]
    pub fn frc_status(&self) -> u32 {
        // SAFETY: `FRC.STATUS`, a radio register.
        unsafe { read(REGS.frc + FRC_STATUS) }
    }

    /// Stop RX/TX and power the analog front end down. Already received
    /// frames stay in the RX buffer.
    #[inline]
    pub fn idle(&mut self) {
        radio_op!(self, {
            self.force_off();
            // SAFETY: `SYNTH.CMD`, a radio register.
            unsafe { write(REGS.synth + SYNTH_CMD, SYNTH_CMD_STOP) }
            apply_state(&chip::IDLE);
        });
    }

    /// Whether RX search is on.
    #[inline]
    #[must_use = "the RX state is only read"]
    #[cfg_attr(
        not(feature = "isr-ack"),
        expect(clippy::missing_const_for_fn, reason = "const only without `isr-ack`, whose state is not const")
    )]
    pub fn is_rx_on(&self) -> bool {
        #[cfg(feature = "isr-ack")]
        if isr_ack::rx_lost() {
            return false;
        }
        self.rx_enabled
    }

    /// Random 32-bit value (xorshift seeded from DEVINFO and RSSI noise;
    /// adequate for CSMA backoff, **not** for cryptography).
    #[inline]
    pub const fn next_random(&mut self) -> u32 {
        let mut state = self.rng;
        state ^= state << 13_u32;
        state ^= state >> 17_u32;
        state ^= state << 5_u32;
        self.rng = state;
        state
    }

    /// The radio state machine's state.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn rac_state(&self) -> RacState { rac_state_raw() }

    /// Pop one complete frame from BUFC buffer 1. With `skip_acks`, ACK
    /// frames (already consumed by `transmit_csma` or stale) are dropped.
    #[cfg(not(feature = "isr-ack"))]
    fn read_frame(&mut self, out: &mut [u8; MAX_FRAME], skip_acks: bool) -> Option<RxFrame> {
        // Frames are peeked straight from the SRAM backing of buffer 1 and
        // consumed by advancing READOFFSET once complete. Reading through
        // READDATA and rewinding READOFFSET is not used: on xG22 the BUFC
        // read prefetch then returns a stale byte (hardware-observed).
        loop {
            // SAFETY: BUFC buffer 1's `STATUS`, a radio register.
            let available = unsafe { read(RX_BUF + BUF_STATUS) } & BUF_STATUS_BYTES;
            if available == 0 {
                return None;
            }
            // SAFETY: its `READOFFSET`.
            let offset = unsafe { read(RX_BUF + BUF_READOFFSET) } & BUF_OFFSET_MASK;
            let phr = rx_ram_byte(offset) & 0x7F;
            if phr < 5 {
                // Shorter than an ACK: corrupt length, resynchronise.
                // SAFETY: its `CMD`.
                unsafe { write(RX_BUF + BUF_CMD, BUF_CMD_CLEAR) }
                self.stats.rx_resyncs = self.stats.rx_resyncs.wrapping_add(1);
                return None;
            }
            let stored = phr.strict_sub(2);
            let needed = buffered_len(phr);
            if available < needed {
                // Still arriving (or awaiting its CRC verdict).
                return None;
            }
            let first = offset.strict_add(1);
            let trailer = first.strict_add(u32::from(stored));
            for (slot, at) in out.iter_mut().zip(first..trailer) {
                *slot = rx_ram_byte(at);
            }
            let rssi = rssi_adjust(i32::from(rx_ram_byte(trailer).cast_signed()));
            // SAFETY: its `READOFFSET`.
            unsafe { write(RX_BUF + BUF_READOFFSET, offset.strict_add(needed) & BUF_OFFSET_MASK) }
            if skip_acks && stored == 3 && out.first().is_some_and(|&fcf0| fcf0 & 0x07 == 0x02) {
                continue;
            }
            return Some(RxFrame {
                acked_without_frame_pending: false,
                len: usize::from(stored),
                lqi: lqi_from_rssi(rssi),
                rssi_dbm: rssi,
            });
        }
    }

    /// Fetch the next received frame into `out` (without FCS). Sends a
    /// software ACK first when the frame requests one and is addressed to
    /// this node (see [`set_ack_filter`](Self::set_ack_filter)).
    #[cfg(not(feature = "isr-ack"))]
    #[inline]
    pub fn receive(&mut self, out: &mut [u8; MAX_FRAME]) -> Option<RxFrame> {
        service_sequencer();
        self.service_overflow();
        let frame = self.read_frame(out, true)?;
        self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);
        let mpdu = out.get(..frame.len).unwrap_or_default();
        if self.rx_enabled
            && needs_ack(mpdu, &self.ack_filter)
            && let Some(&sequence) = mpdu.get(2)
        {
            let ack = [0x02, 0x00, sequence];
            if self.transmit_raw(&ack).is_ok() {
                self.stats.acks_sent = self.stats.acks_sent.wrapping_add(1);
            }
            self.rx_enabled = false;
            // A receiver that does not restart reports through `is_rx_on`
            // and the next `rx_on`.
            self.rx_enabled = self.rx_on().is_ok();
        }
        Some(frame)
    }

    /// Fetch the next frame the `FRC` interrupt queued (already
    /// acknowledged when it requested an ACK). Only takes the queue: an
    /// Imm-Ack in flight goes on meanwhile, and the interrupt owns RX
    /// overflow recovery.
    #[cfg(feature = "isr-ack")]
    #[inline]
    pub fn receive(&mut self, out: &mut [u8; MAX_FRAME]) -> Option<RxFrame> {
        let (len, raw_rssi, acked_without_frame_pending) = isr_ack::pop(out)?;
        self.stats.rx_frames = self.stats.rx_frames.wrapping_add(1);
        let rssi = rssi_adjust(i32::from(raw_rssi));
        Some(RxFrame { acked_without_frame_pending, len, lqi: lqi_from_rssi(rssi), rssi_dbm: rssi })
    }

    /// Wait for the next received frame ([`Self::receive`]) until
    /// `deadline`; `None` when none arrived by then. Sleeps until the
    /// `isr-ack` interrupt queues a frame or, without it, until the radio
    /// state machine reports the end of a frame.
    ///
    /// Cancel-safe: a frame is only taken in the poll that returns it.
    #[inline]
    pub async fn receive_until(&mut self, out: &mut [u8; MAX_FRAME], deadline: Instant) -> Option<RxFrame> {
        loop {
            // `Some(None)`: a frame is still arriving (see `RX_RECHECK_US`).
            let found = op::wait(deadline, || match self.receive(out) {
                Some(frame) => Some(Some(frame)),
                None if self.rx_arriving() => Some(None),
                None => None,
            })
            .await;
            match found {
                Some(Some(frame)) => return Some(frame),
                None => return None,
                Some(None) => {
                    Timer::at(after_us(RX_RECHECK_US).min(deadline)).await;
                    if Instant::now() >= deadline {
                        return None;
                    }
                },
            }
        }
    }

    /// Re-program the radio after EM2 before any other radio call.
    ///
    /// On xG22 the PHY register file survives EM2 except for a few
    /// sequencer-owned registers, but the receiver does not work again
    /// until it is re-initialized (lab gate `s2-em2`). Keeps channel, TX
    /// power, CCA/ACK settings and the synthesizer calibration cache;
    /// frames still buffered before sleep are dropped. Leaves RX off.
    ///
    /// # Errors
    ///
    /// [`Error::Shutdown`] when the radio state machine does not
    /// start, and the errors of [`Radio::set_channel`].
    #[inline]
    pub fn resume(&mut self) -> Result<(), Error> {
        radio_op!(self, {
            self.rx_enabled = false;
            program_phy();
            self.pga_cal_due = true;
            leave_shutdown()?;
            apply_state(&chip::IDLE);
            let power = self.power_ddbm;
            self.set_tx_power_ddbm(power);
            self.set_channel(self.channel)
        })
    }

    /// Instantaneous RSSI in dBm, `None` while the AGC has no valid value.
    #[inline]
    #[must_use = "the RSSI is only read"]
    pub fn rssi_dbm(&self) -> Option<i8> {
        // SAFETY: `AGC.RSSI`, a radio register.
        rssi_from_reg(unsafe { read(REGS.agc + REGS.agc_rssi) })
    }

    /// Part of a frame waits in the RX buffer for its end: never with
    /// `isr-ack`, whose interrupt queues complete frames only.
    #[cfg(feature = "isr-ack")]
    #[expect(clippy::unused_self, reason = "the interrupt queues complete frames only: nothing is ever arriving")]
    const fn rx_arriving(&self) -> bool { false }

    /// Part of a frame waits in the RX buffer for its end.
    #[cfg(not(feature = "isr-ack"))]
    fn rx_arriving(&self) -> bool { self.rx_buffered() != 0 }

    /// Bytes queued in the RX buffer (debug).
    #[inline]
    #[must_use = "the count is only read"]
    pub fn rx_buffered(&self) -> u32 {
        // SAFETY: BUFC buffer 1's `STATUS`, a radio register.
        let status = unsafe { read(RX_BUF + BUF_STATUS) };
        status & BUF_STATUS_BYTES
    }

    /// Enter continuous receive (RX search) on the current channel.
    ///
    /// # Errors
    ///
    /// [`Error::SynthLock`] when the warm-up does not lock.
    #[inline]
    pub fn rx_on(&mut self) -> Result<(), Error> {
        radio_op!(self, {
            if self.rx_enabled {
                return Ok(());
            }
            self.start_rx()?;
            self.rx_enabled = true;
            Ok(())
        })
    }

    /// Transmit an Imm-Ack for `sequence` with the given Frame Pending bit,
    /// then resume RX if it was on.
    ///
    /// For callers that own ACK policy themselves (a parent MAC answering
    /// data polls with a per-child Frame Pending bit). Such callers keep the
    /// [`AckFilter`] empty so [`receive`](Self::receive) never ACKs on its
    /// own, and must call this promptly: the sender only waits
    /// `macAckWaitDuration` (864 us) for the ACK.
    ///
    /// # Errors
    ///
    /// The errors of [`Radio::transmit`].
    #[inline]
    pub async fn send_ack(&mut self, sequence: u8, frame_pending: bool) -> Result<(), Error> {
        let mut op = Op::begin(self);
        let ack = [0x02 | u8::from(frame_pending).strict_shl(4), 0x00, sequence];
        let radio = op.radio();
        radio.transmit_locked(&ack).await?;
        radio.stats.acks_sent = radio.stats.acks_sent.wrapping_add(1);
        Ok(())
    }

    /// Recover from an RX buffer overflow: abort the frame, empty the
    /// buffer and leave `RXOVERFLOW`.
    // Out of line: called from six places; inlining duplicated it into
    // every caller and grew the end-device images.
    #[inline(never)]
    fn service_overflow(&mut self) {
        // SAFETY: `FRC.IF`, a radio register.
        let flags = unsafe { read(REGS.frc + FRC_IF) };
        if flags & FRC_IF_RXOF != 0 || rac_state_raw() == RacState::RxOverflow {
            self.stats.rx_overflows = self.stats.rx_overflows.wrapping_add(1);
            // SAFETY: `FRC.CMD`, a radio register.
            unsafe { write(REGS.frc + FRC_CMD, FRC_CMD_RXABORT) }
            // SAFETY: BUFC buffer 1's `CMD`, a radio register.
            unsafe { write(RX_BUF + BUF_CMD, BUF_CMD_CLEAR) }
            // SAFETY: `RAC.CMD`, a radio register.
            unsafe { write(REGS.rac + RAC_CMD, RAC_CMD_CLEARRXOVERFLOW) }
            // SAFETY: the clear alias of `FRC.IF`.
            unsafe { write(REGS.frc + FRC_IF + CLR, FRC_IF_RXOF) }
        }
    }

    /// The addresses [`Radio::receive`] acknowledges frames to.
    #[inline]
    #[cfg_attr(
        not(feature = "isr-ack"),
        expect(clippy::missing_const_for_fn, reason = "const only without `isr-ack`, whose lock is not const")
    )]
    pub fn set_ack_filter(&mut self, filter: AckFilter) {
        radio_op!(self, {
            self.ack_filter = filter;
        });
    }

    /// CCA reports a busy channel at `threshold` dBm and above.
    #[inline]
    pub const fn set_cca_threshold_dbm(&mut self, threshold: i8) { self.cca_threshold_dbm = threshold; }

    /// Tune to an O-QPSK channel 11..=26. Restarts RX if it was enabled.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidChannel`] outside 11..=26, and the errors of
    /// [`Radio::rx_on`] when RX restarts.
    #[inline]
    pub fn set_channel(&mut self, channel: u8) -> Result<(), Error> {
        radio_op!(self, {
            let freq = synth_freq(channel).ok_or(Error::InvalidChannel)?;
            let was_rx = self.rx_enabled;
            self.idle();
            chip::select_channel(channel);
            // SAFETY: `SYNTH.FREQ`, a radio register (the contract of `write`).
            unsafe { write(REGS.synth + SYNTH_FREQ, freq) }
            self.channel = channel;
            if was_rx {
                self.rx_on()?;
            }
            Ok(())
        })
    }

    /// Arm (`pending = true`) or clear Frame Pending for Imm-Acks to Data
    /// Requests from `address`. Idempotent; clearing an absent address is
    /// not an error.
    ///
    /// # Errors
    ///
    /// [`FpError::Unsupported`] without `isr-ack`,
    /// [`FpError::InvalidAddress`] and [`FpError::TableFull`].
    #[inline]
    #[cfg_attr(
        not(feature = "isr-ack"),
        expect(clippy::missing_const_for_fn, reason = "const only without `isr-ack`, whose table is not const")
    )]
    pub fn set_frame_pending(&mut self, address: FpAddress, pending: bool) -> Result<(), FpError> {
        #[cfg(feature = "isr-ack")]
        {
            isr_ack::set_frame_pending(address, pending)
        }
        #[cfg(not(feature = "isr-ack"))]
        {
            let _: (FpAddress, bool) = (address, pending);
            Err(FpError::Unsupported)
        }
    }

    /// Select the highest calibrated level not above `ddbm` (deci-dBm);
    /// returns the applied level.
    #[inline]
    pub fn set_tx_power_ddbm(&mut self, ddbm: i16) -> i16 {
        radio_op!(self, {
            let (level, ramp, pa) = tx_power_entry(ddbm);
            chip::write_tx_power(ramp, pa);
            self.power_ddbm = level;
            level
        })
    }

    /// Warm up RX search from `OFF`; the receiver is idle again on failure.
    fn start_rx(&mut self) -> Result<(), Error> { self.start_rx_at(die_temperature_centi_celsius()) }

    /// [`Self::start_rx`] at the die temperature `now` (0.01 °C; `None`
    /// before the sensor's first reading).
    fn start_rx_at(&mut self, now: Option<i16>) -> Result<(), Error> {
        if rac_state_raw() != RacState::Off && !self.force_off() {
            self.stats.synth_failures = self.stats.synth_failures.wrapping_add(1);
            return Err(Error::SynthLock);
        }
        apply_state(&chip::RX);
        chip::seq_arm(Warm::Rx);
        // SAFETY: `RAC.RXENSRCEN`, a radio register.
        unsafe { write(REGS.rac + RAC_RXENSRCEN, RAC_SWRXEN) }
        self.follow_temperature(0, now);
        let pga_cal = self.pga_cal_due && !cfg!(feature = "no-pga-cal");
        let Some(slot) = self.fcal_slot(0) else { return Err(Error::InvalidChannel) };
        let result = warm_up(RacState::RxWarm, Warm::Rx, true, slot, pga_cal);
        if result.is_ok() {
            self.pga_cal_due = false;
        } else {
            self.stats.synth_failures = self.stats.synth_failures.wrapping_add(1);
            self.idle();
        }
        result
    }

    /// Debug counters since init.
    #[inline]
    #[must_use = "the counters are only read"]
    pub const fn stats(&self) -> Stats { self.stats }

    /// SYNTH status (debug).
    #[inline]
    #[must_use = "the status is only read"]
    pub fn synth_status(&self) -> u32 {
        // SAFETY: `SYNTH.STATUS`, a radio register.
        unsafe { read(REGS.synth + SYNTH_STATUS) }
    }

    /// Transmit `frame` (MHR + payload, without FCS) immediately, without
    /// CCA and without waiting for an ACK. The receiver is restored
    /// afterwards if it was on.
    ///
    /// # Errors
    ///
    /// [`Error::FrameTooLong`] above [`MAX_FRAME`],
    /// [`Error::TxTimeout`] or [`Error::SynthLock`] when the
    /// transmission fails, and the errors of [`Radio::rx_on`].
    #[inline]
    pub async fn transmit(&mut self, frame: &[u8]) -> Result<(), Error> {
        let mut op = Op::begin(self);
        op.radio().transmit_locked(frame).await
    }

    /// Transmit `frame` (at most [`MAX_FRAME`] bytes) from `OFF` and sleep
    /// until the end of the transmission (the `RAC_RSM` interrupt of its
    /// end), at most [`TX_TIMEOUT_US`].
    async fn transmit_air(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.begin_tx(frame)?;
        let deadline = after_us(u64::from(TX_TIMEOUT_US));
        let result = op::wait(deadline, tx_result).await.unwrap_or(Err(Error::TxTimeout));
        self.finish_tx(result.is_ok());
        result
    }

    /// One clear-channel assessment, then transmit `frame` and, when it
    /// requests an acknowledgement, wait macAckWaitDuration for it.
    ///
    /// This is the single-attempt primitive a MAC layer's CSMA-CA and retry
    /// loop drives (`SoftMacCore` with `AckWaitTx`). A busy channel returns
    /// [`Error::ChannelBusy`] without transmitting; a missing ACK
    /// returns [`Error::NoAck`]. Leaves the receiver on afterwards.
    /// Frames received while waiting for the ACK stay queued for
    /// [`receive`](Self::receive).
    ///
    /// # Errors
    ///
    /// [`Error::FrameTooLong`], [`Error::ChannelBusy`],
    /// [`Error::NoAck`], and the errors of [`Radio::transmit`].
    #[inline]
    pub async fn transmit_cca(&mut self, frame: &[u8]) -> Result<TxOutcome, Error> {
        let mut op = Op::begin(self);
        op.radio().transmit_cca_locked(frame, true).await
    }

    /// The body of [`Self::transmit_cca`] (with `cca`) and of
    /// [`Self::transmit_without_cca`], under the operation lock.
    async fn transmit_cca_locked(&mut self, frame: &[u8], cca: bool) -> Result<TxOutcome, Error> {
        if frame.len() > MAX_FRAME {
            return Err(Error::FrameTooLong);
        }
        // Nothing drains the RX buffer while the MAC waits before a TX
        // (e.g. RREQ relay jitter). A receiver left in RXOVERFLOW has no
        // valid RSSI, so CCA would report a busy channel indefinitely.
        self.service_overflow();
        if cca && !self.cca()? {
            return Err(Error::ChannelBusy);
        }
        let ack_requested = frame.len() >= 3 && frame.first().is_some_and(|&fcf0| fcf0 & 0x20 != 0);
        let sequence = frame.get(2).copied().unwrap_or(0);
        self.transmit_air(frame).await?;
        self.start_rx()?;
        self.rx_enabled = true;
        if !ack_requested {
            return Ok(TxOutcome { ack_frame_pending: None });
        }
        // ACK must start within macAckWaitDuration; allow its 352 us
        // airtime.
        let deadline = after_us(u64::from(ACK_WAIT_US + 12 * 32));
        let found = op::wait(deadline, || {
            self.service_overflow();
            find_ack(sequence)
        })
        .await;
        found.map(|frame_pending| TxOutcome { ack_frame_pending: Some(frame_pending) }).ok_or(Error::NoAck)
    }

    /// Unslotted CSMA-CA (IEEE 802.15.4-2015 6.2.5.1) around
    /// [`transmit_cca`](Self::transmit_cca), without retries. For lab
    /// binaries; a MAC layer runs its own CSMA-CA. The backoffs are timer
    /// waits.
    ///
    /// # Errors
    ///
    /// The errors of [`Radio::transmit_cca`]; [`Error::ChannelBusy`]
    /// after `max_backoffs` busy assessments.
    #[inline]
    pub async fn transmit_csma(&mut self, frame: &[u8], csma: CsmaConfig) -> Result<TxOutcome, Error> {
        let mut op = Op::begin(self);
        let mut be = csma.min_be;
        let mut backoffs = 0_u8;
        loop {
            let slots = op.radio().next_random() & 1_u32.strict_shl(u32::from(be)).strict_sub(1);
            op.radio().rx_on()?;
            Timer::after_micros(u64::from(slots.strict_mul(UNIT_BACKOFF_US))).await;
            match op.radio().transmit_cca_locked(frame, true).await {
                Err(Error::ChannelBusy) => {},
                other => return other,
            }
            backoffs = backoffs.strict_add(1);
            if backoffs > csma.max_backoffs {
                return Err(Error::ChannelBusy);
            }
            be = be.saturating_add(1).min(csma.max_be);
        }
    }

    /// The body of [`Self::transmit`], under the operation lock.
    async fn transmit_locked(&mut self, frame: &[u8]) -> Result<(), Error> {
        if frame.len() > MAX_FRAME {
            return Err(Error::FrameTooLong);
        }
        let resume_rx = self.rx_enabled;
        let result = self.transmit_air(frame).await;
        if resume_rx {
            self.rx_enabled = false;
            self.rx_on()?;
        }
        result
    }

    /// Transmit `frame` (at most [`MAX_FRAME`] bytes) from `OFF` and busy-wait
    /// for the end of the transmission: only the software Imm-Ack of
    /// [`Self::receive`] without `isr-ack` (3 bytes, about 0.2 ms of air).
    #[cfg(not(feature = "isr-ack"))]
    fn transmit_raw(&mut self, frame: &[u8]) -> Result<(), Error> {
        self.begin_tx(frame)?;
        let deadline = Deadline::after_us(TX_TIMEOUT_US);
        let result = loop {
            service_sequencer();
            if let Some(result) = tx_result() {
                break result;
            }
            if deadline.expired() {
                break Err(Error::TxTimeout);
            }
        };
        self.finish_tx(result.is_ok());
        result
    }

    /// [`Self::transmit_cca`] without the clear-channel assessment: transmit
    /// `frame` at once (a frame still arriving is cut off) and, when it
    /// requests an acknowledgement, wait macAckWaitDuration for it. The
    /// MAC's forced transmission after failed CSMA-CA rounds (`EmberZNet`'s
    /// `forceTxAfterFailedCca`, RAIL's transmission with CCA disabled).
    ///
    /// # Errors
    ///
    /// As [`Self::transmit_cca`], never [`Error::ChannelBusy`].
    #[inline]
    pub async fn transmit_without_cca(&mut self, frame: &[u8]) -> Result<TxOutcome, Error> {
        let mut op = Op::begin(self);
        op.radio().transmit_cca_locked(frame, false).await
    }

    /// The applied TX power in deci-dBm.
    #[inline]
    #[must_use = "the power is only read"]
    pub const fn tx_power_ddbm(&self) -> i16 { self.power_ddbm }
}

/// Last synthesizer calibration, for lab diagnostics.
#[derive(Debug, Clone, Copy, Default)]
#[non_exhaustive]
pub struct SynthDiag {
    /// The cached tuning code was reused (no search).
    pub cached: bool,
    /// Last LO count (open loop during search, closed loop after start).
    pub count:  u32,
    /// 0 = ok, 1 = warm state not reached, 2 = counter timeout, 3 = no lock.
    pub stage:  u8,
    /// LO-counter target (`(FREQ ± IF) >> 13`).
    pub target: u32,
    /// Selected `VCOTUNING` fine code.
    pub tuning: u32,
}

/// [`SynthDiag`] in atomics, field by field: a reader racing a calibration
/// may see fields of two calibrations, which diagnostics tolerate.
struct DiagCell {
    /// [`SynthDiag::cached`].
    cached: AtomicBool,
    /// [`SynthDiag::count`].
    count:  AtomicU32,
    /// [`SynthDiag::stage`].
    stage:  AtomicU8,
    /// [`SynthDiag::target`].
    target: AtomicU32,
    /// [`SynthDiag::tuning`].
    tuning: AtomicU32,
}

/// The mean power of RSSI readings (quarter-dB), summed relative to the
/// strongest reading so far: each reading adds [`POWER_UNIT`] lowered by its
/// distance below it, and a new strongest reading lowers the sum by its rise.
#[derive(Clone, Copy, Default)]
struct EnergyMean {
    /// The readings so far.
    count: u32,
    /// Their power, [`POWER_UNIT`] per reading at `top`.
    sum:   u64,
    /// The strongest reading, in quarter-dB.
    top:   i32,
}

impl EnergyMean {
    /// Add a reading of `quarter` quarter-dB.
    const fn add(&mut self, quarter: i32) {
        if self.count == 0 || quarter > self.top {
            self.sum = attenuate(self.sum, quarter.abs_diff(self.top));
            self.top = quarter;
        }
        self.sum = self.sum.saturating_add(attenuate(POWER_UNIT, self.top.abs_diff(quarter)));
        self.count = self.count.saturating_add(1);
    }

    /// The mean power in quarter-dB (rounded down to the quarter dB below
    /// it), `None` without a reading.
    fn mean(&self) -> Option<i32> {
        let mut mean = self.sum.checked_div(u64::from(self.count))?.max(1);
        let mut below = 0_i32;
        while mean.saturating_mul(10) <= POWER_UNIT {
            mean = mean.saturating_mul(10);
            below = below.strict_add(40);
        }
        let step = QUARTER_DB_POWER
            .iter()
            .zip(0_i32..)
            .find(|entry| u64::from(*entry.0) <= mean)
            .map_or(40_i32, |entry| entry.1);
        Some(self.top.strict_sub(below.strict_add(step)))
    }
}

/// The whole-dBm transmit power a request of `dbm` really selects, for a
/// host-facing power API (ZRHP `NWK_SET_TX_POWER.applied_dbm`).
///
/// [`Radio::set_tx_power_ddbm`] programs the highest PA table entry not
/// above the request. That entry is reported rounded up to whole dBm, which
/// gives each entry its own value: the result never exceeds `dbm` (unless
/// `dbm` is below the table, which clamps to its first entry), and asking
/// for the result again selects the same entry. `0` when the build has no
/// validated PA table ([`TX_POWER_RANGE_DBM`] `(0, 0)`). The dBm values are
/// RAIL's PA-curve estimates, not conducted measurements.
#[inline]
#[must_use = "the step is only computed"]
pub const fn tx_power_step_dbm(dbm: i8) -> i8 {
    let Some(first) = chip::TX_POWER.first() else {
        return 0;
    };
    if !chip::SUPPORTED {
        return 0;
    }
    let request = i32::from(dbm).strict_mul(10);
    let mut chosen = i32::from(first.0);
    let mut rest = chip::TX_POWER;
    while let Some((entry, tail)) = rest.split_first() {
        let level = i32::from(entry.0);
        if level <= request {
            chosen = level;
        }
        rest = tail;
    }
    // Ceiling division by 10 (towards +infinity) for either sign.
    let ceil = if chosen >= 0_i32 { chosen.strict_add(9).strict_div(10_i32) } else { chosen.strict_div(10_i32) };
    ceil.truncate()
}

/// The radio state machine's state code (`RAC.STATUS.STATE`, `[27:24]`).
fn rac_state_code() -> u8 {
    // SAFETY: `RAC.STATUS`, a radio register.
    let [_, _, _, high] = unsafe { read(REGS.rac + RAC_STATUS) }.to_le_bytes();
    high & 0xF
}

/// The radio state machine's state.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn rac_state_raw() -> RacState {
    RAC_STATES.get(usize::from(rac_state_code())).copied().unwrap_or(RacState::Unknown(0xFF))
}

/// The table of [`RAC_STATES`].
const fn rac_states() -> [RacState; 16] {
    let mut states = [RacState::Off; 16];
    let mut code = 0_u8;
    let mut rest = states.as_mut_slice();
    while let Some((slot, tail)) = rest.split_first_mut() {
        *slot = RacState::from_raw(code);
        code = code.wrapping_add(1);
        rest = tail;
    }
    states
}

/// A non-zero seed for [`Radio::next_random`].
fn seed() -> u32 {
    // EUI-64 low word from DEVINFO plus the free-running cycle counter.
    // SAFETY: a word of DEVINFO, a read-only information page.
    let eui = unsafe { read(DEVINFO_EUI64_LOW) };
    let mixed = eui ^ cycles() ^ 0x9E37_79B9;
    if mixed == 0 { 0x1234_5678 } else { mixed }
}

/// The die's 20 dBm LO delay before the PHY is first programmed, the base
/// RAIL reads at its init (`chip::lo_delay_now`).
fn startup_lo_delay() -> u8 {
    enable_radio_clocks();
    chip::lo_delay_now()
}

/// Program every PHY, framing, buffer and interrupt register (not the
/// per-state analog values, TX power or channel).
fn program_phy() {
    enable_radio_clocks();
    for &(address, value) in chip::INIT {
        // SAFETY: the table holds radio registers only.
        unsafe { write(address, value) }
    }
    // SAFETY: a word of DEVINFO, a read-only information page.
    let first = unsafe { read(chip::DEVINFO_IRCAL) };
    // SAFETY: likewise.
    let second = unsafe { read(chip::DEVINFO_IRCAL_ALT) };
    let ircal = chip::ircal_word(first, second);
    if chip::DEVINFO_IRCAL_APPLIES {
        // SAFETY: `MODEM.IRCALCOEFWR0`, a radio register.
        unsafe { write(chip::MODEM_IRCALCOEFWR0, ircal) }
        // SAFETY: `MODEM.IRCALCOEFWR1`, a radio register.
        unsafe { write(chip::MODEM_IRCALCOEFWR1, ircal) }
    }
    // One trailer byte per frame: the frame RSSI in dBm.
    // SAFETY: `FRC.TRAILRXDATA`, a radio register.
    unsafe { write(REGS.frc + FRC_TRAILRXDATA, FRC_TRAILRXDATA_RSSI) }
    // SAFETY: `BUFC.EN`, a radio register.
    unsafe { write(REGS.bufc + BUFC_EN, 1) }
    // SAFETY: BUFC buffer 0's `CTRL`, a radio register.
    unsafe { write(TX_BUF + BUF_CTRL, TX_BUF_SIZE_CODE) }
    // SAFETY: its `ADDR`: BUFC moves TX bytes through `TX_RAM`, which holds
    // the buffer's size and alignment and which nothing else accesses.
    unsafe { write(TX_BUF + BUF_ADDR, bus_address(TX_RAM.0.get())) }
    // SAFETY: its `CMD`.
    unsafe { write(TX_BUF + BUF_CMD, BUF_CMD_CLEAR) }
    // SAFETY: BUFC buffer 1's `CTRL`, a radio register.
    unsafe { write(RX_BUF + BUF_CTRL, RX_BUF_SIZE_CODE) }
    // SAFETY: its `ADDR`: BUFC stores received bytes in `RX_RAM`, which
    // holds the buffer's size and alignment and which the CPU only reads.
    unsafe { write(RX_BUF + BUF_ADDR, bus_address(RX_RAM.0.get())) }
    // SAFETY: its `CMD`.
    unsafe { write(RX_BUF + BUF_CMD, BUF_CMD_CLEAR) }
    // SAFETY: the clear alias of `FRC.IF`, a radio register.
    unsafe { write(REGS.frc + FRC_IF + CLR, u32::MAX) }
    // RX done and RX overflow raise `FRC`; the NVIC line is enabled when
    // the first `Radio` operation releases its lock.
    #[cfg(feature = "isr-ack")]
    enable_frc_interrupts();
    // Take over the sequencer's state hand-shake: release the RSM
    // from SHUTDOWN now and service every later state change from
    // the RAC_RSM interrupt (and from this driver's busy-waits).
    // SAFETY: the clear alias of `RAC.IF`, a radio register.
    unsafe { write(REGS.rac + RAC_IF + CLR, u32::MAX) }
    // SAFETY: `RAC.IEN`, a radio register.
    unsafe { write(REGS.rac + RAC_IEN, RAC_IF_STATECHANGE) }
    chip::seq_init();
    // SAFETY: the NVIC's `ISER1`; the `RAC_RSM` handler is this module's.
    #[cfg(feature = "rt")]
    unsafe {
        write(NVIC_ISER1, RAC_RSM_IRQ_BIT);
    }
}

/// Wait (bounded) for the RSM to leave SHUTDOWN after [`program_phy`].
fn leave_shutdown() -> Result<(), Error> {
    let deadline = Deadline::after_us(200);
    while matches!(rac_state_raw(), RacState::Shutdown) {
        service_sequencer();
        if deadline.expired() {
            return Err(Error::Shutdown);
        }
    }
    Ok(())
}

/// Let RX done and RX overflow raise `FRC`.
#[cfg(feature = "isr-ack")]
fn enable_frc_interrupts() {
    // SAFETY: `FRC.IEN`, a radio register.
    unsafe { write(REGS.frc + FRC_IEN, FRC_IF_RXDONE | FRC_IF_RXOF) }
}

/// Write the analog values of `state`.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn apply_state(state: &AnalogState) {
    for (&address, &value) in state.regs.iter().zip(state.values.iter()) {
        // SAFETY: the per-state tables hold radio registers only.
        unsafe { write(address, value) }
    }
    for &(address, value) in state.extra {
        // SAFETY: as above.
        unsafe { write(address, value) }
    }
    chip::hfxo_tx(state.transmits);
}

/// Release the radio state machine from its per-state sequencer wait.
///
/// The RSM stops in each state it enters until that state's sequencer work
/// is acknowledged (normally by RAIL's sequencer microcode, which this
/// driver does not run); see the chip module. Warm states stay held until
/// `warm_up` releases them. Bounded and idempotent: safe from the
/// `RAC_RSM` interrupt and from thread context.
#[inline]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
pub fn service_sequencer() { chip::seq_service(); }

/// No interrupt-driven Imm-Ack (`isr-ack`) is in flight or about to start.
///
/// No ACK step is pending, no received frame waits for the `FRC`
/// interrupt's ACK decision, and the receiver is not inside a frame whose
/// end may need an ACK; also before the radio is initialized.
///
/// For work that may stall the radio's handlers: an MSC page erase or
/// program burst holds every instruction fetch from flash for milliseconds.
/// With the default `rt` build the handlers run from RAM (`ram_isr`) and keep
/// running through it; the gate then keeps the ACK chain clear of the MSC
/// operation (the flash driver masks the flash-resident software interrupt
/// meanwhile) and is the second line of defence. With `flash-isr` the
/// handlers run from flash and this gate is the only protection. The flash
/// driver waits for it before each operation (`flash::Flash`), and a product
/// schedules its journal pre-erases with it (`ncp-core`'s
/// `TcPort::set_radio_idle_check` in `kufuchs1/pmg24_rust`).
/// Briefly masks the `FRC` and `TIMER0` lines; never waits.
#[cfg(feature = "isr-ack")]
#[inline]
#[must_use = "the state is only read"]
pub fn ack_idle() -> bool { !RADIO_UP.load(Ordering::Acquire) || isr_ack::idle() }

/// No interrupt-driven Imm-Ack exists without `isr-ack`: the task sends its
/// ACKs itself, so nothing acknowledges while the task is in an MSC
/// operation.
#[cfg(not(feature = "isr-ack"))]
#[inline]
#[must_use = "the state is only read"]
pub const fn ack_idle() -> bool { true }

/// An MSC operation starts that stalls the radio's handlers (see
/// [`ack_idle`]): a frame that completes meanwhile is aged from now, so it
/// is left unacknowledged rather than acknowledged late.
#[cfg(all(feature = "isr-ack", not(ram_isr)))]
pub(crate) fn msc_stall_begin() {
    if RADIO_UP.load(Ordering::Acquire) {
        isr_ack::stall_begin();
    }
}

/// An MSC operation starts: without `isr-ack` no handler acknowledges, and
/// with the handlers in RAM (`crate::vectors`) none stalls, so a frame that
/// completes meanwhile is acknowledged on time.
#[cfg(any(not(feature = "isr-ack"), ram_isr))]
pub(crate) const fn msc_stall_begin() {}

/// The MSC operation of [`msc_stall_begin`] ended.
#[cfg(all(feature = "isr-ack", not(ram_isr)))]
pub(crate) fn msc_stall_end() {
    if RADIO_UP.load(Ordering::Acquire) {
        isr_ack::stall_end();
    }
}

/// The MSC operation ended: nothing to hand back without `isr-ack` or with
/// the handlers in RAM.
#[cfg(any(not(feature = "isr-ack"), ram_isr))]
pub(crate) const fn msc_stall_end() {}

/// Wait up to `us` for the RSM to reach `OFF`, servicing the sequencer and
/// releasing the warm states [`service_sequencer`] holds, so a RSM parked
/// in `RXWARM`/`TXWARM` can still be disabled.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn wait_off_releasing(us: u32) -> bool {
    let deadline = Deadline::after_us(us);
    loop {
        chip::seq_release(Warm::Rx);
        chip::seq_release(Warm::Tx);
        chip::seq_release(Warm::TxPd);
        service_sequencer();
        if rac_state_raw() == RacState::Off {
            return true;
        }
        if deadline.expired() {
            return false;
        }
    }
}

/// Release a held warm state and make sure the RSM actually leaves it.
/// On xG22 the `SEQIF` flag can be raised a moment after `STATUS` already
/// shows the state; a single clear issued in that window is lost and the
/// RSM stays parked in the warm state (hardware-observed), so keep
/// releasing until the state changes.
fn release_warm(state: RacState, warm: Warm) {
    let deadline = Deadline::after_us(50);
    loop {
        chip::seq_release(warm);
        if rac_state_raw() != state || deadline.expired() {
            return;
        }
    }
}

/// Wait for the RSM to reach `state` (a warm state held by
/// [`service_sequencer`]), lock the synthesizer, then release the state.
/// With `pga_cal` (an RX warm-up) RAIL's PGA DC-offset calibration runs in
/// the held state once the synthesizer is locked (`chip::pga_calibrate`).
/// The warm state is released even on failure so the RSM can be disabled.
fn warm_up(state: RacState, warm: Warm, rx_if: bool, cached: &mut u16, pga_cal: bool) -> Result<(), Error> {
    enter_warm(state, warm)?;
    spin_cycles(us_to_cycles(WARM_SETTLE_US));
    let result = start_synth(rx_if, cached);
    if result.is_ok() && matches!(warm, Warm::Tx) {
        chip::pa_ramp_up();
    }
    if result.is_ok() && pga_cal && matches!(warm, Warm::Rx) {
        chip::pga_calibrate();
    }
    release_warm(state, warm);
    result
}

/// Wait for the RSM to reach the held warm `state`; on timeout release it
/// (so the RSM can be disabled) and record the stalled state. The
/// synthesizer may start [`WARM_SETTLE_US`] after this returns.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn enter_warm(state: RacState, warm: Warm) -> Result<(), Error> {
    let deadline = Deadline::after_us(SYNTH_TIMEOUT_US);
    while rac_state_raw() != state {
        service_sequencer();
        if deadline.expired() {
            chip::seq_release(warm);
            set_diag(SynthDiag {
                // Raw RSM state the warm-up stalled in.
                count: u32::from(rac_state_code()),
                stage: 1,
                ..SynthDiag::default()
            });
            return Err(Error::SynthLock);
        }
    }
    Ok(())
}

/// Ramp the PA down in the held `TXPD` state, then let the RSM leave it.
/// Waits at most [`TXPD_WAIT_US`] for the RSM to reach `TXPD` (an aborted
/// transmission may never get there); the state is released either way.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn tx_power_down() {
    if !chip::PA_RAMP_IN_TXPD {
        return;
    }
    let deadline = Deadline::after_us(TXPD_WAIT_US);
    while rac_state_raw() != RacState::TxPowerDown && !deadline.expired() {
        service_sequencer();
    }
    if rac_state_raw() == RacState::TxPowerDown {
        chip::pa_ramp_down();
    }
    chip::tx_done();
}

/// The `embassy-time` instant `us` from now (rounded up to the time base).
fn after_us(us: u64) -> Instant { Instant::now().saturating_add(Duration::from_micros(us)) }

/// How the open transmission ended, from the `FRC` flags: `None` while it
/// is still on air.
fn tx_result() -> Option<Result<(), Error>> {
    // SAFETY: `FRC.IF`, a radio register; reading it has no side effect.
    let flags = unsafe { read(REGS.frc + FRC_IF) };
    if flags & FRC_IF_TXDONE != 0 {
        Some(Ok(()))
    } else if flags & (FRC_IF_TXABORTED | FRC_IF_TXUF) != 0 {
        Some(Err(Error::TxTimeout))
    } else {
        None
    }
}

/// The deferred wake of the task that waits on the radio (the `SW0`
/// handler, `crate::waker`).
#[cfg(ram_isr)]
pub(crate) fn service_deferred_wake() { op::service_deferred_wake(); }

/// `RAC_RSM` interrupt: radio state change.
#[cfg(all(feature = "rt", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
extern "C" fn RAC_RSM() {
    service_sequencer();
    // After the state change is serviced: the woken task sees it.
    op::wake();
}

/// `FRC` interrupt: RX done / RX overflow; starts Imm-Acks (`isr-ack`).
#[cfg(all(feature = "isr-ack", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
extern "C" fn FRC() { isr_ack::on_frc_interrupt(); }

/// `TIMER0` interrupt: the next step of an Imm-Ack in flight (`isr-ack`,
/// [`crate::delay::alarm`]).
#[cfg(all(feature = "isr-ack", target_arch = "arm", target_os = "none"))]
#[unsafe(no_mangle)]
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
extern "C" fn TIMER0() { isr_ack::on_timer_interrupt(); }

/// Whether a receiver that is on (`rx_on`) and whose VCO code was found at
/// the die temperature `calibrated` is due for a restart at `now` (both in
/// 0.01 °C): RAIL's `CAL_NEEDED` with this driver's threshold.
const fn rx_recal_due(rx_on: bool, calibrated: i16, now: i16) -> bool { rx_on && vco_codes_stale(calibrated, now) }

/// [`QUARTER_DB_POWER`], by repeated multiplication with
/// [`QUARTER_DB_RATIO_Q32`] in Q32 (exact to the rounding of each entry).
const fn quarter_db_powers() -> [u32; 40] {
    let mut table = [0_u32; 40];
    let mut power = POWER_UNIT << 32_u32;
    let mut index = 0_usize;
    while let Some(entry) = table.get_mut(index) {
        *entry = power.strict_add(1 << 31_u32).strict_shr(32).truncate();
        power = power.strict_shr(16).strict_mul(QUARTER_DB_RATIO_Q32).strict_shr(16);
        index = index.strict_add(1);
    }
    table
}

/// `power` lowered by `quarter_db` quarter-dB ([`QUARTER_DB_POWER`] for the
/// part below one decade, a division by 10 for each decade).
const fn attenuate(power: u64, quarter_db: u32) -> u64 {
    let step = quarter_db.strict_rem(40);
    let factor = if let Some(&factor) = QUARTER_DB_POWER.get(step.saturating_cast::<usize>()) { factor } else { 0 };
    let mut lowered = power.saturating_mul(u64::from(factor)) >> 16_u32;
    let mut decades = quarter_db.strict_div(40);
    while decades > 0 && lowered != 0 {
        lowered = lowered.strict_div(10);
        decades = decades.strict_sub(1);
    }
    lowered
}

/// The RSSI a CCA judges over `duration_us` of busy-waiting (the receiver is
/// on): the mean power of every valid `AGC.RSSI` reading ([`EnergyMean`]),
/// or with `peak-cca` the strongest reading, rounded down to dBm and
/// adjusted like [`rssi_from_reg`]. `None` without a valid reading. Only for
/// the 8 symbols of a CCA.
fn cca_rssi(duration_us: u32) -> Option<i8> {
    let deadline = Deadline::after_us(duration_us);
    let mut energy = EnergyMean::default();
    loop {
        service_sequencer();
        // SAFETY: `AGC.RSSI`, a radio register.
        if let Some(quarter) = rssi_quarter_dbm(unsafe { read(REGS.agc + REGS.agc_rssi) }) {
            energy.add(quarter);
        }
        if deadline.expired() {
            break;
        }
    }
    let quarter = if cfg!(feature = "peak-cca") { (energy.count > 0).then_some(energy.top) } else { energy.mean() }?;
    Some(rssi_adjust(quarter >> 2_u32))
}

/// One CCA window of [`CCA_US`] with the receiver on: `Some(true)` for a
/// clear channel, `Some(false)` for a busy one (the radio state machine in
/// `RXFRAME` when the window opens or closes, or a mean energy at or above
/// `threshold_dbm`), `None` without a valid RSSI reading.
fn cca_window(threshold_dbm: i8) -> Option<bool> {
    if receiving_frame() {
        return Some(false);
    }
    let rssi = cca_rssi(CCA_US);
    if receiving_frame() {
        return Some(false);
    }
    rssi.map(|dbm| dbm < threshold_dbm)
}

/// The receiver is inside a frame: its sync word was detected
/// (`RAC.STATUS` `RXFRAME`).
fn receiving_frame() -> bool { rac_state_raw() == RacState::RxFrame }

/// Whether `VCOTUNING` codes found at the die temperature `calibrated` are
/// to be searched again at `now` (both in 0.01 °C, [`VCO_RECAL_CENTI_C`]).
const fn vco_codes_stale(calibrated: i16, now: i16) -> bool { calibrated.abs_diff(now) >= VCO_RECAL_CENTI_C }

/// Age the cached `VCOTUNING` codes of one `direction` (0 RX, 1 TX) of
/// `fcal` at die temperature `now`: when they are stale against that
/// direction's stamp, every channel's code of that direction is dropped and
/// the stamp restarts. The other direction is left alone. A direction
/// without a stamp (its codes were found before the sensor's first reading)
/// takes `now` as its stamp and keeps its codes: they were found within one
/// conversion period of it.
fn age_vco_direction(fcal: &mut [[u16; 2]; 16], stamps: &mut [Option<i16>; 2], direction: usize, now: i16) {
    let Some(slot) = stamps.get_mut(direction) else { return };
    let Some(stamp) = *slot else {
        *slot = Some(now);
        return;
    };
    if vco_codes_stale(stamp, now) {
        for channel in fcal.iter_mut() {
            if let Some(code) = channel.get_mut(direction) {
                *code = 0;
            }
        }
        *slot = Some(now);
    }
}

/// LO-counter target for the programmed channel, matching the hardware's
/// `SYNTH.LOCNTTARGET` at `NUMCYCLE = 4`: `(FREQ ± IFFREQ) >> 13`.
pub(crate) const fn locnt_target(freq: u32, iffreq_reg: u32, rx_if: bool) -> u32 {
    let mut lo = freq;
    if rx_if {
        let iffreq = iffreq_reg & 0xF_FFFF;
        lo = if iffreq_reg & (1_u32 << 20_u32) != 0 { lo.strict_add(iffreq) } else { lo.strict_sub(iffreq) };
    }
    lo >> 13_u32
}

/// Count LO cycles over 2^NUMCYCLE reference periods.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn lo_count() -> Option<u32> {
    // SAFETY: the clear alias of `SYNTH.IF`, a radio register.
    unsafe { write(REGS.synth + SYNTH_IF + CLR, SYNTH_IF_LOCNTDONE) }
    // SAFETY: `SYNTH.LOCNTCTRL`, a radio register.
    unsafe { write(REGS.synth + SYNTH_LOCNTCTRL, LOCNT_BASE | LOCNT_CLEAR) }
    // SAFETY: as above.
    unsafe { write(REGS.synth + SYNTH_LOCNTCTRL, LOCNT_BASE | LOCNT_RUN) }
    let done_deadline = Deadline::after_us(20);
    // SAFETY: `SYNTH.IF`, a radio register.
    while unsafe { read(REGS.synth + SYNTH_IF) } & SYNTH_IF_LOCNTDONE == 0 {
        if done_deadline.expired() {
            return None;
        }
    }
    // READ latches the count across the LO clock domain; it shows up in
    // LOCNTSTATUS a few reference cycles later.
    // SAFETY: `SYNTH.LOCNTCTRL`, a radio register.
    unsafe { write(REGS.synth + SYNTH_LOCNTCTRL, LOCNT_BASE | LOCNT_RUN | LOCNT_READ) }
    let deadline = Deadline::after_us(10);
    loop {
        // SAFETY: `SYNTH.LOCNTSTATUS`, a radio register.
        let status = unsafe { read(REGS.synth + SYNTH_LOCNTSTATUS) };
        let count = status & LOCNT_COUNT_MASK;
        if status & LOCNT_BUSY == 0 && count != 0 {
            return Some(count);
        }
        if deadline.expired() {
            return None;
        }
    }
}

/// Diagnostics of the most recent synthesizer calibration.
#[inline]
#[must_use = "the diagnostics are only read"]
pub fn synth_diag() -> SynthDiag {
    SynthDiag {
        cached: SYNTH_DIAG.cached.load(Ordering::Relaxed),
        count:  SYNTH_DIAG.count.load(Ordering::Relaxed),
        stage:  SYNTH_DIAG.stage.load(Ordering::Relaxed),
        target: SYNTH_DIAG.target.load(Ordering::Relaxed),
        tuning: SYNTH_DIAG.tuning.load(Ordering::Relaxed),
    }
}

/// Number of PHY configuration registers written by [`Token::init`].
#[inline]
#[must_use = "the count is only read"]
pub const fn config_register_count() -> usize { chip::INIT.len() }

/// Address and current value of PHY configuration register `index`, for
/// lab retention checks across EM2. Reads have no side effects.
#[inline]
#[must_use = "the register is only read"]
pub fn config_register(index: usize) -> Option<(u32, u32)> {
    chip::INIT.get(index).map(|&(address, _)| {
        // SAFETY: the table holds radio registers only.
        (address, unsafe { read(address) })
    })
}

/// Record the last calibration for [`synth_diag`].
fn set_diag(diag: SynthDiag) {
    SYNTH_DIAG.cached.store(diag.cached, Ordering::Relaxed);
    SYNTH_DIAG.count.store(diag.count, Ordering::Relaxed);
    SYNTH_DIAG.stage.store(diag.stage, Ordering::Relaxed);
    SYNTH_DIAG.target.store(diag.target, Ordering::Relaxed);
    SYNTH_DIAG.tuning.store(diag.tuning, Ordering::Relaxed);
}

/// Calibrate the VCO for the programmed channel and lock the synthesizer.
/// `rx_if` selects the RX IF offset (`ENABLEIF`) or direct TX tuning.
///
/// `cached` holds the last good `VCOTUNING` for this channel and direction
/// (`0` = none). A cached code is tried first and accepted only if the
/// closed loop then counts within `LOCK_TOLERANCE` of the target; otherwise
/// the full search runs. The cache cuts RX->TX turnaround (software ACK)
/// by the ~11 search steps.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn start_synth(rx_if: bool, cached: &mut u16) -> Result<(), Error> {
    // SAFETY: `SYNTH.CMD`, a radio register.
    unsafe { write(REGS.synth + SYNTH_CMD, SYNTH_CMD_STOP) }
    // SAFETY: as above.
    unsafe { write(REGS.synth + SYNTH_CMD, if rx_if { SYNTH_CMD_ENABLEIF } else { SYNTH_CMD_DISABLEIF }) }
    // SAFETY: `SYNTH.FREQ`, a radio register.
    let freq = unsafe { read(REGS.synth + SYNTH_FREQ) };
    // SAFETY: `SYNTH.IFFREQ`, a radio register.
    let iffreq = unsafe { read(REGS.synth + SYNTH_IFFREQ) };
    let target = locnt_target(freq, iffreq, rx_if);
    let mut diag = SynthDiag { target, ..SynthDiag::default() };
    if *cached != 0 {
        diag.tuning = u32::from(*cached);
        if close_loop(target, diag.tuning, &mut diag, CACHED_LOCK_US) {
            diag.stage = 0;
            diag.cached = true;
            set_diag(diag);
            return Ok(());
        }
        *cached = 0;
        // SAFETY: `SYNTH.CMD`, a radio register.
        unsafe { write(REGS.synth + SYNTH_CMD, SYNTH_CMD_STOP) }
    }
    // Open-loop frequency falls monotonically with VCOTUNING: find the
    // smallest setting whose count does not exceed the target. The VCO
    // control voltage is pinned by the VCDAC meanwhile (see `search_vco`).
    // SAFETY: `SYNTH.VCDACCTRL`, a radio register.
    let vcdac = unsafe { read(REGS.synth + SYNTH_VCDACCTRL) };
    // SAFETY: as above.
    unsafe { write(REGS.synth + SYNTH_VCDACCTRL, vcdac | VCDACCTRL_VCDACEN) }
    let found = search_vco(target, &mut diag);
    // SAFETY: as above.
    unsafe { write(REGS.synth + SYNTH_VCDACCTRL, vcdac) }
    let Some(low) = found else {
        diag.stage = 2;
        set_diag(diag);
        return Err(Error::SynthLock);
    };
    diag.tuning = low;
    if close_loop(target, low, &mut diag, SYNTH_TIMEOUT_US) {
        diag.stage = 0;
        set_diag(diag);
        // `VCOTUNING` is 11 bits wide; 0 leaves the cache empty.
        *cached = u16::try_from(low).unwrap_or(0);
        Ok(())
    } else {
        diag.stage = 3;
        set_diag(diag);
        Err(Error::SynthLock)
    }
}

/// Binary-search the open-loop `VCOTUNING` code whose LO count is closest to
/// `target` from below; `None` if the LO counter does not complete.
///
/// Must run with `VCDACCTRL.VCDACEN` set: the DAC then holds the VCO control
/// voltage at `VCDACVAL` (mid-range), so the code found is the one at which the
/// closed loop will settle in the middle of its tuning range. Without it the
/// control voltage floats at whatever the previous lock left on the loop
/// filter, which makes the code depend on radio history (hardware-observed on
/// xG21: an ED sweep before the first TX biased channel 15 by +14 codes, the
/// VCO range logic then stepped `VCAPSEL` 16 -> 13 on every relock, and RX
/// after TX stayed deaf for ACKs until the loop recovered, ~700 us later).
fn search_vco(target: u32, diag: &mut SynthDiag) -> Option<u32> {
    let (mut low, mut high) = (0_u32, VCOTUNING_MAX);
    while low < high {
        let mid = low.midpoint(high);
        // SAFETY: `SYNTH.VCOTUNING`, a radio register.
        unsafe { write(REGS.synth + SYNTH_VCOTUNING, VCAPSEL_DEFAULT | mid) }
        spin_cycles(us_to_cycles(VCO_SETTLE_US));
        let count = lo_count()?;
        diag.count = count;
        if count > target {
            low = mid.strict_add(1);
        } else {
            high = mid;
        }
    }
    Some(low)
}

/// Program `tuning`, start the synthesizer loop and wait up to `timeout_us`
/// for the LO count to settle within `LOCK_TOLERANCE` of `target`.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn close_loop(target: u32, tuning: u32, diag: &mut SynthDiag, timeout_us: u32) -> bool {
    // SAFETY: `SYNTH.VCOTUNING`, a radio register.
    unsafe { write(REGS.synth + SYNTH_VCOTUNING, VCAPSEL_DEFAULT | tuning) }
    // SAFETY: `SYNTH.CMD`, a radio register.
    unsafe { write(REGS.synth + SYNTH_CMD, SYNTH_CMD_START) }
    let deadline = Deadline::after_us(timeout_us);
    loop {
        if let Some(count) = lo_count() {
            diag.count = count;
            if count.abs_diff(target) <= LOCK_TOLERANCE {
                return true;
            }
        }
        if deadline.expired() {
            return false;
        }
    }
}

/// `SYNTH.FREQ` for an O-QPSK channel: `f / f_HFXO * 2^19` (38.4 MHz).
#[inline]
#[must_use = "the word is only computed"]
pub const fn synth_freq(channel: u8) -> Option<u32> {
    if channel < 11 || channel > 26 {
        return None;
    }
    let hz = u64::from(channel.strict_sub(11)).strict_mul(5_000_000).strict_add(2_405_000_000);
    Some(hz.strict_shl(19).strict_div(u64::from(HFXO_HZ)).truncate())
}

/// The highest PA table entry not above `ddbm` (the first entry below the
/// table); the all-zero entry when the build has no PA table. In RAM with
/// the handlers: an ACK takes its PA setting from here in the `TIMER0`
/// handler (`isr_ack::start_ack`), and at `opt-level = 3` the function
/// stays out of line.
#[cfg_attr(ram_isr, unsafe(link_section = ".ram_isr"))]
fn tx_power_entry(ddbm: i16) -> (i16, u8, u16) {
    let first = TX_POWER_IN_RAM.first().copied();
    TX_POWER_IN_RAM.iter().copied().rfind(|entry| entry.0 <= ddbm).or(first).unwrap_or_default()
}

/// `table` as an array of its length.
const fn copied_table<const N: usize>(table: &[(i16, u8, u16)]) -> [(i16, u8, u16); N] {
    let mut copy = [(0, 0, 0); N];
    let mut rest = copy.as_mut_slice();
    let mut source = table;
    while let (Some((slot, tail)), Some((entry, more))) = (rest.split_first_mut(), source.split_first()) {
        *slot = *entry;
        rest = tail;
        source = more;
    }
    copy
}

/// Decode `AGC.RSSI`/`AGC.FRAMERSSI` (`[15:6]`, signed quarter-dBm) into
/// dBm, applying the chip's RSSI adjustment. `None` while invalid (0x8000).
#[inline]
#[must_use = "the RSSI is only decoded"]
pub const fn rssi_from_reg(raw: u32) -> Option<i8> {
    let Some(quarter) = rssi_quarter_dbm(raw) else { return None };
    Some(rssi_adjust(quarter >> 2_u32))
}

/// The raw quarter-dB RSSI of `AGC.RSSI`/`AGC.FRAMERSSI` (`[15:6]`, signed),
/// without the chip's adjustment; `None` while invalid (0x8000).
const fn rssi_quarter_dbm(raw: u32) -> Option<i32> {
    // Sign-extend the 10-bit field.
    let quarter = ((raw << 16_u32) & 0xFFC0_0000).cast_signed() >> 22_u32;
    if quarter == -512_i32 { None } else { Some(quarter) }
}

/// Apply [`RSSI_ADJUST_DBM`] to a raw integer RSSI (AGC or RX trailer byte).
#[inline]
#[must_use = "the RSSI is only computed"]
pub const fn rssi_adjust(raw_dbm: i32) -> i8 {
    let dbm = raw_dbm.saturating_add(i32::from(RSSI_ADJUST_DBM));
    if dbm < -128 {
        i8::MIN
    } else if dbm > 127 {
        i8::MAX
    } else {
        dbm.truncate()
    }
}

/// Linear RSSI→LQI map (-100 dBm → 0, -20 dBm → 255).
#[inline]
#[must_use = "the LQI is only computed"]
pub const fn lqi_from_rssi(rssi: i8) -> u8 {
    let clamped = if rssi < -100 {
        -100
    } else if rssi > -20 {
        -20
    } else {
        rssi
    };
    // 0..=80 above the floor.
    let above = u32::from(clamped.strict_add(100).cast_unsigned());
    above.strict_mul(255).strict_div(80).truncate()
}

/// Whether a received MPDU (without FCS) requests an ACK from this node.
#[inline]
#[must_use = "the decision is only computed"]
pub fn needs_ack(frame: &[u8], filter: &AckFilter) -> bool {
    // FCF, sequence number and destination PAN.
    let Some((&[fcf_low, fcf_high, _, pan_low, pan_high], address)) = frame.split_first_chunk::<5>() else {
        return false;
    };
    let fcf = u16::from_le_bytes([fcf_low, fcf_high]);
    let frame_type = fcf & 0x7;
    if fcf & (1 << 5_u32) == 0 || !(frame_type == 1 || frame_type == 3) {
        return false;
    }
    let dst_pan = u16::from_le_bytes([pan_low, pan_high]);
    let pan_ok = dst_pan == 0xFFFF || filter.pan_id == Some(dst_pan);
    match (fcf >> 10_u32) & 0x3 {
        2 => address.first_chunk::<2>().is_some_and(|&bytes| {
            let short = u16::from_le_bytes(bytes);
            pan_ok && short != 0xFFFF && filter.short_address == Some(short)
        }),
        3 => address
            .first_chunk::<8>()
            .is_some_and(|&bytes| pan_ok && filter.extended_address == Some(u64::from_le_bytes(bytes))),
        _ => false,
    }
}

/// Look for a complete ACK with `sequence` among the queued frames
/// without copying them. An ACK at the head of the queue is consumed;
/// one behind other frames stays queued (and is later dropped by
/// `receive`), so no received frame is lost.
fn find_ack(sequence: u8) -> Option<bool> {
    // SAFETY: BUFC buffer 1's `STATUS`, a radio register.
    let available = unsafe { read(RX_BUF + BUF_STATUS) } & BUF_STATUS_BYTES;
    // SAFETY: its `READOFFSET`.
    let start = unsafe { read(RX_BUF + BUF_READOFFSET) } & BUF_OFFSET_MASK;
    let mut pos = 0_u32;
    while pos < available {
        let offset = start.strict_add(pos);
        let phr = rx_ram_byte(offset) & 0x7F;
        if phr < 5 {
            // Corrupt; `receive` resynchronises.
            return None;
        }
        let needed = buffered_len(phr);
        if pos.strict_add(needed) > available {
            return None;
        }
        let fcf0 = rx_ram_byte(offset.strict_add(1));
        if phr == 5 && fcf0 & 0x07 == 0x02 && rx_ram_byte(offset.strict_add(3)) == sequence {
            if pos == 0 {
                // SAFETY: its `READOFFSET`.
                unsafe { write(RX_BUF + BUF_READOFFSET, start.strict_add(needed) & BUF_OFFSET_MASK) }
            }
            return Some(fcf0 & 0x10 != 0);
        }
        pos = pos.strict_add(needed);
    }
    None
}

/// Bytes FRC stores for a frame whose PHR is `phr` (at least 2): the PHR,
/// the PSDU without its FCS and the trailer.
const fn buffered_len(phr: u8) -> u32 { u32::from(phr.strict_sub(2)).strict_add(1 + RX_TRAILER_BYTES) }

/// The index into `RX_RAM` of BUFC offset `offset`: offsets wrap at the
/// buffer length.
const fn rx_index(offset: u32) -> usize { (offset & (RX_BUF_LEN - 1)).saturating_cast() }

/// The RX buffer byte at BUFC offset `offset`.
fn rx_ram_byte(offset: u32) -> u8 {
    let byte: *const u8 = RX_RAM.0.get().cast::<u8>().wrapping_add(rx_index(offset));
    // SAFETY: `rx_index` keeps the byte inside the buffer; BUFC wrote it
    // before STATUS reported it available.
    unsafe { read_volatile(byte) }
}

/// The `len` bytes of the RX buffer from `offset`, as up to two runs (the
/// buffer is a ring).
#[cfg(feature = "isr-ack")]
fn rx_ram_runs(offset: u32, len: usize) -> [&'static [u8]; 2] {
    let start = rx_index(offset);
    let head_len = len.min(RX_BUF_BYTES.strict_sub(start));
    // Order the copy after the STATUS read that reported the bytes.
    compiler_fence(Ordering::Acquire);
    let base: *const u8 = RX_RAM.0.get().cast::<u8>();
    // SAFETY: the run lies inside the buffer. BUFC wrote these bytes before
    // STATUS reported them, and does not write them again before READOFFSET
    // has passed them, which the caller does after the copy.
    let head = unsafe { from_raw_parts(base.wrapping_add(start), head_len) };
    // SAFETY: as above, for the run from the buffer's start.
    let tail = unsafe { from_raw_parts(base, len.strict_sub(head_len)) };
    [head, tail]
}

/// Run `body`, which scopes the `return` and `?` of a [`radio_op!`] body
/// between the lock and the unlock.
#[cfg(feature = "isr-ack")]
fn run_scoped<R>(body: impl FnOnce() -> R) -> R { body() }

/// The register block of BUFC buffer `index`.
const fn buf(index: u32) -> u32 {
    REGS.bufc.strict_add(REGS.bufc_buf0).strict_add(index.strict_mul(REGS.bufc_buf_stride))
}

/// The bus address BUFC uses for `buffer` (pointers are 32 bits on the chip).
fn bus_address<T>(buffer: *mut T) -> u32 { buffer.expose_provenance().saturating_cast() }

/// Read the 32-bit register at `address`.
///
/// # Safety
///
/// `address` is a word-aligned, readable register or information-page word,
/// and reading it has no side effect the caller does not intend.
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
unsafe fn read(address: u32) -> u32 {
    // SAFETY: the caller's contract.
    unsafe { read_volatile(with_exposed_provenance::<u32>(address.saturating_cast())) }
}

/// Off the target: the register model ([`mock`]).
///
/// # Safety
///
/// None needed; the signature is the target's.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
unsafe fn read(address: u32) -> u32 { mock::read(address) }

/// Write `value` to the 32-bit register at `address`.
///
/// # Safety
///
/// `address` is a word-aligned, writable register, and the write is one the
/// caller intends (registers act on writes).
#[cfg(all(target_arch = "arm", target_os = "none"))]
#[inline]
unsafe fn write(address: u32, value: u32) {
    // SAFETY: the caller's contract.
    unsafe { write_volatile(with_exposed_provenance_mut::<u32>(address.saturating_cast()), value) }
}

/// Off the target: the register model ([`mock`]).
///
/// # Safety
///
/// None needed; the signature is the target's.
#[cfg(not(all(target_arch = "arm", target_os = "none")))]
unsafe fn write(address: u32, value: u32) { mock::write(address, value) }

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::cell::Cell;

    std::thread_local! {
        /// `AGC.RSSI` reads so far ([`late_burst`], [`alternating`]).
        static RSSI_READS: Cell<u32> = const { Cell::new(0) };
    }

    #[test]
    #[cfg(not(feature = "hfxo-39mhz"))]
    fn channel_frequency_words() {
        assert_eq!(synth_freq(15), Some(0x01F9_3555));
        assert_eq!(synth_freq(10), None);
        assert_eq!(synth_freq(27), None);
        assert!(
            matches!((synth_freq(11), synth_freq(26)), (Some(low), Some(high)) if high > low),
            "the word rises with the channel"
        );
    }

    #[test]
    fn tx_power_range_follows_the_pa_table() {
        #[cfg(all(feature = "efr32mg24-pa20", any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz")))]
        assert_eq!(TX_POWER_RANGE_DBM, (-24, 20));
        #[cfg(all(feature = "efr32mg24-pa10", any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz")))]
        assert_eq!(TX_POWER_RANGE_DBM, (-30, 10));
        #[cfg(all(feature = "efr32mg24", not(any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz"))))]
        assert_eq!(TX_POWER_RANGE_DBM, (0, 0));
    }

    #[test]
    fn tx_power_steps_are_stable_and_never_above_the_request() {
        let (min, max) = TX_POWER_RANGE_DBM;
        if (min, max) == (0, 0) {
            assert_eq!(tx_power_step_dbm(10), 0);
            return;
        }
        assert_eq!(tx_power_step_dbm(i8::MIN), min);
        assert_eq!(tx_power_step_dbm(i8::MAX), max);
        let mut steps = 0_usize;
        for dbm in i8::MIN..=i8::MAX {
            let step = tx_power_step_dbm(dbm);
            assert!(step >= min && step <= max, "{dbm} -> {step}");
            if dbm >= min {
                assert!(step <= dbm, "{dbm} -> {step}");
            }
            // The reported step selects the same PA entry again.
            assert_eq!(tx_power_entry(i16::from(step) * 10), tx_power_entry(i16::from(dbm) * 10));
            assert_eq!(tx_power_step_dbm(step), step);
            if step == dbm {
                steps += 1;
            }
        }
        // Every table entry is reachable through its own whole-dBm step.
        assert_eq!(steps, chip::TX_POWER.len());
    }

    #[test]
    #[cfg(all(feature = "efr32mg24-pa20", any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz")))]
    fn xg24_hp_tx_power_steps() {
        // 9.9 dBm is the +10 entry; 19.0 the +19.
        assert_eq!(tx_power_step_dbm(10), 10);
        assert_eq!(tx_power_entry(100).0, 99);
        assert_eq!(tx_power_step_dbm(15), 15);
        assert_eq!(tx_power_entry(150).0, 149);
        assert_eq!(tx_power_step_dbm(0), 0);
        assert_eq!(tx_power_entry(0).0, -2);
        // -10 dBm selects the -15.8 entry.
        assert_eq!(tx_power_step_dbm(-10), -15);
        assert_eq!(tx_power_step_dbm(20), 20);
        assert_eq!(tx_power_step_dbm(-24), -24);
        assert_eq!(tx_power_step_dbm(-25), -24);
    }

    #[test]
    #[cfg(all(feature = "efr32mg24-pa10", any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz")))]
    fn xg24_mp_tx_power_steps() {
        assert_eq!(tx_power_step_dbm(10), 10);
        assert_eq!(tx_power_step_dbm(12), 10);
        assert_eq!(tx_power_step_dbm(5), 5);
        assert_eq!(tx_power_entry(50).0, 49);
        assert_eq!(tx_power_step_dbm(0), 0);
        assert_eq!(tx_power_step_dbm(-30), -30);
        assert_eq!(tx_power_step_dbm(-29), -30);
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_radio_needs_an_explicit_crystal() {
        const { assert!(chip::SUPPORTED == cfg!(any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz"))) };
    }

    #[test]
    #[cfg(all(feature = "efr32mg24", not(any(feature = "hfxo-39mhz", feature = "hfxo-38m4hz"))))]
    fn xg24_without_a_crystal_feature_is_explicitly_unsupported() {
        // No board named the crystal: init must fail before any radio
        // access.
        const { assert!(!chip::SUPPORTED) };
        let token = Token::new();
        assert!(matches!(token.init(), Err(Error::Unsupported)));
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_tables() {
        let table = chip::INIT;
        assert!(table.is_sorted_by(|left, right| left.0 < right.0), "INIT is sorted by address");
        let rac_ctrl = table.iter().find(|entry| entry.0 == 0xB802_0014).map(|entry| entry.1);
        assert!(rac_ctrl.is_some_and(|ctrl| ctrl & (1 << 27_u32) != 0), "SEQCLKDIS must be set");
        assert!(rac_ctrl.is_some_and(|ctrl| ctrl & (1 << 26_u32) == 0), "CPUWAITDIS would stall the RSM");
        // Never taken from RAIL: boot-locked RFLOCK0, sequencer scratch,
        // interrupt enables, the per-channel SRC/mixer pair and FREQ/CHSP.
        for reg in [
            0xB802_07F8,
            0xB802_0044,
            0xB802_0048,
            0xB802_004C,
            0xB802_0050,
            0xB802_0020,
            0xB800_406C,
            0xB801_411C,
            0xB801_413C,
            0xB801_8034,
            0xB801_8044,
        ] {
            assert!(table.iter().all(|entry| entry.0 != reg), "{reg:#x} in INIT");
        }
        for state in [&chip::IDLE, &chip::RX, &chip::TX] {
            for &reg in state.regs {
                assert!(table.iter().all(|entry| entry.0 != reg), "{reg:#x} in INIT and a state");
            }
        }
        assert_eq!(chip::LAYOUT.bufc, 0xBA00_0000);
        assert!(chip::TX_POWER.is_sorted_by(|left, right| left.0 < right.0), "TX_POWER is sorted by level");
    }

    /// The value `INIT` programs into the register at `address`.
    #[cfg(feature = "efr32mg24")]
    fn init_value(address: u32) -> Option<u32> {
        chip::INIT.iter().find(|entry| entry.0 == address).map(|entry| entry.1)
    }

    #[test]
    #[cfg(all(feature = "efr32mg24", feature = "gsdk450-agc"))]
    fn xg24_38m4_phy_falls_back_to_the_gsdk_words() {
        // GSDK 4.5.0 (stock Dongle-M EmberZNet 7.4.5, `gsdk450-agc`): the
        // words of the first hardware run on a Dongle-PMG24.
        assert_eq!(init_value(0xB800_C030), Some(0xF800_0FA0), "AGC.CTRL4");
        assert_eq!(init_value(0xB800_C054), Some(0x0030_3151), "AGC.GAINRANGE");
        let lnamixtrim4 = init_value(0xB802_0110);
        assert_eq!(lnamixtrim4.map(|value| value & !0x000F_FF00), Some(0x3100_0002), "RAC.LNAMIXTRIM4");
        #[cfg(feature = "efr32mg24-pa20")]
        assert_eq!(lnamixtrim4, Some(0x3109_E702));
        #[cfg(feature = "efr32mg24-pa10")]
        assert_eq!(lnamixtrim4, Some(0x3109_2402));
        assert_eq!(init_value(0xB800_C02C), Some(0x5140_7543), "AGC.CTRL3");
        assert_eq!(init_value(0xB800_C06C), Some(0x0000_0740), "AGC.GAINSTEPLIM0");
    }

    #[test]
    #[cfg(all(feature = "efr32mg24", not(feature = "hfxo-39mhz"), not(feature = "gsdk450-agc")))]
    fn xg24_38m4_phy_is_the_stock_pmg24_one() {
        // The SDK 2026.6 / stock EmberZNet 9.1 (Dongle-PMG24) values of the
        // three words that changed since GSDK 4.5.0: the default.
        assert_eq!(init_value(0xB800_C030), Some(0xF800_07D0), "AGC.CTRL4");
        assert_eq!(init_value(0xB800_C054), Some(0x0030_2251), "AGC.GAINRANGE");
        let lnamixtrim4 = init_value(0xB802_0110);
        // The PHY's bits; the kept bits stay the captured die's.
        assert_eq!(lnamixtrim4.map(|value| value & !0x000F_FF00), Some(0x4100_0002), "RAC.LNAMIXTRIM4");
        #[cfg(feature = "efr32mg24-pa20")]
        assert_eq!(lnamixtrim4, Some(0x4109_E702));
        #[cfg(feature = "efr32mg24-pa10")]
        assert_eq!(lnamixtrim4, Some(0x4109_2402));
        // Unchanged words around them.
        assert_eq!(init_value(0xB800_C02C), Some(0x5140_7543), "AGC.CTRL3");
        assert_eq!(init_value(0xB800_C06C), Some(0x0000_0740), "AGC.GAINSTEPLIM0");
    }

    #[test]
    #[cfg(all(feature = "efr32mg24", feature = "hfxo-39mhz"))]
    fn xg24_39mhz_phy_keeps_the_captured_values() {
        assert_eq!(init_value(0xB800_C030), Some(0xF800_0FA0), "AGC.CTRL4");
        assert_eq!(init_value(0xB800_C054), Some(0x0030_3151), "AGC.GAINRANGE");
        #[cfg(feature = "efr32mg24-pa20")]
        assert_eq!(init_value(0xB802_0110), Some(0x3109_E702), "RAC.LNAMIXTRIM4");
        #[cfg(feature = "efr32mg24-pa10")]
        assert_eq!(init_value(0xB802_0110), Some(0x3109_2402), "RAC.LNAMIXTRIM4");
    }

    #[test]
    #[cfg(feature = "efr32mg24-pa20")]
    fn xg24_hp_power_table() {
        // RAIL_SetTxPowerDbm(0 / 100 / 200) on the BRD4187A: raw levels 10,
        // 36 and 164 (slice 1/3/11).
        assert_eq!(tx_power_entry(0), (-2, 0xD6, 0x10A0));
        assert_eq!(tx_power_entry(100), (99, 0xD5, 0x3060));
        assert_eq!(tx_power_entry(200), (200, 0xD1, 0xB0E0));
        assert_eq!(tx_power_entry(300).0, 200);
        assert_eq!(tx_power_entry(-1000).0, -249);
    }

    #[test]
    #[cfg(feature = "efr32mg24-pa10")]
    fn xg24_mp_power_table() {
        // RAIL_SetTxPowerDbm(0 / 50 / 100) on the EK2703A: raw levels 10,
        // 21 and 79.
        assert_eq!(tx_power_entry(0), (-2, 0x1A, 0x888));
        assert_eq!(tx_power_entry(50), (49, 0x26, 0x888));
        assert_eq!(tx_power_entry(100), (100, 0x64, 0x666));
        assert_eq!(tx_power_entry(200).0, 100);
        assert_eq!(tx_power_entry(-1000).0, -300);
        // MP: no DEVINFO IR word, no 20 dBm path.
        const { assert!(!chip::DEVINFO_IRCAL_APPLIES) };
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_channel_words_match_rail() {
        // RAIL's SRCRATIO2 / DIGMIXFREQ on channels 11..=26 at 39 MHz
        // (BRD4187A, capture cap4); the expressions used for 38.4 MHz must
        // reproduce every one of them.
        const SRC: [u16; 16] = [
            0x3C29, 0x3C49, 0x3C69, 0x3C89, 0x3CA9, 0x3CC9, 0x3CE9, 0x3D09, 0x3D29, 0x3D49, 0x3D69, 0x3D89, 0x3DA9,
            0x3DC9, 0x3DE9, 0x3E09,
        ];
        const MIX: [u32; 16] = [
            0x254F8, 0x253BB, 0x2527F, 0x25145, 0x2500C, 0x24ED4, 0x24D9E, 0x24C69, 0x24B35, 0x24A02, 0x248D1, 0x247A1,
            0x24672, 0x24544, 0x24418, 0x242ED,
        ];
        // 39 MHz PHY: IFFREQ 0x47F1, src2Denominator 40 MHz, DEC0 = 2 (4).
        assert_eq!(chip::channel_words(39_000_000, 0x47F1, 40_000_000, 4), (SRC, MIX));
        // 38.4 MHz PHY: GSDK's (and the stock Dongle-M image's) channel-11
        // words come back, and the columns move with the LO.
        let (src, mix) = chip::channel_words(38_400_000, 0x4911, 60_000_000, 3);
        assert_eq!((src.first(), mix.first()), (Some(&0x281B), Some(&0x1BFBB)));
        assert!(src.is_sorted_by(|left, right| left < right), "SRCRATIO2 rises with the channel");
        assert!(mix.is_sorted_by(|left, right| left > right), "DIGMIXFREQ falls with the channel");
        // Spot values (channels 15, 20, 26) as computed for the Dongle-M.
        assert_eq!((src.get(4), mix.get(4)), (Some(&0x2871), Some(&0x1BC0B)));
        assert_eq!((src.get(9), mix.get(9)), (Some(&0x28DB), Some(&0x1B783)));
        assert_eq!((src.get(15), mix.get(15)), (Some(&0x295B), Some(&0x1B233)));
    }

    #[test]
    #[cfg(all(feature = "efr32mg24", feature = "hfxo-39mhz"))]
    fn xg24_39mhz_channel_words() {
        // SYNTH.FREQ RAIL programmed on channels 11, 15 and 26. RAIL rounds
        // to nearest, the shared driver truncates: at most one LSB (74 Hz).
        for (channel, rail) in [(11, 0x01ED_5555_u32), (15, 0x01F1_6F97), (26, 0x01FC_B7CB)] {
            assert!(
                synth_freq(channel).is_some_and(|word| word.abs_diff(rail) <= 1),
                "channel {channel}: {:?} against RAIL's {rail:#x}",
                synth_freq(channel)
            );
        }
    }

    #[test]
    fn vco_codes_age_with_the_die_temperature() {
        // 25.00 °C: unchanged, within 4.99 °C either way, then stale.
        assert!(!vco_codes_stale(2_500, 2_500));
        assert!(!vco_codes_stale(2_500, 2_999));
        assert!(!vco_codes_stale(2_500, 2_001));
        assert!(vco_codes_stale(2_500, 3_000));
        assert!(vco_codes_stale(2_500, 2_000));
        // A cold start far below the first reading, and the extremes.
        assert!(vco_codes_stale(-27_315, 2_500));
        assert!(vco_codes_stale(i16::MIN, i16::MAX));
    }

    #[test]
    fn codes_found_before_the_first_temperature_reading_are_kept() {
        // The radio started before the sensor's first conversion: no
        // stamps. The first reading stamps each direction on its next
        // warm-up and drops nothing (EMU_TEMP's 0 K is never a reading).
        let mut fcal = [[0x1234_u16, 0x5678]; 16];
        let mut stamps = [None; 2];
        age_vco_direction(&mut fcal, &mut stamps, 0, 2_500);
        assert_eq!(stamps, [Some(2_500), None]);
        age_vco_direction(&mut fcal, &mut stamps, 1, 2_600);
        assert_eq!(stamps, [Some(2_500), Some(2_600)]);
        assert!(fcal.iter().all(|&codes| codes == [0x1234, 0x5678]));
        // From then on the codes age as usual.
        age_vco_direction(&mut fcal, &mut stamps, 0, 3_000);
        assert!(fcal.iter().all(|&[rx, tx]| rx == 0 && tx == 0x5678));
    }

    #[test]
    fn rx_ageing_leaves_the_tx_codes_for_the_imm_ack() {
        let mut fcal = [[0x1234_u16, 0x5678]; 16];
        let mut stamps = [Some(2_500_i16); 2];
        // An RX warm-up 5 °C later: the RX codes go, the TX codes the
        // interrupt's Imm-Ack uses stay.
        age_vco_direction(&mut fcal, &mut stamps, 0, 3_000);
        assert!(fcal.iter().all(|&[rx, tx]| rx == 0 && tx == 0x5678));
        assert_eq!(stamps, [Some(3_000), Some(2_500)]);
        // The task's own TX ages the TX codes.
        age_vco_direction(&mut fcal, &mut stamps, 1, 3_000);
        assert!(fcal.iter().all(|&[rx, tx]| rx == 0 && tx == 0));
        assert_eq!(stamps, [Some(3_000), Some(3_000)]);
        // Within 5 °C nothing is dropped.
        fcal = [[0x1111, 0x2222]; 16];
        age_vco_direction(&mut fcal, &mut stamps, 0, 3_499);
        age_vco_direction(&mut fcal, &mut stamps, 1, 2_501);
        assert!(fcal.iter().all(|&codes| codes == [0x1111, 0x2222]));
        // An unknown direction changes nothing.
        age_vco_direction(&mut fcal, &mut stamps, 2, -27_315);
        assert!(fcal.iter().all(|&codes| codes == [0x1111, 0x2222]));
        assert_eq!(stamps, [Some(3_000), Some(3_000)]);
    }

    #[test]
    fn rssi_decoding() {
        assert_eq!(rssi_from_reg(0x8000), None);
        // Raw -56 / -29 dBm; RAIL reports these as -106 / -79 dBm on xG22
        // (hardware ground truth, RAIL_GetRssi on the same kit).
        assert_eq!(rssi_from_reg(0xC800), Some(-56 + RSSI_ADJUST_DBM));
        assert_eq!(rssi_from_reg(0xE380), Some(-29 + RSSI_ADJUST_DBM));
        assert_eq!(rssi_adjust(-128), -128);
    }

    #[test]
    fn lqi_is_monotonic_and_clamped() {
        assert_eq!(lqi_from_rssi(-120), 0);
        assert_eq!(lqi_from_rssi(0), 255);
        assert!(lqi_from_rssi(-60) > lqi_from_rssi(-80));
    }

    #[test]
    fn ack_decision() {
        let filter = AckFilter {
            pan_id:           Some(0x5A3C),
            short_address:    Some(0x1234),
            extended_address: Some(0x0102_0304_0506_0708),
        };
        // Data, ack-req, PAN-compressed, short dst/src.
        let to_me = [0x61, 0x88, 0x07, 0x3C, 0x5A, 0x34, 0x12, 0x00, 0x00];
        assert!(needs_ack(&to_me, &filter));
        let to_other = [0x61, 0x88, 0x07, 0x3C, 0x5A, 0x35, 0x12, 0x00, 0x00];
        assert!(!needs_ack(&to_other, &filter));
        let no_ack_req = [0x41, 0x88, 0x07, 0x3C, 0x5A, 0x34, 0x12, 0x00, 0x00];
        assert!(!needs_ack(&no_ack_req, &filter));
        let broadcast = [0x61, 0x88, 0x07, 0x3C, 0x5A, 0xFF, 0xFF, 0x00, 0x00];
        assert!(!needs_ack(&broadcast, &filter));
        // Association response to our extended address (command frame).
        let [b0, b1, b2, b3, b4, b5, b6, b7] = 0x0102_0304_0506_0708_u64.to_le_bytes();
        let ext = [0x63, 0xCC, 0x00, 0x3C, 0x5A, b0, b1, b2, b3, b4, b5, b6, b7];
        assert!(needs_ack(&ext, &filter));
    }

    #[test]
    #[cfg(not(feature = "hfxo-39mhz"))]
    fn locnt_target_matches_rail_reference() {
        // xG22 channel 15 snapshots: RX LOCNTTARGET 0xFCB, TX (CW) 0xFC9.
        let freq = synth_freq(15);
        assert_eq!(freq, Some(0x01F9_3555));
        assert_eq!(freq.map(|word| locnt_target(word, 0x0010_4911, true)), Some(0xFCB));
        assert_eq!(freq.map(|word| locnt_target(word, 0x0010_4911, false)), Some(0xFC9));
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn xg24_frc_runs_its_low_power_mode_as_without_pti() {
        // RAIL's sequencer sets FRC.CTRL.LPMODEDIS only while PTI sniffs; the
        // stock NCP has no PTI, so the PHY's value stays. `keep-lpmodedis`:
        // the BRD4187A capture's value (PTI on).
        if cfg!(feature = "keep-lpmodedis") {
            assert_eq!(init_value(0xB800_4048), Some(0x0304_07A0), "FRC.CTRL as captured");
        } else {
            assert_eq!(init_value(0xB800_4048), Some(0x0300_07A0), "FRC.CTRL");
            assert!(init_value(0xB800_4048).is_some_and(|ctrl| ctrl & (1 << 18_u32) == 0), "LPMODEDIS clear");
        }
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn ir_calibration_word_follows_rail() {
        // Programmed die: the first word (both are equal on the captured die).
        assert_eq!(chip::ircal_word(0x80FB_FFEF, 0x80FB_FFEF), 0x80FB_FFEF);
        assert_eq!(chip::ircal_word(0x1111_1111, 0x2222_2222), 0x1111_1111);
        // First word erased or 0: the second.
        assert_eq!(chip::ircal_word(u32::MAX, 0x2222_2222), 0x2222_2222);
        assert_eq!(chip::ircal_word(0, 0x2222_2222), 0x2222_2222);
        // Second erased: the first; both erased: no correction.
        assert_eq!(chip::ircal_word(0x1111_1111, u32::MAX), 0x1111_1111);
        assert_eq!(chip::ircal_word(u32::MAX, u32::MAX), 0);
    }

    #[test]
    #[cfg(feature = "efr32mg24-pa20")]
    fn program_phy_writes_rail_s_ir_word() {
        mock::reset();
        mock::preset(0x0FE0_8248, 0);
        mock::preset(0x0FE0_824C, 0x80FB_FFEF);
        program_phy();
        for register in [chip::MODEM_IRCALCOEFWR0, chip::MODEM_IRCALCOEFWR1] {
            // The table's word, then RAIL's DEVINFO choice over it.
            assert_eq!(mock::writes_to(register).last(), Some(&0x80FB_FFEF));
            assert_eq!(mock::value(register), 0x80FB_FFEF);
        }
        mock::reset();
        mock::preset(0x0FE0_8248, u32::MAX);
        mock::preset(0x0FE0_824C, u32::MAX);
        program_phy();
        assert_eq!(mock::value(chip::MODEM_IRCALCOEFWR0), 0, "no factory word: no correction, as RAIL");
    }

    #[test]
    #[cfg(feature = "efr32mg24-pa20")]
    fn hp_power_takes_rail_s_devinfo_levels_and_ramp() {
        const RAMPLEV: u32 = 0xB801_40DC;
        const RAMPCTRL: u32 = 0xB801_40D8;
        const PACTRL: u32 = 0xB802_01C8;
        mock::reset();
        mock::preset(0x0FE0_8000, 0x0B19_29A7);
        mock::preset(0x0FE0_8250, 0xD5D5_D5D6);
        mock::preset(0x0FE0_8254, 0xD3D3_D4D5);
        mock::preset(0x0FE0_8258, 0xD0D1_D2D2);
        // Slice 3: the DEVINFO byte, not the table's.
        chip::write_tx_power(0xAA, 0x3060);
        assert_eq!(mock::value(RAMPLEV), 0x00D5_D5D5);
        assert_eq!(mock::value(RAMPCTRL), 0x555, "RAIL's 10 us ramp");
        assert_eq!(mock::value(PACTRL), 0x3060);
        // Slice 11.
        chip::write_tx_power(0xAA, 0xB0E0);
        assert_eq!(mock::value(RAMPLEV), 0x00D1_D1D1);
        // DEVINFO revision below 5: RAIL's built-in level 0xC8 for every
        // slice, not the table's captured bytes.
        mock::preset(0x0FE0_8000, 0x0419_29A7);
        chip::write_tx_power(0xD4, 0x3060);
        assert_eq!(mock::value(RAMPLEV), 0x00C8_C8C8);
        chip::write_tx_power(0xD1, 0xB0E0);
        assert_eq!(mock::value(RAMPLEV), 0x00C8_C8C8);
        assert_eq!(mock::value(RAMPCTRL), 0x555, "the same ramp rate at 0xC8");
        // An erased table likewise.
        mock::preset(0x0FE0_8000, 0x0B19_29A7);
        mock::preset(0x0FE0_8250, u32::MAX);
        chip::write_tx_power(0xD3, 0x3060);
        assert_eq!(mock::value(RAMPLEV), 0x00C8_C8C8);
        // Every RAMPCTRL write is RAIL's 0x555.
        assert!(mock::writes_to(RAMPCTRL).iter().all(|&rate| rate == 0x555));
    }

    #[test]
    fn crystal_takes_rail_s_tx_setting_while_transmitting() {
        const HFXO_TXCFG: u32 = 0x4A00_4030;
        mock::reset();
        mock::preset(HFXO_TXCFG, 0x0000_532F);
        apply_state(&chip::TX);
        let tx = mock::value(HFXO_TXCFG);
        apply_state(&chip::RX);
        let rx = mock::value(HFXO_TXCFG);
        apply_state(&chip::TX);
        chip::tx_done();
        let done = mock::value(HFXO_TXCFG);
        apply_state(&chip::IDLE);
        let idle = mock::value(HFXO_TXCFG);
        if cfg!(any(feature = "efr32mg24-pa10", feature = "no-hfxo-tx")) {
            // The MP PA's sequencer never touches it; `no-hfxo-tx` neither.
            assert_eq!(mock::writes_to(HFXO_TXCFG), []);
            assert_eq!((tx, rx, done, idle), (0x532F, 0x532F, 0x532F, 0x532F));
        } else {
            // Bits [10:8]: 7 in TX, 3 otherwise; the die's other bits kept.
            assert_eq!((tx, rx, done, idle), (0x572F, 0x532F, 0x532F, 0x532F));
            // Only a change is written.
            assert_eq!(mock::writes_to(HFXO_TXCFG), [0x572F, 0x532F, 0x572F, 0x532F]);
        }
    }

    /// A DC estimate word (`I[14:0]`, `Q[29:15]`).
    const fn dcesti(in_phase: i32, quadrature: i32) -> u32 {
        (in_phase.cast_unsigned() & 0x7FFF) | ((quadrature.cast_unsigned() & 0x7FFF) << 15_u32)
    }

    /// `MODEM.DCESTI` of a PGA whose DC falls by 100 (I) and 80 (Q) per
    /// offset code and crosses zero at codes 34 and 29.
    fn linear_pga(address: u32, stored: u32) -> u32 {
        if address != 0xB801_4118 {
            return stored;
        }
        let pgacal = mock::value(0xB802_014C);
        let in_phase = (pgacal & 0x3F).cast_signed();
        let quadrature = ((pgacal >> 8_u32) & 0x3F).cast_signed();
        dcesti(in_phase.strict_sub(34).strict_mul(-100), quadrature.strict_sub(29).strict_mul(-80))
    }

    /// `MODEM.DCESTI` that does not follow the offset code.
    const fn stuck_pga(address: u32, stored: u32) -> u32 { if address == 0xB801_4118 { 0x0123_4567 } else { stored } }

    /// The RX state's registers the PGA calibration overrides.
    fn rx_state_for_pga_cal() {
        mock::reset();
        for (address, value) in [
            (0xB802_014C, 0x0000_1F22),
            (0xB801_4110, 0x0005_1E33),
            (0xB802_00B4, 0x0E20_0000),
            (0xB802_01A0, 0x0000_1400),
            (0xB802_01A4, 0x3FFF_0000),
            (0xB802_0160, 0x0000_000F),
            (0xB802_0164, 0x0000_0002),
            (0xB800_C020, 0x0129_3214),
        ] {
            mock::preset(address, value);
        }
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn pga_offset_codes_are_rail_s_interpolation() {
        // Zero crossing at 34 (I) and 29 (Q): the codes, a quarter code up
        // and rounded down.
        let (low, high) = (dcesti(1800, 1040), dcesti(-1400, -1520));
        assert_eq!(chip::pga_offset_code(low, high, 0), Some(34));
        assert_eq!(chip::pga_offset_code(low, high, 15), Some(29));
        assert_eq!(chip::pgacal_word(low, high), Some(0x1D22));
        // A rising or flat estimate is not RAIL's case.
        assert_eq!(chip::pga_offset_code(high, low, 0), None);
        assert_eq!(chip::pgacal_word(low, low), None);
        // A crossing outside the codes saturates: refused.
        assert_eq!(chip::pgacal_word(dcesti(9000, 1040), dcesti(6000, -1520)), None);
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn pga_calibration_applies_only_an_interpolated_crossing() {
        // Zero crossing at 47 (I): inside the measured codes, applied.
        let inside = chip::pgacal_word(dcesti(3100, 1040), dcesti(-100, -1520));
        assert_eq!(inside.map(|word| word & 0x3F), Some(47));
        // At 50 (I) the estimate never changes sign between codes 16 and 48:
        // RAIL would extrapolate, the driver keeps the table's word.
        assert_eq!(chip::pgacal_word(dcesti(3400, 1040), dcesti(200, -1520)), None);
        // Below code 16 likewise (Q here).
        assert_eq!(chip::pgacal_word(dcesti(1800, -200), dcesti(-1400, -2760)), None);
        // An estimate that barely follows the code (15 LSB over 32 codes) is
        // noise: refused; 16 LSB is taken.
        assert_eq!(chip::pgacal_word(dcesti(8, 1040), dcesti(-7, -1520)), None);
        assert!(chip::pgacal_word(dcesti(8, 1040), dcesti(-8, -1520)).is_some());
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn pga_calibration_is_rail_s_sequence() {
        rx_state_for_pga_cal();
        mock::hook(linear_pga);
        chip::pga_calibrate();
        assert_eq!(mock::value(0xB802_014C), 0x1D22, "the measured offsets");
        assert_eq!(mock::writes_to(0xB802_014C), [0x3030, 0x1010, 0x2020, 0x1D22]);
        // Fixed gain and both paths' bit 6 during it, the RX values after.
        assert_eq!(mock::writes_to(0xB802_01A0), [0x1457]);
        assert_eq!(mock::writes_to(0xB802_01A4), [0x3FFF_3FFF]);
        assert_eq!(mock::writes_to(0xB802_1160), [0x40]);
        assert_eq!(mock::writes_to(0xB802_2160), [0x40]);
        assert_eq!(mock::writes_to(0xB802_10B4), [0x0E38_0000]);
        // The estimate is frozen for each of the two reads.
        assert_eq!(mock::writes_to(0xB801_5110), [0x8, 0x8]);
        assert_eq!(mock::writes_to(0xB801_6110), [0x8, 0x8]);
        for (address, value) in [
            (0xB801_4110, 0x0005_1E33),
            (0xB802_00B4, 0x0E20_0000),
            (0xB802_01A0, 0x0000_1400),
            (0xB802_01A4, 0x3FFF_0000),
            (0xB802_0160, 0x0000_000F),
            (0xB802_0164, 0x0000_0002),
            (0xB800_C020, 0x0129_3214),
        ] {
            assert_eq!(mock::value(address), value, "{address:#x} restored");
        }
        // The paths and gain are set before the estimates, and the driver's
        // settling, estimate and freeze times (one microsecond per unit of
        // RAIL's delay loop) elapse between the writes that bound them.
        let order = mock::writes();
        let first_estimate = order.iter().position(|write| write.0 == 0xB802_014C);
        let set_up = order.iter().position(|write| write.0 == 0xB802_1164);
        assert!(set_up < first_estimate, "paths and gain before the estimates");
        let time_of = |address: u32, nth: usize| {
            order.iter().filter(|write| write.0 == address).nth(nth).map_or(0, |write| write.2)
        };
        let elapsed = |from: u32, to: u32| to.wrapping_sub(from);
        // Settling: from the last path write to the estimator's set-up.
        assert!(elapsed(time_of(0xB802_1164, 0), time_of(0xB802_20B4, 0)) >= us_to_cycles(chip::PGACAL_SETTLE_US));
        for code in 0_usize..2 {
            // Estimate: from releasing the DC reset to freezing the estimate.
            let released = time_of(0xB802_20B4, code.strict_add(1));
            let frozen = time_of(0xB801_5110, code);
            assert!(elapsed(released, frozen) >= us_to_cycles(chip::PGACAL_ESTIMATE_US), "estimate {code}");
            // Freeze: from freezing to releasing it (the read lies between).
            let thawed = time_of(0xB801_6110, code);
            assert!(elapsed(frozen, thawed) >= us_to_cycles(chip::PGACAL_FREEZE_US), "freeze {code}");
        }
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn failed_pga_calibration_keeps_the_previous_offsets() {
        rx_state_for_pga_cal();
        mock::hook(stuck_pga);
        chip::pga_calibrate();
        assert_eq!(mock::value(0xB802_014C), 0x1F22);
        assert_eq!(mock::value(0xB802_01A0), 0x1400);
        assert_eq!(mock::value(0xB802_00B4), 0x0E20_0000);
    }

    /// The `AGC.RSSI` word of `dbm` (after the chip's adjustment).
    fn rssi_word(dbm: i32) -> u32 {
        (dbm.strict_sub(i32::from(RSSI_ADJUST_DBM)).strict_mul(4).cast_unsigned() << 6_u32) & 0xFFC0
    }

    /// `AGC.RSSI`: -100 dBm for 96 reads (96 us of the test clock), then
    /// -50 dBm: a frame starting in the last quarter of a CCA window.
    fn late_burst(address: u32, stored: u32) -> u32 {
        if address != 0xB800_C018 {
            return stored;
        }
        let reads = RSSI_READS.get();
        RSSI_READS.set(reads.strict_add(1));
        rssi_word(if reads < 96 { -100 } else { -50 })
    }

    /// `AGC.RSSI`: -60 and -70 dBm in turn.
    fn alternating(address: u32, stored: u32) -> u32 {
        if address != 0xB800_C018 {
            return stored;
        }
        let reads = RSSI_READS.get();
        RSSI_READS.set(reads.strict_add(1));
        rssi_word(if reads & 1 == 0 { -60 } else { -70 })
    }

    /// `AGC.RSSI`: -60 dBm throughout.
    fn steady(address: u32, stored: u32) -> u32 { if address == 0xB800_C018 { rssi_word(-60) } else { stored } }

    /// `AGC.RSSI`: invalid (0x8000).
    const fn invalid(address: u32, stored: u32) -> u32 { if address == 0xB800_C018 { 0x8000 } else { stored } }

    #[test]
    fn quarter_db_powers_are_one_decade() {
        assert_eq!(QUARTER_DB_POWER.first(), Some(&0x0001_0000));
        assert_eq!(QUARTER_DB_POWER.get(1), Some(&61_870), "-0.25 dB");
        assert_eq!(QUARTER_DB_POWER.get(12), Some(&32_846), "-3 dB");
        assert_eq!(QUARTER_DB_POWER.get(20), Some(&20_724), "-5 dB");
        assert_eq!(QUARTER_DB_POWER.last(), Some(&6_942), "-9.75 dB");
        // One more quarter dB is a tenth of the reference.
        let next = QUARTER_DB_POWER.last().map(|&last| u64::from(last).strict_mul(QUARTER_DB_RATIO_Q32) >> 32_u32);
        assert_eq!(next, Some(6_553));
        assert_eq!(attenuate(POWER_UNIT, 40), 6_553, "-10 dB");
        assert_eq!(attenuate(POWER_UNIT, 92), 328, "-23 dB");
        assert_eq!(attenuate(POWER_UNIT, 800), 0, "-200 dB");
    }

    #[test]
    fn energy_mean_is_the_mean_power() {
        let mut energy = EnergyMean::default();
        assert_eq!(energy.mean(), None);
        energy.add(-240);
        assert_eq!(energy.mean(), Some(-240_i32), "one reading");
        // -60 and -70 dBm (quarter-dB): 10 log10((1 + 0.1) / 2) = -2.6 dB
        // below -60 dBm, whichever comes first.
        let mut rising = EnergyMean::default();
        rising.add(-280);
        rising.add(-240);
        let mut falling = EnergyMean::default();
        falling.add(-240);
        falling.add(-280);
        assert_eq!(rising.mean(), Some(-251_i32));
        assert_eq!(falling.mean(), Some(-251_i32));
        // A quarter of the readings at -50 dBm over -100 dBm: -56 dBm, 44 dB
        // above their mean in dB.
        let mut burst = EnergyMean::default();
        for reading in 0_u32..128 {
            burst.add(if reading < 96 { -400 } else { -200 });
        }
        assert_eq!(burst.mean(), Some(-225_i32));
    }

    #[test]
    fn cca_judges_the_energy_of_its_window() {
        mock::reset();
        RSSI_READS.set(0);
        mock::hook(late_burst);
        // A -50 dBm frame starting in the last quarter of the 128 us window
        // over a -100 dBm floor: its energy share is -56 dBm, busy at the
        // default -75 dBm threshold (the mean of the dB values, about
        // -87.5 dBm, would call it clear); its peak is -50 dBm.
        let judged = cca_rssi(CCA_US);
        if cfg!(feature = "peak-cca") {
            assert_eq!(judged, Some(-50));
        } else {
            assert!(judged.is_some_and(|dbm| (-58..=-55).contains(&dbm)), "{judged:?}");
        }
        assert!(judged.is_some_and(|dbm| dbm >= DEFAULT_CCA_THRESHOLD_DBM), "busy");
        RSSI_READS.set(0);
        mock::hook(alternating);
        assert_eq!(cca_rssi(CCA_US), Some(if cfg!(feature = "peak-cca") { -60 } else { -63 }));
        mock::hook(steady);
        assert_eq!(cca_rssi(CCA_US), Some(-60));
        mock::hook(invalid);
        assert_eq!(cca_rssi(CCA_US), None);
    }

    /// `RAC.STATUS` in `RXFRAME` and `AGC.RSSI` at -100 dBm: a weak frame
    /// is arriving.
    fn weak_frame_arriving(address: u32, stored: u32) -> u32 {
        if address == REGS.rac + RAC_STATUS {
            3 << 24_u32
        } else if address == 0xB800_C018 {
            rssi_word(-100)
        } else {
            stored
        }
    }

    /// `AGC.RSSI` at -100 dBm; `RAC.STATUS` reaches `RXFRAME` (a sync word)
    /// after the first reading of the window.
    fn sync_inside_the_window(address: u32, stored: u32) -> u32 {
        if address == 0xB800_C018 {
            RSSI_READS.set(RSSI_READS.get().strict_add(1));
            rssi_word(-100)
        } else if address == REGS.rac + RAC_STATUS && RSSI_READS.get() > 0 {
            3 << 24_u32
        } else if address == REGS.rac + RAC_STATUS {
            2 << 24_u32
        } else {
            stored
        }
    }

    /// `AGC.RSSI` at -100 dBm, `RAC.STATUS` in `RXSEARCH`: a quiet channel.
    fn quiet_search(address: u32, stored: u32) -> u32 {
        if address == REGS.rac + RAC_STATUS {
            2 << 24_u32
        } else if address == 0xB800_C018 {
            rssi_word(-100)
        } else {
            stored
        }
    }

    #[test]
    fn cca_is_busy_while_a_frame_is_arriving() {
        // RAIL's CSMA: busy while the radio is actively receiving, whatever
        // the energy. A -100 dBm frame past its sync word is not cut off.
        mock::reset();
        mock::hook(weak_frame_arriving);
        assert_eq!(cca_window(DEFAULT_CCA_THRESHOLD_DBM), Some(false));
        // A sync word inside the window: busy at its end.
        mock::reset();
        RSSI_READS.set(0);
        mock::hook(sync_inside_the_window);
        assert_eq!(cca_window(DEFAULT_CCA_THRESHOLD_DBM), Some(false));
        // The same energy while searching: clear.
        mock::reset();
        mock::hook(quiet_search);
        assert_eq!(cca_window(DEFAULT_CCA_THRESHOLD_DBM), Some(true));
        // Energy at the threshold while searching: busy, as before.
        mock::hook(steady);
        assert_eq!(cca_window(-60), Some(false));
        assert_eq!(cca_window(-59), Some(true));
        // No reading: undecided.
        mock::hook(invalid);
        assert_eq!(cca_window(DEFAULT_CCA_THRESHOLD_DBM), None);
    }

    #[test]
    #[cfg(feature = "efr32mg24-pa20")]
    fn whole_dbm_requests_select_rail_s_pa_settings() {
        // RAIL_SetTxPowerDbm's PACTRL for each whole dBm from -15 to +20
        // (`setPower` sweep on the BRD4187A, `captures/xg24-brd4187a` cap2).
        const RAIL: [u16; 36] = [
            0x1020, 0x1020, 0x1020, 0x1020, 0x1020, 0x1020, 0x1020, 0x1020, 0x1040, 0x1050, 0x1050, 0x1060, 0x1070,
            0x1080, 0x1090, 0x10A0, 0x10C0, 0x10D0, 0x10F0, 0x2020, 0x2040, 0x2070, 0x2090, 0x20C0, 0x3020, 0x3060,
            0x30A0, 0x30E0, 0x4080, 0x5010, 0x5080, 0x6010, 0x7060, 0x80E0, 0xA060, 0xB0E0,
        ];
        for (dbm, &pactrl) in (-15_i16..=20).zip(RAIL.iter()) {
            assert_eq!(tx_power_entry(dbm.strict_mul(10)).2, pactrl, "{dbm} dBm");
        }
    }

    #[test]
    fn a_receiver_left_on_recalibrates_after_a_temperature_change() {
        // RAIL's CAL_NEEDED with this driver's 5 °C threshold, only for a
        // receiver that is on.
        assert!(!rx_recal_due(true, 2_000, 2_499));
        assert!(rx_recal_due(true, 2_000, 2_500));
        assert!(rx_recal_due(true, 2_000, 1_500));
        assert!(!rx_recal_due(false, 2_000, 4_000));
        // The restart ages the RX codes with the temperature that made it
        // due: re-stamped, so the next check with that reading is not due.
        let mut fcal = [[0x55_u16; 2]; 16];
        let mut stamps = [Some(2_000_i16), Some(2_000)];
        let now = 2_600;
        assert!(rx_recal_due(true, 2_000, now));
        age_vco_direction(&mut fcal, &mut stamps, 0, now);
        assert_eq!(stamps, [Some(now), Some(2_000)]);
        assert!(fcal.iter().all(|codes| codes == &[0, 0x55]));
        assert!(stamps[0].is_some_and(|stamp| !rx_recal_due(true, stamp, now)));
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn lo_delay_follows_rail_s_temperature_bands() {
        // The captured die (base 6): 6 from -7 to 56 °C.
        assert_eq!(chip::lo_delay(6, 2_500), 6, "25 C");
        assert_eq!(chip::lo_delay(6, -715), 6, "266 K = -7.15 C");
        assert_eq!(chip::lo_delay(6, 5_684), 6, "56.84 C = 329 K");
        // 57 °C (330 K) and up: 5; 89 °C (362 K): 4; 121 °C (394 K): 3.
        assert_eq!(chip::lo_delay(6, 5_685), 5, "330 K");
        assert_eq!(chip::lo_delay(6, 8_885), 4, "362 K");
        assert_eq!(chip::lo_delay(6, 12_085), 3, "394 K");
        assert_eq!(chip::lo_delay(6, 20_000), 3, "clamped at 418 K");
        // Below -7 °C (265 K): 7; below -39 °C (234 K): 8, folded to 3.
        assert_eq!(chip::lo_delay(6, -716), 7, "265 K");
        assert_eq!(chip::lo_delay(6, -3_916), 3, "233 K");
        assert_eq!(chip::lo_delay(6, -27_315), 3, "clamped at 213 K");
        // A negative sum folds up by 5.
        assert_eq!(chip::lo_delay(0, 5_685), 4);
        assert_eq!(chip::lo_delay(1, 12_085), 3);
        assert_eq!(chip::lo_delay(0, 2_500), 0);
    }

    #[test]
    #[cfg(feature = "efr32mg24")]
    fn lo_delay_is_set_in_sytrim1() {
        const SYTRIM1: u32 = 0xB802_0178;
        mock::reset();
        mock::preset(SYTRIM1, 0xCFF8_0410);
        assert_eq!(chip::lo_delay_now(), 6, "the field as it reads");
        chip::set_lo_delay(6, 2_500);
        chip::set_lo_delay(6, 6_000);
        let hot = mock::value(SYTRIM1);
        chip::set_lo_delay(6, 6_100);
        chip::set_lo_delay(6, 2_500);
        if cfg!(any(feature = "efr32mg24-pa10", feature = "fixed-lo-delay")) {
            // The MP PA's sequencer leaves it; `fixed-lo-delay` too.
            assert_eq!(mock::writes_to(SYTRIM1), []);
        } else {
            // Only [20:18] changes, and only a change is written.
            assert_eq!(hot, 0xCFF4_0410);
            assert_eq!(mock::writes_to(SYTRIM1), [0xCFF4_0410, 0xCFF8_0410]);
        }
    }
}
