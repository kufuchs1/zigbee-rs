//! EFR32 Series 2 (EFR32MG24) [`RadioPhy`] for [`SoftMacCore`].
//!
//! Items that depend on the die carry its chip feature (`efr32mg24`); another
//! xG2x variant adds its own (docs/PORTING.md).
//!
//! The radio itself is `efr32s2_hal::radio`: a pure-Rust driver that programs
//! RAC/FRC/MODEM/AGC/SYNTH/BUFC directly from GSDK-verified register values
//! and replaces RAIL's sequencer microcode with CPU code. No RAIL library or
//! vendor blob is linked. This module only adapts that driver to the shared
//! software MAC:
//!
//! - **TX** — [`AckWaitTx`]: one CCA, TX and the ACK wait per attempt
//!   (`Radio::transmit_cca`, a future that sleeps until the radio interrupt of
//!   the transmission's end and of the ACK); CSMA-CA backoff and retries stay
//!   in `SoftMacCore`.
//! - **ACK** — the HAL owns the Imm-Ack, so the PHY reports
//!   `hardware_auto_ack`:
//!   - end devices: the HAL acknowledges matching frames while
//!     [`RadioPhy::receive`] polls it (RX→TX turnaround ≈ 85 µs on xG22),
//!     always with Frame Pending clear;
//!   - parents ([`RouterMac`], HAL feature `isr-ack`): the `FRC` RX-done
//!     interrupt acknowledges every frame addressed to us within the turnaround
//!     window, also while the stack is busy elsewhere, and sets Frame Pending
//!     in the ACK to a Data Request whose source is in the HAL source-match
//!     table that `SoftMacCore` arms through
//!     [`RadioPhy::set_ack_frame_pending`] (single Frame Pending owner:
//!     [`RouterRole`] has no software pending table). A poll it acknowledged
//!     with FP = 0 reaches the MAC marked as such
//!     ([`PhyRxFrame::acked_without_frame_pending`]), so a frame queued after
//!     that ACK waits for the child's next poll.
//! - **RX** — `Radio::receive_until`: the task sleeps inside the receive window
//!   until a radio interrupt reports a frame (the `isr-ack` queue, or the end
//!   of a frame) or the window ends.
//! - **ED** — `Radio::energy_detect` samples the RSSI on a timer and sleeps in
//!   between. With `isr-ack` the interrupt also drops ACKs, frames for other
//!   nodes and frames it could not acknowledge in time, which keeps the (2 KiB)
//!   RX buffer drained between receive windows.
//! - **AES** — the radio's AES block (`efr32s2_hal::radioaes`, a BA411E with
//!   its own DMA, the engine stock `EmberZNet` runs CCM* on) serves every CCM*
//!   and AES-MMO call of NWK, APS, the Trust Center and Green Power through
//!   [`ForwardAesProvider`]. [`Phy::new`] checks it with `zigbee-crypto`'s
//!   known-answer suite (FIPS-197, IEEE 802.15.4 and Zigbee CCM*, AES-MMO)
//!   before the stack starts; an engine that is missing or fails it is a
//!   start-up failure ([`StartError::Aes`]), never a reason to run on software
//!   AES. A request that fails later is reported to its caller (the frame is
//!   lost, as on a failed transmission) and the engine is checked again before
//!   its next use (a run of the suite the engine reports an error in is
//!   repeated once; a wrong result is not); one that fails the check is retired
//!   (`efr32s2_hal::radioaes::RadioAes::retire`): every later request fails
//!   ([`radioaes::Error::Retired`]) and `efr32s2_hal::radioaes::is_retired`
//!   tells the product, which resets (the PMG24 coordinator NCP checks it after
//!   every main-loop step, as it checks the Secure Engine). Every CCM* call
//!   uses one engine from its first block to its last. With the feature
//!   `soft-aes` the image runs software AES (`SoftwareAes128`) throughout
//!   instead: an explicit choice at build time (A/B), never a switch at run
//!   time.
//! - **Supervision** — the CPU replaces RAIL's sequencer, so a radio that looks
//!   on but stays deaf, or keeps failing in hardware, re-initializes itself:
//!   the PHY is reprogrammed (`Radio::resume`, which keeps the channel, TX
//!   power and VCO codes) and the receiver restarted, at most once per back-off
//!   interval. Nothing persistent is touched.
//!
//! The board/product selects the default `phyTransmitPower` with the const
//! parameter of [`Phy`] (e.g. a 20 dBm-capable module that is
//! certified for less).

use crate::{
    AckResult,
    AckWaitTx,
    MAX_PHY_FRAME_LEN,
    MacError,
    MacPib,
    MacRole,
    Parent,
    PhyAddressFilter,
    PhyCapabilities,
    PhyError,
    PhyRxFrame,
    PlatformServices,
    PollAckReport,
    RadioPhy,
    SoftMacCore,
    TxParams,
    lqi,
    pib,
};
use core::future::{self, Future};
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
use core::mem;
use efr32s2_hal::radio::{self, AckFilter, FpAddress, FpError, Radio};
#[cfg(feature = "efr32mg24")]
use efr32s2_hal::radioaes;
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
use efr32s2_hal::radioaes::RadioAes;
#[cfg(feature = "efr32mg24")]
use efr32s2_hal::{devinfo, se};
use embassy_time::{Duration, Instant, Timer};
#[cfg(any(not(feature = "efr32mg24"), feature = "soft-aes"))]
use zigbee_crypto::SoftwareAes128;
#[cfg(feature = "efr32mg24")]
use zigbee_crypto::kat;
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
use zigbee_crypto::zeroize_key;
use zigbee_crypto::{Aes128Forward, AesKey, ForwardAesProvider};
use zigbee_types::{IeeeAddress, MacAddress};

/// Initial PIB with the board TX power. A macro rather than a helper so the
/// PIB is built in place in the out-of-line constructors (a by-value
/// `Result<MacPib>` return costs a frame copy).
macro_rules! initial_pib {
    ($phy:expr, $d:expr) => {{
        const {
            assert!(
                $d >= radio::TX_POWER_RANGE_DBM.0 && $d <= radio::TX_POWER_RANGE_DBM.1,
                "default TX power outside the chip's PA range"
            )
        };
        let mut pib = MacPib::new($phy.ieee, 0, 0);
        pib.set(pib::Attribute::PhyTransmitPower, pib::Value::I8($d)).or(Err(MacError::InvalidParameter))?;
        pib
    }};
}

const _: () = assert!(radio::MAX_FRAME == MAX_PHY_FRAME_LEN, "the HAL and the MAC disagree on the longest frame");

/// Retained-RX depth of an always-on EFR32 Series 2 router: it hears child
/// and neighbour traffic between runtime receive calls.
pub const ROUTER_PENDING_RX: usize = 8;

/// Whether this build runs software AES instead of the RADIOAES (feature
/// `soft-aes`, an A/B build), so that an image can name the variant it is.
pub const SOFT_AES: bool = cfg!(feature = "soft-aes");

/// A receiver that is on while the radio state machine stays off this long
/// is deaf ([`Liveness`]).
const RSM_OFF_LIMIT_MS: u64 = 100;
/// Consecutive hardware-level radio failures (synthesizer lock, TX timeout,
/// state machine stuck) that make the radio re-initialize.
const HARDWARE_FAILURE_LIMIT: u8 = 3;
/// No frame and no ACK heard for this long ...
const DEAF_SILENCE_MS: u64 = 120_000;
/// ... while this many acknowledged transmissions went unanswered: a deaf
/// receiver (a formed network's routers send a Link Status every 15 s).
const DEAF_UNANSWERED: u16 = 8;
/// First interval between two re-initializations; it doubles after each
/// one up to [`RECOVERY_BACKOFF_MAX_MS`] and starts again once the radio
/// hears a frame.
const RECOVERY_BACKOFF_MIN_MS: u64 = 10_000;
/// Longest interval between two re-initializations.
const RECOVERY_BACKOFF_MAX_MS: u64 = 960_000;

/// How many runs of the known-answer suite a re-check takes at most while the
/// engine reports errors ([`Aes::recheck`]).
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
const RECHECK_RUNS: u32 = 2;

/// Supervision of the CPU-driven radio: what RAIL's sequencer asserts and
/// `EmberZNet`'s reset on an assert would catch.
///
/// The radio re-initializes ([`Phy`]'s `supervise`) when
/// - the receiver is on but the radio state machine has been off for
///   [`RSM_OFF_LIMIT_MS`] (an RX state the driver lost track of);
/// - [`HARDWARE_FAILURE_LIMIT`] radio operations in a row failed in hardware;
/// - nothing was heard for [`DEAF_SILENCE_MS`] while [`DEAF_UNANSWERED`]
///   acknowledged transmissions got no ACK (a deaf receiver: the transmissions
///   go out, the ACKs are not heard).
///
/// Re-initializations are bounded: after one, the next waits a back-off that
/// doubles from [`RECOVERY_BACKOFF_MIN_MS`] to [`RECOVERY_BACKOFF_MAX_MS`],
/// and the conditions start afresh. A heard frame resets the back-off.
#[derive(Debug, Clone, Copy)]
struct Liveness {
    /// The current back-off between re-initializations.
    backoff_ms:    u64,
    /// Consecutive hardware-level failures.
    failures:      u8,
    /// When the last frame or ACK was heard (or supervision restarted).
    heard_ms:      u64,
    /// No re-initialization before this time.
    not_before_ms: u64,
    /// Since when the receiver is on with the state machine off.
    off_since_ms:  Option<u64>,
    /// Acknowledged transmissions without an ACK since [`Self::heard_ms`].
    unanswered:    u16,
}

/// Why [`Phy::new`] failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StartError {
    /// The radio's AES engine is missing or failed the known-answer suite
    /// (module documentation). Nothing stands in for it: the product treats
    /// it as a failed start (the PMG24 coordinator NCP records it and
    /// resets). Never returned with the feature `soft-aes`.
    #[cfg(feature = "efr32mg24")]
    Aes(AesFault),
    /// The radio did not come up: [`PhyError::Hardware`], or
    /// [`PhyError::Unsupported`] for a build that names no crystal.
    Radio(PhyError),
}

/// What is wrong with the radio's AES engine at start-up
/// ([`StartError::Aes`]).
#[cfg(feature = "efr32mg24")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AesFault {
    /// The engine could not be taken (`RadioAes::take`: the core lacks
    /// AES-128 ECB, its FIPS-197 answer was wrong, a request failed; the
    /// host has no engine at all).
    Engine(radioaes::Error),
    /// The engine failed a vector of `zigbee-crypto`'s known-answer suite.
    KnownAnswer(kat::Failure),
}

/// What the PHY needs of its AES engine: the RADIOAES (a model in the
/// tests).
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
trait AesEngine {
    /// Encrypt `block` in place under `key`: one AES-128 forward block.
    fn encrypt(&mut self, key: &AesKey, block: &mut [u8; 16]) -> Result<(), radioaes::Error>;

    /// The engine failed its re-check: nothing uses it again
    /// (`RadioAes::retire`).
    fn give_up(self);
}

/// The AES engine of the PHY's [`ForwardAesProvider`].
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
enum Aes<E = RadioAes> {
    /// The engine, checked; `recheck`: a request failed, so the known answers
    /// run again before the next use.
    Checked {
        /// The engine.
        engine:  E,
        /// Re-run the known answers before the next use.
        recheck: bool,
    },
    /// The engine failed its re-check and was retired: every request fails
    /// until the product resets. No software AES stands in.
    Retired,
}

/// A keyed cipher of the PHY ([`ForwardAesProvider::forward_cipher`]): the
/// engine, the same for every block of the call, or none once it was
/// retired.
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
enum PhyCipher<'engine, E> {
    /// The engine with `key`; a failed block sets `recheck`.
    Engine {
        /// The engine.
        engine:  &'engine mut E,
        /// The key of every block (wiped when the cipher is dropped).
        key:     AesKey,
        /// Set when a block fails.
        recheck: &'engine mut bool,
    },
    /// The engine was retired: every block fails
    /// ([`radioaes::Error::Retired`]).
    Retired,
}

/// The engine as a [`ForwardAesProvider`], for its known-answer check.
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
struct EngineCheck<'engine, E> {
    /// The engine.
    engine: &'engine mut E,
    /// A request failed (the suite reports it too).
    failed: bool,
}

/// EFR32 Series 2 radio adapted to [`RadioPhy`].
///
/// `DEFAULT_TX_DBM` is the product's `phyTransmitPower` after construction
/// and after every MLME-RESET; it must lie in
/// [`radio::TX_POWER_RANGE_DBM`] (checked at compile time).
pub struct Phy<const DEFAULT_TX_DBM: i8 = 0> {
    /// The AES engine of [`ForwardAesProvider`].
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    aes:             Aes,
    /// Set by [`RadioPhy::sleep`]; [`RadioPhy::wake`] then re-initializes
    /// the radio, which EM2 requires.
    asleep:          bool,
    /// The die's factory IEEE address ([`factory_ieee`]).
    ieee:            IeeeAddress,
    /// Most recent HAL error other than `NoAck`/`ChannelBusy` (diagnostics).
    last_error:      Option<radio::Error>,
    /// The supervision of the radio ([`Liveness`]).
    liveness:        Liveness,
    /// The HAL radio.
    radio:           Radio,
    /// `macRxOnWhenIdle`: the receiver stays on between operations.
    rx_on_when_idle: bool,
}

/// The EFR32 Series 2 MAC: the shared software MAC over [`Phy`].
pub type SoftMac<const DEFAULT_TX_DBM: i8 = 0> = SoftMacCore<Phy<DEFAULT_TX_DBM>>;

/// Parent role of an EFR32 Series 2 router.
///
/// Eight queued MAC command events and eight concurrent Association Response
/// transactions. No software Frame Pending table: the HAL source-match table
/// ([`radio::FP_TABLE_LEN`] short + extended addresses) is the only owner.
pub type RouterRole = Parent<8, 8, 0>;

/// The EFR32 Series 2 router MAC: the shared software MAC in the parent role
/// over the interrupt-ACK PHY (HAL feature `isr-ack`).
pub type RouterMac<const DEFAULT_TX_DBM: i8 = 0> = SoftMacCore<Phy<DEFAULT_TX_DBM>, RouterRole, ROUTER_PENDING_RX>;

impl<const D: i8> Phy<D> {
    /// Counters of the interrupt Imm-Ack path (all zero without `isr-ack`).
    #[inline]
    #[must_use = "the counters are only read"]
    pub fn ack_stats(&self) -> radio::AckStats { self.radio.ack_stats() }

    /// The MAC's view of an acknowledged transmission's `result`: the ACK,
    /// `None` without one, or the PHY error. The receiver stays on after an
    /// ACK with Frame Pending (a receive window follows), else settles.
    fn acknowledged(&mut self, result: Result<radio::TxOutcome, radio::Error>) -> Result<Option<AckResult>, PhyError> {
        match result {
            Ok(outcome) => {
                let ack = outcome.ack_frame_pending.map(|frame_pending| AckResult { frame_pending });
                self.liveness.sent(ack.is_some(), now_ms());
                // A Frame Pending ACK is followed by a receive window: keep
                // the receiver on so the indirect frame is not missed.
                if !matches!(ack, Some(AckResult { frame_pending: true })) {
                    self.settle();
                }
                Ok(ack)
            },
            Err(radio::Error::NoAck) => {
                self.liveness.unanswered();
                self.settle();
                Ok(None)
            },
            Err(error) => {
                self.settle();
                Err(self.fail(error))
            },
        }
    }

    /// Switch the receiver on unless it is.
    fn ensure_rx(&mut self) -> Result<(), PhyError> {
        if self.radio.is_rx_on() { Ok(()) } else { self.radio.rx_on().map_err(|error| self.fail(error)) }
    }

    /// The node's factory IEEE address ([`factory_ieee`]), over-the-air
    /// byte order.
    #[inline]
    #[must_use = "the address is only read"]
    pub const fn extended_address(&self) -> IeeeAddress { self.ieee }

    /// Note `error` and map it to the PHY's error.
    fn fail(&mut self, error: radio::Error) -> PhyError {
        self.note(error);
        map_radio_error(error)
    }

    /// Wrap in the shared software MAC in a parent role, normally
    /// [`RouterMac`]. Kept out of line like
    /// [`Phy::into_soft_mac`]. Needs the HAL's `isr-ack`
    /// feature (checked at compile time): a parent's Imm-Acks must carry
    /// Frame Pending and go out while the stack is busy.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] when the PIB refuses the board TX
    /// power; the errors of [`SoftMacCore::new_custom`].
    #[inline(never)]
    pub fn into_parent_mac<R, const RX: usize>(self) -> Result<SoftMacCore<Self, R, RX>, MacError>
    where
        R: MacRole,
    {
        const { assert!(radio::ISR_ACK, "an EFR32 Series 2 parent MAC needs efr32s2-hal/isr-ack") };
        let pib = initial_pib!(self, D);
        SoftMacCore::new_custom(self, pib)
    }

    /// Wrap in the shared software MAC. Kept out of line so the PHY and the
    /// MAC are not both live in the caller's frame.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] when the PIB refuses the board TX
    /// power; the errors of [`SoftMacCore::new`].
    #[inline(never)]
    pub fn into_soft_mac(self) -> Result<SoftMac<D>, MacError> {
        let pib = initial_pib!(self, D);
        SoftMacCore::new(self, pib)
    }

    /// Most recent hardware-level radio error (not `NoAck`/`ChannelBusy`)
    /// and the current radio state machine state, for diagnostics.
    #[inline]
    #[must_use = "the error is only read"]
    pub fn last_error(&self) -> (Option<radio::Error>, radio::RacState) { (self.last_error, self.radio.rac_state()) }

    /// Program the 802.15.4 PHY and take the radio's AES engine, checked
    /// with the known-answer suite (see the module documentation). The HFXO
    /// must already be running.
    ///
    /// # Errors
    ///
    /// [`StartError::Radio`] with [`PhyError::Hardware`] if the radio does
    /// not come up, with [`PhyError::Unsupported`] for a build that names no
    /// crystal; [`StartError::Aes`] (not with the feature `soft-aes`) when
    /// the RADIOAES is missing or fails the known-answer suite: no software
    /// AES stands in for it.
    #[inline]
    pub fn new(token: radio::Token) -> Result<Self, StartError> {
        let radio = token.init().map_err(|error| StartError::Radio(map_radio_error(error)))?;
        Ok(Self {
            #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
            aes: Aes::select().map_err(StartError::Aes)?,
            asleep: false,
            ieee: factory_ieee(),
            last_error: None,
            liveness: Liveness::new(now_ms()),
            radio,
            rx_on_when_idle: false,
        })
    }

    /// Keep a hardware-level `error` (not `NoAck`/`ChannelBusy`) for
    /// [`Self::last_error`] and log it.
    fn note(&mut self, error: radio::Error) {
        if matches!(error, radio::Error::SynthLock | radio::Error::TxTimeout | radio::Error::Shutdown) {
            self.liveness.failed();
        }
        if !matches!(error, radio::Error::NoAck | radio::Error::ChannelBusy) {
            self.last_error = Some(error);
            log::warn!("efr32s2: {:?} (rac {:?}, synth {:?})", error, self.radio.rac_state(), radio::synth_diag());
        }
    }

    /// Radio debug counters.
    #[inline]
    #[must_use = "the counters are only read"]
    pub const fn radio_stats(&self) -> radio::Stats { self.radio.stats() }

    /// Drop out of RX after an operation unless `macRxOnWhenIdle` is set.
    fn settle(&mut self) {
        if !self.rx_on_when_idle {
            self.radio.idle();
        }
    }

    /// Re-initialize the radio when [`Liveness`] says it is deaf or stuck:
    /// reprogram the PHY (`Radio::resume`, keeping channel, TX power and VCO
    /// codes) and restart the receiver if it is to be on. Called before every
    /// receive window.
    fn supervise(&mut self) -> Result<(), PhyError> {
        let now = now_ms();
        let rsm_off = matches!(
            self.radio.rac_state(),
            radio::RacState::Off | radio::RacState::Shutdown | radio::RacState::Unknown(_)
        );
        self.liveness.receiver(self.radio.is_rx_on() && rsm_off, now);
        if !self.liveness.due(now) {
            return Ok(());
        }
        self.radio.resume().map_err(map_radio_error)?;
        if self.rx_on_when_idle {
            self.radio.rx_on().map_err(map_radio_error)?;
        }
        Ok(())
    }
}

// rustfmt (`reorder_impl_items`) puts the associated type ahead of the
// constants, Clippy's item order behind them. Clippy reports the first constant
// against the impl block, so the expectation can only live here.
#[expect(clippy::arbitrary_source_item_ordering, reason = "rustfmt puts associated types first")]
impl<const D: i8> RadioPhy for Phy<D> {
    type Tx = AckWaitTx;

    /// Board-selected `phyTransmitPower` after construction and every
    /// MLME-RESET (the HAL itself powers up at 0 dBm).
    const DEFAULT_TX_POWER_DBM: i8 = D;
    /// The `isr-ack` interrupt queues every Data Request it acknowledged
    /// with its ACK's Frame Pending bit (a frame it could not acknowledge in
    /// time is dropped, never delivered). Parents require `isr-ack`.
    const POLL_ACK_REPORT: PollAckReport = if radio::ISR_ACK { PollAckReport::Exact } else { PollAckReport::Unknown };
    /// `EmberZNet` parents queue Rejoin Response / Transport-Key by EUI-64.
    const POLL_EXTENDED_FALLBACK: bool = true;
    /// `EmberZNet` parents may hold the indirect frame behind other traffic;
    /// same value as the hardware-proven nRF and `PHY62x2` backends.
    const POLL_RESPONSE_WAIT_US: u32 = 1_500_000;
    /// The HAL transmits without CCA (`Radio::transmit_without_cca`): the
    /// MAC's forced transmission after failed CSMA-CA rounds.
    const TX_WITHOUT_CCA: bool = true;

    #[inline]
    fn capabilities(&self) -> PhyCapabilities {
        PhyCapabilities {
            hardware_auto_ack:       true,
            hardware_address_filter: false,
            tx_power_min:            radio::TX_POWER_RANGE_DBM.0,
            tx_power_max:            radio::TX_POWER_RANGE_DBM.1,
        }
    }

    #[inline]
    fn clear_ack_frame_pending(&mut self) { self.radio.clear_frame_pending(); }

    #[inline]
    fn default_tx_power_dbm(&self) -> i8 { Self::DEFAULT_TX_POWER_DBM }

    #[inline]
    async fn energy_detect(&mut self, duration_us: u32) -> Result<u8, PhyError> {
        let peak = self.radio.energy_detect(duration_us).await.map_err(|error| self.fail(error))?;
        self.settle();
        Ok(peak.map_or(0, lqi::from_rssi_dbm))
    }

    #[inline]
    fn poll_response_wait_us(&self) -> u32 { Self::POLL_RESPONSE_WAIT_US }

    #[inline]
    async fn receive(&mut self, timeout_us: u32, frame: &mut PhyRxFrame) -> Result<bool, PhyError> {
        // RAIL's temperature calibration of a receiver left on (a no-op
        // unless the die temperature moved since its last warm-up). A failed
        // restart leaves the receiver off: `ensure_rx` starts it again.
        if let Err(error) = self.radio.calibrate_temperature() {
            self.note(error);
        }
        self.supervise()?;
        self.ensure_rx()?;
        let deadline = Instant::now().saturating_add(Duration::from_micros(u64::from(timeout_us)));
        let Some(rx) = self.radio.receive_until(frame.buffer_mut(), deadline).await else {
            self.settle();
            return Ok(false);
        };
        self.liveness.heard(now_ms());
        frame.set_len(rx.len, rx.lqi)?;
        // The HAL's per-frame RSSI (the RX trailer, dBm): reported to a ZRHP
        // host with every indication (`rx-rssi`).
        rx_rssi!(frame, rx.rssi_dbm);
        frame.set_acked_without_frame_pending(rx.acked_without_frame_pending);
        Ok(true)
    }

    /// Never called: the HAL owns the Imm-Ack (`hardware_auto_ack`).
    #[inline]
    fn send_ack(&mut self, _sequence: u8, _frame_pending: bool) -> impl Future<Output = Result<(), PhyError>> {
        future::ready(Err(PhyError::Unsupported))
    }

    /// Arm/clear the HAL source-match table the `isr-ack` interrupt reads.
    /// A full table is [`PhyError::Hardware`] (the core reports
    /// `TransactionOverflow`); without `isr-ack` the PHY has no table.
    #[inline]
    fn set_ack_frame_pending(&mut self, source: &MacAddress, pending: bool) -> Result<(), PhyError> {
        let address = match *source {
            MacAddress::Short(_, short) => FpAddress::Short(short.get()),
            MacAddress::Extended(_, ieee) => FpAddress::Extended(u64::from_le_bytes(ieee)),
            _ => return Err(PhyError::Unsupported),
        };
        self.radio.set_frame_pending(address, pending).map_err(|error| match error {
            FpError::TableFull => PhyError::Hardware,
            FpError::InvalidAddress | FpError::Unsupported => PhyError::Unsupported,
            // A refusal this backend does not know yet: the table cannot take
            // the address.
            _unknown => PhyError::Unsupported,
        })
    }

    #[inline]
    fn set_address_filter(&mut self, filter: Option<PhyAddressFilter>) -> Result<(), PhyError> {
        self.radio.set_ack_filter(ack_filter(filter));
        Ok(())
    }

    #[inline]
    fn set_channel(&mut self, channel: u8) -> Result<(), PhyError> {
        if self.radio.channel() == channel {
            return Ok(());
        }
        self.radio.set_channel(channel).map_err(|error| self.fail(error))
    }

    #[inline]
    fn set_rx_on_when_idle(&mut self, enabled: bool) {
        self.rx_on_when_idle = enabled;
        if enabled {
            if let Err(error) = self.radio.rx_on() {
                // Kept for diagnostics; the failure resurfaces on the next
                // receive or transmit.
                self.note(error);
            }
        } else {
            self.radio.idle();
        }
    }

    #[inline]
    fn set_tx_power(&mut self, dbm: i8) -> Result<(), PhyError> {
        // ±127 dBm in tenths fits an i16.
        self.radio.set_tx_power_ddbm(i16::from(dbm).strict_mul(10));
        Ok(())
    }

    /// Radio idle. The platform may then enter EM2; [`RadioPhy::wake`]
    /// must run before the next radio operation.
    #[inline]
    fn sleep(&mut self) -> Result<(), PhyError> {
        self.radio.idle();
        self.asleep = true;
        Ok(())
    }

    /// Never called: the PHY transmits through [`AckWaitTx`].
    #[inline]
    fn transmit_offloaded(
        &mut self,
        _frame: &[u8],
        _ack_requested: bool,
        _params: TxParams,
    ) -> impl Future<Output = Result<Option<AckResult>, PhyError>> {
        future::ready(Err(PhyError::Unsupported))
    }

    #[inline]
    async fn try_transmit(&mut self, frame: &[u8]) -> Result<(), PhyError> {
        // `transmit_cca` only waits for an ACK when the frame requests one;
        // the software MAC calls this path for frames that do not.
        let result = self.radio.transmit_cca(frame).await.map(|_outcome| ());
        self.settle();
        if result.is_ok() {
            self.liveness.sent(false, now_ms());
        }
        result.map_err(|error| self.fail(error))
    }

    #[inline]
    async fn transmit_without_cca(&mut self, frame: &[u8]) -> Result<Option<AckResult>, PhyError> {
        let outcome = self.radio.transmit_without_cca(frame).await;
        self.acknowledged(outcome)
    }

    #[inline]
    async fn try_transmit_acknowledged(&mut self, frame: &[u8]) -> Result<Option<AckResult>, PhyError> {
        let outcome = self.radio.transmit_cca(frame).await;
        self.acknowledged(outcome)
    }

    /// Re-initialize the radio after [`RadioPhy::sleep`] (`Radio::resume`,
    /// about 95 µs on xG22). EM2 keeps the PHY register file but the
    /// receiver stays dead without it (lab gate `s2-em2`); the VCO
    /// calibration cache, channel and TX power are kept.
    #[inline]
    fn wake(&mut self) -> Result<(), PhyError> {
        if self.asleep {
            self.radio.resume().map_err(|error| self.fail(error))?;
            self.asleep = false;
        }
        if self.rx_on_when_idle {
            self.radio.rx_on().map_err(|error| self.fail(error))?;
        }
        Ok(())
    }
}

/// The RADIOAES, checked at construction and again after a failed request;
/// retired, never replaced, when a check fails (see the module
/// documentation).
#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl<const D: i8> ForwardAesProvider for Phy<D> {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { self.aes.cipher(key) }
}

/// `soft-aes`: software AES throughout, chosen at build time.
#[cfg(any(not(feature = "efr32mg24"), feature = "soft-aes"))]
impl<const D: i8> ForwardAesProvider for Phy<D> {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { SoftwareAes128::new(key) }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl<E: AesEngine> Aes<E> {
    /// `engine` if it passes the known-answer suite.
    ///
    /// # Errors
    ///
    /// [`AesFault::KnownAnswer`] with the first vector it failed.
    fn checked(mut engine: E) -> Result<Self, AesFault> {
        kat::run_all(&mut EngineCheck { engine: &mut engine, failed: false }).map_err(AesFault::KnownAnswer)?;
        Ok(Self::Checked { engine, recheck: false })
    }

    /// A cipher keyed with `key`. An engine that failed a request is checked
    /// first, before any block of this call ([`Self::recheck`]), and retired
    /// if it fails the check: this call and every later one then fail.
    fn cipher(&mut self, key: &AesKey) -> PhyCipher<'_, E> {
        if let Self::Checked { ref mut engine, ref mut recheck } = *self
            && *recheck
        {
            if Self::recheck(engine) {
                *recheck = false;
            } else {
                self.retire();
            }
        }
        match *self {
            Self::Checked { ref mut engine, ref mut recheck } => PhyCipher::Engine { engine, key: *key, recheck },
            Self::Retired => PhyCipher::Retired,
        }
    }

    /// Whether `engine` passes the known-answer suite again. A run the
    /// engine reports an error in (a bus error or a timeout, which may pass)
    /// is repeated, up to [`RECHECK_RUNS`] runs; a wrong result fails the
    /// check at once.
    fn recheck(engine: &mut E) -> bool {
        for _ in 0..RECHECK_RUNS {
            let Err(failure) = kat::run_all(&mut EngineCheck { engine: &mut *engine, failed: false }) else {
                return true;
            };
            if matches!(failure, kat::Failure::Mismatch(_)) {
                return false;
            }
        }
        false
    }

    /// Give the engine up: [`Self::Retired`] from now on.
    fn retire(&mut self) {
        if let Self::Checked { engine, recheck: _ } = mem::replace(self, Self::Retired) {
            engine.give_up();
        }
    }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl Aes {
    /// The RADIOAES if it is there and reproduces the known-answer suite.
    ///
    /// # Errors
    ///
    /// [`AesFault::Engine`] when it cannot be taken, [`AesFault::KnownAnswer`]
    /// when it fails the suite.
    fn select() -> Result<Self, AesFault> { Self::checked(RadioAes::take().map_err(AesFault::Engine)?) }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl AesEngine for RadioAes {
    #[inline]
    fn encrypt(&mut self, key: &AesKey, block: &mut [u8; 16]) -> Result<(), radioaes::Error> {
        self.encrypt_block(key, block)
    }

    #[inline]
    fn give_up(self) { self.retire(); }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl<E: AesEngine> Aes128Forward for PhyCipher<'_, E> {
    type Error = radioaes::Error;

    #[inline]
    fn encrypt_block(&mut self, block: &mut [u8; 16]) -> Result<(), Self::Error> {
        match *self {
            Self::Engine { ref mut engine, key, ref mut recheck } => {
                engine.encrypt(&key, block).inspect_err(|_| **recheck = true)
            },
            Self::Retired => Err(radioaes::Error::Retired),
        }
    }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl<E> Drop for PhyCipher<'_, E> {
    #[inline]
    fn drop(&mut self) {
        if let Self::Engine { engine: _, ref mut key, recheck: _ } = *self {
            zeroize_key(key);
        }
    }
}

#[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
impl<E: AesEngine> ForwardAesProvider for EngineCheck<'_, E> {
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ {
        PhyCipher::Engine { engine: &mut *self.engine, key: *key, recheck: &mut self.failed }
    }
}

impl<const D: i8> PlatformServices for Phy<D> {
    #[inline]
    async fn delay_micros(&mut self, duration_us: u32) { Timer::after_micros(u64::from(duration_us)).await; }

    /// The Secure Engine TRNG (never the HAL's xorshift).
    #[inline]
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError> { fill_random(output) }

    /// The low 32 bits of the time driver's microseconds (wrapping).
    #[inline]
    fn monotonic_micros(&self) -> u32 { Instant::now().as_micros().truncate() }
}

impl Liveness {
    /// Whether the radio is due for a re-initialization at `now` (ms). A due
    /// one starts the back-off and the conditions afresh.
    const fn due(&mut self, now: u64) -> bool {
        if now < self.not_before_ms {
            return false;
        }
        let rsm_off = match self.off_since_ms {
            Some(since) => now.saturating_sub(since) >= RSM_OFF_LIMIT_MS,
            None => false,
        };
        let deaf = self.unanswered >= DEAF_UNANSWERED && now.saturating_sub(self.heard_ms) >= DEAF_SILENCE_MS;
        if !rsm_off && !deaf && self.failures < HARDWARE_FAILURE_LIMIT {
            return false;
        }
        self.not_before_ms = now.saturating_add(self.backoff_ms);
        self.backoff_ms = self.backoff_ms.saturating_mul(2).min(RECOVERY_BACKOFF_MAX_MS);
        self.failures = 0;
        self.unanswered = 0;
        self.heard_ms = now;
        self.off_since_ms = None;
        true
    }

    /// A radio operation failed in hardware.
    const fn failed(&mut self) { self.failures = self.failures.saturating_add(1); }

    /// A frame (or an ACK) was heard at `now`: the receiver works.
    const fn heard(&mut self, now: u64) {
        self.heard_ms = now;
        self.unanswered = 0;
        self.failures = 0;
        self.backoff_ms = RECOVERY_BACKOFF_MIN_MS;
    }

    /// Supervision from `now` on: nothing heard yet, no failure.
    const fn new(now: u64) -> Self {
        Self {
            backoff_ms:    RECOVERY_BACKOFF_MIN_MS,
            failures:      0,
            heard_ms:      now,
            not_before_ms: 0,
            off_since_ms:  None,
            unanswered:    0,
        }
    }

    /// The receiver is on with the radio state machine off (`stuck`) at
    /// `now`, or not.
    const fn receiver(&mut self, stuck: bool, now: u64) {
        self.off_since_ms = match (stuck, self.off_since_ms) {
            (false, _) => None,
            (true, None) => Some(now),
            (true, since @ Some(_)) => since,
        };
    }

    /// A transmission went out at `now`; `acknowledged`: its ACK was heard.
    const fn sent(&mut self, acknowledged: bool, now: u64) {
        self.failures = 0;
        if acknowledged {
            self.heard(now);
        }
    }

    /// An acknowledged transmission went out without an ACK.
    const fn unanswered(&mut self) {
        self.failures = 0;
        self.unanswered = self.unanswered.saturating_add(1);
    }
}

/// The time driver's milliseconds.
fn now_ms() -> u64 { Instant::now().as_millis() }

/// The HAL's ACK filter for the PHY's address filter; `None` acknowledges
/// nothing.
fn ack_filter(filter: Option<PhyAddressFilter>) -> AckFilter {
    filter.map_or_else(AckFilter::default, |addresses| {
        AckFilter::new(
            Some(u64::from_le_bytes(addresses.extended_address)),
            Some(addresses.pan_id.get()),
            // 0xFFFE: no short address yet; 0xFFFF: broadcast, never ACKed.
            (addresses.short_address.get() < 0xFFFE).then_some(addresses.short_address.get()),
        )
    })
}

/// The factory IEEE address of this die, over-the-air byte order.
///
/// xG24: `EmberZNet`'s precedence (`efr32s2_hal::devinfo::ieee_address`): the
/// `MFG_CUSTOM_EUI_64` token when programmed, else `DEVINFO`, so a stick
/// moved from its stock `EmberZNet` NCP keeps the coordinator IEEE its
/// devices know as the Trust Center.
#[cfg(feature = "efr32mg24")]
#[inline]
#[must_use = "the address is only read"]
pub fn factory_ieee() -> IeeeAddress { devinfo::ieee_address().0 }

// Entropy source per die.

/// xG24: the Secure Engine TRNG over the SE mailbox (not yet run on
/// hardware); a mailbox error is reported, never replaced.
#[cfg(feature = "efr32mg24")]
fn fill_random(output: &mut [u8]) -> Result<(), MacError> { se::fill_random(output).map_err(map_se_error) }

/// The PHY error for a HAL radio error.
const fn map_radio_error(error: radio::Error) -> PhyError {
    match error {
        radio::Error::Unsupported => PhyError::Unsupported,
        radio::Error::InvalidChannel => PhyError::InvalidChannel,
        radio::Error::FrameTooLong => PhyError::FrameTooLong,
        radio::Error::ChannelBusy => PhyError::ChannelBusy,
        radio::Error::Shutdown | radio::Error::SynthLock | radio::Error::TxTimeout | radio::Error::NoAck => {
            PhyError::Hardware
        },
        // A radio failure this backend does not know yet is a hardware fault.
        _unknown => PhyError::Hardware,
    }
}

/// Secure Engine TRNG failures as MAC errors. `Unsupported` stays reserved
/// for a build without an SE (the platform contract for "no entropy
/// source"). An SE that does not answer, refuses the mailbox or has a
/// poisoned mailbox is a hardware fault (`MacError::RadioError`); a non-OK SE
/// result (refused command, failed health test) is a failed security service; a
/// mailbox held by another caller is transient (`Other`). Whether a poisoned
/// mailbox ends in a reset is the product's policy
/// (`efr32s2_hal::se::is_poisoned`).
#[cfg(feature = "efr32mg24")]
const fn map_se_error(error: se::Error) -> MacError {
    match error {
        se::Error::Busy => MacError::Other,
        se::Error::Timeout | se::Error::Poisoned | se::Error::MailboxError => MacError::RadioError,
        se::Error::Response(_) => MacError::SecurityError,
        se::Error::Unavailable => MacError::Unsupported,
        // A Secure Engine failure this backend does not know yet is a
        // hardware fault.
        _unknown => MacError::RadioError,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    use core::cell::Cell;
    use efr32s2_hal::radio::needs_ack;
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    use zigbee_crypto::SoftwareAes128;
    use zigbee_types::{PanId, ShortAddress};

    /// The PHY's AES engine as a provider, as `Phy`'s implementation uses
    /// it.
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    struct Provider<'state>(Aes<Model<'state>>);

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    impl ForwardAesProvider for Provider<'_> {
        fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { self.0.cipher(key) }
    }

    /// How the engine [`Model`] behaves, shared with the test that owns it.
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[derive(Default)]
    struct ModelState {
        /// Every request computes a wrong block.
        corrupt:   Cell<bool>,
        /// The next this many requests fail.
        fail_next: Cell<u32>,
        /// Every request fails.
        failing:   Cell<bool>,
        /// Requests so far.
        requests:  Cell<u32>,
        /// The PHY gave the engine up (`RadioAes::retire`).
        retired:   Cell<bool>,
    }

    /// An engine for the tests: software AES, failing as its state says.
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    struct Model<'state>(&'state ModelState);

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    impl AesEngine for Model<'_> {
        fn encrypt(&mut self, key: &AesKey, block: &mut [u8; 16]) -> Result<(), radioaes::Error> {
            let state = self.0;
            state.requests.set(state.requests.get().strict_add(1));
            if state.failing.get() {
                return Err(radioaes::Error::Timeout);
            }
            if let Some(left) = state.fail_next.get().checked_sub(1) {
                state.fail_next.set(left);
                return Err(radioaes::Error::Bus);
            }
            let Ok(()) = SoftwareAes128::new(key).encrypt_block(block);
            if state.corrupt.get()
                && let Some(first) = block.first_mut()
            {
                *first ^= 1;
            }
            Ok(())
        }

        fn give_up(self) { self.0.retired.set(true); }
    }

    /// `block` under `key` through `provider`.
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    fn encrypt_through(
        provider: &mut Provider<'_>,
        key: &AesKey,
        block: [u8; 16],
    ) -> Result<[u8; 16], radioaes::Error> {
        let mut out = block;
        provider.0.cipher(key).encrypt_block(&mut out)?;
        Ok(out)
    }

    /// `block` under `key` in software.
    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    fn software(key: &AesKey, block: [u8; 16]) -> [u8; 16] {
        let mut out = block;
        let Ok(()) = SoftwareAes128::new(key).encrypt_block(&mut out);
        out
    }

    fn filter(short: u16) -> AckFilter {
        ack_filter(Some(PhyAddressFilter {
            pan_id:           PanId::new(0x5A3C),
            short_address:    ShortAddress::new(short),
            extended_address: [0x0F, 0x0E, 0x0D, 0xFE, 0xFF, 0x81, 0x8E, 0x58],
        }))
    }

    #[test]
    fn promiscuous_filter_acknowledges_nothing() {
        let data = [0x61, 0x88, 0x10, 0x3C, 0x5A, 0x34, 0x12, 0x00, 0x00];
        assert!(!needs_ack(&data, &ack_filter(None)));
    }

    #[test]
    fn short_and_extended_destinations_are_acknowledged() {
        let to_short = [0x61, 0x88, 0x10, 0x3C, 0x5A, 0x34, 0x12, 0x00, 0x00];
        assert!(needs_ack(&to_short, &filter(0x1234)));
        assert!(!needs_ack(&to_short, &filter(0x4321)));

        // Association response style: extended destination, intra-PAN.
        let to_ext = [0x63, 0xCC, 0x11, 0x3C, 0x5A, 0x0F, 0x0E, 0x0D, 0xFE, 0xFF, 0x81, 0x8E, 0x58];
        assert!(needs_ack(&to_ext, &filter(0xFFFE)));
    }

    #[test]
    fn unassigned_short_address_is_never_matched() {
        let to_fffe = [0x61, 0x88, 0x10, 0x3C, 0x5A, 0xFE, 0xFF, 0x00, 0x00];
        assert!(!needs_ack(&to_fffe, &filter(0xFFFE)));
    }

    #[test]
    fn router_mac_is_a_hardware_ack_parent() {
        fn parent<T>()
        where
            T: crate::ParentMacDriver,
        {
        }
        parent::<RouterMac<10>>();
    }

    #[test]
    fn a_receiver_on_with_the_state_machine_off_reinitializes() {
        let mut liveness = Liveness::new(0);
        liveness.receiver(true, 1_000);
        assert!(!liveness.due(1_050), "a moment off is a warm-up");
        liveness.receiver(true, 1_050);
        assert!(liveness.due(1_100), "off for 100 ms");
        // Back off: still stuck, but the next one waits 10 s.
        liveness.receiver(true, 1_200);
        assert!(!liveness.due(1_300 + RSM_OFF_LIMIT_MS));
        liveness.receiver(true, 11_100);
        assert!(liveness.due(11_100 + RSM_OFF_LIMIT_MS));
        // Then 20 s, 40 s, ... up to the cap.
        assert_eq!(liveness.backoff_ms, 4 * RECOVERY_BACKOFF_MIN_MS);
        // A state machine that is on again clears the condition.
        let mut recovered = Liveness::new(0);
        recovered.receiver(true, 0);
        recovered.receiver(false, 50);
        assert!(!recovered.due(500));
    }

    #[test]
    fn repeated_hardware_failures_reinitialize() {
        let mut liveness = Liveness::new(0);
        liveness.failed();
        liveness.failed();
        assert!(!liveness.due(10));
        // A transmission in between breaks the run.
        liveness.sent(false, 10);
        liveness.failed();
        liveness.failed();
        assert!(!liveness.due(20));
        liveness.failed();
        assert!(liveness.due(30));
        assert_eq!(liveness.failures, 0);
    }

    #[test]
    fn a_deaf_receiver_is_silence_and_unanswered_transmissions_together() {
        let mut liveness = Liveness::new(0);
        // Silence alone (no neighbour) is no fault.
        assert!(!liveness.due(10 * DEAF_SILENCE_MS));
        // Unanswered transmissions with recent traffic are no fault either.
        let mut busy = Liveness::new(0);
        busy.heard(DEAF_SILENCE_MS);
        for _ in 0..DEAF_UNANSWERED {
            busy.unanswered();
        }
        assert!(!busy.due(DEAF_SILENCE_MS + 1_000));
        // Both: deaf.
        assert!(busy.due(2 * DEAF_SILENCE_MS));
        // An ACK heard ends it and resets the back-off.
        busy.sent(true, 3 * DEAF_SILENCE_MS);
        assert_eq!((busy.unanswered, busy.backoff_ms), (0, RECOVERY_BACKOFF_MIN_MS));
    }

    #[test]
    fn reinitializations_back_off_to_a_bounded_rate() {
        let mut liveness = Liveness::new(0);
        let mut now = 0_u64;
        let mut recoveries = 0_u32;
        // A radio that fails every operation for a day.
        while now < 86_400_000 {
            liveness.failed();
            if liveness.due(now) {
                recoveries += 1;
            }
            now += 100;
        }
        // 10 s, 20 s, ... 960 s, then every 16 minutes.
        // 7 back-offs up to 960 s (1270 s), then one every 960 s: 97.
        assert!(recoveries <= 97, "{recoveries}");
        assert!(recoveries >= 90, "{recoveries}");
        assert_eq!(liveness.backoff_ms, RECOVERY_BACKOFF_MAX_MS);
    }

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[test]
    fn without_the_engine_the_phy_does_not_start() {
        // The host has no RADIOAES: `Phy::new` fails with this, and no
        // software AES stands in.
        assert_eq!(Aes::select().err(), Some(AesFault::Engine(radioaes::Error::Unavailable)));
    }

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[test]
    fn an_engine_that_fails_the_known_answers_does_not_start() {
        let wrong = ModelState::default();
        wrong.corrupt.set(true);
        assert!(matches!(Aes::checked(Model(&wrong)), Err(AesFault::KnownAnswer(kat::Failure::Mismatch(_)))));
        let broken = ModelState::default();
        broken.failing.set(true);
        assert!(matches!(Aes::checked(Model(&broken)), Err(AesFault::KnownAnswer(kat::Failure::Engine(_)))));
        assert!(!wrong.retired.get() && !broken.retired.get(), "the start-up failure is the product's to report");
        // A sound engine starts, and nothing is checked again until a request
        // fails.
        let sound = ModelState::default();
        let mut provider = Provider(assert_ok!(Aes::checked(Model(&sound))));
        let suite = sound.requests.get();
        assert!(suite > 0);
        assert_eq!(encrypt_through(&mut provider, &[7; 16], [1; 16]), Ok(software(&[7; 16], [1; 16])));
        assert_eq!(sound.requests.get(), suite.strict_add(1));
    }

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[test]
    fn a_failed_request_is_reported_and_the_engine_checked_before_its_next_use() {
        let state = ModelState::default();
        let mut provider = Provider(assert_ok!(Aes::checked(Model(&state))));
        state.fail_next.set(1);
        assert_eq!(encrypt_through(&mut provider, &[3; 16], [9; 16]), Err(radioaes::Error::Bus));
        assert!(matches!(provider.0, Aes::Checked { engine: _, recheck: true }));
        // The next call runs the suite first, which passes: the engine stays.
        let before = state.requests.get();
        assert_eq!(encrypt_through(&mut provider, &[3; 16], [9; 16]), Ok(software(&[3; 16], [9; 16])));
        assert!(state.requests.get() > before.strict_add(1), "the known answers ran again");
        assert!(matches!(provider.0, Aes::Checked { engine: _, recheck: false }));
        assert!(!state.retired.get());
    }

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[test]
    fn an_error_during_the_recheck_is_retried_a_wrong_result_is_not() {
        // The request fails, and so does the first block of the re-check: the
        // suite runs once more, passes, and the engine stays.
        let state = ModelState::default();
        let mut provider = Provider(assert_ok!(Aes::checked(Model(&state))));
        state.fail_next.set(2);
        assert_eq!(encrypt_through(&mut provider, &[4; 16], [6; 16]), Err(radioaes::Error::Bus));
        assert_eq!(encrypt_through(&mut provider, &[4; 16], [6; 16]), Ok(software(&[4; 16], [6; 16])));
        assert!(matches!(provider.0, Aes::Checked { engine: _, recheck: false }));
        assert!(!state.retired.get());
        // Errors in every run of the re-check retire the engine.
        state.fail_next.set(1);
        assert_eq!(encrypt_through(&mut provider, &[4; 16], [6; 16]), Err(radioaes::Error::Bus));
        state.fail_next.set(RECHECK_RUNS);
        assert_eq!(encrypt_through(&mut provider, &[4; 16], [6; 16]), Err(radioaes::Error::Retired));
        assert!(state.retired.get());
        // A wrong result in the re-check retires the engine at once, without a
        // second run.
        let wrong = ModelState::default();
        let mut checked = Provider(assert_ok!(Aes::checked(Model(&wrong))));
        let suite = wrong.requests.get();
        wrong.fail_next.set(1);
        assert_eq!(encrypt_through(&mut checked, &[4; 16], [6; 16]), Err(radioaes::Error::Bus));
        wrong.corrupt.set(true);
        let before = wrong.requests.get();
        assert_eq!(encrypt_through(&mut checked, &[4; 16], [6; 16]), Err(radioaes::Error::Retired));
        assert!(wrong.retired.get());
        assert!(wrong.requests.get().strict_sub(before) < suite, "one run, stopped at the wrong block");
    }

    #[cfg(all(feature = "efr32mg24", not(feature = "soft-aes")))]
    #[test]
    fn an_engine_that_fails_its_recheck_is_retired_and_never_replaced() {
        let state = ModelState::default();
        let mut provider = Provider(assert_ok!(Aes::checked(Model(&state))));
        state.failing.set(true);
        assert_eq!(encrypt_through(&mut provider, &[5; 16], [2; 16]), Err(radioaes::Error::Timeout));
        // The re-check fails: the engine is given up (the product resets on
        // it), and this call fails before any block.
        assert_eq!(encrypt_through(&mut provider, &[5; 16], [2; 16]), Err(radioaes::Error::Retired));
        assert!(state.retired.get());
        assert!(matches!(provider.0, Aes::Retired));
        // Never software AES, not even once the engine would answer again:
        // every request fails, CCM* and the suite with it.
        state.failing.set(false);
        let requests = state.requests.get();
        assert_eq!(encrypt_through(&mut provider, &[5; 16], [2; 16]), Err(radioaes::Error::Retired));
        let nonce = [0; zigbee_crypto::CCM_STAR_NONCE_LEN];
        let sealed = zigbee_crypto::ccm_star_encrypt_with(&mut provider.0.cipher(&[5; 16]), &nonce, b"aad", b"frame");
        assert!(matches!(sealed, Err(radioaes::Error::Retired)));
        assert!(matches!(kat::run_all(&mut provider), Err(kat::Failure::Engine(_))));
        assert_eq!(state.requests.get(), requests, "a retired engine is not used again");
    }

    #[test]
    fn radio_errors_map_to_phy_errors() {
        assert_eq!(map_radio_error(radio::Error::ChannelBusy), PhyError::ChannelBusy);
        assert_eq!(map_radio_error(radio::Error::Unsupported), PhyError::Unsupported);
        assert_eq!(map_radio_error(radio::Error::SynthLock), PhyError::Hardware);
    }

    #[cfg(feature = "efr32mg24")]
    #[test]
    fn se_errors_map_to_specific_mac_errors() {
        assert_eq!(map_se_error(se::Error::Busy), MacError::Other);
        assert_eq!(map_se_error(se::Error::Timeout), MacError::RadioError);
        assert_eq!(map_se_error(se::Error::Poisoned), MacError::RadioError);
        assert_eq!(map_se_error(se::Error::MailboxError), MacError::RadioError);
        assert_eq!(map_se_error(se::Error::Response(5)), MacError::SecurityError);
        assert_eq!(map_se_error(se::Error::Unavailable), MacError::Unsupported);
    }

    #[cfg(feature = "efr32mg24")]
    #[test]
    fn host_build_reports_no_entropy_source_and_publishes_nothing() {
        let mut out = [0xAA_u8; 18];
        assert_eq!(fill_random(&mut out), Err(MacError::Unsupported));
        assert_eq!(out, [0; 18]);
    }
}
