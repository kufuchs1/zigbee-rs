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
//!   (`Radio::transmit_cca`); CSMA-CA backoff and retries stay in
//!   `SoftMacCore`.
//! - **ACK** — the HAL owns the Imm-Ack, so the PHY reports
//!   `hardware_auto_ack`:
//!   - end devices: the HAL acknowledges matching frames while
//!     [`RadioPhy::receive`] polls it (RX→TX turnaround ≈ 85 µs on xG22),
//!     always with Frame Pending clear;
//!   - parents ([`Efr32s2RouterMac`], HAL feature `isr-ack`): the `FRC` RX-done
//!     interrupt acknowledges every frame addressed to us within the turnaround
//!     window, also while the stack is busy elsewhere, and sets Frame Pending
//!     in the ACK to a Data Request whose source is in the HAL source-match
//!     table that `SoftMacCore` arms through
//!     [`RadioPhy::set_ack_frame_pending`] (single Frame Pending owner:
//!     [`RouterRole`] has no software pending table). A poll it acknowledged
//!     with FP = 0 reaches the MAC marked as such
//!     ([`PhyRxFrame::acked_without_frame_pending`]), so a frame queued after
//!     that ACK waits for the child's next poll.
//! - **RX** — polled from the executor (`yield_now`) inside the receive window.
//!   With `isr-ack` the interrupt also drops ACKs, frames for other nodes and
//!   frames it could not acknowledge in time, which keeps the (2 KiB) RX buffer
//!   drained between receive windows.
//! - **AES** — software AES (`zigbee-crypto`) until a Secure Engine backend is
//!   hardware-proven.
//!
//! The board/product selects the default `phyTransmitPower` with the const
//! parameter of [`Efr32s2RadioPhy`] (e.g. a 20 dBm-capable module that is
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
    PibAttribute,
    PibValue,
    PlatformServices,
    PollAckReport,
    RadioPhy,
    SoftMacCore,
    TxParams,
    lqi,
};
use core::future::{self, Future};
use efr32s2_hal::radio::{self, AckFilter, FpAddress, FpError, Radio, RadioError, RadioToken};
#[cfg(feature = "efr32mg24")]
use efr32s2_hal::{
    devinfo,
    se::{self, SeError},
};
use embassy_futures::yield_now;
use embassy_time::{Duration, Instant, Timer};
use zigbee_crypto::{Aes128Forward, AesKey, ForwardAesProvider, SoftwareAes128};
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
        pib.set(PibAttribute::PhyTransmitPower, PibValue::I8($d)).or(Err(MacError::InvalidParameter))?;
        pib
    }};
}

const _: () = assert!(radio::MAX_FRAME == MAX_PHY_FRAME_LEN, "the HAL and the MAC disagree on the longest frame");

/// Retained-RX depth of an always-on EFR32 Series 2 router: it hears child
/// and neighbour traffic between runtime receive calls.
pub const ROUTER_PENDING_RX: usize = 8;

/// EFR32 Series 2 radio adapted to [`RadioPhy`].
///
/// `DEFAULT_TX_DBM` is the product's `phyTransmitPower` after construction
/// and after every MLME-RESET; it must lie in
/// [`radio::TX_POWER_RANGE_DBM`] (checked at compile time).
#[expect(
    clippy::module_name_repetitions,
    reason = "kufuchs1/pmg24_rust's firmware names it; the rename to `efr32s2::Phy` belongs to the integration step"
)]
pub struct Efr32s2RadioPhy<const DEFAULT_TX_DBM: i8 = 0> {
    /// Set by [`RadioPhy::sleep`]; [`RadioPhy::wake`] then re-initializes
    /// the radio, which EM2 requires.
    asleep:          bool,
    /// The die's factory IEEE address ([`factory_ieee`]).
    ieee:            IeeeAddress,
    /// Most recent HAL error other than `NoAck`/`ChannelBusy` (diagnostics).
    last_error:      Option<RadioError>,
    /// The HAL radio.
    radio:           Radio,
    /// `macRxOnWhenIdle`: the receiver stays on between operations.
    rx_on_when_idle: bool,
}

/// The EFR32 Series 2 MAC: the shared software MAC over [`Efr32s2RadioPhy`].
pub type SoftMac<const DEFAULT_TX_DBM: i8 = 0> = SoftMacCore<Efr32s2RadioPhy<DEFAULT_TX_DBM>>;

/// Parent role of an EFR32 Series 2 router.
///
/// Eight queued MAC command events and eight concurrent Association Response
/// transactions. No software Frame Pending table: the HAL source-match table
/// ([`radio::FP_TABLE_LEN`] short + extended addresses) is the only owner.
pub type RouterRole = Parent<8, 8, 0>;

/// The EFR32 Series 2 router MAC: the shared software MAC in the parent role
/// over the interrupt-ACK PHY (HAL feature `isr-ack`).
#[expect(
    clippy::module_name_repetitions,
    reason = "kufuchs1/pmg24_rust's firmware names it; the rename to `efr32s2::RouterMac` belongs to the integration step"
)]
pub type Efr32s2RouterMac<const DEFAULT_TX_DBM: i8 = 0> =
    SoftMacCore<Efr32s2RadioPhy<DEFAULT_TX_DBM>, RouterRole, ROUTER_PENDING_RX>;

impl<const D: i8> Efr32s2RadioPhy<D> {
    /// Counters of the interrupt Imm-Ack path (all zero without `isr-ack`).
    #[inline]
    #[must_use = "the counters are only read"]
    pub fn ack_stats(&self) -> radio::AckStats { self.radio.ack_stats() }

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
    fn fail(&mut self, error: RadioError) -> PhyError {
        self.note(error);
        map_radio_error(error)
    }

    /// Wrap in the shared software MAC in a parent role, normally
    /// [`Efr32s2RouterMac`]. Kept out of line like
    /// [`Efr32s2RadioPhy::into_soft_mac`]. Needs the HAL's `isr-ack`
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
    pub fn last_error(&self) -> (Option<RadioError>, radio::RacState) { (self.last_error, self.radio.rac_state()) }

    /// Program the 802.15.4 PHY. The HFXO must already be running.
    ///
    /// # Errors
    ///
    /// [`PhyError::Hardware`] if the radio does not come up,
    /// [`PhyError::Unsupported`] for a build that names no crystal.
    #[inline]
    pub fn new(token: RadioToken) -> Result<Self, PhyError> {
        let radio = token.init().map_err(map_radio_error)?;
        Ok(Self { asleep: false, ieee: factory_ieee(), last_error: None, radio, rx_on_when_idle: false })
    }

    /// Keep a hardware-level `error` (not `NoAck`/`ChannelBusy`) for
    /// [`Self::last_error`] and log it.
    fn note(&mut self, error: RadioError) {
        if !matches!(error, RadioError::NoAck | RadioError::ChannelBusy) {
            self.last_error = Some(error);
            log::warn!("efr32s2: {:?} (rac {:?}, synth {:?})", error, self.radio.rac_state(), radio::synth_diag());
        }
    }

    /// Radio debug counters.
    #[inline]
    #[must_use = "the counters are only read"]
    pub fn radio_stats(&self) -> radio::RadioStats { self.radio.stats() }

    /// Drop out of RX after an operation unless `macRxOnWhenIdle` is set.
    fn settle(&mut self) {
        if !self.rx_on_when_idle {
            self.radio.idle();
        }
    }
}

// rustfmt (`reorder_impl_items`) puts the associated type ahead of the
// constants, Clippy's item order behind them. Clippy reports the first constant
// against the impl block, so the expectation can only live here.
#[expect(clippy::arbitrary_source_item_ordering, reason = "rustfmt puts associated types first")]
impl<const D: i8> RadioPhy for Efr32s2RadioPhy<D> {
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

    /// No reply armed in the radio yet (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn arm_gp_reply(&mut self, _src_id: u32, _frame: &[u8], _offset_us: u32) -> Result<(), PhyError> {
        Err(PhyError::Unsupported)
    }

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

    #[cfg(feature = "timed-tx")]
    #[inline]
    fn disarm_gp_reply(&mut self) {}

    #[inline]
    fn energy_detect(&mut self, duration_us: u32) -> impl Future<Output = Result<u8, PhyError>> {
        let energy = self.radio.energy_detect(duration_us).map_err(|error| self.fail(error)).map(|rssi| {
            self.settle();
            rssi.map_or(0, lqi::from_rssi_dbm)
        });
        future::ready(energy)
    }

    #[inline]
    fn poll_response_wait_us(&self) -> u32 { Self::POLL_RESPONSE_WAIT_US }

    #[inline]
    async fn receive(&mut self, timeout_us: u32, frame: &mut PhyRxFrame) -> Result<bool, PhyError> {
        self.ensure_rx()?;
        let deadline = Instant::now().saturating_add(Duration::from_micros(u64::from(timeout_us)));
        loop {
            if let Some(rx) = self.radio.receive(frame.buffer_mut()) {
                frame.set_len(rx.len, rx.lqi)?;
                // The HAL's per-frame RSSI (the RX trailer, dBm): reported to
                // a ZRHP host with every indication (`rx-rssi`).
                rx_rssi!(frame, rx.rssi_dbm);
                frame.set_acked_without_frame_pending(rx.acked_without_frame_pending);
                return Ok(true);
            }
            if Instant::now() >= deadline {
                self.settle();
                return Ok(false);
            }
            yield_now().await;
        }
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
            MacAddress::Short(_, short) => FpAddress::Short(short.0),
            MacAddress::Extended(_, ieee) => FpAddress::Extended(u64::from_le_bytes(ieee)),
        };
        self.radio.set_frame_pending(address, pending).map_err(|error| match error {
            FpError::TableFull => PhyError::Hardware,
            FpError::InvalidAddress | FpError::Unsupported => PhyError::Unsupported,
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

    /// No reply armed in the radio yet (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn take_gp_reply_outcome(&mut self) -> Option<crate::gp_reply::Outcome> { None }

    /// No timed transmission yet (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_at(&mut self, _frame: &[u8], _at_us: u32) -> impl Future<Output = Result<(), PhyError>> {
        future::ready(Err(PhyError::Unsupported))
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
    fn try_transmit(&mut self, frame: &[u8]) -> impl Future<Output = Result<(), PhyError>> {
        // `transmit_cca` only waits for an ACK when the frame requests one;
        // the software MAC calls this path for frames that do not.
        let result = self.radio.transmit_cca(frame).map(|_outcome| ());
        self.settle();
        future::ready(result.map_err(|error| self.fail(error)))
    }

    #[inline]
    fn try_transmit_acknowledged(&mut self, frame: &[u8]) -> impl Future<Output = Result<Option<AckResult>, PhyError>> {
        future::ready(match self.radio.transmit_cca(frame) {
            Ok(outcome) => {
                let ack = outcome.ack_frame_pending.map(|frame_pending| AckResult { frame_pending });
                // A Frame Pending ACK is followed by a receive window: keep
                // the receiver on so the indirect frame is not missed.
                if !matches!(ack, Some(AckResult { frame_pending: true })) {
                    self.settle();
                }
                Ok(ack)
            },
            Err(RadioError::NoAck) => {
                self.settle();
                Ok(None)
            },
            Err(error) => {
                self.settle();
                Err(self.fail(error))
            },
        })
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

/// Software AES until a Secure Engine backend is hardware-proven.
impl<const D: i8> ForwardAesProvider for Efr32s2RadioPhy<D> {
    #[inline]
    fn forward_cipher(&mut self, key: &AesKey) -> impl Aes128Forward + '_ { SoftwareAes128::new(key) }
}

impl<const D: i8> PlatformServices for Efr32s2RadioPhy<D> {
    #[inline]
    async fn delay_micros(&mut self, duration_us: u32) { Timer::after_micros(u64::from(duration_us)).await; }

    /// The Secure Engine TRNG (never the HAL's xorshift).
    #[inline]
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError> { fill_random(output) }

    /// The low 32 bits of the time driver's microseconds (wrapping).
    #[inline]
    fn monotonic_micros(&self) -> u32 { Instant::now().as_micros().truncate() }
}

/// The HAL's ACK filter for the PHY's address filter; `None` acknowledges
/// nothing.
fn ack_filter(filter: Option<PhyAddressFilter>) -> AckFilter {
    filter.map_or_else(AckFilter::default, |addresses| AckFilter {
        pan_id:           Some(addresses.pan_id.0),
        // 0xFFFE: no short address yet; 0xFFFF: broadcast, never ACKed.
        short_address:    (addresses.short_address.0 < 0xFFFE).then_some(addresses.short_address.0),
        extended_address: Some(u64::from_le_bytes(addresses.extended_address)),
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
const fn map_radio_error(error: RadioError) -> PhyError {
    match error {
        RadioError::Unsupported => PhyError::Unsupported,
        RadioError::InvalidChannel => PhyError::InvalidChannel,
        RadioError::FrameTooLong => PhyError::FrameTooLong,
        RadioError::ChannelBusy => PhyError::ChannelBusy,
        RadioError::Shutdown | RadioError::SynthLock | RadioError::TxTimeout | RadioError::NoAck => PhyError::Hardware,
    }
}

/// Secure Engine TRNG failures as MAC errors. `Unsupported` stays reserved
/// for a build without an SE (the platform contract for "no entropy
/// source"). An SE that does not answer, refuses the mailbox or has a
/// poisoned mailbox is a hardware fault (`RadioError`); a non-OK SE result
/// (refused command, failed health test) is a failed security service; a
/// mailbox held by another caller is transient (`Other`). Whether a poisoned
/// mailbox ends in a reset is the product's policy
/// (`efr32s2_hal::se::is_poisoned`).
#[cfg(feature = "efr32mg24")]
const fn map_se_error(error: SeError) -> MacError {
    match error {
        SeError::Busy => MacError::Other,
        SeError::Timeout | SeError::Poisoned | SeError::MailboxError => MacError::RadioError,
        SeError::Response(_) => MacError::SecurityError,
        SeError::Unavailable => MacError::Unsupported,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use efr32s2_hal::radio::needs_ack;
    use zigbee_types::{PanId, ShortAddress};

    fn filter(short: u16) -> AckFilter {
        ack_filter(Some(PhyAddressFilter {
            pan_id:           PanId(0x5A3C),
            short_address:    ShortAddress(short),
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
        parent::<Efr32s2RouterMac<10>>();
    }

    #[test]
    fn radio_errors_map_to_phy_errors() {
        assert_eq!(map_radio_error(RadioError::ChannelBusy), PhyError::ChannelBusy);
        assert_eq!(map_radio_error(RadioError::Unsupported), PhyError::Unsupported);
        assert_eq!(map_radio_error(RadioError::SynthLock), PhyError::Hardware);
    }

    #[cfg(feature = "efr32mg24")]
    #[test]
    fn se_errors_map_to_specific_mac_errors() {
        assert_eq!(map_se_error(SeError::Busy), MacError::Other);
        assert_eq!(map_se_error(SeError::Timeout), MacError::RadioError);
        assert_eq!(map_se_error(SeError::Poisoned), MacError::RadioError);
        assert_eq!(map_se_error(SeError::MailboxError), MacError::RadioError);
        assert_eq!(map_se_error(SeError::Response(5)), MacError::SecurityError);
        assert_eq!(map_se_error(SeError::Unavailable), MacError::Unsupported);
    }

    #[cfg(feature = "efr32mg24")]
    #[test]
    fn host_build_reports_no_entropy_source_and_publishes_nothing() {
        let mut out = [0xAA_u8; 18];
        assert_eq!(fill_random(&mut out), Err(MacError::Unsupported));
        assert_eq!(out, [0; 18]);
    }
}
