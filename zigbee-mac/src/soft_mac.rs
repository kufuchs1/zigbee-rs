//! Portable MAC state layered over a hardware radio PHY.
//!
//! [`Core`] (re-exported at the crate root as `SoftMacCore`) implements every
//! MLME/MCPS procedure (scan, association, polling, CSMA-CA, retries, ACK
//! wait, pending RX, and — for the [`Parent`] role — association responses,
//! beacon/orphan responses and indirect frame-pending) once, on top of a thin
//! [`RadioPhy`] + [`PlatformServices`] backend.
//!
//! Optional behaviour is selected at compile time and costs nothing when a
//! backend does not use it:
//!
//! * the transmit path through the [`RadioPhy::Tx`] marker type
//!   ([`SoftwareTx`], [`AckWaitTx`], [`FullTx`]): only the selected path is
//!   compiled, and its future has exactly the size that path needs;
//! * poll policy through [`RadioPhy::poll_response_wait_us`] (default
//!   [`RadioPhy::POLL_RESPONSE_WAIT_US`]) and
//!   [`RadioPhy::POLL_EXTENDED_FALLBACK`];
//! * the role through the `R` type parameter ([`EndDevice`] is a zero-sized
//!   type, [`Parent`] owns const-generic queues): the [`MacRole`] answers the
//!   parent primitives, so one [`MacDriver`] implementation serves both;
//! * the retained-RX depth through the `RX` const parameter.
//!
//! Every receive window (ACK wait, poll response, association response,
//! post-association capture, data indication, beacon collection) is the one
//! `Core::listen` loop. A received frame is classified, retained and
//! acknowledged synchronously, so no future ever holds a received frame
//! across an await.
//!
//! See `docs/book/src/advanced/soft-mac-porting.md`.

mod parent;
#[cfg(test)] mod tests;

use crate::{
    AckResult,
    AddressMode,
    AssociationStatus,
    EdValue,
    MacCapabilities,
    MacCommandEvent,
    MacCounters,
    MacDriver,
    MacError,
    MacFrame,
    MacPib,
    McpsDataConfirm,
    McpsDataIndication,
    McpsDataRequest,
    MlmeAssociateConfirm,
    MlmeAssociateRequest,
    MlmeAssociateResponse,
    MlmeBeaconResponse,
    MlmeDisassociateRequest,
    MlmeOrphanResponse,
    MlmeScanConfirm,
    MlmeScanRequest,
    MlmeStartRequest,
    PanDescriptor,
    PhyAddressFilter,
    PhyError,
    PhyRxFrame,
    PibError,
    PlatformServices,
    PollAckReport,
    RadioPhy,
    ScanType,
    ack_pending,
    frames::{
        DataFrame,
        FrameBuildError,
        build_association_request,
        build_beacon_request,
        build_data_frame,
        build_data_request,
        build_data_request_short,
        build_disassociation_notification,
        csma_backoff_slots,
        parse_association_response,
        parse_beacon,
        parse_mac_addresses,
    },
    phy::TxParams,
    pib,
    pib::{MAX_SCAN_DURATION, scan_duration_us},
    primitives::MAX_PAN_DESCRIPTORS,
    sealed,
    start_requires_parent_capability,
};
use core::future::{self, Future};
pub use parent::Parent;
use zigbee_types::{ChannelMask, MacAddress, PanId, ShortAddress, TxPower};

/// The Frame Control field's ACK Request bit (first octet).
const ACK_REQUEST: u8 = 1 << 5;
/// How long a software ACK wait listens for the Imm-Ack.
const ACK_WAIT_US: u32 = 1_200;
/// The Association Response window right after the Association Request.
const ASSOCIATION_DIRECT_WAIT_US: u32 = 500_000;
/// The pause between two polls for the Association Response.
const ASSOCIATION_POLL_DELAY_US: u32 = 100_000;
/// The receive window of `mcps_data_indication` and `mac_command_event`.
const DATA_INDICATION_WAIT_US: u32 = 1_000_000;
/// Default retained-RX depth (`RX` const parameter of [`Core`]).
pub const DEFAULT_PENDING_RX: usize = 4;
/// The Frame Control field's Frame Pending bit (first octet).
const FRAME_PENDING: u8 = 1 << 4;
/// The frame type of an Imm-Ack.
const FRAME_TYPE_ACK: u8 = 0x02;
/// The frame type of a beacon.
const FRAME_TYPE_BEACON: u8 = 0x00;
/// The frame type of a MAC command.
const FRAME_TYPE_COMMAND: u8 = 0x03;
/// The frame type of a data frame.
const FRAME_TYPE_DATA: u8 = 0x01;
/// The Frame Control field's frame type bits (first octet).
const FRAME_TYPE_MASK: u8 = 0x07;
/// The polls for the Association Response after the Association Request.
const MAX_ASSOCIATION_POLLS: u8 = 32;
/// Upper bound on the frames handled by one receive window or receive loop,
/// so a PHY whose clock stalls cannot keep the MAC spinning forever.
const MAX_RX_FRAMES: u16 = 256;
/// The shortest frame the MAC classifies: Frame Control and sequence number.
const MIN_FRAME_LEN: usize = 3;
/// The poll-response window after a poll for the Association Response whose
/// ACK did not announce it.
const POLL_RESPONSE_WAIT_US: u32 = 30_000;
/// How long the receiver stays on after a successful association for the
/// parent's first unicast (normally the Transport-Key).
const POST_ASSOCIATION_RX_US: u32 = 250_000;
/// Senders whose last acknowledged data frame is remembered at once. A
/// retransmission from a sender that was evicted is passed up and dropped
/// later by the NWK replay check, as before.
#[cfg(feature = "rx-retransmission-filter")]
const RX_RETRANSMISSION_SOURCES: usize = 4;
/// How long the DSN of an acknowledged data frame is remembered to recognise
/// its retransmissions ([`RxRetransmissions`]). A sender repeats a frame whose
/// ACK it missed within its `macMaxFrameRetries` budget (tens to a few
/// hundred milliseconds; a TI CC2530 end device was seen repeating after
/// 70–80 ms); no sender's 8-bit DSN wraps round in this time.
#[cfg(feature = "rx-retransmission-filter")]
const RX_RETRANSMISSION_WINDOW_US: u32 = 500_000;
/// Marks a short-address sender in [`RxHeard::source`]: an IEEE address
/// with these top bytes (an unassigned OUI) is not a real sender.
#[cfg(feature = "rx-retransmission-filter")]
const SHORT_SOURCE: u64 = 0xFFFF_0000_0000_0000;
/// IEEE 802.15.4 `aUnitBackoffPeriod` at 2.4 GHz: 20 symbols of 16 µs.
const UNIT_BACKOFF_PERIOD_US: u32 = 320;

/// The PAN descriptors of a scan.
type PanDescriptors = heapless::Vec<PanDescriptor, MAX_PAN_DESCRIPTORS>;

/// The PHY performs one CCA + TX and waits for the matching Imm-Ack in its
/// ISR or radio core ([`RadioPhy::try_transmit_acknowledged`]).
///
/// The software MAC keeps the CSMA-CA backoff and `macMaxFrameRetries`
/// policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct AckWaitTx;

/// Shared software-MAC state for one radio.
///
/// * `P` — the radio backend ([`RadioPhy`] + [`PlatformServices`]).
/// * `R` — [`EndDevice`] (default) or [`Parent`] for a router.
/// * `RX` — how many received frames may be retained while the MAC waits for an
///   ACK, poll response or association response.
pub struct Core<P: RadioPhy, R: MacRole = EndDevice, const RX: usize = DEFAULT_PENDING_RX> {
    /// What the MAC counted ([`MacDriver::counters`]).
    counters:       MacCounters,
    /// Failed CSMA-CA rounds after which a frame goes out without CCA
    /// ([`MacDriver::set_force_tx_after_failed_cca`]); 0 never.
    force_tx_after: u8,
    /// An error of a receive that ran on behind a returned result (the
    /// post-association capture), reported by the next poll or receive.
    pending_error:  Option<MacError>,
    /// Received frames retained for a later receive or poll.
    pending_rx:     RxQueue<RX>,
    /// The radio.
    phy:            P,
    /// The MAC PIB.
    pib:            MacPib,
    /// The state of the CSMA-CA backoff's xorshift generator (never 0).
    random_state:   u32,
    /// The role's state.
    role:           R,
}

/// End-device / sleepy-end-device role: no parent state at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndDevice;

/// The PHY performs the complete unslotted CSMA-CA, ACK wait and
/// retransmission sequence ([`RadioPhy::transmit_offloaded`]) using the
/// [`TxParams`] supplied from the MAC PIB.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FullTx;

/// Outcome of a [`Core::listen`] window that ended early.
enum Heard {
    /// The awaited Imm-Ack.
    Ack(AckResult),
    /// The awaited Association Response: the assigned short address and the
    /// status.
    Association(ShortAddress, u8),
    /// A frame was retained (pending RX or, on a parent, the command queue).
    Queued,
}

/// The last acknowledged data frame heard from one sender.
#[cfg(feature = "rx-retransmission-filter")]
#[derive(Clone, Copy)]
struct RxHeard {
    /// When it was heard.
    at_us:    u32,
    /// Its DSN.
    sequence: u8,
    /// The sender: its IEEE address, or `SHORT_SOURCE` | PAN ID << 16 |
    /// short address. 0: a free slot.
    source:   u64,
}

/// Fixed-capacity FIFO of retained received frames.
///
/// Like `heapless::Deque`, but with byte-sized indices (the frames are
/// byte-aligned, so this saves the padding of two `usize` indices and a flag
/// in every copy of the MAC), and a full queue evicts its oldest frame.
///
/// The PHY receives straight into the free slot behind the last frame
/// ([`Self::rx_slot`]); [`Self::commit_back`] / [`Self::commit_front`] then
/// retain it without copying. A frame that is not retained simply leaves the
/// slot free again.
struct RxQueue<const N: usize> {
    /// The slots, a ring that starts at `head`.
    frames: [PhyRxFrame; N],
    /// The slot of the oldest retained frame.
    head:   u8,
    /// The retained frames.
    len:    u8,
}

/// IEEE 802.15.4 retransmission rejection.
///
/// A sender that missed our Imm-Ack repeats the frame with the same DSN. The
/// repeat is acknowledged again, but only the first copy goes up: before, the
/// copy reached the NWK layer, whose frame-counter check rejected it as a
/// replay (counted in `nwk_replay_rejects` and logged as a warning). Only
/// acknowledged data frames addressed to this device are considered; MAC
/// commands (a repeated Data Request must still be answered) and frames
/// without an ACK request are not.
///
/// Feature `rx-retransmission-filter` (the network co-processors enable it):
/// the table adds about 72 B to every copy of a parent MAC, which the
/// TLSR8258 router's one-shot boot frame cannot afford.
#[cfg(feature = "rx-retransmission-filter")]
struct RxRetransmissions {
    /// The senders heard last.
    heard:    [RxHeard; RX_RETRANSMISSION_SOURCES],
    /// Slot a new sender takes (round robin).
    next:     u8,
    /// Retransmissions rejected since boot (wrapping).
    rejected: u32,
}

/// Software CSMA-CA, software ACK wait and software retries. The PHY
/// implements only [`RadioPhy::try_transmit`] (one CCA + TX) and
/// [`RadioPhy::send_ack`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SoftwareTx;

/// What a [`Core::listen`] window is waiting for.
#[derive(Clone, Copy)]
enum Want {
    /// The Imm-Ack with this sequence number.
    Ack(u8),
    /// An Association Response addressed to us.
    AssocResponse,
    /// Beacons on this channel, merged into the descriptor list. Nothing is
    /// retained or acknowledged during a scan.
    Beacons(u8),
    /// Our parent's indirect data frame, or right after association its
    /// first unicast to the new address; it is queued at the front.
    PollResponse,
    /// Return as soon as a frame was retained (data indication / command).
    Retained,
}

/// Compile-time MAC role of a [`Core`].
///
/// Sealed: the two roles are [`EndDevice`] (zero-sized, the default) and
/// [`Parent`]. Every shared receive path tests `R::PARENT`, a constant, so an
/// end-device image contains no parent command parsing, queues or
/// frame-pending logic. The role answers the parent primitives of
/// [`MacDriver`]: a parent serves them, an end device refuses them.
pub trait MacRole: sealed::Role + Sized {
    /// True for a router/coordinator parent.
    const PARENT: bool;

    /// MLME-ASSOCIATE.response ([`MacDriver::mlme_associate_response`]).
    #[doc(hidden)]
    fn associate_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeAssociateResponse,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices;

    /// MLME-BEACON.response ([`MacDriver::mlme_beacon_response`]).
    #[doc(hidden)]
    fn beacon_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeBeaconResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices;

    /// Drop every queued command, association transaction and pending flag
    /// (and the senders of the retransmission filter, keeping its count).
    #[doc(hidden)]
    fn clear_role(&mut self);

    /// The next MAC command event within `timeout_us`
    /// ([`MacDriver::mac_command_event_timeout`]).
    #[doc(hidden)]
    fn command_event<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>>
    where
        P: RadioPhy + PlatformServices;

    /// Frame Pending bit for a software ACK to a Data Request from `source`.
    #[doc(hidden)]
    fn frame_pending_for(&self, source: &MacAddress) -> bool;

    /// Indirect data to a child that has just polled
    /// ([`MacDriver::mcps_indirect_data`]).
    #[doc(hidden)]
    fn indirect_data<'core, P, const RX: usize>(
        core: &'core mut Core<P, Self, RX>,
        request: &McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> + use<'core, P, RX, Self>
    where
        P: RadioPhy + PlatformServices;

    /// The role's state after construction and every MLME-RESET.
    #[doc(hidden)]
    fn new_role() -> Self;

    /// MLME-ORPHAN.response ([`MacDriver::mlme_orphan_response`]).
    #[doc(hidden)]
    fn orphan_response<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        response: MlmeOrphanResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices;

    /// Queue a received parent-side MAC command. For a Data Request:
    /// `acked_without_frame_pending`, its ACK carried Frame Pending = 0 (the
    /// data path's mark); `ack_frame_pending`, that decision where it is
    /// known exactly.
    #[doc(hidden)]
    fn queue_command(
        &mut self,
        data: &[u8],
        lqi: u8,
        acked_without_frame_pending: bool,
        ack_frame_pending: Option<bool>,
    );

    /// IEEE 802.15.4 retransmission rejection ([`RxRetransmissions`]):
    /// record the acknowledged data frame `sequence` from `source`; `true`
    /// when it repeats that sender's last one. Only a parent keeps the
    /// table; an end device leaves a repeat to the NWK replay check.
    #[cfg(feature = "rx-retransmission-filter")]
    #[doc(hidden)]
    fn repeated_frame(&mut self, source: &MacAddress, sequence: u8, now_us: u32) -> bool;

    /// Retransmissions rejected since boot (wrapping); `None` without the
    /// table.
    #[doc(hidden)]
    fn retransmissions_rejected(&self) -> Option<u32>;

    /// Arm or clear Frame Pending for `child`
    /// ([`MacDriver::set_indirect_data_pending`]).
    #[doc(hidden)]
    fn set_frame_pending<P, const RX: usize>(
        core: &mut Core<P, Self, RX>,
        child: MacAddress,
        pending: bool,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices;

    /// MLME-START ([`MacDriver::mlme_start`]).
    #[doc(hidden)]
    fn start<P, const RX: usize>(core: &mut Core<P, Self, RX>, request: &MlmeStartRequest) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices;

    /// True (once) after a Data Request was queued: receive loops end early
    /// so the runtime can service the child poll promptly.
    #[doc(hidden)]
    fn take_service_request(&mut self) -> bool;
}

/// Transmit-path offload level of a [`RadioPhy`], selected by the
/// [`RadioPhy::Tx`] associated type.
///
/// Sealed: the three levels are [`SoftwareTx`], [`AckWaitTx`] and
/// [`FullTx`]. Because the path is selected by *type*, only the selected
/// transmit future exists after monomorphisation: a backend pays neither
/// flash for the other paths nor future (stack) space for their states.
pub trait TxOffload: sealed::Tx {
    /// The PHY waits for the Imm-Ack itself
    /// ([`RadioPhy::try_transmit_acknowledged`]).
    #[doc(hidden)]
    const ACK_WAIT: bool;

    /// Transmit `frame` with the PIB CSMA-CA parameters and, when
    /// `ack_requested`, ACK wait and `macMaxFrameRetries` retransmissions.
    /// An unacknowledged transmission returns `AckResult::default()`.
    ///
    /// Implementations return an `async move` block rather than being an
    /// `async fn`: an `async fn` keeps every argument twice in its future.
    #[doc(hidden)]
    fn transmit<'core, P, R, const RX: usize>(
        core: &'core mut Core<P, R, RX>,
        frame: &'core [u8],
        ack_requested: bool,
    ) -> impl Future<Output = Result<AckResult, MacError>> + 'core
    where
        P: RadioPhy + PlatformServices,
        R: MacRole;
}

impl sealed::Tx for AckWaitTx {}

impl TxOffload for AckWaitTx {
    const ACK_WAIT: bool = true;

    #[inline]
    fn transmit<'core, P, R, const RX: usize>(
        core: &'core mut Core<P, R, RX>,
        frame: &'core [u8],
        ack_requested: bool,
    ) -> impl Future<Output = Result<AckResult, MacError>> + 'core
    where
        P: RadioPhy + PlatformServices,
        R: MacRole,
    {
        let valid = !ack_requested || frame.len() >= MIN_FRAME_LEN;
        let retries = core.pib.max_frame_retries();
        async move {
            if !valid {
                return Err(MacError::InvalidParameter);
            }
            let mut failed_rounds = 0_u8;
            for attempt in 0..=retries {
                if attempt != 0 {
                    core.counters.tx_unicast_retries = core.counters.tx_unicast_retries.wrapping_add(1);
                }
                if let Some(ack) = core.csma(frame, ack_requested, &mut failed_rounds).await? {
                    return Ok(ack);
                }
            }
            Err(MacError::NoAck)
        }
    }
}

impl<P: RadioPhy> Core<P> {
    /// Construct the default end-device MAC (`RX` = [`DEFAULT_PENDING_RX`]).
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped, when it rejects the PIB's channel, power or
    /// address filter.
    #[inline]
    pub fn new(phy: P, pib: MacPib) -> Result<Self, MacError> { Self::new_custom(phy, pib) }
}

impl<P: RadioPhy, R: MacRole, const RX: usize> Core<P, R, RX> {
    /// Whether a frame to `destination` is accepted: our exact address, a
    /// broadcast on our PAN, or anything in promiscuous mode.
    #[inline]
    #[must_use = "the address is only checked"]
    pub const fn accepts_destination(&self, destination: &MacAddress) -> bool {
        if self.pib.promiscuous() {
            return true;
        }

        match *destination {
            MacAddress::Short(pan_id, address) => {
                (pan_id == self.pib.pan_id() || pan_id == PanId::BROADCAST)
                    && (address == self.pib.short_address() || address == ShortAddress::BROADCAST)
            },
            MacAddress::Extended(pan_id, address) => {
                (pan_id == self.pib.pan_id() || pan_id == PanId::BROADCAST) && address == self.pib.extended_address()
            },
            _ => false,
        }
    }

    /// Apply the radio side effect of the (already updated) PIB attribute.
    fn apply_changed_config(&mut self, attribute: pib::Attribute) -> Result<(), MacError> {
        match attribute {
            pib::Attribute::PhyCurrentChannel => self.phy.set_channel(self.pib.current_channel()),
            pib::Attribute::PhyTransmitPower => self.phy.set_tx_power(self.pib.transmit_power()),
            pib::Attribute::MacShortAddress
            | pib::Attribute::MacPanId
            | pib::Attribute::MacExtendedAddress
            | pib::Attribute::MacPromiscuousMode => self.phy.set_address_filter(address_filter(&self.pib)),
            pib::Attribute::MacRxOnWhenIdle => {
                self.phy.set_rx_on_when_idle(self.pib.rx_on_when_idle());
                Ok(())
            },
            pib::Attribute::MacAssociatedPanCoord
            | pib::Attribute::MacAssociationPermit
            | pib::Attribute::MacAutoRequest
            | pib::Attribute::MacBeaconOrder
            | pib::Attribute::MacBeaconPayload
            | pib::Attribute::MacBeaconPayloadLength
            | pib::Attribute::MacBsn
            | pib::Attribute::MacCoordExtendedAddress
            | pib::Attribute::MacCoordShortAddress
            | pib::Attribute::MacDsn
            | pib::Attribute::MacMaxBe
            | pib::Attribute::MacMaxCsmaBackoffs
            | pib::Attribute::MacMaxFrameRetries
            | pib::Attribute::MacMaxFrameTotalWaitTime
            | pib::Attribute::MacMinBe
            | pib::Attribute::MacResponseWaitTime
            | pib::Attribute::MacSuperframeOrder
            | pib::Attribute::MacTransactionPersistenceTime
            | pib::Attribute::PhyCcaMode
            | pib::Attribute::PhyChannelsSupported
            | pib::Attribute::PhyCurrentPage => Ok(()),
        }
        .map_err(phy_error)
    }

    /// Program `pib`'s channel, transmit power, address filter and
    /// `macRxOnWhenIdle` into `phy`.
    fn apply_full_config(phy: &mut P, pib: &MacPib) -> Result<(), MacError> {
        phy.set_channel(pib.current_channel()).map_err(phy_error)?;
        phy.set_tx_power(pib.transmit_power()).map_err(phy_error)?;
        phy.set_address_filter(address_filter(pib)).map_err(phy_error)?;
        phy.set_rx_on_when_idle(pib.rx_on_when_idle());
        Ok(())
    }

    /// The Frame Pending decision of the PHY's auto-ACK to the Data
    /// Request `data`, where its marks make it exact
    /// ([`RadioPhy::POLL_ACK_REPORT`]): an ACK-requesting poll for this node
    /// received with the address filter on, as
    /// [`ack_pending::data_request_source`] recognises one.
    fn auto_ack_frame_pending(&self, data: &[u8], exact: bool, marked: bool) -> Option<bool> {
        let frame_pending = match (P::POLL_ACK_REPORT, marked) {
            (PollAckReport::Unknown, _) | (PollAckReport::MarkedClear, false) => return None,
            (PollAckReport::MarkedClear | PollAckReport::Exact, _) => !marked,
        };
        (data.first().is_some_and(|&control| control & ACK_REQUEST != 0)
            && exact
            && !self.pib.promiscuous()
            && ack_pending::data_request_source(data).is_some())
        .then_some(frame_pending)
    }

    /// Clear the parent role's queues and the PHY's Frame Pending table.
    fn clear_role_state(&mut self) {
        if R::PARENT {
            self.role.clear_role();
            if self.phy.capabilities().hardware_auto_ack {
                self.phy.clear_ack_frame_pending();
            }
        }
    }

    /// MLME-GET.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_pib(&self, attribute: pib::Attribute) -> pib::Value { self.pib.get(attribute) }

    /// The radio, consuming the MAC.
    #[inline]
    #[must_use = "the radio is only taken"]
    pub fn into_phy(self) -> P { self.phy }

    /// Whether `destination` is exactly this device (not a broadcast).
    #[inline]
    #[must_use = "the address is only checked"]
    pub const fn is_exact_destination(&self, destination: &MacAddress) -> bool {
        match *destination {
            MacAddress::Short(pan_id, address) => {
                address != ShortAddress::BROADCAST && pan_id == self.pib.pan_id() && address == self.pib.short_address()
            },
            MacAddress::Extended(pan_id, address) => {
                pan_id == self.pib.pan_id() && address == self.pib.extended_address()
            },
            _ => false,
        }
    }

    /// Construct a MAC with an explicit role and retained-RX depth, e.g.
    /// `SoftMacCore::<Phy, Parent, 8>::new_custom(phy, pib)`.
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped, when it rejects the PIB's channel, power or
    /// address filter.
    #[inline]
    pub fn new_custom(mut phy: P, pib: MacPib) -> Result<Self, MacError> {
        Self::apply_full_config(&mut phy, &pib)?;
        let random_state = random_seed(&pib);
        Ok(Self {
            counters: MacCounters::new(),
            force_tx_after: 0,
            pending_error: None,
            pending_rx: RxQueue::new(),
            phy,
            pib,
            random_state,
            role: R::new_role(),
        })
    }

    /// The radio.
    #[inline]
    #[must_use = "the radio is only borrowed"]
    pub const fn phy(&self) -> &P { &self.phy }

    /// The radio, mutably.
    #[inline]
    #[must_use = "the radio is only borrowed"]
    pub const fn phy_mut(&mut self) -> &mut P { &mut self.phy }

    /// The MAC PIB.
    #[inline]
    #[must_use = "the PIB is only borrowed"]
    pub const fn pib(&self) -> &MacPib { &self.pib }

    /// MLME-RESET of the PIB: the IEEE defaults with `dsn` and `bsn`, the
    /// PHY's default transmit power, and empty queues.
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped, when it rejects the default configuration;
    /// the MAC then keeps its state.
    #[inline]
    pub fn reset_pib(&mut self, dsn: u8, bsn: u8) -> Result<(), MacError> {
        let mut next = MacPib::new(self.pib.extended_address(), dsn, bsn);
        if self.phy.default_tx_power_dbm() != 0 {
            next.set(pib::Attribute::PhyTransmitPower, pib::Value::I8(self.phy.default_tx_power_dbm()))
                .map_err(pib_error)?;
        }
        Self::apply_full_config(&mut self.phy, &next)?;
        self.pib = next;
        self.pending_rx.clear();
        self.pending_error = None;
        self.random_state = random_seed(&self.pib);
        self.clear_role_state();
        Ok(())
    }

    /// Program the address filter, then commit `macPANId` and
    /// `macShortAddress`.
    fn set_addresses(&mut self, pan_id: PanId, short_address: ShortAddress) -> Result<(), MacError> {
        let filter = (!self.pib.promiscuous()).then_some(PhyAddressFilter {
            extended_address: self.pib.extended_address(),
            pan_id,
            short_address,
        });
        self.phy.set_address_filter(filter).map_err(phy_error)?;
        self.pib.set_addresses(pan_id, short_address);
        Ok(())
    }

    /// Tune the radio, then commit `macCurrentChannel`.
    fn set_channel(&mut self, channel: u8) -> Result<(), MacError> {
        if !(11..=26).contains(&channel) {
            return Err(MacError::InvalidParameter);
        }
        self.phy.set_channel(channel).map_err(phy_error)?;
        self.pib.set_current_channel(channel);
        Ok(())
    }

    /// MLME-SET. A value whose radio side effect fails is not committed.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] for a value the PIB rejects; the PHY's
    /// error, mapped, when it rejects the change.
    #[inline]
    pub fn set_pib(&mut self, attribute: pib::Attribute, value: pib::Value) -> Result<(), MacError> {
        let previous = self.pib.get(attribute);
        self.pib.set(attribute, value).map_err(pib_error)?;
        self.apply_changed_config(attribute).inspect_err(|_| {
            // `previous` was read from a valid PIB, so restoring it succeeds.
            self.pib.set(attribute, previous).unwrap_or_else(drop);
        })
    }

    /// The oldest retained received frame, removed from the queue.
    #[inline]
    #[must_use = "the frame is removed from the queue"]
    pub const fn take_pending_rx(&mut self) -> Option<PhyRxFrame> { self.pending_rx.pop_front() }

    /// The PIB's CSMA-CA and retransmission parameters for a PHY that
    /// offloads them.
    const fn tx_params(&self) -> TxParams {
        TxParams {
            max_be:            self.pib.max_be(),
            max_csma_backoffs: self.pib.max_csma_backoffs(),
            max_frame_retries: self.pib.max_frame_retries(),
            min_be:            self.pib.min_be(),
        }
    }
}

impl<P: RadioPhy + PlatformServices, R: MacRole, const RX: usize> Core<P, R, RX> {
    /// Classify one received frame for [`Self::listen`].
    ///
    /// * During a scan only beacons are used, merged into `beacons`.
    /// * An Imm-Ack ends the window only when it matches `Want::Ack`.
    /// * Data frames and MAC commands addressed exactly to us with the ACK
    ///   request bit get a software ACK (unless the PHY auto-ACKs).
    /// * Retained frames: data frames to an accepted destination (pending RX),
    ///   MAC commands on a parent (command queue), and Association Responses
    ///   addressed to us (pending RX, unless it is the response being waited
    ///   for). Everything else is dropped, including the retransmission of an
    ///   acknowledged data frame already retained on a parent
    ///   ([`RxRetransmissions`]; it is acknowledged again).
    ///
    /// Returns the software ACK to send (`sequence`, `frame_pending`) and
    /// the early-exit outcome. The frame is the one just written to
    /// [`RxQueue::rx_slot`]; retaining it commits that slot.
    fn accept(&mut self, want: Want, beacons: Option<&mut PanDescriptors>) -> (Option<(u8, bool)>, Option<Heard>) {
        let Some(frame) = self.pending_rx.received() else {
            return (None, None);
        };
        let data = frame.as_slice();
        let Some(&[control, _, sequence]) = data.first_chunk() else {
            return (None, None);
        };
        let kind = control & FRAME_TYPE_MASK;
        if let Want::Beacons(channel) = want {
            if kind == FRAME_TYPE_BEACON
                && let Some(descriptors) = beacons
                && let Some(descriptor) = parse_beacon(channel, data, frame.lqi())
            {
                upsert_pan_descriptor(descriptors, descriptor);
            }
            return (None, None);
        }
        if kind == FRAME_TYPE_ACK {
            let heard = match want {
                Want::Ack(expected) if sequence == expected => {
                    Some(Heard::Ack(AckResult { frame_pending: control & FRAME_PENDING != 0 }))
                },
                Want::Ack(_) | Want::AssocResponse | Want::Beacons(_) | Want::PollResponse | Want::Retained => None,
            };
            return (None, heard);
        }
        let command = kind == FRAME_TYPE_COMMAND;
        if kind != FRAME_TYPE_DATA && !command {
            return (None, None);
        }

        let (source, destination, payload_offset, _) = parse_mac_addresses(data);
        if payload_offset < MIN_FRAME_LEN || payload_offset > data.len() {
            return (None, None);
        }
        let exact = self.is_exact_destination(&destination);
        let ack_request = control & ACK_REQUEST != 0;
        let ack = (ack_request && exact && !self.phy.capabilities().hardware_auto_ack)
            .then(|| (sequence, R::PARENT && command && self.role.frame_pending_for(&source)));
        // An acknowledged data frame to us that repeats the sender's last one
        // (it missed our ACK): acknowledged again, not retained (a parent).
        #[cfg(feature = "rx-retransmission-filter")]
        if R::PARENT
            && !command
            && exact
            && ack_request
            && data.get(1).is_some_and(|&control_high| control_high & 0xC0 != 0)
            && self.role.repeated_frame(&source, sequence, self.phy.monotonic_micros())
        {
            return (ack, None);
        }
        // The Frame Pending bit this poll was answered with: the software ACK
        // about to be sent, or the PHY's own auto-ACK as it marks it.
        let acked_without_frame_pending =
            ack.map_or_else(|| frame.acked_without_frame_pending(), |(_, frame_pending)| !frame_pending);

        let retained = matches!(want, Want::Retained).then_some(Heard::Queued);
        let association = if command && exact { parse_association_response(data) } else { None };
        let heard = if let Some((address, status)) = association {
            if matches!(want, Want::AssocResponse) {
                Some(Heard::Association(address, status))
            } else {
                // Kept for `take_pending_association_response`.
                self.pending_rx.commit_back();
                None
            }
        } else if !self.accepts_destination(&destination) {
            None
        } else if command {
            if R::PARENT {
                let lqi = frame.lqi();
                let ack_frame_pending = ack.map_or_else(
                    || self.auto_ack_frame_pending(data, exact, acked_without_frame_pending),
                    |(_, frame_pending)| Some(frame_pending),
                );
                self.role.queue_command(data, lqi, acked_without_frame_pending, ack_frame_pending);
                retained
            } else {
                None
            }
        } else if matches!(want, Want::PollResponse) && exact && self.is_from_coordinator(&source) {
            // The poll response is consumed next, ahead of other traffic.
            self.pending_rx.commit_front();
            Some(Heard::Queued)
        } else {
            // Kept for a later `receive_data` / `poll`.
            self.pending_rx.commit_back();
            retained
        };
        (ack, heard)
    }

    /// MLME-ASSOCIATE: send the Association Request, then poll for the
    /// response (one transmit, one listen and one delay await in a loop).
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] for an invalid coordinator or own
    /// address; [`MacError::NoData`] when no response came; the transmit
    /// and receive errors.
    #[inline]
    pub fn associate<'core>(
        &'core mut self,
        request: &MlmeAssociateRequest,
    ) -> impl Future<Output = Result<MlmeAssociateConfirm, MacError>> + use<'core, P, R, RX> {
        let prepared = self.prepare_association(request);
        let coordinator = request.coord_address;
        let capability_info = request.capability_info;
        // Not an `async fn`, see `send_data`.
        async move {
            prepared?;

            for polls in 0..=MAX_ASSOCIATION_POLLS {
                let ack = {
                    let sequence = self.pib.next_dsn();
                    let own = self.pib.extended_address();
                    let frame = if polls == 0 {
                        build_association_request(sequence, &coordinator, &own, &capability_info)
                    } else {
                        let mut frame = heapless::Vec::new();
                        // A 24-byte Data Request always fits.
                        frame.extend_from_slice(&build_data_request(sequence, &coordinator, &own)).unwrap_or_else(drop);
                        frame
                    };
                    self.transmit(&frame, true).await?
                };

                // The direct response window follows the request; after a poll,
                // a Frame Pending ACK announces the queued response, so wait
                // the backend's poll-response window for it. Otherwise listen
                // only briefly before the next poll.
                let wait_us = if polls == 0 {
                    ASSOCIATION_DIRECT_WAIT_US
                } else if ack.frame_pending {
                    P::POLL_RESPONSE_WAIT_US
                } else {
                    POLL_RESPONSE_WAIT_US
                };
                let response = match self.take_pending_association_response() {
                    Some(pending) => Some(pending),
                    None => match self.listen(wait_us, Want::AssocResponse, None).await? {
                        Some(Heard::Association(address, status)) => Some((address, status)),
                        Some(Heard::Ack(_) | Heard::Queued) | None => None,
                    },
                };
                if let Some((address, status)) = response {
                    let confirm = self.finish_association(address, status)?;
                    if confirm.status == AssociationStatus::Success
                        // Until the parent's first unicast to the new
                        // address (normally the Transport-Key), placed at the
                        // front like a poll response. Retained RX keeps only
                        // the newest `RX` frames, so listening on through a
                        // broadcast burst would push the key out before the
                        // upper layer reads it.
                        && let Err(error) =
                            self.listen(POST_ASSOCIATION_RX_US, Want::PollResponse, None).await
                    {
                        self.pending_error = Some(error);
                    }
                    return Ok(confirm);
                }

                if polls != 0 {
                    self.phy.delay_micros(ASSOCIATION_POLL_DELAY_US).await;
                }
            }
            Err(MacError::NoData)
        }
    }

    /// The Association Response in `frame`, if it is one addressed to us.
    fn association_response_for_us(&self, frame: &PhyRxFrame) -> Option<(ShortAddress, u8)> {
        let data = frame.as_slice();
        let (_, destination, payload_offset, _) = parse_mac_addresses(data);
        (payload_offset >= MIN_FRAME_LEN && payload_offset <= data.len() && self.is_exact_destination(&destination))
            .then(|| parse_association_response(data))
            .flatten()
    }

    /// Return to the unassociated state: no PAN, no short address, no
    /// coordinator, nothing retained.
    fn clear_association(&mut self) -> Result<(), MacError> {
        self.set_addresses(PanId::BROADCAST, ShortAddress::BROADCAST)?;
        self.pib.set_coordinator(ShortAddress::BROADCAST, [0; 8]);
        self.pending_rx.clear();
        self.pending_error = None;
        Ok(())
    }

    /// Unslotted CSMA-CA around one PHY transmit attempt. With `ack_wait`
    /// (only for an [`AckWaitTx`] PHY) the attempt includes the PHY's
    /// hardware ACK wait; otherwise a sent frame reports a default ACK.
    ///
    /// `failed_rounds` counts this frame's CSMA-CA rounds that ended on a busy
    /// channel, across its retransmissions. Once it reaches
    /// [`Self::force_tx_after`] (when set), the frame goes out without CCA,
    /// and so do its remaining retransmissions: the Silicon Labs stack
    /// documents `forceTxAfterFailedCca` per packet (after the set number of
    /// consecutive CSMA failures, the packet is sent with the standard number
    /// of MAC retries and CCA off). Each forced transmission still waits its
    /// random backoff (`macMinBE`), so retransmissions of a forced frame are
    /// not sent back to back and do not line up with another node's. Until
    /// then a failed round starts the next one.
    fn csma<'core>(
        &'core mut self,
        frame: &'core [u8],
        ack_wait: bool,
        failed_rounds: &'core mut u8,
    ) -> impl Future<Output = Result<Option<AckResult>, MacError>> + 'core {
        let mut backoff_exponent = self.pib.min_be();
        async move {
            let mut backoff_count = 0_u8;

            loop {
                let forced = self.force_tx_after != 0 && *failed_rounds >= self.force_tx_after;
                let slots = csma_backoff_slots(self.next_random_u32(), backoff_exponent);
                if slots != 0 {
                    self.phy.delay_micros(u32::from(slots).strict_mul(UNIT_BACKOFF_PERIOD_US)).await;
                }

                let result = if forced {
                    let sent = self.phy.transmit_without_cca(frame).await;
                    if <P::Tx as TxOffload>::ACK_WAIT && ack_wait {
                        sent
                    } else {
                        sent.map(|_| Some(AckResult::default()))
                    }
                } else if <P::Tx as TxOffload>::ACK_WAIT && ack_wait {
                    self.phy.try_transmit_acknowledged(frame).await
                } else {
                    self.phy.try_transmit(frame).await.map(|()| Some(AckResult::default()))
                };
                if result == Err(PhyError::ChannelBusy) {
                    self.counters.cca_failures = self.counters.cca_failures.wrapping_add(1);
                }
                match result {
                    Ok(ack) => return Ok(ack),
                    Err(PhyError::ChannelBusy) if backoff_count < self.pib.max_csma_backoffs() => {
                        backoff_count = backoff_count.saturating_add(1);
                        backoff_exponent = backoff_exponent.saturating_add(1).min(self.pib.max_be());
                    },
                    Err(PhyError::ChannelBusy) if self.force_tx_after != 0 && !forced => {
                        // A failed round: the next one, or the forced
                        // transmission once enough rounds failed.
                        *failed_rounds = failed_rounds.saturating_add(1);
                        backoff_count = 0;
                        backoff_exponent = self.pib.min_be();
                    },
                    Err(error) => return Err(phy_error(error)),
                }
            }
        }
    }

    /// Build the MPDU of a direct MCPS-DATA request and decide whether it
    /// requests an ACK.
    fn data_frame(&mut self, request: &McpsDataRequest<'_>) -> Result<DataMpdu, MacError> {
        if request.tx_options.indirect() {
            return Err(MacError::Unsupported);
        }
        if request.tx_options.security_enabled() {
            return Err(MacError::SecurityError);
        }
        if request.src_addr_mode == AddressMode::Short && self.pib.short_address().get() >= 0xFFF8 {
            return Err(MacError::InvalidParameter);
        }

        let ack_requested = request.tx_options.ack_tx()
            && !matches!(
                request.dst_address,
                MacAddress::Short(_, address) if address == ShortAddress::BROADCAST
            );
        let frame = build_data_frame(&DataFrame {
            ack_request:   ack_requested,
            dst_address:   &request.dst_address,
            frame_pending: request.tx_options.frame_pending(),
            own_extended:  &self.pib.extended_address(),
            own_short:     self.pib.short_address(),
            payload:       request.payload,
            sequence:      self.pib.next_dsn(),
            src_addr_mode: request.src_addr_mode,
        })
        .map_err(map_build_error)?;
        Ok(DataMpdu { ack_requested, frame })
    }

    /// MLME-DISASSOCIATE (direct notification to the parent).
    ///
    /// # Errors
    ///
    /// [`MacError::Unsupported`] for an indirect notification;
    /// [`MacError::InvalidParameter`] when this device or the parent has no
    /// valid address; the transmit error.
    #[inline]
    pub fn disassociate<'core>(
        &'core mut self,
        request: &MlmeDisassociateRequest,
    ) -> impl Future<Output = Result<(), MacError>> + use<'core, P, R, RX> {
        let notification = self.disassociation_notification(request);
        // Not an `async fn`, see `send_data`.
        async move {
            let frame = notification.as_ref().map_err(|&error| error)?;
            let transmit_result = self.transmit(frame, true).await;
            self.clear_association()?;
            transmit_result.map(|_| ())
        }
    }

    /// Build the Disassociation Notification of `request`.
    fn disassociation_notification(
        &mut self,
        request: &MlmeDisassociateRequest,
    ) -> Result<heapless::Vec<u8, 32>, MacError> {
        if request.tx_indirect {
            return Err(MacError::Unsupported);
        }
        if self.pib.short_address().get() >= 0xFFF8
            || request.device_address.pan_id() != self.pib.pan_id()
            || match request.device_address {
                MacAddress::Short(_, address) => address.get() >= 0xFFF8,
                MacAddress::Extended(_, address) => is_zero(address) || address == [0xFF; 8],
                _ => true,
            }
        {
            return Err(MacError::InvalidParameter);
        }

        Ok(build_disassociation_notification(
            self.pib.next_dsn(),
            &request.device_address,
            self.pib.short_address(),
            &self.pib.extended_address(),
            request.reason,
        ))
    }

    /// Commit a successful Association Response to the PIB.
    fn finish_association(&mut self, short_address: ShortAddress, code: u8) -> Result<MlmeAssociateConfirm, MacError> {
        let status = match code {
            0x00 => AssociationStatus::Success,
            0x01 => AssociationStatus::PanAtCapacity,
            _ => AssociationStatus::PanAccessDenied,
        };
        if status == AssociationStatus::Success {
            if short_address.get() >= 0xFFF8 {
                return Err(MacError::AssociationDenied);
            }
            self.set_addresses(self.pib.pan_id(), short_address)?;
            self.pib.set_associated_pan_coord(true);
        }
        Ok(MlmeAssociateConfirm { short_address, status })
    }

    /// Convert an already-acknowledged frame into a data indication.
    ///
    /// Non-data frames and frames for other destinations yield `None`.
    fn indication_from(&self, frame: &PhyRxFrame) -> Option<McpsDataIndication> {
        let data = frame.as_slice();
        let &[control, _, sequence] = data.first_chunk()?;
        if control & FRAME_TYPE_MASK != FRAME_TYPE_DATA {
            return None;
        }

        let (source, destination, payload_offset, security_use) = parse_mac_addresses(data);
        if payload_offset < MIN_FRAME_LEN || !self.accepts_destination(&destination) {
            return None;
        }

        rx_indication! {frame, McpsDataIndication {
            dst_address: destination,
            lqi: frame.lqi(),
            payload: indication_payload(data.get(payload_offset..)?, frame, sequence)?,
            security_use,
            src_address: source,
        }}
    }

    /// Whether `source` is our parent.
    const fn is_from_coordinator(&self, source: &MacAddress) -> bool {
        let coordinator_short = self.pib.coord_short_address();
        let coordinator_extended = self.pib.coord_extended_address();
        match *source {
            MacAddress::Short(pan_id, address) => {
                coordinator_short.get() < 0xFFF8 && address == coordinator_short && pan_id == self.pib.pan_id()
            },
            MacAddress::Extended(_, address) => !is_zero(coordinator_extended) && address == coordinator_extended,
            _ => false,
        }
    }

    /// The single receive loop of the MAC.
    ///
    /// Listens up to `timeout_us` and returns early when a frame matching
    /// `want` was heard; a scan's beacons are merged into `beacons`. Every
    /// frame is received straight into the retained-frame queue's free slot
    /// and classified by [`Self::accept`] (synchronously, so no frame is held
    /// across an await or copied through the stack); a software Imm-Ack, when
    /// one is due, is sent afterwards.
    async fn listen(
        &mut self,
        timeout_us: u32,
        want: Want,
        mut beacons: Option<&mut PanDescriptors>,
    ) -> Result<Option<Heard>, MacError> {
        let started_at = self.phy.monotonic_micros();

        for _ in 0..MAX_RX_FRAMES {
            let elapsed = self.phy.monotonic_micros().wrapping_sub(started_at);
            let Some(remaining) = timeout_us.checked_sub(elapsed) else {
                break;
            };
            let Some(slot) = self.pending_rx.rx_slot() else {
                break;
            };
            let (ack, heard) = match self.phy.receive(remaining, slot).await {
                Ok(true) => self.accept(want, beacons.as_deref_mut()),
                Ok(false) => break,
                Err(PhyError::CrcFailed) => continue,
                Err(error) => return Err(phy_error(error)),
            };
            // Software Imm-Ack fallback for PHYs without hardware / ISR
            // auto-ACK. A busy channel is not fatal: the ACK is simply not
            // sent and the originator retransmits, exactly as if it had been
            // lost on air.
            if let Some((sequence, frame_pending)) = ack {
                match self.phy.send_ack(sequence, frame_pending).await {
                    Ok(()) | Err(PhyError::ChannelBusy) => {},
                    Err(error) => return Err(phy_error(error)),
                }
            }
            if heard.is_some() {
                return Ok(heard);
            }
        }

        Ok(None)
    }

    /// The next value of the CSMA-CA backoff's xorshift generator.
    const fn next_random_u32(&mut self) -> u32 {
        let mut value = self.random_state;
        value ^= value << 13_u32;
        value ^= value >> 17_u32;
        value ^= value << 5_u32;
        self.random_state = if value == 0 { 1 } else { value };
        value
    }

    /// Send one MAC Data Request to the parent and return the indirect frame
    /// it delivers, if any.
    ///
    /// PHYs with [`RadioPhy::POLL_EXTENDED_FALLBACK`] follow a short-source
    /// poll that returned nothing with a second, extended-source poll.
    ///
    /// # Errors
    ///
    /// As [`Self::poll_within`].
    #[inline]
    pub fn poll(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>> { self.poll_within(u32::MAX) }

    /// Resolve the parent address and our preferred source address for a
    /// Data Request.
    const fn poll_addresses(&self) -> Result<PollAddresses, MacError> {
        let own_short = self.pib.short_address();
        let coordinator_short = self.pib.coord_short_address();
        let coordinator_extended = self.pib.coord_extended_address();
        let short_source = own_short.get() < 0xFFF8;
        let extended_source = !is_zero(self.pib.extended_address());
        let coordinator = if coordinator_short.get() < 0xFFF8 {
            MacAddress::Short(self.pib.pan_id(), coordinator_short)
        } else if !is_zero(coordinator_extended) {
            MacAddress::Extended(self.pib.pan_id(), coordinator_extended)
        } else {
            return Err(MacError::InvalidParameter);
        };
        if !short_source && !extended_source {
            return Err(MacError::InvalidParameter);
        }
        Ok(PollAddresses { coordinator, extended_source, own_short, short_source })
    }

    /// [`Self::poll_within`]; `extended_fallback == false` never sends the
    /// second, extended-source poll ([`MacDriver::mlme_poll_joined`]). One
    /// instance serves both (a backend without the fallback ignores it).
    async fn poll_with(&mut self, timeout_us: u32, extended_fallback: bool) -> Result<Option<MacFrame>, MacError> {
        let started_at = self.phy.monotonic_micros();
        if let Some(frame) = self.take_pending_data() {
            return Ok(Some(frame));
        }
        if let Some(error) = self.pending_error.take() {
            return Err(error);
        }

        let addresses = self.poll_addresses()?;
        let mut short_source = addresses.short_source;
        loop {
            let sent = {
                let sequence = self.pib.next_dsn();
                let request = if short_source {
                    build_data_request_short(sequence, &addresses.coordinator, addresses.own_short)
                } else {
                    build_data_request(sequence, &addresses.coordinator, &self.pib.extended_address())
                };
                self.transmit(&request, true).await
            };
            let ack = match sent {
                Ok(ack) => ack,
                // Only the first pass (`short_source` still as resolved)
                // reports a failure.
                Err(error) if short_source == addresses.short_source => return Err(error),
                Err(_) => return Ok(None),
            };
            let elapsed = self.phy.monotonic_micros().wrapping_sub(started_at);
            let Some(remaining) = timeout_us.checked_sub(elapsed).filter(|&remaining| remaining != 0) else {
                return Ok(None);
            };
            if let Some(frame) = self.take_pending_data() {
                return Ok(Some(frame));
            }
            // IEEE 802.15.4-2015 §6.7.3: after Frame Pending the parent
            // delivers the buffered frame from itself to this device;
            // `listen` queues it at the front of pending RX.
            if ack.frame_pending
                && self
                    .listen(self.phy.poll_response_wait_us().min(remaining), Want::PollResponse, None)
                    .await?
                    .is_some()
            {
                return Ok(self.take_pending_data());
            }
            if !(P::POLL_EXTENDED_FALLBACK && extended_fallback && short_source && addresses.extended_source) {
                return Ok(None);
            }
            short_source = false;
        }
    }

    /// [`Self::poll`] with the `mlme_poll_timeout` contract: no frame that
    /// completed `timeout_us` or later after the call is returned.
    ///
    /// The deadline is checked after each Data Request, and the
    /// poll-response window is cut at it. A frame that arrives later is not
    /// consumed here: it stays queued in pending RX, or with the radio, for
    /// a later receive. (A radio that acknowledges in hardware or in its
    /// receive interrupt has already acknowledged such a frame, so dropping
    /// it would lose it.)
    ///
    /// A short-source poll that returned nothing is followed (with
    /// [`RadioPhy::POLL_EXTENDED_FALLBACK`]) by a second, extended-source
    /// poll that retrieves a frame the parent queued by our EUI-64 (Rejoin
    /// Response, Transport-Key). A transmit failure of that optional second
    /// poll is reported as "no data" so it never masks the first result.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] without a parent or own address; the
    /// transmit error of the first Data Request; a receive error.
    #[inline]
    pub fn poll_within(&mut self, timeout_us: u32) -> impl Future<Output = Result<Option<MacFrame>, MacError>> {
        self.poll_with(timeout_us, true)
    }

    /// Validate an MLME-ASSOCIATE request, then tune to its channel and PAN
    /// and record its coordinator.
    fn prepare_association(&mut self, request: &MlmeAssociateRequest) -> Result<(), MacError> {
        if is_zero(self.pib.extended_address())
            || self.pib.extended_address() == [0xFF; 8]
            || request.coord_address.pan_id() == PanId::BROADCAST
            || match request.coord_address {
                MacAddress::Short(_, address) => address.get() >= 0xFFF8,
                MacAddress::Extended(_, address) => is_zero(address) || address == [0xFF; 8],
                _ => true,
            }
        {
            return Err(MacError::InvalidParameter);
        }

        self.set_channel(request.channel)?;
        self.set_addresses(request.coord_address.pan_id(), ShortAddress::BROADCAST)?;
        let (coord_short, coord_extended) = match request.coord_address {
            MacAddress::Short(_, address) => (address, [0; 8]),
            MacAddress::Extended(_, address) => (ShortAddress::BROADCAST, address),
            _ => return Err(MacError::InvalidParameter),
        };
        self.pib.set_coordinator(coord_short, coord_extended);
        self.pending_rx.clear();
        self.pending_error = None;
        Ok(())
    }

    /// MCPS-DATA.indication: the next retained data frame, listening up to
    /// `timeout_us` for one.
    ///
    /// # Errors
    ///
    /// [`MacError::NoData`] when no data frame came (or, on a parent, a Data
    /// Request is to be serviced first); a receive error.
    #[inline]
    pub async fn receive_data(&mut self, timeout_us: u32) -> Result<McpsDataIndication, MacError> {
        let started_at = self.phy.monotonic_micros();

        for _ in 0..MAX_RX_FRAMES {
            // Queued frames were acknowledged when they were queued.
            if let Some(indication) = self.take_pending_indication() {
                return Ok(indication);
            }
            if R::PARENT && self.role.take_service_request() {
                return Err(MacError::NoData);
            }
            if let Some(error) = self.pending_error.take() {
                return Err(error);
            }
            let elapsed = self.phy.monotonic_micros().wrapping_sub(started_at);
            let Some(remaining) = timeout_us.checked_sub(elapsed) else {
                break;
            };
            if self.listen(remaining, Want::Retained, None).await?.is_none() {
                break;
            }
        }

        Err(MacError::NoData)
    }

    /// MLME-RESET. `set_default_pib` restores the IEEE defaults with a
    /// random DSN and BSN; otherwise the PIB is reprogrammed into the radio.
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped, when it rejects the configuration.
    #[inline]
    pub fn reset(&mut self, set_default_pib: bool) -> Result<(), MacError> {
        if set_default_pib {
            let [dsn, bsn, _, _] = self.next_random_u32().to_le_bytes();
            return self.reset_pib(dsn, bsn);
        }

        Self::apply_full_config(&mut self.phy, &self.pib)?;
        self.pending_rx.clear();
        self.pending_error = None;
        self.clear_role_state();
        Ok(())
    }

    /// MLME-SCAN (ED, active or passive). The address filter is disabled for
    /// the scan; the original channel and filter are restored afterwards,
    /// also when the scan fails.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] for a scan duration above 14;
    /// [`MacError::Unsupported`] for an orphan scan; [`MacError::NoBeacon`]
    /// when an active or passive scan found no PAN; the radio's errors.
    #[inline]
    pub fn scan<'core>(
        &'core mut self,
        request: &MlmeScanRequest,
    ) -> impl Future<Output = Result<MlmeScanConfirm, MacError>> + use<'core, P, R, RX> {
        let duration = scan_window_us(request);
        let scan_type = request.scan_type;
        let channel_mask = request.channel_mask;
        async move {
            let duration_us = duration?;
            let original_channel = self.pib.current_channel();
            self.phy.set_address_filter(None).map_err(phy_error)?;

            let mut confirm = MlmeScanConfirm::pans(scan_type, heapless::Vec::new());
            let scan_result = self.scan_channels(scan_type, channel_mask, duration_us, &mut confirm).await;

            self.set_channel(original_channel)?;
            self.phy.set_address_filter(address_filter(&self.pib)).map_err(phy_error)?;
            scan_result?;

            if scan_type != ScanType::Ed && confirm.pan_descriptors.is_empty() {
                return Err(MacError::NoBeacon);
            }
            Ok(confirm)
        }
    }

    /// Scan the channels of `channel_mask` for `duration_us` each, into
    /// `confirm`; stops at the first error.
    async fn scan_channels(
        &mut self,
        scan_type: ScanType,
        channel_mask: ChannelMask,
        duration_us: u32,
        confirm: &mut MlmeScanConfirm,
    ) -> Result<(), MacError> {
        for entry in channel_mask.iter() {
            let channel = entry.number();
            self.set_channel(channel)?;

            if scan_type == ScanType::Ed {
                let energy = self.phy.energy_detect(duration_us).await.map_err(phy_error)?;
                confirm.energy_list.push(EdValue { channel, energy }).unwrap_or_else(drop);
                continue;
            }
            if scan_type == ScanType::Active {
                let sent = {
                    let beacon_request = build_beacon_request(self.pib.next_dsn());
                    self.transmit(&beacon_request, false).await
                };
                match sent {
                    Ok(_) => {},
                    // A busy channel only means no beacon request went
                    // out on it; keep scanning the remaining channels.
                    Err(MacError::ChannelAccessFailure) => continue,
                    Err(error) => return Err(error),
                }
            }
            self.listen(duration_us, Want::Beacons(channel), Some(&mut confirm.pan_descriptors)).await?;
        }
        Ok(())
    }

    /// Transmit a built MCPS-DATA frame.
    // Not an `async fn`: its body would move `frame` from the argument into
    // a second local copy. The `async move` block only borrows the capture.
    fn send_data(
        &mut self,
        frame: Result<DataMpdu, MacError>,
        msdu_handle: u8,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> {
        let confirm = McpsDataConfirm::new(msdu_handle);
        async move {
            let mpdu = frame.as_ref().map_err(|&error| error)?;
            self.transmit(&mpdu.frame, mpdu.ack_requested).await?;
            Ok(confirm)
        }
    }

    /// Put the radio into its lowest-power idle state ([`RadioPhy::sleep`]).
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped.
    #[inline]
    pub fn sleep(&mut self) -> Result<(), MacError> { self.phy.sleep().map_err(phy_error) }

    /// Remove the oldest retained Association Response addressed to us; the
    /// other retained frames keep their order.
    fn take_pending_association_response(&mut self) -> Option<(ShortAddress, u8)> {
        let (index, response) = (0..self.pending_rx.len()).find_map(|index| {
            self.pending_rx
                .get(index)
                .and_then(|frame| self.association_response_for_us(frame))
                .map(|found| (index, found))
        })?;
        self.pending_rx.remove(index);
        Some(response)
    }

    /// The payload of the next queued data indication.
    fn take_pending_data(&mut self) -> Option<MacFrame> {
        self.take_pending_indication().map(|indication| indication.payload)
    }

    /// The next queued data indication; non-data frames are discarded.
    ///
    /// Converts the frame in place before dropping it from the queue, so no
    /// copy of the received frame is made in the caller's (poll) frame.
    fn take_pending_indication(&mut self) -> Option<McpsDataIndication> {
        while let Some(frame) = self.pending_rx.front() {
            let indication = self.indication_from(frame);
            self.pending_rx.drop_front();
            if let Some(handed_up) = indication {
                self.counters.received(&handed_up.dst_address);
                return Some(handed_up);
            }
        }
        None
    }

    /// Transmit `frame` through the backend's [`RadioPhy::Tx`] path, and
    /// count it.
    async fn transmit(&mut self, frame: &[u8], ack_requested: bool) -> Result<AckResult, MacError> {
        let sent = P::Tx::transmit(self, frame, ack_requested).await;
        self.counters.sent(ack_requested, sent.is_ok());
        sent
    }

    /// Transmit `frame` (ACK request set) with CSMA-CA, ACK wait and
    /// `macMaxFrameRetries` retransmissions, using the backend's
    /// [`RadioPhy::Tx`] path.
    ///
    /// # Errors
    ///
    /// [`MacError::NoAck`] when every retransmission went unacknowledged;
    /// the PHY's error, mapped.
    #[inline]
    pub fn transmit_acknowledged<'core>(
        &'core mut self,
        frame: &'core [u8],
    ) -> impl Future<Output = Result<AckResult, MacError>> + 'core {
        self.transmit(frame, true)
    }

    /// Transmit `frame` with unslotted CSMA-CA and no ACK request.
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped.
    #[inline]
    pub async fn transmit_csma(&mut self, frame: &[u8]) -> Result<(), MacError> {
        self.transmit(frame, false).await.map(|_| ())
    }

    /// MCPS-DATA. The frame is built synchronously, so the returned future
    /// holds only the frame and the transmit state, not the request.
    ///
    /// # Errors
    ///
    /// [`MacError::Unsupported`] for an indirect request;
    /// [`MacError::SecurityError`] for MAC security;
    /// [`MacError::InvalidParameter`] for a short source without a short
    /// address; [`MacError::FrameTooLong`]; the transmit error.
    #[inline]
    pub fn transmit_data<'core>(
        &'core mut self,
        request: &McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> + use<'core, P, R, RX> {
        let frame = self.data_frame(request);
        self.send_data(frame, request.msdu_handle)
    }

    /// Wake the radio ([`RadioPhy::wake`]) and re-apply channel, TX power
    /// and address filter from the PIB.
    ///
    /// # Errors
    ///
    /// The PHY's error, mapped.
    #[inline]
    pub fn wake(&mut self) -> Result<(), MacError> {
        self.phy.wake().map_err(phy_error)?;
        Self::apply_full_config(&mut self.phy, &self.pib)
    }
}

/// A [`Core`] is a [`zigbee_crypto::ForwardAesProvider`] by delegating to
/// its phy, so a platform whose `RadioPhy` overrides `forward_cipher` with a
/// hardware AES backend serves CCM*/AES-MMO from hardware, while every phy
/// that keeps the default software provider yields the exact software
/// behaviour as before.
impl<P: RadioPhy + PlatformServices, R: MacRole, const RX: usize> zigbee_crypto::ForwardAesProvider for Core<P, R, RX> {
    #[inline]
    fn forward_cipher(&mut self, key: &zigbee_crypto::AesKey) -> impl zigbee_crypto::Aes128Forward + '_ {
        self.phy.forward_cipher(key)
    }
}

impl<P: RadioPhy + PlatformServices, R: MacRole, const RX: usize> MacDriver for Core<P, R, RX> {
    #[inline]
    fn capabilities(&self) -> MacCapabilities {
        let phy = self.phy.capabilities();
        MacCapabilities {
            coordinator:       cfg!(feature = "pan-coordinator") && R::PARENT,
            hardware_security: false,
            max_payload:       102,
            router:            R::PARENT,
            tx_power_max:      TxPower::new(phy.tx_power_max),
            tx_power_min:      TxPower::new(phy.tx_power_min),
        }
    }

    #[inline]
    fn counters(&self) -> Option<MacCounters> { Some(self.counters) }

    #[inline]
    fn mac_command_event(&mut self) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        R::command_event(self, DATA_INDICATION_WAIT_US)
    }

    #[inline]
    fn mac_command_event_timeout(
        &mut self,
        timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        R::command_event(self, timeout_us)
    }

    #[inline]
    fn mcps_data(&mut self, req: McpsDataRequest<'_>) -> impl Future<Output = Result<McpsDataConfirm, MacError>> {
        self.transmit_data(&req)
    }

    #[inline]
    fn mcps_data_indication(&mut self) -> impl Future<Output = Result<McpsDataIndication, MacError>> {
        self.receive_data(DATA_INDICATION_WAIT_US)
    }

    #[inline]
    fn mcps_data_indication_timeout(
        &mut self,
        timeout_us: u32,
    ) -> impl Future<Output = Result<McpsDataIndication, MacError>> {
        self.receive_data(timeout_us)
    }

    #[inline]
    fn mcps_indirect_data(
        &mut self,
        req: McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> {
        R::indirect_data(self, &req)
    }

    #[inline]
    fn mlme_associate(
        &mut self,
        req: MlmeAssociateRequest,
    ) -> impl Future<Output = Result<MlmeAssociateConfirm, MacError>> {
        self.associate(&req)
    }

    #[inline]
    fn mlme_associate_response(&mut self, rsp: MlmeAssociateResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(R::associate_response(self, rsp))
    }

    #[inline]
    fn mlme_beacon_response(&mut self, rsp: MlmeBeaconResponse) -> impl Future<Output = Result<(), MacError>> {
        R::beacon_response(self, rsp)
    }

    #[inline]
    fn mlme_disassociate(&mut self, req: MlmeDisassociateRequest) -> impl Future<Output = Result<(), MacError>> {
        self.disassociate(&req)
    }

    #[inline]
    fn mlme_get(&self, attr: pib::Attribute) -> impl Future<Output = Result<pib::Value, MacError>> {
        future::ready(Ok(self.get_pib(attr)))
    }

    #[inline]
    fn mlme_orphan_response(&mut self, rsp: MlmeOrphanResponse) -> impl Future<Output = Result<(), MacError>> {
        R::orphan_response(self, rsp)
    }

    #[inline]
    fn mlme_poll(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>> { self.poll_within(u32::MAX) }

    #[inline]
    fn mlme_poll_joined(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>> {
        self.poll_with(u32::MAX, false)
    }

    #[inline]
    fn mlme_poll_timeout(&mut self, timeout_us: u32) -> impl Future<Output = Result<Option<MacFrame>, MacError>> {
        self.poll_within(timeout_us)
    }

    #[inline]
    fn mlme_reset(&mut self, set_default_pib: bool) -> Result<(), MacError> { self.reset(set_default_pib) }

    #[inline]
    fn mlme_scan(&mut self, req: MlmeScanRequest) -> impl Future<Output = Result<MlmeScanConfirm, MacError>> {
        self.scan(&req)
    }

    #[inline]
    fn mlme_set(&mut self, attr: pib::Attribute, value: pib::Value) -> impl Future<Output = Result<(), MacError>> {
        future::ready(self.set_pib(attr, value))
    }

    #[inline]
    fn mlme_start(&mut self, req: MlmeStartRequest) -> impl Future<Output = Result<(), MacError>> {
        future::ready(R::start(self, &req))
    }

    #[inline]
    async fn raw_receive(&mut self, timeout_us: u32, frame: &mut PhyRxFrame) -> Result<bool, MacError> {
        if !self.pib.promiscuous() {
            return Err(MacError::InvalidParameter);
        }
        self.phy.receive(timeout_us, frame).await.map_err(phy_error)
    }

    #[inline]
    fn rx_retransmissions_rejected(&self) -> Option<u32> { self.role.retransmissions_rejected() }

    #[inline]
    fn set_force_tx_after_failed_cca(&mut self, csma_attempts: u8) -> Result<(), MacError> {
        if csma_attempts > crate::MAX_FORCE_TX_AFTER_FAILED_CCA {
            return Err(MacError::InvalidParameter);
        }
        if csma_attempts != 0 && !P::TX_WITHOUT_CCA {
            return Err(MacError::Unsupported);
        }
        self.force_tx_after = csma_attempts;
        Ok(())
    }

    #[inline]
    fn set_indirect_data_pending(&mut self, child: MacAddress, pending: bool) -> Result<(), MacError> {
        R::set_frame_pending(self, child, pending)
    }

    #[inline]
    fn set_transaction_persistence_time(&mut self, units: u16) -> Result<(), MacError> {
        self.set_pib(pib::Attribute::MacTransactionPersistenceTime, pib::Value::U16(units))
    }

    /// The soft MAC's PHYs start a frame only through CSMA-CA (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn timed_tx_supported(&self) -> bool { false }

    /// No PHY of the soft MAC transmits at an instant (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_raw_at(&mut self, _frame: &[u8], _at_us: u32) -> impl Future<Output = Result<(), MacError>> {
        future::ready(Err(MacError::Unsupported))
    }
}

impl<P: RadioPhy + PlatformServices, R: MacRole, const RX: usize> PlatformServices for Core<P, R, RX> {
    #[inline]
    fn delay_micros(&mut self, duration_us: u32) -> impl Future<Output = ()> { self.phy.delay_micros(duration_us) }

    #[inline]
    fn fill_random(&mut self, output: &mut [u8]) -> Result<(), MacError> { self.phy.fill_random(output) }

    #[inline]
    fn monotonic_micros(&self) -> u32 { self.phy.monotonic_micros() }
}

impl sealed::Role for EndDevice {}

impl MacRole for EndDevice {
    const PARENT: bool = false;

    #[inline]
    fn associate_response<P, const RX: usize>(
        _core: &mut Core<P, Self, RX>,
        _response: MlmeAssociateResponse,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        Err(MacError::Unsupported)
    }

    #[inline]
    fn beacon_response<P, const RX: usize>(
        _core: &mut Core<P, Self, RX>,
        _response: MlmeBeaconResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        future::ready(Err(MacError::Unsupported))
    }

    #[inline]
    fn clear_role(&mut self) {}

    #[inline]
    fn command_event<P, const RX: usize>(
        _core: &mut Core<P, Self, RX>,
        _timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        future::ready(Err(MacError::NoData))
    }

    #[inline]
    fn frame_pending_for(&self, _source: &MacAddress) -> bool { false }

    #[inline]
    fn indirect_data<'core, P, const RX: usize>(
        _core: &'core mut Core<P, Self, RX>,
        _request: &McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> + use<'core, P, RX>
    where
        P: RadioPhy + PlatformServices,
    {
        future::ready(Err(MacError::Unsupported))
    }

    #[inline]
    fn new_role() -> Self { Self }

    #[inline]
    fn orphan_response<P, const RX: usize>(
        _core: &mut Core<P, Self, RX>,
        _response: MlmeOrphanResponse,
    ) -> impl Future<Output = Result<(), MacError>>
    where
        P: RadioPhy + PlatformServices,
    {
        future::ready(Err(MacError::Unsupported))
    }

    #[inline]
    fn queue_command(
        &mut self,
        _data: &[u8],
        _lqi: u8,
        _acked_without_frame_pending: bool,
        _ack_frame_pending: Option<bool>,
    ) {
    }

    #[cfg(feature = "rx-retransmission-filter")]
    #[inline]
    fn repeated_frame(&mut self, _source: &MacAddress, _sequence: u8, _now_us: u32) -> bool { false }

    #[inline]
    fn retransmissions_rejected(&self) -> Option<u32> { None }

    #[inline]
    fn set_frame_pending<P, const RX: usize>(
        _core: &mut Core<P, Self, RX>,
        _child: MacAddress,
        _pending: bool,
    ) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        Err(MacError::Unsupported)
    }

    #[inline]
    fn start<P, const RX: usize>(_core: &mut Core<P, Self, RX>, request: &MlmeStartRequest) -> Result<(), MacError>
    where
        P: RadioPhy + PlatformServices,
    {
        start_requires_parent_capability(request)
    }

    #[inline]
    fn take_service_request(&mut self) -> bool { false }
}

impl sealed::Tx for FullTx {}

impl TxOffload for FullTx {
    const ACK_WAIT: bool = false;

    #[inline]
    fn transmit<'core, P, R, const RX: usize>(
        core: &'core mut Core<P, R, RX>,
        frame: &'core [u8],
        ack_requested: bool,
    ) -> impl Future<Output = Result<AckResult, MacError>> + 'core
    where
        P: RadioPhy + PlatformServices,
        R: MacRole,
    {
        let params = core.tx_params();
        async move {
            match core.phy.transmit_offloaded(frame, ack_requested, params).await {
                Ok(Some(ack)) => Ok(ack),
                Ok(None) if ack_requested => Err(MacError::NoAck),
                Ok(None) => Ok(AckResult::default()),
                Err(error) => Err(phy_error(error)),
            }
        }
    }
}

impl<const N: usize> RxQueue<N> {
    /// Drop every retained frame.
    const fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// Retain the received frame as the newest one.
    const fn commit_back(&mut self) { self.len = self.len.strict_add(1); }

    /// Retain the received frame as the oldest one (consumed next).
    const fn commit_front(&mut self) {
        let tail = self.tail();
        let head = Self::wrap(self.slot(N).strict_sub(1));
        // The free slots run from the tail to just before the head, so the
        // received frame moves to the new head without touching any other
        // retained frame.
        self.copy(tail, head);
        self.head = head.truncate();
        self.len = self.len.strict_add(1);
    }

    /// Copy the frame in slot `from` to slot `to`.
    const fn copy(&mut self, from: usize, to: usize) {
        if let Some(&frame) = self.frames.get(from)
            && let Some(slot) = self.frames.get_mut(to)
        {
            *slot = frame;
        }
    }

    /// Release the oldest frame.
    const fn drop_front(&mut self) {
        if let Some(len) = self.len.checked_sub(1) {
            self.head = Self::wrap(self.slot(1)).truncate();
            self.len = len;
        }
    }

    /// The oldest frame.
    const fn front(&self) -> Option<&PhyRxFrame> { self.get(0) }

    /// The `index`-th oldest frame.
    const fn get(&self, index: usize) -> Option<&PhyRxFrame> {
        if index < self.len() { self.frames.get(Self::wrap(self.slot(index))) } else { None }
    }

    /// Whether no frame is retained.
    #[cfg(test)]
    const fn is_empty(&self) -> bool { self.len == 0 }

    /// The retained frames.
    const fn len(&self) -> usize { self.len.widen() }

    /// An empty queue.
    const fn new() -> Self {
        const { assert!(N > 0 && N < 256, "RX must be 1..=255") };
        Self { frames: [const { PhyRxFrame::EMPTY }; N], head: 0, len: 0 }
    }

    /// Remove the oldest frame.
    const fn pop_front(&mut self) -> Option<PhyRxFrame> {
        let frame = self.front().copied()?;
        self.drop_front();
        Some(frame)
    }

    /// Retain `frame` as the newest one.
    #[cfg(test)]
    const fn push_back(&mut self, frame: PhyRxFrame) {
        if let Some(slot) = self.rx_slot() {
            *slot = frame;
            self.commit_back();
        }
    }

    /// Retain `frame` as the oldest one.
    #[cfg(test)]
    const fn push_front(&mut self, frame: PhyRxFrame) {
        if let Some(slot) = self.rx_slot() {
            *slot = frame;
            self.commit_front();
        }
    }

    /// The frame last written to [`Self::rx_slot`].
    const fn received(&self) -> Option<&PhyRxFrame> { self.frames.get(self.tail()) }

    /// Remove the `index`-th oldest frame, keeping the others in order.
    fn remove(&mut self, index: usize) {
        // Shift the older frames one slot towards the tail, over the removed
        // one, then release the head slot.
        let mut slot = Self::wrap(self.slot(index));
        for _ in 0..index {
            let previous = Self::wrap(slot.strict_add(N).strict_sub(1));
            self.copy(previous, slot);
            slot = previous;
        }
        self.drop_front();
    }

    /// The free slot the next received frame is written to. A full queue
    /// evicts its oldest frame to make room.
    const fn rx_slot(&mut self) -> Option<&mut PhyRxFrame> {
        if self.len() == N {
            self.drop_front();
        }
        let tail = self.tail();
        self.frames.get_mut(tail)
    }

    /// `index` slots after the head, before wrapping round.
    const fn slot(&self, index: usize) -> usize {
        let head: usize = self.head.widen();
        head.strict_add(index)
    }

    /// The slot behind the newest frame.
    const fn tail(&self) -> usize { Self::wrap(self.slot(self.len())) }

    /// A slot index below `2 * N` wrapped round into the ring.
    const fn wrap(index: usize) -> usize { if index >= N { index.strict_sub(N) } else { index } }
}

#[cfg(feature = "rx-retransmission-filter")]
impl RxRetransmissions {
    /// Forget every sender (MAC reset); the count is kept.
    fn forget(&mut self) {
        for heard in &mut self.heard {
            heard.source = 0;
        }
    }

    /// An empty table.
    const fn new() -> Self {
        Self {
            heard:    [RxHeard { at_us: 0, sequence: 0, source: 0 }; RX_RETRANSMISSION_SOURCES],
            next:     0,
            rejected: 0,
        }
    }

    /// Record the acknowledged data frame `sequence` from `source`, heard at
    /// `now_us`. `true` (and counted) when it repeats the frame last heard
    /// from that sender less than [`RX_RETRANSMISSION_WINDOW_US`] ago. A new
    /// sender takes the slots in turn.
    fn repeated(&mut self, source: &MacAddress, sequence: u8, now_us: u32) -> bool {
        let key = match *source {
            MacAddress::Short(pan, short) => SHORT_SOURCE | (u64::from(pan.get()) << 16_u32) | u64::from(short.get()),
            MacAddress::Extended(_, ieee) => u64::from_le_bytes(ieee),
            _ => return false,
        };
        let heard = RxHeard { at_us: now_us, sequence, source: key };
        if let Some(known) = self.heard.iter_mut().find(|known| known.source == key) {
            if known.sequence == sequence && now_us.wrapping_sub(known.at_us) < RX_RETRANSMISSION_WINDOW_US {
                self.rejected = self.rejected.wrapping_add(1);
                return true;
            }
            *known = heard;
            return false;
        }
        let next = usize::from(self.next);
        if let Some(slot) = self.heard.get_mut(next) {
            *slot = heard;
        }
        let following = next.strict_add(1);
        self.next = if following < RX_RETRANSMISSION_SOURCES { following.truncate() } else { 0 };
        false
    }
}

impl sealed::Tx for SoftwareTx {}

impl TxOffload for SoftwareTx {
    const ACK_WAIT: bool = false;

    #[inline]
    fn transmit<'core, P, R, const RX: usize>(
        core: &'core mut Core<P, R, RX>,
        frame: &'core [u8],
        ack_requested: bool,
    ) -> impl Future<Output = Result<AckResult, MacError>> + 'core
    where
        P: RadioPhy + PlatformServices,
        R: MacRole,
    {
        let ack_sequence = match (ack_requested, frame.get(2)) {
            (false, _) => Ok(0),
            (true, Some(&sequence)) => Ok(sequence),
            (true, None) => Err(MacError::InvalidParameter),
        };
        let retries = core.pib.max_frame_retries();
        async move {
            let sequence = ack_sequence?;
            let mut failed_rounds = 0_u8;
            for attempt in 0..=retries {
                if attempt != 0 {
                    core.counters.tx_unicast_retries = core.counters.tx_unicast_retries.wrapping_add(1);
                }
                core.csma(frame, false, &mut failed_rounds).await?;
                if !ack_requested {
                    return Ok(AckResult::default());
                }
                if let Some(Heard::Ack(ack)) = core.listen(ACK_WAIT_US, Want::Ack(sequence), None).await? {
                    return Ok(ack);
                }
            }
            Err(MacError::NoAck)
        }
    }
}

/// A built MCPS-DATA frame.
struct DataMpdu {
    /// Whether the frame requests an ACK.
    ack_requested: bool,
    /// The MPDU without FCS.
    frame:         heapless::Vec<u8, 125>,
}

/// The addresses of a Data Request to the parent.
struct PollAddresses {
    /// The parent.
    coordinator:     MacAddress,
    /// Whether this device can poll with its extended address.
    extended_source: bool,
    /// This device's short address.
    own_short:       ShortAddress,
    /// Whether this device can poll with its short address.
    short_source:    bool,
}

/// The PHY address filter of `pib`; none in promiscuous mode.
const fn address_filter(pib: &MacPib) -> Option<PhyAddressFilter> {
    if pib.promiscuous() {
        None
    } else {
        Some(PhyAddressFilter {
            extended_address: pib.extended_address(),
            pan_id:           pib.pan_id(),
            short_address:    pib.short_address(),
        })
    }
}

/// The payload of a data indication.
#[cfg(not(feature = "green-power"))]
fn indication_payload(payload: &[u8], _frame: &PhyRxFrame, _sequence: u8) -> Option<MacFrame> {
    MacFrame::from_slice(payload)
}

/// The payload of a data indication with its MAC sequence number.
#[cfg(feature = "green-power")]
fn indication_payload(payload: &[u8], _frame: &PhyRxFrame, sequence: u8) -> Option<MacFrame> {
    Some(MacFrame::from_slice(payload)?.with_mac_sequence(sequence))
}

/// Whether `address` is the all-zero (unset) IEEE address.
const fn is_zero(address: [u8; 8]) -> bool { u64::from_le_bytes(address) == 0 }

/// The MAC error of a frame that cannot be built.
const fn map_build_error(error: FrameBuildError) -> MacError {
    match error {
        FrameBuildError::FrameTooLong => MacError::FrameTooLong,
        FrameBuildError::InvalidParameter => MacError::InvalidParameter,
    }
}

/// The MAC error of a PHY error.
const fn phy_error(error: PhyError) -> MacError {
    match error {
        PhyError::ChannelBusy => MacError::ChannelAccessFailure,
        PhyError::InvalidChannel => MacError::InvalidParameter,
        PhyError::FrameTooLong => MacError::FrameTooLong,
        PhyError::CrcFailed | PhyError::Hardware => MacError::RadioError,
        PhyError::Unsupported => MacError::Unsupported,
    }
}

/// The MAC error of a PIB error.
const fn pib_error(error: PibError) -> MacError {
    match error {
        PibError::InvalidValue | PibError::ReadOnly => MacError::InvalidParameter,
    }
}

/// The CSMA-CA generator's seed: the IEEE address mixed with the DSN and BSN
/// (never 0).
const fn random_seed(pib: &MacPib) -> u32 {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = pib.extended_address();
    let seed = u32::from_le_bytes([a0, a1, a2, a3])
        ^ u32::from_le_bytes([a4, a5, a6, a7])
        ^ u32::from(pib.dsn())
        ^ (u32::from(pib.bsn()) << 8_u32)
        ^ 0x9E37_79B9;
    seed.max(1)
}

/// The listen window of each channel of `request`'s scan.
const fn scan_window_us(request: &MlmeScanRequest) -> Result<u32, MacError> {
    if request.scan_duration > MAX_SCAN_DURATION {
        return Err(MacError::InvalidParameter);
    }
    if request.scan_type == ScanType::Orphan {
        return Err(MacError::Unsupported);
    }
    u32::try_from(scan_duration_us(request.scan_duration)).or(Err(MacError::InvalidParameter))
}

/// Merge `descriptor` into `descriptors`: a PAN already heard from the same
/// coordinator on the same channel keeps the better link; a full list drops
/// a new PAN.
fn upsert_pan_descriptor(descriptors: &mut PanDescriptors, descriptor: PanDescriptor) {
    if let Some(existing) = descriptors.iter_mut().find(|existing| {
        existing.channel == descriptor.channel
            && existing.coord_address == descriptor.coord_address
            && existing.zigbee_beacon.extended_pan_id == descriptor.zigbee_beacon.extended_pan_id
    }) {
        if descriptor.lqi > existing.lqi {
            *existing = descriptor;
        }
    } else {
        descriptors.push(descriptor).unwrap_or_else(drop);
    }
}
