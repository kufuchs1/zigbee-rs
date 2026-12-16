//! IEEE 802.15.4 MAC abstraction layer for zigbee-rs.
//!
//! This crate defines the `MacDriver` trait — the single abstraction boundary
//! between platform-specific 802.15.4 radio hardware and the
//! platform-independent Zigbee stack (NWK, APS, ZCL, BDB).
//!
//! Each hardware platform implements `MacDriver` once (~500 lines). The entire
//! upper stack is built against this trait and never touches hardware directly.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────┐
//! │  Zigbee Stack (NWK / APS / ZCL / BDB)   │  platform-independent
//! └────────────────┬────────────────────────┘
//!                  │ MacDriver trait
//! ┌────────────────┴────────────────────────┐
//! │  MAC backends: efr32s2 / mock            │  platform-specific
//! └─────────────────────────────────────────┘
//! ```

#![no_std]
// The PHY abstraction, the PIB, the platform services and the primitives are
// re-exported at the root, where every backend and layer names them; the lint
// on `pub use` sits on the crate, as a lint attribute on the `use` itself has
// no effect.
#![expect(clippy::pub_use, reason = "the MAC's building blocks are re-exported at the root")]
// Const trait implementations of the standard library, so that const
// functions use the methods of Option, Result and bool, `?`, `From`, slice
// ranges and `RangeInclusive::contains` like the rest of the code: the frame
// parsers, the MLME-START checks, the receive queue and the PIB accessors are
// const functions. `clamp` and `abs_diff` of the LQI scale in a const fn
// (`const_cmp`), and `==` on the scan type in const functions
// (`derive_const`). `widen`/`truncate` (`integer_widen_truncate`) for the
// conversions that cannot lose bits or keep the low bits on purpose. Default
// values on struct fields (`default_field_values`), so the PIB's IEEE
// 802.15.4 defaults stand at their fields and its constructor writes `..`.
#![feature(
    const_bool,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_range,
    const_result_trait_fn,
    const_trait_impl,
    const_try,
    default_field_values,
    derive_const,
    integer_widen_truncate
)]

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;
/// The receive path's macros, first: they serve the modules after them.
#[macro_use]
mod macros;
pub mod ack_pending;
pub mod frames;
pub mod lqi;
pub mod phy;
pub mod pib;
pub mod platform;
pub mod primitives;
mod sealed;
pub mod soft_mac;

// Chip backends: a `RadioPhy` driven by `SoftMacCore`, one module per chip
// family behind its chip features. docs/PORTING.md describes how to add one.

/// EFR32 Series 2 (EFR32MG24) backend on `efr32s2-hal`.
#[cfg(feature = "efr32mg24")]
pub mod efr32s2;

#[cfg(any(test, feature = "mock"))] pub mod mock;

use core::future::{self, Future};
// Re-exports for convenience
#[cfg(feature = "rx-rssi")]
pub use phy::RSSI_UNKNOWN_DBM;
pub use phy::{
    AckResult,
    AddressFilter as PhyAddressFilter,
    Capabilities as PhyCapabilities,
    Error as PhyError,
    MAX_PHY_FRAME_LEN,
    PollAckReport,
    Radio as RadioPhy,
    RxFrame as PhyRxFrame,
    TxParams,
};
pub use pib::{Error as PibError, State as MacPib};
pub use platform::{Services as PlatformServices, WrappingTickExtender};
pub use primitives::*;
pub use soft_mac::{AckWaitTx, Core as SoftMacCore, EndDevice, FullTx, MacRole, Parent, SoftwareTx, TxOffload};
pub use zigbee_crypto::ForwardAesProvider;
use zigbee_types::{MacAddress, TxPower};

/// Largest count of [`MacDriver::set_force_tx_after_failed_cca`]
/// (`EmberZNet`'s `forceTxAfterFailedCca` limit).
pub const MAX_FORCE_TX_AFTER_FAILED_CCA: u8 = 3;

// ── Error types ─────────────────────────────────────────────────

/// MAC layer error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MacError {
    /// Association denied by coordinator.
    AssociationDenied,
    /// Channel access failure (CSMA-CA failed).
    ChannelAccessFailure,
    /// Frame too long for PHY.
    FrameTooLong,
    /// Invalid parameters supplied to primitive.
    InvalidParameter,
    /// No acknowledgement received.
    NoAck,
    /// No beacon received during scan.
    NoBeacon,
    /// No data frame received within timeout.
    NoData,
    /// Unknown error.
    Other,
    /// PAN at capacity.
    PanAtCapacity,
    /// Radio hardware error.
    RadioError,
    /// Scan already in progress.
    ScanInProgress,
    /// Security processing failed.
    SecurityError,
    /// Superframe tracking lost.
    TrackingOff,
    /// Transaction expired before delivery.
    TransactionExpired,
    /// Frame pending in indirect queue.
    TransactionOverflow,
    /// Operation not supported by this backend.
    Unsupported,
}

// ── The MAC Driver trait ────────────────────────────────────────

/// Abstract async MAC driver — the sole interface between hardware and stack.
///
/// Implementors provide platform-specific 802.15.4 radio access. The trait
/// covers the minimal complete set of MLME/MCPS primitives needed for
/// Zigbee PRO R22 operation as End Device, Router, or Coordinator.
///
/// All methods are async to accommodate interrupt-driven radios with
/// Embassy/async executors. Implementations MUST be safe to call from
/// a single-threaded async executor (no `Send`/`Sync` requirement), so the
/// futures carry no `Send` bound.
///
/// The primitives are MLME scan, association, start/reset, PIB access and
/// orphan/poll handling, the MCPS data service, MAC command events for
/// parents, diagnostics and the capability query.
pub trait MacDriver: PlatformServices {
    /// Returns the hardware capabilities of this MAC backend.
    fn capabilities(&self) -> MacCapabilities;

    /// What this MAC counted since it was built (each count wraps), for a
    /// host's diagnostics; `None` when the backend counts nothing (the
    /// default).
    #[inline]
    fn counters(&self) -> Option<MacCounters> { None }

    /// Receive the next MAC command event independently of MCPS data.
    ///
    /// Backends that do not expose command frames retain their existing
    /// behavior through this default no-event implementation.
    #[inline]
    fn mac_command_event(&mut self) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        future::ready(Err(MacError::NoData))
    }

    /// Receive a MAC command event before `timeout_us` expires.
    ///
    /// Implementations must retain any normal data frame observed while
    /// waiting so it remains available through `mcps_data_indication`.
    #[inline]
    fn mac_command_event_timeout(
        &mut self,
        _timeout_us: u32,
    ) -> impl Future<Output = Result<MacCommandEvent, MacError>> {
        self.mac_command_event()
    }

    /// MCPS-DATA.request — transmit a MAC frame.
    ///
    /// Sends `req.payload` to `req.dst_address` with the specified options
    /// (ack request, security, etc.). Returns TX confirmation.
    fn mcps_data(&mut self, req: McpsDataRequest<'_>) -> impl Future<Output = Result<McpsDataConfirm, MacError>>;

    /// MCPS-DATA.indication — receive the next incoming MAC frame.
    ///
    /// Blocks until a frame is received from the radio. The caller is
    /// responsible for filtering by frame type / addressing.
    fn mcps_data_indication(&mut self) -> impl Future<Output = Result<McpsDataIndication, MacError>>;

    /// Receive the next incoming MAC frame before `timeout_us` expires.
    ///
    /// Unlike [`Self::mcps_data_indication`], this primitive must not block
    /// beyond the supplied timeout and returns [`MacError::NoData`] when the
    /// deadline expires.
    fn mcps_data_indication_timeout(
        &mut self,
        timeout_us: u32,
    ) -> impl Future<Output = Result<McpsDataIndication, MacError>>;

    /// Transmit one indirect transaction already dequeued by the upper layer.
    ///
    /// This is called only after a matching Data Request event. It does not
    /// transfer queue ownership to the backend.
    #[inline]
    fn mcps_indirect_data(
        &mut self,
        _req: McpsDataRequest<'_>,
    ) -> impl Future<Output = Result<McpsDataConfirm, MacError>> {
        future::ready(Err(MacError::Unsupported))
    }

    /// MLME-ASSOCIATE.request — request association with a coordinator.
    ///
    /// Sends an Association Request command to `req.coord_address` on
    /// `req.channel`. Returns the assigned short address on success.
    fn mlme_associate(
        &mut self,
        req: MlmeAssociateRequest,
    ) -> impl Future<Output = Result<MlmeAssociateConfirm, MacError>>;

    /// MLME-ASSOCIATE.response — respond to an association indication.
    ///
    /// Only needed for Coordinator/Router roles. Retains the response as a
    /// bounded indirect transaction, sets ACK Frame Pending for the joining
    /// EUI-64, and transmits only after that device sends a matching extended
    /// address Data Request. `Ok(())` confirms queueing, not over-air delivery.
    fn mlme_associate_response(&mut self, rsp: MlmeAssociateResponse) -> impl Future<Output = Result<(), MacError>>;

    /// Transmit an on-demand beacon after a Beacon Request.
    ///
    /// Backends that cannot act as a parent retain an unsupported default.
    #[inline]
    fn mlme_beacon_response(&mut self, _rsp: MlmeBeaconResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(Err(MacError::Unsupported))
    }

    /// MLME-DISASSOCIATE.request — leave the PAN.
    fn mlme_disassociate(&mut self, req: MlmeDisassociateRequest) -> impl Future<Output = Result<(), MacError>>;

    /// MLME-GET.request — read a MAC PIB attribute.
    fn mlme_get(&self, attr: pib::Attribute) -> impl Future<Output = Result<pib::Value, MacError>>;

    /// MLME-ORPHAN.response — answer an orphan notification from a child.
    ///
    /// A parent that recognises the orphan as its child transmits a
    /// Coordinator Realignment carrying the PAN ID, this device's short
    /// address, the operating channel and the network address the parent
    /// already holds for the orphan (IEEE 802.15.4 §7.3.8, R22 §3.6.1.4.3.2).
    /// With `associated_member == false` the primitive completes without
    /// transmitting anything, as R22 requires.
    ///
    /// Backends that cannot act as a parent retain this unsupported default,
    /// so the capability claim stays truthful.
    #[inline]
    fn mlme_orphan_response(&mut self, _rsp: MlmeOrphanResponse) -> impl Future<Output = Result<(), MacError>> {
        future::ready(Err(MacError::Unsupported))
    }

    /// MLME-POLL.request — request data from coordinator (for sleepy devices).
    ///
    /// Sends a Data Request command to the coordinator and waits for
    /// any pending indirect frame.
    fn mlme_poll(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>>;

    /// MLME-POLL of a joined end device that knows its short address.
    ///
    /// Like [`Self::mlme_poll`], but a backend that follows an empty
    /// short-source poll with a second, extended-source one
    /// ([`crate::RadioPhy::POLL_EXTENDED_FALLBACK`]) does not: a parent keys
    /// the frames of a joined child by its short address. The EUI-64 poll
    /// only retrieves what a parent queues by extended address while the
    /// child cannot know its short address yet — an Association or Rejoin
    /// Response, some parents' join Transport-Key — so join and rejoin keep
    /// [`Self::mlme_poll`]. Defaults to [`Self::mlme_poll`] (the same
    /// future, no extra state machine).
    #[inline]
    fn mlme_poll_joined(&mut self) -> impl Future<Output = Result<Option<MacFrame>, MacError>> { self.mlme_poll() }

    /// Poll the coordinator, discarding any response completed after the
    /// supplied timeout.
    #[inline]
    fn mlme_poll_timeout(&mut self, timeout_us: u32) -> impl Future<Output = Result<Option<MacFrame>, MacError>> {
        async move {
            let started = self.monotonic_micros();
            let result = self.mlme_poll().await?;
            if self.monotonic_micros().wrapping_sub(started) >= timeout_us { Ok(None) } else { Ok(result) }
        }
    }

    /// MLME-RESET.request — reset MAC to default state.
    ///
    /// If `set_default_pib` is true, all PIB attributes are reset to defaults.
    ///
    /// # Errors
    ///
    /// The backend's error when the radio cannot be reset.
    fn mlme_reset(&mut self, set_default_pib: bool) -> Result<(), MacError>;

    /// MLME-SCAN.request — perform ED, Active, Passive, or Orphan scan.
    ///
    /// Scans the channels specified in `req.channel_mask` for the given
    /// `req.scan_duration`. Returns discovered PAN descriptors (active/passive)
    /// or energy measurements (ED scan).
    fn mlme_scan(&mut self, req: MlmeScanRequest) -> impl Future<Output = Result<MlmeScanConfirm, MacError>>;

    /// MLME-SET.request — write a MAC PIB attribute.
    fn mlme_set(&mut self, attr: pib::Attribute, value: pib::Value) -> impl Future<Output = Result<(), MacError>>;

    /// MLME-START.request — start a PAN (coordinator) or begin transmitting
    /// beacons (router). End devices do not use this.
    fn mlme_start(&mut self, req: MlmeStartRequest) -> impl Future<Output = Result<(), MacError>>;

    /// Sniffer receive: the next frame the radio hears on its channel before
    /// `timeout_us` passes, whatever its type, PAN and addresses, written to
    /// `frame` as received (the MPDU without its FCS, with its LQI).
    /// `Ok(false)` when none came in time.
    ///
    /// For a host's packet capture (EZSP `mfglibRxHandler`) with
    /// `macPromiscuousMode` set, in which the radio acknowledges nothing,
    /// while no upper layer runs: a frame received here reaches nothing
    /// else, and the MAC answers no frame meanwhile.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] without `macPromiscuousMode`;
    /// [`MacError::Unsupported`] on a backend without a sniffer (the
    /// default); the radio's error.
    #[inline]
    fn raw_receive(
        &mut self,
        _timeout_us: u32,
        _frame: &mut PhyRxFrame,
    ) -> impl Future<Output = Result<bool, MacError>> {
        future::ready(Err(MacError::Unsupported))
    }

    /// IEEE 802.15.4 retransmissions rejected since boot (wrapping): an
    /// acknowledged data frame to this device repeated by its sender with the
    /// same source address and DSN shortly after (the sender missed the ACK),
    /// acknowledged again and dropped instead of being indicated twice.
    /// `None` when the backend does not detect them.
    #[inline]
    fn rx_retransmissions_rejected(&self) -> Option<u32> { None }

    /// Force a frame out without a clear-channel assessment after
    /// `csma_attempts` consecutive CSMA-CA failures (each one
    /// `macMaxCSMABackoffs` + 1 busy assessments): the frame is then sent with
    /// CCA off, with the usual `macMaxFrameRetries`. `0` (the default) never
    /// forces a frame out: a busy channel ends in `ChannelAccessFailure`.
    /// The setting holds for every later frame, across MLME-RESET.
    ///
    /// `EmberZNet`'s `forceTxAfterFailedCca` (`EZSP` value
    /// `FORCE_TX_AFTER_FAILED_CCA_ATTEMPTS`), which bellows sets to 1.
    ///
    /// # Errors
    ///
    /// [`MacError::InvalidParameter`] above 3 (`EmberZNet`'s limit);
    /// [`MacError::Unsupported`] for a non-zero count on a backend that
    /// cannot transmit without CCA.
    #[inline]
    fn set_force_tx_after_failed_cca(&mut self, csma_attempts: u8) -> Result<(), MacError> {
        match csma_attempts {
            0 => Ok(()),
            1..=MAX_FORCE_TX_AFTER_FAILED_CCA => Err(MacError::Unsupported),
            _ => Err(MacError::InvalidParameter),
        }
    }

    /// Configure whether ACKs to Data Requests from `child` carry the Frame
    /// Pending bit.
    ///
    /// The caller owns the indirect transaction queue and must arm this
    /// before the child polls, then clear it after its last queued transaction
    /// is dequeued. Implementations must bound the remembered child set.
    ///
    /// # Errors
    ///
    /// [`MacError::Unsupported`] for a backend that cannot act as a parent;
    /// the backend's error when its bounded child set is full.
    #[inline]
    fn set_indirect_data_pending(&mut self, _child: MacAddress, _pending: bool) -> Result<(), MacError> {
        Err(MacError::Unsupported)
    }

    /// Set `macTransactionPersistenceTime` (unit periods of
    /// aBaseSuperframeDuration, 15.36 ms), how long the MAC holds the
    /// indirect transactions it queues itself (an Association Response for
    /// the child's poll); the same as MLME-SET of
    /// [`pib::Attribute::MacTransactionPersistenceTime`], without awaiting.
    /// A reset with the default PIB restores 0x01F4.
    ///
    /// # Errors
    ///
    /// [`MacError::Unsupported`] for a backend that keeps no such
    /// transactions or cannot set it synchronously.
    #[inline]
    fn set_transaction_persistence_time(&mut self, _units: u16) -> Result<(), MacError> { Err(MacError::Unsupported) }

    /// Whether [`Self::transmit_raw_at`] works and received payloads carry
    /// [`primitives::MacFrame::rx_end_us`] (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn timed_tx_supported(&self) -> bool { false }

    /// Transmit a complete MAC frame (without FCS) whose first preamble
    /// symbol goes on air at `at_us` ([`PlatformServices::monotonic_micros`]
    /// time), without CSMA-CA and without an ACK request (`timed-tx`): a
    /// transmission into a receive window the peer opens at a fixed offset
    /// after its own frame, as a Green Power proxy answers a GPD's
    /// `rxAfterTx` GPDF (GP 1.1 A.1.5.2.1, gpTxOffset).
    ///
    /// # Errors
    ///
    /// [`MacError::TransactionExpired`] without transmitting when the
    /// instant has passed or lies further ahead than the backend waits,
    /// [`MacError::Unsupported`] by default.
    #[cfg(feature = "timed-tx")]
    #[inline]
    fn transmit_raw_at(&mut self, _frame: &[u8], _at_us: u32) -> impl Future<Output = Result<(), MacError>> {
        future::ready(Err(MacError::Unsupported))
    }
}

// ── Counters ─────────────────────────────────────────────────────

/// What a MAC counted since it was built, each count wrapping
/// ([`MacDriver::counters`]): the MAC side of `EmberZNet`'s counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MacCounters {
    /// Clear-channel assessments that found the channel busy.
    pub cca_failures:       u32,
    /// Data frames received for a broadcast address (handed up).
    pub rx_broadcast:       u32,
    /// Data frames received for this device's own address (handed up).
    pub rx_unicast:         u32,
    /// Frames sent without an acknowledgement request (broadcasts).
    pub tx_broadcast:       u32,
    /// Frames with an acknowledgement request that failed: no ACK after
    /// every retransmission, or no clear channel.
    pub tx_unicast_failed:  u32,
    /// Retransmissions of frames with an acknowledgement request.
    pub tx_unicast_retries: u32,
    /// Frames with an acknowledgement request that were acknowledged.
    pub tx_unicast_success: u32,
}

impl MacCounters {
    /// Nothing counted.
    #[inline]
    #[must_use = "the counters are only built"]
    pub const fn new() -> Self {
        Self {
            cca_failures:       0,
            rx_broadcast:       0,
            rx_unicast:         0,
            tx_broadcast:       0,
            tx_unicast_failed:  0,
            tx_unicast_retries: 0,
            tx_unicast_success: 0,
        }
    }

    /// Counts a data frame handed up for `destination`.
    #[inline]
    pub const fn received(&mut self, destination: &MacAddress) {
        let broadcast = matches!(*destination, MacAddress::Short(_, address) if address.get() == 0xFFFF);
        if broadcast {
            self.rx_broadcast = self.rx_broadcast.wrapping_add(1);
        } else {
            self.rx_unicast = self.rx_unicast.wrapping_add(1);
        }
    }

    /// Counts a frame sent with or without an acknowledgement request, and
    /// whether it went out (and, with the request, was acknowledged).
    #[inline]
    pub const fn sent(&mut self, ack_requested: bool, delivered: bool) {
        match (ack_requested, delivered) {
            (true, true) => self.tx_unicast_success = self.tx_unicast_success.wrapping_add(1),
            (true, false) => self.tx_unicast_failed = self.tx_unicast_failed.wrapping_add(1),
            (false, true) => self.tx_broadcast = self.tx_broadcast.wrapping_add(1),
            (false, false) => {},
        }
    }
}

// ── Capability descriptor ───────────────────────────────────────

/// What this MAC backend can do — lets the stack adapt behavior.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct MacCapabilities {
    /// Can act as PAN coordinator (start network, assign addresses).
    pub coordinator:       bool,
    /// Whether the backend performs autonomous MAC-level 802.15.4 security
    /// in hardware (frame encryption/authentication offloaded to the radio).
    ///
    /// This is **not** a "the silicon has an AES block" flag: a backend whose
    /// portable Rust stack still performs Zigbee CCM* itself — even when it
    /// sources the block cipher from a hardware accelerator via
    /// `ForwardAesProvider` — reports `false`.
    pub hardware_security: bool,
    /// Maximum frame payload size (typically 127 - overhead).
    pub max_payload:       u16,
    /// Can act as router (relay frames).
    pub router:            bool,
    /// Highest supported TX power.
    pub tx_power_max:      TxPower,
    /// Lowest supported TX power.
    pub tx_power_min:      TxPower,
}

impl MacCapabilities {
    /// Capabilities for a backend that does **not** implement the sealed
    /// [`ParentMacDriver`] parent primitives.
    ///
    /// [`coordinator`](Self::coordinator) and [`router`](Self::router) are
    /// forced to `false` because a backend that retains the
    /// `Unsupported`/`NoData` [`MacDriver`] defaults for
    /// `mlme_associate_response`, `mlme_beacon_response`,
    /// `mlme_orphan_response`, `set_indirect_data_pending`,
    /// `mcps_indirect_data` and `mac_command_event` can neither relay for a
    /// network nor admit children.
    ///
    /// This matters beyond documentation: the runtime activates parent
    /// servicing on `capabilities().router` / `.coordinator`, and
    /// `zigbee-bdb` network formation is gated on `.coordinator`. A backend
    /// that reported `router: true` while keeping the defaults would arm
    /// parent mode over primitives that can only fail — so the claim is made
    /// unrepresentable here rather than repeated as a literal in every
    /// backend.
    ///
    /// A backend that gains real parent primitives (and therefore
    /// `ParentMacDriver`) must stop using this constructor and state its
    /// capabilities explicitly, which is the point at which the claim is
    /// reviewed.
    #[inline]
    #[must_use = "the capabilities are only built"]
    pub const fn non_parent(max_payload: u16, tx_power_min: TxPower, tx_power_max: TxPower) -> Self {
        Self {
            coordinator: false,
            // Every in-tree backend performs Zigbee CCM* in the portable Rust
            // stack, so none offloads autonomous MAC-level security. A
            // backend that genuinely does must not use this constructor.
            hardware_security: false,
            max_payload,
            router: false,
            tx_power_max,
            tx_power_min,
        }
    }
}

// ── Parent-side capability boundary ─────────────────────────────

/// Capability marker for a MAC backend that genuinely implements the
/// parent-side 802.15.4 operations required to accept and serve children.
///
/// The base [`MacDriver`] trait keeps `mlme_beacon_response`,
/// `set_indirect_data_pending`, `mcps_indirect_data`,
/// `mac_command_event`, `mac_command_event_timeout` and
/// `mlme_orphan_response` as `Unsupported`/`NoData` defaults so that an
/// **end-device** backend needs to implement only [`MacDriver`]. Implementing
/// `ParentMacDriver` is an explicit, *truthful* assertion that a backend
/// overrides those parent primitives with real behavior:
///
/// - on-demand beacon response to a Beacon Request,
/// - association indication → response with ACK Frame Pending,
/// - child Data Request events with indirect (frame-pending) delivery,
/// - orphan notification indication → Coordinator Realignment response.
///
/// A backend that only satisfies the [`MacDriver`] defaults (returning
/// `Unsupported`/`NoData`) **must not** implement this trait, so a router role
/// cannot be constructed on top of a MAC that cannot parent. This keeps a
/// platform's capability claim honest and lets the runtime bound router
/// construction on a genuine parent MAC rather than the Cargo `router` feature
/// alone.
///
/// # Sealed, audited capability assertion — not compiler proof
///
/// `ParentMacDriver` is **sealed**: its private `SealedParent` supertrait can
/// only be named inside this crate, so the trait can be implemented **only by
/// in-tree MAC backends** whose parent primitives have actually been reviewed.
/// This is deliberately an *audited assertion*, not a mechanical proof — the
/// type system cannot verify that a backend truly answers Beacon Requests,
/// associates children and delivers indirect data, so sealing prevents an
/// arbitrary downstream crate from falsely claiming the capability to unlock
/// router construction. Adding a new parent backend therefore requires an
/// in-crate `impl sealed::SealedParent` plus `impl ParentMacDriver`, which is
/// the point at which the parent behaviour is reviewed.
///
/// The trait carries no additional methods in this phase: it is a compile-time
/// capability boundary layered over the existing [`MacDriver`] surface. Moving
/// the parent primitive *declarations* out of [`MacDriver`] and into this
/// trait is deferred to a later slice (it ripples through every backend and the
/// feature-gated `receive`/`tick` parent interleaving).
pub trait ParentMacDriver: MacDriver + sealed::SealedParent {}
