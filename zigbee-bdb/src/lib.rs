//! Zigbee PRO R22 Base Device Behavior (BDB) commissioning layer (v3.0.1).
//!
//! BDB defines standardised commissioning methods for Zigbee 3.0 devices:
//!
//! | Method              | Module              | BDB spec |
//! |---------------------|---------------------|----------|
//! | Network Steering    | [`steering`]        | §§8.1–8.2 |
//! | Network Formation   | [`formation`]       | §8.3     |
//! | Finding & Binding   | [`finding_binding`] | §§8.4–8.5 |
//! | Touchlink           | `touchlink` feature | §§8.6–8.7 |
//!
//! # Architecture
//! ```text
//! ┌──────────────────────────────────────┐
//! │  Application                         │
//! └──────────────┬───────────────────────┘
//!                │ BDB commissioning API
//! ┌──────────────┴───────────────────────┐
//! │  BDB Layer (this crate)              │
//! │  ├── state_machine: top-level FSM    │
//! │  ├── steering: join existing network │
//! │  ├── formation: create network       │
//! │  ├── finding_binding: EZ-Mode F&B    │
//! │  ├── touchlink: experimental feature │
//! │  └── attributes: BDB attributes      │
//! └──────────────┬───────────────────────┘
//!                │ ZDP services / NLME-*
//! ┌──────────────┴───────────────────────┐
//! │  ZDO Layer (zigbee-zdo)              │
//! └──────────────────────────────────────┘
//! ```

#![no_std]
// The commissioning API's types are re-exported at the root, where the
// runtime and the applications name them; the lint on `pub use` sits on the
// crate, as a lint attribute on the `use` itself has no effect.
#![expect(clippy::pub_use, reason = "the commissioning API's types are re-exported at the root")]

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

pub mod attributes;
#[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
pub mod finding_binding;
#[cfg(any(not(feature = "end-device"), feature = "formation", test))]
pub mod formation;
pub mod security_persistence;
pub mod state_machine;
pub mod steering;
#[cfg(feature = "centralized-tclk")]
pub mod tclk_exchange;
#[cfg(feature = "touchlink")] pub mod touchlink;
#[cfg(feature = "trust-center")]
pub mod trust_center;

pub use attributes::{BdbAttributes, NodeJoinLinkKeyType};
use core::mem::offset_of;
pub use security_persistence::{
    CounterReservation,
    FRAME_COUNTER_RESERVATION_SIZE,
    NetworkSecurityState,
    SecurityPersistence,
    SecurityPersistenceError,
    TrustCenterLinkKeyState,
};
pub use state_machine::{BdbState, CommissioningMode};
#[cfg(feature = "centralized-tclk")]
pub use tclk_exchange::{TclkExchange, TclkProgress, TclkStage};
#[cfg(feature = "centralized-tclk")]
use zigbee_aps::security::{AesKey, DEFAULT_TC_LINK_KEY};
#[cfg(feature = "install-code")]
use zigbee_crypto::InstallCodeError;
use zigbee_mac::MacDriver;
use zigbee_nwk::DeviceType;
use zigbee_zdo::ZdoLayer;

// ── BDB status codes ────────────────────────────────────────

/// BDB commissioning status (BDB spec Table 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    clippy::exhaustive_enums,
    reason = "the stack tests (package `tests`) cast it to its wire code with `as`, which a non-exhaustive enum \
              forbids; the switch to `u8::from` belongs to the integration step"
)]
pub enum BdbStatus {
    /// Commissioning completed successfully.
    Success            = 0x00,
    /// Commissioning is currently in progress.
    InProgress         = 0x01,
    /// The node is not on a network (for operations that require it).
    NotOnNetwork       = 0x02,
    /// The operation is not supported by this device type.
    NotPermitted       = 0x03,
    /// No scan response — no beacons received during steering.
    NoScanResponse     = 0x04,
    /// Network formation failed.
    FormationFailure   = 0x05,
    /// Network steering failed after all retries.
    SteeringFailure    = 0x06,
    /// No Identify Query response during Finding & Binding.
    NoIdentifyResponse = 0x07,
    /// Binding table full or cluster matching failed.
    BindingTableFull   = 0x08,
    /// Touchlink commissioning failed or not supported.
    TouchlinkFailure   = 0x09,
    /// Target device is not in identifying mode.
    TargetFailure      = 0x0A,
    /// Operation timed out.
    Timeout            = 0x0B,
    /// Trust Center link-key exchange failed.
    TrustCenterLinkKeyExchangeFailure = 0x0C,
    /// Security state could not be durably persisted.
    PersistenceFailure = 0x0D,
}

/// Last significant stage reached by off-network steering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum SteeringStage {
    #[default]
    Idle                 = 0,
    Scanning             = 1,
    Joining              = 2,
    WaitingForTransportKey = 3,
    TransportKeyReceived = 4,
    Announcing           = 5,
    VerifyingLinkKey     = 6,
    Complete             = 7,
    NoNetworks           = 8,
    NoJoinCandidate      = 9,
    JoinFailed           = 10,
    TransportKeyMissing  = 11,
    RequestingTrustCenterLinkKey = 12,
    WaitingForTrustCenterLinkKey = 13,
    WaitingForConfirmKey = 14,
    TrustCenterLinkKeyExchangeFailed = 15,
    QueryingTrustCenterNodeDescriptor = 16,
    PersistenceFailed    = 17,
    PermitJoiningFailed  = 18,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum KeyFrameResult {
    #[default]
    None               = 0,
    NwkParseFailed     = 1,
    SecuredNoActiveKey = 2,
    SecurityHeaderParseFailed = 3,
    ActiveKeyDecryptFailed = 4,
    UnsecuredAps       = 5,
    ApsProcessedNoKey  = 6,
    KeyInstalled       = 7,
}

/// Compact steering telemetry that remains valid after a failed join attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct SteeringDiagnostics {
    pub assigned_address: u16,
    pub association_complete_us: u32,
    pub attempt_started_us: u32,
    pub channel: u8,
    pub confirm_key_frames: u32,
    pub confirm_key_rejections: u32,
    pub confirm_key_successes: u32,
    pub device_annce_attempts: u8,
    pub device_annce_failures: u8,
    pub device_annce_sent_us: u32,
    pub join_attempts: u16,
    pub join_successes: u16,
    pub key_frame_result: KeyFrameResult,
    pub last_confirm_key_status: u8,
    pub last_frame_len: u8,
    pub last_frame_prefix: [u8; 16],
    pub last_join_status: u8,
    pub last_node_desc_status: u8,
    pub network_up_us: u32,
    pub networks_discovered: u16,
    pub node_desc_parse_failures: u16,
    pub node_desc_requests: u16,
    pub node_desc_responses: u16,
    pub node_desc_send_failures: u16,
    pub node_desc_timeouts: u16,
    pub nwk_header_len: u8,
    pub nwk_security: bool,
    pub pan_id: u16,
    pub parent_address: u16,
    pub parent_depth: u8,
    pub parent_lqi: u8,
    pub passive_rx_frames: u16,
    pub permit_closed_rejects: u16,
    pub poll_attempts: u16,
    pub poll_data_frames: u16,
    pub poll_errors: u16,
    pub request_key_attempts: u16,
    pub request_key_error: u8,
    pub request_key_send_failures: u16,
    pub request_key_send_successes: u16,
    pub scan_requests: u16,
    pub security_reserved_us: u32,
    pub stage: SteeringStage,
    pub tclk_complete_us: u32,
    pub tclk_installations: u16,
    pub transport_key_received: bool,
    pub transport_key_received_us: u32,
    pub trust_center_server_mask: u16,
    pub trust_center_stack_revision: u8,
    pub verify_key_attempts: u16,
    pub verify_key_error: u8,
    pub verify_key_successes: u16,
}

impl SteeringDiagnostics {
    /// `true` when steering stopped after every `Device_annce` attempt failed.
    #[inline]
    #[must_use = "the diagnostics are only read"]
    pub const fn device_annce_exhausted(&self) -> bool {
        matches!(self.stage, SteeringStage::Announcing)
            && self.device_annce_attempts != 0
            && self.device_annce_attempts == self.device_annce_failures
    }
}

// ── BDB layer ───────────────────────────────────────────────

/// The BDB commissioning layer — wraps the ZDO layer and drives
/// the Zigbee 3.0 commissioning state machine.
///
/// Generic over `M: MacDriver` — the hardware-specific MAC.
///
/// # Usage
/// ```rust,ignore
/// let bdb = BdbLayer::new(zdo_layer);
/// bdb.initialize()?;
/// bdb.commission().await?;
/// while bdb.tclk_exchange_active() {
///     // Process normal incoming stack traffic, then:
///     bdb.advance_tclk_exchange(None).await;
/// }
/// ```
// `multiple_inherent_impl` is checked at the type: the expectation sits here,
// where it holds under every feature set (which `impl` block comes first
// depends on the features that compile the F&B and formation modules).
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the BDB layer's commissioning methods live in one module each (state machine, steering, formation, \
              finding & binding, touchlink)"
)]
#[cfg_attr(
    any(feature = "finding-binding", feature = "finding-binding-target", test),
    expect(
        clippy::partial_pub_fields,
        reason = "zigbee-runtime reads and writes the Finding & Binding hand-over fields `fb_identify_responses`, \
                  `fb_target_request` and `fb_window_remaining` directly; accessors belong to the integration step"
    )
)]
pub struct BdbLayer<M: MacDriver> {
    /// The BDB attributes and the implementation-owned commissioning state.
    attributes: BdbAttributes,
    /// The target currently being resolved/bound (IEEE lookup → `Simple_Desc` →
    /// binding), if any.
    #[cfg(any(feature = "finding-binding", test))]
    fb_current: Option<finding_binding::FbTarget>,
    /// IEEE address resolved for `fb_current`, once known. Never a `[0; 8]`
    /// placeholder — a unicast binding is only created once this is `Some`.
    #[cfg(any(feature = "finding-binding", test))]
    fb_current_ieee: Option<zigbee_types::IeeeAddress>,
    /// Collected F&B identify query responses: (`nwk_addr`, `endpoint`).
    #[cfg(any(feature = "finding-binding", test))]
    pub fb_identify_responses: heapless::Vec<(u16, u8), 8>,
    /// Endpoint being used for F&B initiator procedure.
    #[cfg(any(feature = "finding-binding", test))]
    fb_initiator_endpoint: u8,
    /// Current stage of the event-driven F&B initiator descriptor/binding
    /// state machine. `Idle` when no initiator procedure is running.
    #[cfg(any(feature = "finding-binding", test))]
    fb_stage: finding_binding::FbStage,
    /// Remaining Find & Bind target Identify interval, armed only after the
    /// runtime has applied [`Self::fb_target_request`] to the ZCL cluster.
    #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
    fb_target_remaining: Option<u16>,
    /// Pending Find & Bind target request: (`endpoint`,
    /// `identify_time_secs`).
    #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
    pub fb_target_request: Option<(u8, u16)>,
    /// Deduplicated (`nwk_addr`, `endpoint`) targets still to be processed
    /// after the identify-response collection window closed.
    #[cfg(any(feature = "finding-binding", test))]
    fb_targets: heapless::Vec<finding_binding::FbTarget, 8>,
    /// F&B initiator window — seconds remaining to collect responses.
    /// When > 0, the initiator is waiting for Identify Query Responses.
    #[cfg(any(feature = "finding-binding", test))]
    pub fb_window_remaining: u16,
    /// The next previous-network rejoin scans the widened BDB channel sets
    /// instead of only the last operating channel (set after a failure).
    rejoin_scan_widened: bool,
    /// The state of the commissioning state machine.
    state: BdbState,
    /// Telemetry of the last off-network steering attempt.
    steering_diagnostics: SteeringDiagnostics,
    /// In-flight event-driven unique Trust Center link-key exchange.
    ///
    /// Armed after network-up + `Device_annce`; advanced one bounded step per
    /// tick/poll via [`BdbLayer::advance_tclk_exchange`]. `None` when no
    /// post-network commissioning security handshake is pending.
    #[cfg(feature = "centralized-tclk")]
    tclk_exchange: Option<TclkExchange>,
    /// The ZDO layer, and through it the APS, NWK and MAC layers.
    zdo: ZdoLayer<M>,
}

impl<M: MacDriver> BdbLayer<M> {
    /// Arm a unique-TCLK exchange directly, bypassing scan/join, for tests.
    #[cfg(all(test, feature = "centralized-tclk"))]
    pub(crate) fn arm_tclk_exchange_for_test(
        &mut self,
        tc_addr: zigbee_types::ShortAddress,
        tc_ieee: zigbee_types::IeeeAddress,
    ) {
        let now = self.zdo.aps().nwk().mac().monotonic_micros();
        self.attributes.node_is_on_a_network = true;
        let join_key = *self.zdo.aps().security().default_tc_link_key();
        let mut exchange = TclkExchange::new(tc_addr, tc_ieee, now)
            .with_join_link_key(join_key)
            .with_attempts_max(self.attributes.tc_link_key_exchange_attempts_max);
        exchange.baseline_handshake_counters(&self.zdo.aps().security_handshake_stats());
        self.tclk_exchange = Some(exchange);
    }

    /// The BDB attributes.
    #[inline]
    pub const fn attributes(&self) -> &BdbAttributes { &self.attributes }

    /// The BDB attributes, for the application to configure.
    #[inline]
    pub const fn attributes_mut(&mut self) -> &mut BdbAttributes { &mut self.attributes }

    /// Restore the well-known `ZigBeeAlliance09` preconfigured link key.
    #[cfg(feature = "centralized-tclk")]
    #[inline]
    pub fn clear_install_code(&mut self) { self.set_preconfigured_tc_link_key(DEFAULT_TC_LINK_KEY); }

    /// Drop any armed unique-TCLK exchange, releasing the ZDO request-response
    /// slot it may still own (`Node_Desc_req`) so the bounded pending table
    /// cannot leak across steering attempts or resets.
    #[cfg(feature = "centralized-tclk")]
    pub(crate) fn discard_tclk_exchange(&mut self) {
        if let Some(slot) = self.tclk_exchange.as_mut().and_then(|exchange| exchange.node_desc_slot.take()) {
            self.zdo.cancel_pending(slot);
        }
        self.tclk_exchange = None;
    }

    /// Whether the device is currently on a Zigbee network.
    #[inline]
    pub const fn is_on_network(&self) -> bool { self.attributes.node_is_on_a_network }

    /// Create a new BDB layer wrapping the given ZDO layer.
    #[inline(never)]
    pub fn new(zdo: ZdoLayer<M>) -> Self {
        Self {
            attributes: BdbAttributes::default(),
            #[cfg(any(feature = "finding-binding", test))]
            fb_current: None,
            #[cfg(any(feature = "finding-binding", test))]
            fb_current_ieee: None,
            #[cfg(any(feature = "finding-binding", test))]
            fb_identify_responses: heapless::Vec::new(),
            #[cfg(any(feature = "finding-binding", test))]
            fb_initiator_endpoint: 0,
            #[cfg(any(feature = "finding-binding", test))]
            fb_stage: finding_binding::FbStage::Idle,
            #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
            fb_target_remaining: None,
            #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
            fb_target_request: None,
            #[cfg(any(feature = "finding-binding", test))]
            fb_targets: heapless::Vec::new(),
            #[cfg(any(feature = "finding-binding", test))]
            fb_window_remaining: 0,
            rejoin_scan_widened: false,
            state: BdbState::Idle,
            steering_diagnostics: SteeringDiagnostics::default(),
            #[cfg(feature = "centralized-tclk")]
            tclk_exchange: None,
            zdo,
        }
    }

    /// Reset BDB attributes to factory defaults.
    ///
    /// Called as part of factory reset — restores all BDB attributes
    /// to their default values and clears internal F&B state.
    #[inline]
    pub fn reset_attributes(&mut self) {
        // Never leak a pending ZDO request-response slot: cancel it before
        // the F&B state that references it is discarded.
        #[cfg(any(feature = "finding-binding", test))]
        if let Some(slot) = self.fb_stage.pending_slot() {
            self.zdo.cancel_pending(slot);
        }
        self.attributes = BdbAttributes::default();
        #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
        self.reset_finding_binding_target();
        #[cfg(any(feature = "finding-binding", test))]
        self.reset_finding_binding_initiator();
        #[cfg(feature = "centralized-tclk")]
        self.discard_tclk_exchange();
        self.state = BdbState::Idle;
    }

    /// Forget the Finding & Binding initiator procedure: its responses,
    /// targets and stage.
    #[cfg(any(feature = "finding-binding", test))]
    fn reset_finding_binding_initiator(&mut self) {
        self.fb_identify_responses.clear();
        self.fb_window_remaining = 0;
        self.fb_initiator_endpoint = 0;
        self.fb_stage = finding_binding::FbStage::Idle;
        self.fb_targets.clear();
        self.fb_current = None;
        self.fb_current_ieee = None;
    }

    /// Forget the Finding & Binding target procedure.
    #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
    const fn reset_finding_binding_target(&mut self) {
        self.fb_target_request = None;
        self.fb_target_remaining = None;
    }

    /// Provision this node's install code (joiner side).
    ///
    /// `code` is the full installation code including its trailing
    /// little-endian CRC-16 (8, 10, 14 or 18 bytes). The derived AES-MMO key
    /// becomes the preconfigured Trust Center link key used to decrypt the
    /// initial Transport-Key; after a successful join
    /// `bdbNodeJoinLinkKeyType` reports
    /// `InstallCodeDerivedPreconfiguredLinkKey` and the node still performs
    /// the unique-TCLK Request-Key/Verify-Key exchange (BDB v3.0.1 §10.2.5).
    ///
    /// The Trust Center must hold the same install code for this node.
    /// Requires the `install-code` feature (AES-MMO derivation); images that
    /// provision the derived key directly can use
    /// [`Self::set_preconfigured_tc_link_key`] instead.
    ///
    /// The AES-MMO hash runs on the MAC's AES provider (the platform hardware
    /// engine where one is installed), never on a separate software path.
    ///
    /// # Errors
    ///
    /// The install code's length or CRC-16 is invalid; the preconfigured key
    /// is left unchanged.
    #[cfg(feature = "install-code")]
    #[inline]
    pub fn set_install_code(&mut self, code: &[u8]) -> Result<(), InstallCodeError> {
        let key = zigbee_crypto::derive_install_code_key_with(self.zdo.aps_mut().nwk_mut().mac_mut(), code)?;
        self.set_preconfigured_tc_link_key(key);
        Ok(())
    }

    /// Set the preconfigured Trust Center link key used for the next join
    /// (an install-code-derived key or a product-specific key).
    #[cfg(feature = "centralized-tclk")]
    #[inline]
    pub fn set_preconfigured_tc_link_key(&mut self, key: AesKey) {
        self.zdo.aps_mut().security_mut().set_default_tc_link_key(key);
    }

    /// Select the scan of the next previous-network rejoin: `false` scans
    /// only the last operating channel, `true` the widened channel sets
    /// (every 2.4 GHz channel when they add nothing to the last channel).
    ///
    /// Each rejoin attempt still flips the selection afterwards; a caller
    /// that drives an explicit staged schedule sets it before every stage.
    #[inline]
    pub const fn set_rejoin_scan_widened(&mut self, widened: bool) { self.rejoin_scan_widened = widened; }

    /// The state of the commissioning state machine.
    #[inline]
    pub const fn state(&self) -> &BdbState { &self.state }

    /// Telemetry of the last off-network steering attempt.
    #[inline]
    pub const fn steering_diagnostics(&self) -> SteeringDiagnostics { self.steering_diagnostics }

    /// Whether an event-driven unique Trust Center link-key exchange is still
    /// running. The runtime uses this to decide when to advance commissioning
    /// security from its tick/poll loop.
    #[cfg(feature = "centralized-tclk")]
    #[inline]
    pub const fn tclk_exchange_active(&self) -> bool { self.tclk_exchange.is_some() }

    /// Whether a centralized unique-TCLK exchange is in progress.
    ///
    /// A distributed-security-only build never arms this optional procedure.
    #[cfg(not(feature = "centralized-tclk"))]
    #[inline]
    pub const fn tclk_exchange_active(&self) -> bool { false }

    /// The current stage of the in-flight unique-TCLK exchange, if any.
    #[cfg(feature = "centralized-tclk")]
    #[inline]
    pub fn tclk_exchange_stage(&self) -> Option<TclkStage> {
        self.tclk_exchange.as_ref().map(|exchange| exchange.stage)
    }

    /// Construct a BDB layer directly into caller-provided storage.
    ///
    /// # Safety
    /// `slot` must point to valid, properly aligned, uninitialized storage for
    /// `Self`.
    #[inline(never)]
    pub unsafe fn write_into(slot: *mut Self, mac: M, device_type: DeviceType) {
        /// Writes the value `$value` into the field `$field` of `slot`.
        macro_rules! write_field {
            ($field:ident, $value:expr) => {{
                let field = field_ptr(slot, offset_of!(Self, $field), |layer: &Self| &layer.$field);
                // SAFETY: `slot` is valid, aligned storage for `Self` (the
                // caller's contract), so `field` is valid and aligned for a
                // write of the field's type.
                unsafe { field.write($value) }
            }};
        }

        write_field!(attributes, BdbAttributes::default());
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_current, None);
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_current_ieee, None);
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_identify_responses, heapless::Vec::new());
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_initiator_endpoint, 0);
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_stage, finding_binding::FbStage::Idle);
        #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
        write_field!(fb_target_remaining, None);
        #[cfg(any(feature = "finding-binding", feature = "finding-binding-target", test))]
        write_field!(fb_target_request, None);
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_targets, heapless::Vec::new());
        #[cfg(any(feature = "finding-binding", test))]
        write_field!(fb_window_remaining, 0);
        write_field!(rejoin_scan_widened, false);
        write_field!(state, BdbState::Idle);
        write_field!(steering_diagnostics, SteeringDiagnostics::default());
        #[cfg(feature = "centralized-tclk")]
        write_field!(tclk_exchange, None);
        let zdo = field_ptr(slot, offset_of!(Self, zdo), |layer: &Self| &layer.zdo);
        // SAFETY: `slot` is valid, aligned, uninitialized storage for `Self`
        // (the caller's contract), so `zdo` is valid, aligned, uninitialized
        // storage for the ZDO layer.
        unsafe { ZdoLayer::write_into(zdo, mac, device_type) }
    }

    /// The ZDO layer.
    #[inline]
    pub const fn zdo(&self) -> &ZdoLayer<M> { &self.zdo }

    /// The ZDO layer, for the runtime to drive.
    #[inline]
    pub const fn zdo_mut(&mut self) -> &mut ZdoLayer<M> { &mut self.zdo }
}

/// The field of `*slot` at `offset`, whose type `accessor` names; for
/// writing a field of uninitialized storage without forming a reference to
/// it. Building the pointer is safe; writing through it is up to the caller.
const fn field_ptr<S, T>(slot: *mut S, offset: usize, _accessor: fn(&S) -> &T) -> *mut T {
    slot.wrapping_byte_add(offset).cast()
}
