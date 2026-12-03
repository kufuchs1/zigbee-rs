//! BDB initialization and commissioning state machine (BDB v3.0.1 §§7–8).
//!
//! The state machine orchestrates the four commissioning methods in priority
//! order: Touchlink (when explicitly enabled) → Steering → Formation →
//! Finding & Binding.
//!
//! ```text
//!                         ┌──────────┐
//!              ┌─────────►│   Idle   │◄────────────────┐
//!              │          └────┬─────┘                  │
//!              │               │ commission()           │
//!              │          ┌────▼──────────┐             │
//!              │          │ Initializing  │             │
//!              │          └────┬──────────┘             │
//!              │               │                        │
//!              │       ┌───────▼────────┐               │
//!              │  TL?  │   Touchlink    │──► fail ──┐   │
//!              │       └───────┬────────┘           │   │
//!              │               │ skip/done          │   │
//!              │       ┌───────▼────────┐           │   │
//!              │  NS?  │ NetworkSteering│──► fail ──┤   │
//!              │       └───────┬────────┘           │   │
//!              │               │ skip/done          │   │
//!              │       ┌───────▼────────┐           │   │
//!              │  NF?  │NetworkFormation│──► fail ──┤   │
//!              │       └───────┬────────┘           │   │
//!              │               │ skip/done          │   │
//!              │       ┌───────▼────────┐           │   │
//!              │  FB?  │FindingBinding  │──► fail ──┘   │
//!              │       └───────┬────────┘               │
//!              │               │                        │
//!              └───────────────┴────────────────────────┘
//! ```

#[cfg(any(not(feature = "end-device"), feature = "router"))]
use crate::formation::FormationPersistence;
use crate::{BdbLayer, BdbStatus, attributes::BdbCommissioningStatus};
#[cfg(all(feature = "end-device", not(feature = "formation")))]
use core::future::ready;
use zigbee_aps::NetworkKeyJoinMethod;
use zigbee_mac::MacDriver;
use zigbee_nwk::{DeviceType, security::NwkReplayCounter};
use zigbee_types::ChannelMask;

// ── Commissioning mode bitmask ──────────────────────────────

/// The optional commissioning methods this build links, which
/// [`BdbLayer::initialize`] advertises only when the application requests
/// them: the Finding & Binding initiator and Touchlink.
const OPTIONAL_CAPABILITIES: CommissioningMode = CommissioningMode(
    if cfg!(any(feature = "finding-binding", test)) { CommissioningMode::FINDING_BINDING.0 } else { 0 }
        | if cfg!(feature = "touchlink") { CommissioningMode::TOUCHLINK.0 } else { 0 },
);

/// Bitmask of enabled commissioning methods (BDB spec Table 5).
///
/// The application sets this before calling [`BdbLayer::commission`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it from the attribute byte the host writes, `CommissioningMode(value)`; a \
              constructor belongs to the integration step"
)]
pub struct CommissioningMode(pub u8);

impl CommissioningMode {
    /// All methods enabled.
    pub const ALL: Self = Self(0x0F);
    /// Finding & Binding (BDB §§8.4–8.5).
    pub const FINDING_BINDING: Self = Self(1 << 2);
    /// Network Formation (BDB §8.3) — create a new PAN.
    pub const FORMATION: Self = Self(1 << 1);
    /// Network Steering (BDB §§8.1–8.2) — join or open permit joining.
    pub const STEERING: Self = Self(1 << 0);
    /// Touchlink commissioning (BDB §§8.6–8.7).
    pub const TOUCHLINK: Self = Self(1 << 3);

    /// Whether any method of `other` is enabled here.
    #[inline]
    #[must_use = "the methods are only compared"]
    pub const fn contains(self, other: Self) -> bool { (self.0 & other.0) != 0 }

    /// No method enabled.
    #[inline]
    #[must_use = "the mode is only built"]
    pub const fn empty() -> Self { Self(0) }

    /// Whether no method is enabled.
    #[inline]
    #[must_use = "the mode is only read"]
    pub const fn is_empty(self) -> bool { self.0 == 0 }

    /// The methods of both `self` and `other`.
    #[inline]
    #[must_use = "the mode is only built"]
    pub const fn or(self, other: Self) -> Self { Self(self.0 | other.0) }
}

// ── BDB state ───────────────────────────────────────────────

/// Current state of the BDB commissioning state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum BdbState {
    /// Finding & Binding is in progress (spec §§8.4–8.5).
    FindingBinding,
    /// No commissioning in progress.
    Idle,
    /// Running BDB initialisation (spec §7.1).
    Initializing,
    /// Network Formation is in progress (spec §8.3).
    NetworkFormation,
    /// Network Steering is in progress (spec §§8.1–8.2).
    NetworkSteering,
    /// Touchlink commissioning is in progress (spec §§8.6–8.7).
    Touchlink,
}

// ── State machine implementation ────────────────────────────

/// What the commissioning methods [`BdbLayer::commission`] ran so far
/// achieved.
#[derive(Default)]
struct CommissioningOutcome {
    /// Whether at least one method succeeded.
    any_success: bool,
    /// The failure of the last method that failed.
    last_error:  Option<BdbStatus>,
}

impl CommissioningOutcome {
    /// `Ok` once at least one method succeeded, otherwise the last failure.
    fn into_result(self) -> Result<(), BdbStatus> {
        if self.any_success { Ok(()) } else { Err(self.last_error.unwrap_or(BdbStatus::SteeringFailure)) }
    }

    /// Record and log the `result` of the commissioning method `method`,
    /// whose success the log describes as `done`.
    fn record(&mut self, method: &str, done: &str, result: Result<(), BdbStatus>) {
        match result {
            Ok(()) => {
                log::info!("[BDB] {method} {done}");
                self.any_success = true;
            },
            Err(error) => {
                log::warn!("[BDB] {method} failed: {error:?}");
                self.last_error = Some(error);
            },
        }
    }
}

/// An end-device image does not link coordinator network formation.
///
/// Keep the public BDB entry point so generic downstream application code gets
/// an explicit `NotPermitted` result rather than a configuration-dependent
/// missing method.
#[cfg(all(feature = "end-device", not(feature = "formation")))]
impl<M: MacDriver> BdbLayer<M> {
    /// Network Formation, which an end device cannot perform: the same
    /// awaitable entry point as the formation module's, already resolved.
    ///
    /// # Errors
    ///
    /// Always [`BdbStatus::NotPermitted`].
    #[inline]
    pub fn network_formation(&mut self) -> impl Future<Output = Result<(), BdbStatus>> {
        self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
        ready(Err(BdbStatus::NotPermitted))
    }
}

impl<M: MacDriver> BdbLayer<M> {
    /// Top-level commissioning dispatcher (BDB spec §8).
    ///
    /// Runs each enabled commissioning method in the spec-defined order:
    /// 1. Touchlink (if enabled)
    /// 2. Network Steering (if enabled)
    /// 3. Network Formation (if enabled and coordinator-capable)
    /// 4. Finding & Binding (if enabled and on a network)
    ///
    /// Returns `Ok` once at least one method has started successfully. Network
    /// Steering returns at network-up; when it arms the unique-TCLK exchange,
    /// the caller must drive [`crate::BdbLayer::advance_tclk_exchange`] before
    /// starting later commissioning methods.
    ///
    /// Formation needs a durable commit point; this entry point has none, so
    /// a requested formation step fails with `PersistenceFailure`. Use
    /// [`Self::commission_with_formation_persistence`] on a node that may
    /// form a network.
    ///
    /// # Errors
    ///
    /// No commissioning method is available ([`BdbStatus::NotPermitted`]),
    /// or every method that ran failed (the last failure).
    #[inline]
    pub async fn commission(&mut self) -> Result<(), BdbStatus> {
        self.commission_inner(
            #[cfg(any(not(feature = "end-device"), feature = "router"))]
            None,
        )
        .await
    }

    /// Run the enabled commissioning methods, with the formed-network commit
    /// `formation_persistence` for Network Formation.
    async fn commission_inner(
        &mut self,
        #[cfg(any(not(feature = "end-device"), feature = "router"))] formation_persistence: Option<
            &mut dyn FormationPersistence,
        >,
    ) -> Result<(), BdbStatus> {
        let mode = self.attributes.commissioning_mode;
        let cap = self.attributes.node_commissioning_capability;
        // Gate requested mode by the BDB Table 5 capability bitmap.
        let effective = CommissioningMode(mode.0 & cap.0);
        log::info!(
            "[BDB] Commissioning start (requested=0x{:02X}, cap=0x{:02X}, effective=0x{:02X})",
            mode.0,
            cap.0,
            effective.0
        );

        if effective.is_empty() {
            log::warn!("[BDB] No commissioning methods available for this device type");
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(BdbStatus::NotPermitted);
        }

        let mut outcome = CommissioningOutcome::default();

        // ── 1. Touchlink ────────────────────────────────────
        #[cfg(feature = "touchlink")]
        if effective.contains(CommissioningMode::TOUCHLINK) {
            self.state = BdbState::Touchlink;
            let result = self.touchlink_commissioning().await;
            outcome.record("Touchlink", "succeeded", result);
        }

        // ── 2. Network Steering ─────────────────────────────
        if effective.contains(CommissioningMode::STEERING) {
            self.state = BdbState::NetworkSteering;
            let result = self.network_steering().await;
            let joined = result.is_ok();
            outcome.record("Network Steering", "reached network-up", result);
            if joined && self.tclk_exchange_active() {
                self.state = BdbState::Idle;
                return Ok(());
            }
        }

        // ── 3. Network Formation ────────────────────────────
        #[cfg(any(not(feature = "end-device"), feature = "router"))]
        if effective.contains(CommissioningMode::FORMATION) {
            self.state = BdbState::NetworkFormation;
            let result = match formation_persistence {
                Some(persistence) => self.network_formation_with_persistence(persistence).await,
                None => self.network_formation().await,
            };
            outcome.record("Network Formation", "succeeded", result);
        }

        // ── 4. Finding & Binding ────────────────────────────
        #[cfg(any(feature = "finding-binding", test))]
        if effective.contains(CommissioningMode::FINDING_BINDING) {
            self.state = BdbState::FindingBinding;
            let result = self.finding_binding_initiator(1).await;
            outcome.record("Finding & Binding", "succeeded", result);
        }

        self.state = BdbState::Idle;

        outcome.into_result()
    }

    /// [`Self::commission`] with a durable formed-network commit, so the
    /// Network Formation step can actually run
    /// (see [`Self::network_formation_with_persistence`]).
    ///
    /// # Errors
    ///
    /// As [`Self::commission`].
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    #[inline]
    pub async fn commission_with_formation_persistence(
        &mut self,
        persistence: &mut dyn FormationPersistence,
    ) -> Result<(), BdbStatus> {
        self.commission_inner(Some(persistence)).await
    }

    /// BDB factory reset procedure (BDB spec §9.5).
    ///
    /// Performs a full factory reset:
    /// 1. Leave the current network (if joined)
    /// 2. Clear all NWK, APS, and BDB state
    /// 3. Reset all BDB attributes to defaults
    ///
    /// After factory reset the device is in a "fresh out of box" state
    /// and must be commissioned again.
    ///
    /// # Errors
    ///
    /// None: a failed NWK Leave or NWK reset does not stop the reset.
    #[inline]
    pub async fn factory_reset(&mut self) -> Result<(), BdbStatus> { self.reset_to_factory_new(true).await }

    /// [`Self::factory_reset`] without the NWK Leave: the same state is
    /// cleared, and nothing is transmitted.
    ///
    /// For a host-driven coordinator wipe (before a backup restore, a new
    /// formation or a factory reset of an NCP): the Leave a coordinator
    /// broadcasts makes the routers of its network drop it from their
    /// neighbour and routing tables, although the same network usually
    /// comes back at once from the restored state.
    ///
    /// # Errors
    ///
    /// None: a failed NWK reset does not stop the reset.
    #[inline]
    pub async fn factory_reset_locally(&mut self) -> Result<(), BdbStatus> { self.reset_to_factory_new(false).await }

    /// BDB initialisation procedure (BDB spec §7.1).
    ///
    /// Must be called once after power-on/reset before any commissioning.
    /// Sets up the device-type–dependent commissioning capabilities and
    /// optionally restores network state from NV storage.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotPermitted`] when the NWK layer cannot be reset.
    #[inline]
    pub fn initialize(&mut self) -> Result<(), BdbStatus> {
        self.state = BdbState::Initializing;
        log::info!("[BDB] Initializing\u{2026}");

        // Reset lower layers
        if self.zdo.nlme_reset(false).is_err() {
            self.state = BdbState::Idle;
            return Err(BdbStatus::NotPermitted);
        }

        // Network steering is mandatory. Formation depends on the logical
        // type; optional F&B and Touchlink capabilities must be explicitly
        // enabled by the application before initialization.
        let device_type = self.zdo.nwk().device_type();
        // Advertise formation only when the radio can actually own a PAN:
        // `network_formation_with_persistence` rejects a MAC without
        // coordinator capability, so the capability bitmap must agree.
        let formation = if cfg!(any(not(feature = "end-device"), feature = "router"))
            && device_type == DeviceType::Coordinator
            && self.zdo.nwk().mac().capabilities().coordinator
        {
            CommissioningMode::FORMATION
        } else {
            CommissioningMode::empty()
        };
        let requested = self.attributes.node_commissioning_capability;
        let optional = CommissioningMode(requested.0 & OPTIONAL_CAPABILITIES.0);
        let cap = CommissioningMode::STEERING.or(formation).or(optional);
        self.attributes.node_commissioning_capability = cap;

        // Sync on-network state with NWK layer
        self.attributes.node_is_on_a_network = self.zdo.nwk().is_joined();

        self.state = BdbState::Idle;
        log::info!("[BDB] Initialized (type={device_type:?}, cap=0x{:02X})", cap.0);
        Ok(())
    }

    /// Leave the current network and immediately attempt to rejoin.
    ///
    /// Useful for recovering from communication problems. The leave is sent
    /// with the Rejoin flag so the NWK keeps the network identity and key;
    /// the node then tries a secured rejoin, a Trust Center rejoin on a
    /// centralized network and finally steering, preferring the last
    /// operating channel without permanently narrowing
    /// `bdbPrimaryChannelSet`.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotOnNetwork`] off a network, otherwise the failure of
    /// the fallback steering.
    #[inline]
    pub async fn leave_and_rejoin(&mut self) -> Result<(), BdbStatus> {
        if !self.attributes.node_is_on_a_network {
            return Err(BdbStatus::NotOnNetwork);
        }

        log::info!("[BDB] Leave-and-rejoin\u{2026}");

        let channel = self.zdo.nwk().nib().logical_channel;

        // Leave with rejoin=true: a full leave would erase the network
        // identity and key that the rejoin below depends on.
        if let Err(error) = self.zdo.nwk_mut().nlme_leave(true).await {
            log::debug!("[BDB] Leave-and-rejoin: NWK Leave failed: {error:?}");
        }

        // node_is_on_a_network stays true so the rejoin procedures run.
        if self.rejoin_with_trust_center_fallback().await.is_ok() {
            return Ok(());
        }

        log::warn!("[BDB] Leave-and-rejoin: rejoin failed, trying full steering");
        self.attributes.node_is_on_a_network = false;
        self.state = BdbState::Idle;
        // Prefer the last-known channel for this one steering attempt only.
        let primary_channel_set = self.attributes.primary_channel_set;
        if channel != 0 {
            self.attributes.primary_channel_set = ChannelMask(1_u32 << channel);
        }
        let result = self.network_steering().await;
        self.attributes.primary_channel_set = primary_channel_set;
        result
    }

    /// BDB rejoin procedure — attempt to rejoin the previous network using
    /// the stored NWK key (BDB spec §7.1 steps 4–5).
    ///
    /// Call this when the device loses its parent or detects network loss.
    /// It performs:
    /// 1. Secured rejoin (last channel first, then the BDB channel sets)
    /// 2. On a centralized network whose parents were heard but refused the
    ///    secured rejoin, a Trust Center rejoin
    /// 3. Device announce
    ///
    /// Falls back to full steering if both rejoin methods fail.
    ///
    /// # Errors
    ///
    /// The failure of the fallback steering.
    #[inline]
    pub async fn rejoin(&mut self) -> Result<(), BdbStatus> {
        if self.rejoin_with_trust_center_fallback().await.is_ok() {
            return Ok(());
        }

        log::warn!("[BDB] Rejoin failed \u{2014} falling back to steering");
        self.attributes.node_is_on_a_network = false;
        self.state = BdbState::Idle;
        self.network_steering().await
    }

    /// Rejoin only the previously commissioned network using the stored NWK
    /// key. Failure preserves the stored credentials but rolls the live NWK
    /// and BDB joined flags back to off-network, and never falls back to
    /// factory-new steering.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotOnNetwork`] without a stored network,
    /// [`BdbStatus::NoScanResponse`] when the scan hears nothing, otherwise
    /// [`BdbStatus::SteeringFailure`] when no parent accepts the rejoin.
    #[inline]
    pub async fn rejoin_previous_network(&mut self) -> Result<(), BdbStatus> {
        let mut volatile_commit = |_| true;
        self.rejoin_previous_network_with_replay_commit(&mut volatile_commit).await?;
        self.announce_after_rejoin().await;
        Ok(())
    }

    /// Shared secured / Trust Center rejoin body.
    ///
    /// The replay-commit hook is taken as a trait object and the body is kept
    /// out of line so every caller (volatile, persistent and Trust Center
    /// rejoin) shares one copy of the scan/parent-selection state machine
    /// instead of monomorphizing it per closure type.
    #[inline(never)]
    async fn rejoin_previous_network_mode(
        &mut self,
        mut replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
        trust_center_rejoin: bool,
    ) -> Result<(), BdbStatus> {
        if !self.attributes.node_is_on_a_network {
            return Err(BdbStatus::NotOnNetwork);
        }

        self.state = BdbState::NetworkSteering;
        self.attributes.commissioning_status = BdbCommissioningStatus::InProgress;
        // A restored network record is only authorization to attempt the
        // over-the-air rejoin. It must not remain visible as a live joined
        // relationship while the candidate parent and (for TC rejoin) current
        // network key are still provisional.
        self.zdo.nwk_mut().set_joined(false);
        self.attributes.node_is_on_a_network = false;
        log::info!("[BDB] Attempting rejoin on previous network\u{2026}");

        let channel_mask = self.rejoin_channel_mask();
        self.rejoin_scan_widened = !self.rejoin_scan_widened;

        self.zdo.nwk_mut().reset_rejoin_diagnostics();
        let Ok(mut networks) = self.zdo.nlme_network_discovery(channel_mask, self.attributes.scan_duration).await
        else {
            log::warn!("[BDB] Rejoin: no networks found on mask 0x{:08X}", channel_mask.0);
            self.rollback_failed_rejoin(BdbCommissioningStatus::NoScanResponse);
            return Err(BdbStatus::NoScanResponse);
        };
        // R22 §3.6.1.4.2 — keep only candidates on our network that advertise
        // capacity for our device type, are not stale, carry the most recent
        // nwkUpdateId seen in this scan and have a link cost of at most 3.
        // Suitable parents are then tried at minimum depth first.
        let suitable = self.zdo.nwk().select_rejoin_parents(&mut networks);
        if suitable == 0 {
            log::warn!(
                "[BDB] Rejoin: {} beacon(s) on mask 0x{:08X}, none suitable as parent",
                networks.len(),
                channel_mask.0
            );
            self.rollback_failed_rejoin(BdbCommissioningStatus::NoNetwork);
            return Err(BdbStatus::SteeringFailure);
        }

        for network in networks.iter().take(suitable) {
            log::info!(
                "[BDB] Rejoin: trying PAN 0x{:04X} ch {} via 0x{:04X} (update_id={} LQI={} depth={})",
                network.pan_id.0,
                network.logical_channel,
                network.router_address.0,
                network.update_id,
                network.lqi,
                network.depth
            );

            let rejoin = if trust_center_rejoin {
                self.zdo.nlme_trust_center_rejoin_with_replay_commit(network, &mut replay_commit).await
            } else {
                self.zdo.nlme_rejoin_with_replay_commit(network, &mut replay_commit).await
            };
            match rejoin {
                Ok(nwk_addr) => {
                    if trust_center_rejoin && !self.take_trust_center_rejoin_network_key().await {
                        log::warn!("[BDB] Trust Center rejoin accepted but no current network key arrived");
                        self.rollback_failed_rejoin(BdbCommissioningStatus::NoNetwork);
                        return Err(BdbStatus::SteeringFailure);
                    }

                    log::info!("[BDB] Rejoin successful as 0x{:04X}", nwk_addr.0);
                    self.rejoin_scan_widened = false;
                    self.attributes.node_is_on_a_network = true;
                    self.attributes.commissioning_status = BdbCommissioningStatus::Success;
                    self.state = BdbState::Idle;
                    return Ok(());
                },
                Err(error) => {
                    log::warn!("[BDB] Rejoin failed on PAN 0x{:04X}: {error:?}", network.pan_id.0);
                },
            }
        }

        log::warn!("[BDB] Previous network did not accept rejoin");
        self.rollback_failed_rejoin(BdbCommissioningStatus::NoNetwork);
        Err(BdbStatus::SteeringFailure)
    }

    /// Rejoin while committing the secured response replay floor before the
    /// new parent relationship is accepted.
    ///
    /// # Errors
    ///
    /// As [`Self::rejoin_previous_network`].
    #[inline]
    pub async fn rejoin_previous_network_with_replay_commit<F>(
        &mut self,
        replay_commit: &mut F,
    ) -> Result<(), BdbStatus>
    where
        F: FnMut(NwkReplayCounter) -> bool,
    {
        self.rejoin_previous_network_mode(replay_commit, false).await
    }

    /// Secured rejoin, then (centralized security only) Trust Center rejoin.
    async fn rejoin_with_trust_center_fallback(&mut self) -> Result<(), BdbStatus> {
        let status = match self.rejoin_previous_network().await {
            Ok(()) => return Ok(()),
            Err(status) => status,
        };
        // A Trust Center rejoin only helps when the network was heard: the
        // node may have missed a network-key update. With no beacons at all a
        // second full scan would just double the outage.
        if status == BdbStatus::NoScanResponse
            || status == BdbStatus::NotOnNetwork
            || self.attributes.node_join_link_key_type.is_distributed()
        {
            return Err(status);
        }
        log::warn!("[BDB] Secured rejoin failed \u{2014} attempting Trust Center rejoin");
        // The failed secured rejoin only rolled back the live joined flags;
        // the stored network identity still authorizes the TC rejoin.
        self.attributes.node_is_on_a_network = true;
        self.trust_center_rejoin_previous_network().await?;
        self.announce_after_rejoin().await;
        Ok(())
    }

    /// Run the BDB factory reset, with the NWK Leave when `announce_leave`.
    async fn reset_to_factory_new(&mut self, announce_leave: bool) -> Result<(), BdbStatus> {
        log::info!("[BDB] Factory reset{}\u{2026}", if announce_leave { "" } else { " (local)" });
        self.state = BdbState::Initializing;

        // Step 1: Leave the network if we are on one
        if announce_leave
            && self.attributes.node_is_on_a_network
            && let Err(error) = self.zdo.nwk_mut().nlme_leave(false).await
        {
            log::debug!("[BDB] Factory reset: NWK Leave failed: {error:?}");
        }

        // Step 2: Reset lower layers (NWK + MAC) — clears neighbor table,
        // security material, routing table, frame counters
        if let Err(error) = self.zdo.nlme_reset(false) {
            log::debug!("[BDB] Factory reset: NWK reset failed: {error:?}");
        }
        // No ZDO client transaction survives a factory reset: release every
        // request-response slot (F&B, TCLK Node_Desc, application requests).
        self.zdo.cancel_all_pending();

        // Step 3: Clear APS state — binding table, group table, key table
        self.zdo.aps_mut().binding_table_mut().clear();
        self.zdo.aps_mut().group_table_mut().clear();
        self.zdo.aps_mut().security_mut().clear_keys();
        self.zdo.aps_mut().cancel_all_ack_tracking();
        // The last network's Trust Center (see `Aib::forget_trust_center`);
        // the APS outgoing frame counter is kept.
        self.zdo.aps_mut().aib_mut().forget_trust_center();

        // Step 4: Reset all BDB attributes to defaults
        self.reset_attributes();

        log::info!("[BDB] Factory reset complete \u{2014} device is in fresh state");
        Ok(())
    }

    /// Roll a failed rejoin back to off-network, with the commissioning
    /// status `commissioning_status`.
    fn rollback_failed_rejoin(&mut self, commissioning_status: BdbCommissioningStatus) {
        self.zdo.nwk_mut().set_joined(false);
        self.attributes.node_is_on_a_network = false;
        self.attributes.commissioning_status = commissioning_status;
        self.state = BdbState::Idle;
    }

    /// Perform an unsecured NWK rejoin on a centralized network, then wait
    /// for the current network key under APS Trust Center link-key security.
    ///
    /// The caller must durably reserve the received key/counters before
    /// broadcasting `Device_annce` or allowing normal traffic.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotPermitted`] on a distributed-security network,
    /// otherwise as [`Self::rejoin_previous_network`].
    #[inline]
    pub async fn trust_center_rejoin_previous_network(&mut self) -> Result<(), BdbStatus> {
        if self.attributes.node_join_link_key_type.is_distributed() {
            return Err(BdbStatus::NotPermitted);
        }
        let mut volatile_commit = |_| true;
        self.rejoin_previous_network_mode(&mut volatile_commit, true).await
    }
}

/// Helpers of the rejoin procedures.
impl<M: MacDriver> BdbLayer<M> {
    /// Announce the rejoined node with a `Device_annce`, logging a failure.
    async fn announce_after_rejoin(&mut self) {
        let nwk_addr = self.zdo.nwk().nib().network_address;
        let ieee = self.zdo.nwk().nib().ieee_address;
        if let Err(error) = self.zdo.device_annce(nwk_addr, ieee).await {
            log::debug!("[BDB] Rejoin: Device_annce failed: {error:?}");
        }
    }

    /// The channels the next rejoin scans.
    ///
    /// R22 §3.6.1.4.2 / BDB v3.0.1 §7.1: rejoin attempts alternate between
    /// the last operating channel and a widened scan of the BDB primary +
    /// secondary channel sets (every 2.4 GHz channel if both are empty), so a
    /// node that missed a channel change (`Mgmt_NWK_Update` / frequency
    /// agility) recovers on its next attempt without making every attempt
    /// pay for a full scan. Success returns to the last-channel first scan.
    fn rejoin_channel_mask(&self) -> ChannelMask {
        let last_channel = 1_u32 << self.zdo.nwk().nib().logical_channel;
        if !self.rejoin_scan_widened {
            return ChannelMask(last_channel);
        }
        // A product may narrow its BDB channel sets to its home channel to
        // speed up joining; a widened rejoin that would rescan only that
        // channel scans every 2.4 GHz channel instead (R22 §3.6.1.4.2).
        let all = ChannelMask::ALL_2_4GHZ.0;
        let sets =
            (self.attributes.primary_channel_set.0 | self.attributes.secondary_channel_set.0 | last_channel) & all;
        ChannelMask(if sets & !last_channel == 0 { all } else { sets })
    }

    /// After a Trust Center rejoin was accepted: drop the possibly stale
    /// network key and wait for the current one under APS Trust Center
    /// link-key security. Whether it arrived.
    async fn take_trust_center_rejoin_network_key(&mut self) -> bool {
        // The old network key may be stale. Keep the APS link key, but
        // remove live NWK material so an unsecured Transport-Key is treated
        // as authorization rather than as an unauthenticated key update.
        let nwk = self.zdo.aps_mut().nwk_mut();
        nwk.security_mut().clear_network_keys();
        nwk.nib_mut().security_enabled = false;

        if !self.wait_for_transport_key().await {
            return false;
        }
        // Keep the persisted Table 6 regime authoritative. A rejoin may use a
        // later generated unique TCLK, for which Table 6 has no separate
        // value.
        let _: Option<NetworkKeyJoinMethod> = self.zdo.aps_mut().take_network_key_join_method();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use zigbee_aps::ApsLayer;
    #[cfg(feature = "centralized-tclk")]
    use zigbee_mac::MacFrame;
    #[cfg(feature = "centralized-tclk")]
    use zigbee_mac::primitives::McpsDataIndication;
    use zigbee_mac::{
        mock::MockMac,
        primitives::{PanDescriptor, SuperframeSpec, ZigbeeBeaconPayload},
    };
    use zigbee_nwk::NwkLayer;
    #[cfg(feature = "centralized-tclk")]
    use zigbee_nwk::frames::{NwkCommandId, NwkFrameControl, NwkFrameType, NwkHeader};
    use zigbee_types::{MacAddress, PanId, ShortAddress};
    use zigbee_zdo::ZdoLayer;

    const DEVICE_IEEE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const TC_IEEE: [u8; 8] = [0xAA; 8];
    const EPID: [u8; 8] = [0xBB; 8];
    const PAN_ID: PanId = PanId(0x1234);
    const OLD_ADDRESS: ShortAddress = ShortAddress(0x2345);
    #[cfg(feature = "centralized-tclk")]
    const NEW_ADDRESS: ShortAddress = ShortAddress(0x3456);

    fn block_on<F>(future: F) -> F::Output
    where
        F: Future,
    {
        let mut context = Context::from_waker(Waker::noop());
        let mut pinned = pin!(future);
        loop {
            if let Poll::Ready(output) = pinned.as_mut().poll(&mut context) {
                return output;
            }
        }
    }

    fn rejoin_beacon() -> PanDescriptor {
        PanDescriptor {
            channel:         15,
            coord_address:   MacAddress::Short(PAN_ID, ShortAddress::COORDINATOR),
            superframe_spec: SuperframeSpec { association_permit: true, pan_coordinator: true, ..Default::default() },
            lqi:             250,
            security_use:    false,
            zigbee_beacon:   ZigbeeBeaconPayload {
                protocol_id:         0,
                stack_profile:       2,
                protocol_version:    2,
                router_capacity:     true,
                device_depth:        0,
                end_device_capacity: true,
                extended_pan_id:     EPID,
                tx_offset:           [0xFF; 3],
                update_id:           0,
            },
        }
    }

    #[cfg(feature = "centralized-tclk")]
    fn unsecured_rejoin_response() -> Option<MacFrame> {
        let header = NwkHeader {
            frame_control:     NwkFrameControl {
                frame_type:           u8::from(NwkFrameType::Command),
                protocol_version:     2,
                discover_route:       0,
                multicast:            false,
                security:             false,
                source_route:         false,
                dst_ieee_present:     true,
                src_ieee_present:     true,
                end_device_initiator: false,
            },
            dst_addr:          OLD_ADDRESS,
            src_addr:          ShortAddress::COORDINATOR,
            radius:            1,
            seq_number:        0x43,
            dst_ieee:          Some(DEVICE_IEEE),
            src_ieee:          Some(TC_IEEE),
            multicast_control: None,
            source_route:      None,
        };
        let [address_low, address_high] = NEW_ADDRESS.0.to_le_bytes();
        let payload = [u8::from(NwkCommandId::RejoinResponse), address_low, address_high, 0];
        let mut frame = [0_u8; 64];
        let header_len = header.serialize(&mut frame);
        let mut bytes: heapless::Vec<u8, 64> = heapless::Vec::from_slice(frame.get(..header_len)?).ok()?;
        bytes.extend_from_slice(&payload).ok()?;
        MacFrame::from_slice(&bytes)
    }

    fn restored_bdb(with_beacon: bool) -> BdbLayer<MockMac> {
        let mut mac = MockMac::new(DEVICE_IEEE);
        if with_beacon {
            mac.add_beacon(rejoin_beacon());
        }
        let mut nwk = NwkLayer::new(mac, zigbee_nwk::DeviceType::EndDevice);
        nwk.set_joined(true);
        nwk.security_mut().set_network_key([0x5A; 16], 0);
        let nib = nwk.nib_mut();
        nib.extended_pan_id = EPID;
        nib.pan_id = PAN_ID;
        nib.network_address = OLD_ADDRESS;
        nib.ieee_address = DEVICE_IEEE;
        nib.logical_channel = 15;
        nib.parent_address = ShortAddress::COORDINATOR;
        nib.set_nwk_update_id(0);
        nib.security_enabled = true;
        nib.outgoing_frame_counter_limit = 0x400;
        let aps = ApsLayer::new(nwk);
        let mut zdo = ZdoLayer::new(aps);
        zdo.set_local_nwk_addr(OLD_ADDRESS);
        zdo.set_local_ieee_addr(DEVICE_IEEE);
        zdo.aps_mut().aib_mut().aps_trust_center_address = TC_IEEE;
        let mut bdb = BdbLayer::new(zdo);
        bdb.attributes_mut().node_is_on_a_network = true;
        bdb
    }

    #[test]
    fn failed_rejoin_scan_rolls_back_live_joined_flags() {
        let mut bdb = restored_bdb(false);

        assert_eq!(block_on(bdb.rejoin_previous_network()), Err(BdbStatus::NoScanResponse));
        assert!(!bdb.zdo().nwk().is_joined());
        assert!(!bdb.is_on_network());
        assert_eq!(bdb.state(), &BdbState::Idle);
    }

    #[test]
    fn initialization_preserves_requested_finding_binding_test_capability() {
        let mut bdb = restored_bdb(false);
        bdb.attributes_mut().node_commissioning_capability = CommissioningMode::FINDING_BINDING;

        assert_eq!(bdb.initialize(), Ok(()));
        assert!(bdb.attributes().node_commissioning_capability.contains(CommissioningMode::FINDING_BINDING));
    }

    #[cfg(feature = "centralized-tclk")]
    #[test]
    fn trust_center_rejoin_without_transport_key_rolls_back_provisional_join() {
        let mut bdb = restored_bdb(true);
        bdb.zdo_mut().nwk_mut().mac_mut().enqueue_rx(McpsDataIndication {
            src_address:  MacAddress::Short(PAN_ID, ShortAddress::COORDINATOR),
            dst_address:  MacAddress::Short(PAN_ID, OLD_ADDRESS),
            lqi:          250,
            payload:      assert_some!(unsecured_rejoin_response()),
            security_use: false,
        });

        assert_eq!(block_on(bdb.trust_center_rejoin_previous_network()), Err(BdbStatus::SteeringFailure));
        assert!(!bdb.zdo().nwk().is_joined());
        assert!(!bdb.is_on_network());
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::NoNetwork);
        assert_eq!(bdb.state(), &BdbState::Idle);
    }

    #[cfg(feature = "centralized-tclk")]
    #[test]
    fn rejoin_widens_the_scan_when_the_network_moved_channel() {
        // The network moved from channel 15 to channel 20 while the node was
        // away. The first, last-channel attempt hears nothing...
        let mut bdb = restored_bdb(false);
        let mut moved = rejoin_beacon();
        moved.channel = 20;
        bdb.zdo_mut().nwk_mut().mac_mut().add_beacon(moved);
        assert_eq!(block_on(bdb.trust_center_rejoin_previous_network()), Err(BdbStatus::NoScanResponse));
        assert!(bdb.zdo().nwk().mac().tx_history().is_empty());

        // ...so the next attempt widens the scan to the BDB channel sets.
        bdb.attributes_mut().node_is_on_a_network = true;
        bdb.zdo_mut().nwk_mut().mac_mut().enqueue_rx(McpsDataIndication {
            src_address:  MacAddress::Short(PAN_ID, ShortAddress::COORDINATOR),
            dst_address:  MacAddress::Short(PAN_ID, OLD_ADDRESS),
            lqi:          250,
            payload:      assert_some!(unsecured_rejoin_response()),
            security_use: false,
        });

        // The rejoin request reached the parent on the new channel; only the
        // (absent) Transport-Key makes this attempt fail.
        assert_eq!(block_on(bdb.trust_center_rejoin_previous_network()), Err(BdbStatus::SteeringFailure));
        assert!(!bdb.zdo().nwk().mac().tx_history().is_empty());
        assert_eq!(bdb.zdo().nwk().nib().logical_channel, 20);
    }

    /// An end device without formation keeps the entry point, which refuses.
    #[cfg(all(feature = "end-device", not(feature = "formation")))]
    #[test]
    fn an_end_device_cannot_form_a_network() {
        let mut bdb = restored_bdb(false);
        bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();

        assert_eq!(block_on(bdb.network_formation()), Err(BdbStatus::NotPermitted));
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::NotPermitted);
        assert!(bdb.zdo().nwk().mac().tx_history().is_empty());
    }

    #[test]
    fn leave_and_rejoin_does_not_permanently_narrow_the_primary_channel_set() {
        let mut bdb = restored_bdb(false);
        let primary = bdb.attributes().primary_channel_set;

        assert!(block_on(bdb.leave_and_rejoin()).is_err());
        assert_eq!(bdb.attributes().primary_channel_set, primary);
        assert!(!bdb.is_on_network());
    }

    #[test]
    fn factory_reset_releases_every_zdo_client_slot() {
        let mut bdb = restored_bdb(false);
        assert_ok!(block_on(bdb.zdo_mut().start_node_desc_req(ShortAddress::COORDINATOR)));
        assert_eq!(bdb.zdo().pending_count(), 1);

        assert_eq!(block_on(bdb.factory_reset()), Ok(()));
        assert_eq!(bdb.zdo().pending_count(), 0);
    }

    /// The two factory resets clear the same state; only the announcing one
    /// transmits (the NWK Leave, before the MAC reset clears the history).
    #[test]
    fn a_local_factory_reset_transmits_nothing() {
        for announce in [true, false] {
            let mut bdb = restored_bdb(false);
            bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
            let result = if announce { block_on(bdb.factory_reset()) } else { block_on(bdb.factory_reset_locally()) };
            assert_eq!(result, Ok(()));
            let mac = bdb.zdo().aps().nwk().mac();
            let sent = mac.tx_history_before_reset().len() + mac.tx_history().len();
            assert_eq!(sent, usize::from(announce), "announce {announce}");
            assert!(!bdb.is_on_network());
            assert_eq!(bdb.zdo().aps().aib().aps_trust_center_address, [0_u8; 8]);
        }
    }

    #[test]
    fn factory_reset_forgets_the_trust_center_but_keeps_the_aps_counter() {
        let mut bdb = restored_bdb(false);
        bdb.zdo_mut().aps_mut().aib_mut().aps_outgoing_frame_counter = 0x1234;
        assert_eq!(bdb.zdo().aps().aib().aps_trust_center_address, TC_IEEE);

        assert_eq!(block_on(bdb.factory_reset()), Ok(()));

        // A later join must accept another network's Trust Center.
        assert_eq!(bdb.zdo().aps().aib().aps_trust_center_address, [0_u8; 8]);
        assert!(!bdb.zdo().aps().aib().aps_designated_coordinator);
        assert_eq!(bdb.zdo().aps().aib().aps_outgoing_frame_counter, 0x1234);
    }
}
