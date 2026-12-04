//! Network Steering commissioning (BDB v3.0.1 spec §§8.1–8.2).
//!
//! Network Steering has two operating modes depending on whether the
//! device is already on a network:
//!
//! ## Not on a network
//! 1. Scan primary channels for open networks (`NLME-NETWORK-DISCOVERY`)
//! 2. Filter by extended PAN ID if `bdbUseExtendedPanId` is configured
//! 3. Attempt to join the best-LQI network (`NLME-JOIN`)
//! 4. On join success: broadcast `Device_annce`
//! 5. Request Trust Center link key (APSME-REQUEST-KEY)
//! 6. If primary channels fail, retry on secondary channels
//!
//! ## Already on a network
//! 1. Open local permit joining for `bdbcMinCommissioningTime`
//! 2. Broadcast `Mgmt_Permit_Joining_req` to the network

#[cfg(test)] mod feature_tests;
#[cfg(test)]
#[cfg(feature = "centralized-tclk")]
mod tests;

#[cfg(feature = "centralized-tclk")]
use crate::TrustCenterLinkKeyState;
#[cfg(feature = "centralized-tclk")]
use crate::attributes::TcLinkKeyExchangeMethod;
#[cfg(feature = "centralized-tclk")]
use crate::tclk_exchange::{TclkExchange, TclkProgress, TclkStage};
use crate::{
    BdbLayer,
    BdbStatus,
    KeyFrameResult,
    NetworkSecurityState,
    SecurityPersistence,
    SecurityPersistenceError,
    SteeringDiagnostics,
    SteeringStage,
    attributes::{BDB_MIN_COMMISSIONING_TIME, BdbCommissioningStatus, NodeJoinLinkKeyType},
};
use core::{fmt::Write as _, ops::ControlFlow};
#[cfg(feature = "centralized-tclk")]
use zigbee_aps::ApsSecurityHandshakeStats;
#[cfg(feature = "centralized-tclk")]
use zigbee_aps::security::ApsLinkKeyEntry;
use zigbee_aps::{
    NetworkKeyJoinMethod,
    apsde::{ApsFrameBuffer, IncomingNwkSecurity},
    security::{AesKey, ApsKeyType, DEFAULT_TC_LINK_KEY},
};
use zigbee_mac::MacDriver;
#[cfg(any(feature = "router", test))]
use zigbee_nwk::DeviceType;
use zigbee_nwk::{frames::NwkHeader, nlme::NetworkDescriptor, security::NwkSecurityHeader};
use zigbee_types::{ChannelMask, IeeeAddress, ShortAddress};
#[cfg(feature = "centralized-tclk")]
use zigbee_zdo::discovery::NodeDescRsp;
use zigbee_zdo::{ZdoLayer, ZdpStatus};

// The unique Trust Center link-key handshake timing/budget lives in the
// event-driven state machine (`crate::tclk_exchange`).

/// The lowest Trust Center stack revision (R21) that takes part in the
/// unique link-key exchange.
#[cfg(feature = "centralized-tclk")]
const TCLK_MIN_STACK_REVISION: u8 = 21;
/// Bounded wait for the initial Transport-Key that follows MAC association.
///
/// This is the *pre-network* wait owned by the awaited steering path; the
/// post-network unique-TCLK handshake keeps its own per-message windows in
/// [`crate::tclk_exchange`].
const TRANSPORT_KEY_WAIT_US: u32 = 5_000_000;
/// The channel that gets a short dedicated scan before the primary set.
const FIRST_SCAN_CHANNEL: u8 = 15;
/// Permit-joining duration of steering in seconds: `bdbcMinCommissioningTime`,
/// capped below the 255 s "permanently open" value.
const PERMIT_JOINING_DURATION_S: u8 = if BDB_MIN_COMMISSIONING_TIME < 254 {
    // Lossless: the branch condition bounds the value below 254.
    BDB_MIN_COMMISSIONING_TIME.truncate()
} else {
    254
};
/// Bytes of a received frame shown in the coordinator hex dump.
const COORDINATOR_HEX_BYTES: usize = 32;
/// Bytes of an unparseable frame shown in the hex dump.
const UNPARSED_HEX_BYTES: usize = 20;
/// Capacity of the decrypted or unsecured APS payload during the key wait.
const KEY_WAIT_PAYLOAD_LEN: usize = 128;
/// Capacity of the NWK authentication data rebuilt for decryption.
const KEY_WAIT_AAD_LEN: usize = 64;

// ── Device_annce retry policy ───────────────────────────────
//
// `Device_annce` is transmitted *after* MAC association, Transport-Key
// installation and the durable network-security counter reservation. A failed
// broadcast at that point says nothing about the join itself — the parent link,
// the network key and the reserved frame counters are all still valid — so the
// announce is retried in place instead of tearing the join down and forcing a
// fresh scan/association (which would burn reserved counter space and pollute
// the Trust Center's child/authentication state).

/// Total `Device_annce` transmissions before commissioning fails explicitly.
const DEVICE_ANNCE_ATTEMPTS: u8 = 5;
/// Spacing between two `Device_annce` attempts.
const DEVICE_ANNCE_RETRY_INTERVAL_US: u32 = 8_000_000;
/// Radio-service slice used while waiting out the inter-attempt spacing.
///
/// Each slice services the parent (or receives when `rx_on_when_idle`) and then
/// uses the platform's asynchronous delay for any remainder, so an end device
/// keeps its parent link alive without a blocking sleep.
const DEVICE_ANNCE_RETRY_SLICE_US: u32 = 500_000;
/// Bounded slice budget per gap.
///
/// The fixed budget guarantees termination even if a backend's bounded receive
/// primitive returns immediately. The monotonic clock plus the asynchronous
/// delay still enforce the full retry interval in that case.
// Lossless: the assertion below proves that the quotient fits.
const DEVICE_ANNCE_RETRY_SLICES: u16 =
    DEVICE_ANNCE_RETRY_INTERVAL_US.div_euclid(DEVICE_ANNCE_RETRY_SLICE_US).truncate();
const _: () = assert!(
    DEVICE_ANNCE_RETRY_SLICES.widen::<u32>() * DEVICE_ANNCE_RETRY_SLICE_US == DEVICE_ANNCE_RETRY_INTERVAL_US,
    "the slices must cover exactly one retry interval"
);

/// A single `Device_annce` transmission attempt.
///
/// Production steering uses [`ZdoDeviceAnnce`]. The unit tests substitute a
/// deterministic failure sequence so the retry policy can be proven without a
/// radio and without adding a fault-injection hook to the shared MAC mock.
trait DeviceAnnceTransmitter<M: MacDriver> {
    /// Announce `nwk_addr` and `ieee` once through `zdo`.
    async fn transmit(
        &mut self,
        zdo: &mut ZdoLayer<M>,
        nwk_addr: ShortAddress,
        ieee: IeeeAddress,
    ) -> Result<(), ZdpStatus>;
}

/// Production transmitter: the real ZDO `Device_annce` broadcast.
struct ZdoDeviceAnnce;

impl<M: MacDriver> DeviceAnnceTransmitter<M> for ZdoDeviceAnnce {
    async fn transmit(
        &mut self,
        zdo: &mut ZdoLayer<M>,
        nwk_addr: ShortAddress,
        ieee: IeeeAddress,
    ) -> Result<(), ZdpStatus> {
        zdo.device_annce(nwk_addr, ieee).await
    }
}

impl<M: MacDriver> BdbLayer<M> {
    /// Abandon an initial commissioning whose network was lost before it
    /// committed.
    ///
    /// A parent may age out or reject a child and send it a NWK Leave with
    /// the rejoin flag while the unique Trust Center link-key exchange is
    /// still running. Nothing was committed yet, so there is no
    /// authenticated network to rejoin: release the exchange (and any ZDO
    /// slot it owns) and reset NWK/MAC locally without transmitting, leaving
    /// the node off-network so the caller can restart network steering.
    ///
    /// NLME-RESET zeroes the outgoing NWK frame counter; the caller must
    /// reinstall its counter floor before transmitting again.
    #[inline]
    pub fn abandon_initial_commissioning(&mut self) {
        #[cfg(feature = "centralized-tclk")]
        if let Some(tc_ieee) = self.tclk_exchange.as_ref().map(|ex| ex.tc_ieee) {
            self.discard_tclk_exchange();
            self.zdo.aps_mut().security_mut().remove_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey);
            self.steering_diagnostics.stage = SteeringStage::TrustCenterLinkKeyExchangeFailed;
        }
        self.attributes.commissioning_status = BdbCommissioningStatus::NoNetwork;
        self.reset_network_locally();
        // Nothing was committed: the next steering may find another network.
        self.zdo.aps_mut().aib_mut().forget_trust_center();
        self.attributes.node_is_on_a_network = false;
    }

    /// Undo an association whose initial network key cannot be accepted
    /// (unsupported security model or no Trust Center identity).
    ///
    /// The NWK layer already holds the parent relationship and the delivered
    /// key, so it must be reset — returning early would leave the stack
    /// joined while BDB reports failure.
    fn abort_unauthorised_join(&mut self, status: BdbStatus) -> BdbStatus {
        self.steering_diagnostics.stage = SteeringStage::JoinFailed;
        self.reset_network_locally();
        self.attributes.node_is_on_a_network = false;
        self.attributes.node_join_link_key_type = NodeJoinLinkKeyType::DefaultGlobalTrustCenterLinkKey;
        self.attributes.commissioning_status = if status == BdbStatus::NotPermitted {
            BdbCommissioningStatus::NotPermitted
        } else {
            BdbCommissioningStatus::NoNetwork
        };
        status
    }

    /// Complete BDB steering by extending the network-wide permit-joining
    /// window, then opening the local association flag when this node can
    /// admit children (BDB v3.0.1 §§8.1 step 3–4 and 8.2 steps 14–15).
    ///
    /// The broadcast is best effort. It is unacknowledged, and both
    /// procedures then set bdbCommissioningStatus to SUCCESS without a
    /// failure branch (§8.1 step 5, §8.2 step 16). After a join, the only
    /// failure that undoes it is the Trust Center link-key procedure (§8.2
    /// step 12). A lost broadcast therefore must not make a node leave the
    /// network it has just authenticated on. Only a refused local
    /// NLME-PERMIT-JOINING request fails steering.
    async fn activate_permit_joining_after_steering(&mut self) -> Result<(), BdbStatus> {
        // A frame that does not go out is already reported by the NWK layer
        // ("[NWK TX] MAC send failed").
        if let Err(status) = self
            .zdo
            .mgmt_permit_joining_req(ShortAddress::BROADCAST_ROUTERS_AND_COORDINATOR, PERMIT_JOINING_DURATION_S, true)
            .await
        {
            log::debug!("[BDB:Steering] Mgmt_Permit_Joining_req broadcast failed: {status:?}");
        }

        #[cfg(any(feature = "router", test))]
        if self.zdo.nwk().device_type() != DeviceType::EndDevice
            && let Err(status) = self.zdo.nlme_permit_joining(PERMIT_JOINING_DURATION_S).await
        {
            log::warn!("[BDB:Steering] NLME-PERMIT-JOINING refused: {status:?}");
            return Err(BdbStatus::SteeringFailure);
        }

        Ok(())
    }

    /// Advance the armed unique Trust Center link-key exchange by one bounded
    /// step (GSDK update-tc-link-key, event-driven).
    ///
    /// Performs at most one non-blocking action per call — a single transmit,
    /// or a check of already-received ZDO/APS security state plus the
    /// per-attempt timeout — so the application/runtime keeps servicing normal
    /// traffic between calls. Returns [`TclkProgress::Complete`] after a
    /// pre-R21 determination or a successful unique-key Verify/Confirm, and
    /// [`TclkProgress::Failed`] after resetting/leaving the network
    /// consistently once the attempt budget is exhausted (or on a persistence
    /// error). When no exchange is armed it returns [`TclkProgress::Complete`].
    ///
    /// `persistence`, when supplied, reserves the unique TCLK/counter before
    /// Verify-Key and commits the commissioned network only after Confirm-Key.
    #[cfg(feature = "centralized-tclk")]
    #[inline]
    pub async fn advance_tclk_exchange(
        &mut self,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        let Some(mut exchange) = self.tclk_exchange.take() else {
            return TclkProgress::Complete;
        };
        let progress = self.step_tclk_exchange(&mut exchange, persistence).await;
        // bdbTCLinkKeyExchangeAttempts: transmissions of the current message.
        self.attributes.tc_link_key_exchange_attempts = exchange.current_attempts();
        match progress {
            TclkProgress::InProgress => {
                self.tclk_exchange = Some(exchange);
            },
            TclkProgress::Complete => {
                let nwk_addr = self.zdo.local_nwk_addr();
                let ieee = self.zdo.local_ieee_addr();
                match self.zdo.device_annce(nwk_addr, ieee).await {
                    Ok(()) => {
                        log::info!("[BDB:Steering] Post-authentication Device_annce sent");
                    },
                    Err(status) => {
                        log::warn!("[BDB:Steering] Post-authentication Device_annce failed: {status:?}");
                    },
                }
                // An end device has no local association flag; its only
                // steering duty is the network-wide broadcast, which is best
                // effort so a lost frame cannot undo a completed join. Router
                // builds (and the tests) broadcast before completing, in
                // `finalize_pre_r21` and `finalize_tclk_success`.
                if !cfg!(any(feature = "router", test))
                    && let Err(status) = self.activate_permit_joining_after_steering().await
                {
                    log::warn!("[BDB:Steering] Post-authentication permit joining failed: {status:?}");
                }
            },
            TclkProgress::Failed(_) => {},
        }
        progress
    }

    /// Broadcast `Device_annce` with a bounded retry budget.
    ///
    /// Called once the device is associated, holds the network key and has a
    /// durable outgoing frame-counter reservation. Each attempt reuses that
    /// state: nothing here resets the MAC/NWK join, removes keys, or rewinds a
    /// frame counter, so security-counter monotonicity is preserved across
    /// retries. Returns the last transmit error once every attempt has failed.
    async fn announce_with_retry<T>(
        &mut self,
        announce: &mut T,
        nwk_addr: ShortAddress,
        ieee: IeeeAddress,
    ) -> Result<(), ZdpStatus>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        let mut last_error = ZdpStatus::NotActive;
        for attempt in 1..=DEVICE_ANNCE_ATTEMPTS {
            self.steering_diagnostics.device_annce_attempts = attempt;
            match announce.transmit(&mut self.zdo, nwk_addr, ieee).await {
                Ok(()) => {
                    if attempt > 1 {
                        log::info!(
                            "[BDB:Steering] Device_annce succeeded on attempt {attempt}/{DEVICE_ANNCE_ATTEMPTS}",
                        );
                    }
                    return Ok(());
                },
                Err(status) => {
                    last_error = status;
                    self.steering_diagnostics.device_annce_failures =
                        self.steering_diagnostics.device_annce_failures.saturating_add(1);
                    log::warn!(
                        "[BDB:Steering] Device_annce attempt {attempt}/{DEVICE_ANNCE_ATTEMPTS} failed: {status:?}",
                    );
                },
            }
            if attempt < DEVICE_ANNCE_ATTEMPTS {
                self.wait_before_announce_retry().await;
            }
        }
        Err(last_error)
    }

    /// Arm the post-network unique-TCLK exchange with the Trust Center
    /// `tc_ieee`.
    #[cfg(feature = "centralized-tclk")]
    fn arm_tclk_exchange(&mut self, nwk_addr: ShortAddress, tc_ieee: IeeeAddress, join_link_key: AesKey) {
        let mut exchange =
            TclkExchange::new(ShortAddress::COORDINATOR, tc_ieee, self.steering_diagnostics.network_up_us)
                .with_join_link_key(join_link_key)
                .with_attempts_max(self.attributes.tc_link_key_exchange_attempts_max);
        self.attributes.tc_link_key_exchange_attempts = 0;
        exchange.baseline_handshake_counters(&self.zdo.aps().security_handshake_stats());
        self.tclk_exchange = Some(exchange);
        log::info!("[BDB:Steering] Network up as 0x{:04X} — unique TCLK exchange armed", nwk_addr.get());
    }

    /// Mark the network up once `Device_annce` went out, and return the
    /// Trust Center address the join recorded.
    ///
    /// Fails, resetting the stack locally, when the join recorded no Trust
    /// Center.
    fn bring_network_up(&mut self) -> Result<IeeeAddress, BdbStatus> {
        // Step 5d: retrieve a unique Trust Center link key, prove
        // possession, and wait for a successful Confirm-Key. In the
        // GSDK model this runs *after* the network is up: we arm an
        // explicit bounded state machine here and let the runtime
        // advance it one step per tick/poll while normal ZDO/ZCL
        // processing and sleepy polling continue.
        let tc_ieee = self.zdo.aps().aib().aps_trust_center_address;
        if tc_ieee == [0_u8; 8] {
            self.steering_diagnostics.stage = SteeringStage::TrustCenterLinkKeyExchangeFailed;
            self.attributes.commissioning_status = BdbCommissioningStatus::TcLinkKeyExchangeFailure;
            self.reset_network_locally();
            return Err(BdbStatus::TrustCenterLinkKeyExchangeFailure);
        }

        // The network is up. Mark the node on-network so the
        // runtime resumes normal servicing immediately (GSDK
        // EMBER_NETWORK_UP); the durable "commissioned" flag is
        // only committed after Confirm-Key via the persistence
        // hook.
        self.attributes.node_is_on_a_network = true;
        self.steering_diagnostics.network_up_us = self.zdo.aps().nwk().mac().monotonic_micros();
        Ok(tc_ieee)
    }

    /// Release any ZDO client transaction still owned by the exchange.
    ///
    /// The overall deadline is checked before the stage match, so it can fire
    /// while a `Node_Desc` response slot is still active. Leaving/resetting
    /// only clears NWK state; explicitly cancel the slot so repeated failed
    /// steering attempts cannot exhaust the bounded ZDO pending-response table.
    #[cfg(feature = "centralized-tclk")]
    fn cancel_pending_tclk_response(&mut self, ex: &mut TclkExchange) {
        if let Some(slot) = ex.node_desc_slot.take() {
            self.zdo.cancel_pending(slot);
        }
    }

    /// Record `bdbNodeJoinLinkKeyType` from the key that *actually* protected
    /// the initial Transport-Key (BDB v3.0.1 Table 6) and return that key.
    ///
    /// `bdbJoinUsesInstallCodeKey` is Trust Center admission policy (BDB
    /// Table 5) and is deliberately not consulted here: a joiner claims an
    /// install-code-derived key only when the key that authenticated its
    /// Transport-Key is not the well-known `ZigBeeAlliance09` key — i.e. a
    /// preconfigured key installed via [`BdbLayer::set_install_code`] /
    /// [`BdbLayer::set_preconfigured_tc_link_key`] or a pre-provisioned
    /// Trust Center key-pair entry.
    ///
    /// The returned key is the initial (join) link key. The unique-TCLK
    /// exchange uses it to tell a Trust Center-issued replacement apart from
    /// the key the node joined with.
    fn capture_join_link_key_type(&mut self) -> Result<AesKey, BdbStatus> {
        let method = self.zdo.aps_mut().take_network_key_join_method();
        let tc_ieee = self.zdo.aps().aib().aps_trust_center_address;
        let preconfigured = *self.zdo.aps().security().default_tc_link_key();
        let distributed = match method {
            Some(NetworkKeyJoinMethod::DistributedSecurityGlobal) => true,
            None if tc_ieee == [0xFF; 8] => true,
            None if tc_ieee == [0; 8] => return Err(BdbStatus::SteeringFailure),
            // A centralized join, including methods a newer APS layer adds.
            _ => false,
        };
        let (key_type, join_key) = if distributed {
            // The tests exercise distributed joins in every build.
            if !cfg!(any(feature = "distributed-security", test)) {
                return Err(BdbStatus::NotPermitted);
            }
            (NodeJoinLinkKeyType::DistributedSecurityGlobalLinkKey, preconfigured)
        } else {
            // A key-pair join (or an unreported method with a known Trust
            // Center) used the TC entry when one exists; a preconfigured
            // global join used the preconfigured key.
            let key = if method == Some(NetworkKeyJoinMethod::CentralizedPreconfiguredGlobal) {
                preconfigured
            } else {
                self.zdo
                    .aps()
                    .security()
                    .find_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey)
                    .map_or(preconfigured, |entry| entry.key)
            };
            let key_type = if key == DEFAULT_TC_LINK_KEY {
                NodeJoinLinkKeyType::DefaultGlobalTrustCenterLinkKey
            } else {
                NodeJoinLinkKeyType::InstallCodeDerivedPreconfiguredLinkKey
            };
            (key_type, key)
        };
        self.attributes.node_join_link_key_type = key_type;
        Ok(join_key)
    }

    /// Drop a unique TCLK that was installed but never confirmed.
    ///
    /// Only called when a replacement key is about to be requested — an
    /// unconfirmed key must not be reused against the replacement's counter
    /// space, and the Trust Center will transport a fresh one. A confirmed key
    /// is never removed here, so the reserved outgoing-counter window and the
    /// persisted commissioned state stay intact for every other path.
    ///
    /// When the node joined with a pre-provisioned key-pair entry (rather
    /// than the preconfigured key), the entry is restored to that join key so
    /// the Trust Center's next Transport-Key, which it still protects with
    /// the initial key, remains decryptable.
    #[cfg(feature = "centralized-tclk")]
    fn clear_unconfirmed_tc_link_key(&mut self, ex: &TclkExchange) {
        if !self.has_replacement_tc_link_key(ex) {
            return;
        }
        log::warn!("[BDB:Steering] Dropping unconfirmed unique TC link key before retry");
        let preconfigured = *self.zdo.aps().security().default_tc_link_key();
        let security = self.zdo.aps_mut().security_mut();
        if ex.join_link_key != preconfigured
            && let Some(entry) = security.find_key_mut(&ex.tc_ieee, ApsKeyType::TrustCenterLinkKey)
        {
            entry.key = ex.join_link_key;
        } else {
            security.remove_key(&ex.tc_ieee, ApsKeyType::TrustCenterLinkKey);
        }
    }

    /// Commit the commissioned network with the final counters of the
    /// Trust Center link key of `trust_center`.
    #[cfg(feature = "centralized-tclk")]
    fn commit_persisted_network(
        &self,
        persistence: &mut dyn SecurityPersistence,
        trust_center: IeeeAddress,
    ) -> Result<(), SecurityPersistenceError> {
        persistence.commit_network(&self.trust_center_link_key_state(trust_center)?)
    }

    /// Finish a distributed-security join: there is no Trust Center to
    /// authenticate with, so steering completes with the permit-joining
    /// request and the durable commit.
    #[cfg(any(feature = "distributed-security", test))]
    async fn complete_distributed_join(
        &mut self,
        nwk_addr: ShortAddress,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> Result<(), BdbStatus> {
        if let Err(status) = self.activate_permit_joining_after_steering().await {
            self.attributes.node_is_on_a_network = false;
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            self.reset_network_locally();
            return Err(status);
        }
        if let Some(store) = persistence
            && let Err(error) = store.commit_distributed_network()
        {
            log::error!("[BDB:Steering] Failed to commit distributed network: {error:?}");
            self.attributes.node_is_on_a_network = false;
            self.attributes.commissioning_status = BdbCommissioningStatus::NoNetwork;
            self.reset_network_locally();
            return Err(BdbStatus::PersistenceFailure);
        }
        self.attributes.commissioning_status = BdbCommissioningStatus::Success;
        self.steering_diagnostics.stage = SteeringStage::Complete;
        self.steering_diagnostics.tclk_complete_us = self.steering_diagnostics.network_up_us;
        log::info!("[BDB:Steering] Distributed-security commissioning complete as 0x{:04X}", nwk_addr.get());
        Ok(())
    }

    /// Decrypt a NWK-secured frame heard during the Transport-Key wait with
    /// the matching installed network key; `None` if it cannot be.
    fn decrypt_key_wait_frame(
        &mut self,
        mac_payload: &[u8],
        nwk_consumed: usize,
    ) -> Option<heapless::Vec<u8, KEY_WAIT_PAYLOAD_LEN>> {
        let after_nwk = mac_payload.get(nwk_consumed..)?;
        let Some((sec_hdr, sec_consumed)) = NwkSecurityHeader::parse(after_nwk) else {
            self.steering_diagnostics.key_frame_result = KeyFrameResult::SecurityHeaderParseFailed;
            log::warn!("[BDB:Steering] NWK security header parse failed");
            return None;
        };
        let Some(key) =
            self.zdo.aps().nwk().security().key_by_seq(sec_hdr.key_seq_number).map(|key_entry| key_entry.key)
        else {
            // No active NWK key yet. Per Zigbee Pro spec §4.5.3 the
            // Transport-Key arrives as a **sec=0 NWK** frame carrying
            // an APS Transport-Key command encrypted with the *APS-
            // layer* KT key (HMAC-derived from the TC link key). The
            // KT key is NOT a NWK-layer key — attempting to use it
            // here against sec=1 broadcasts only burns cycles and,
            // worse, can hang RustCrypto `ccm` on certain inputs
            // (observed on TLSR8258 after 3 successful failures on
            // the 4th call → stalls the steering loop indefinitely).
            //
            // The correct sec=0 path is the unsecured branch of
            // `process_key_wait_frame`, which passes the frame to
            // `process_incoming_aps_frame` so the KT key is applied at
            // the APS layer where it belongs.
            //
            // So: when sec=1 and we have no NWK key, simply drop.
            self.steering_diagnostics.key_frame_result = KeyFrameResult::SecuredNoActiveKey;
            return None;
        };
        // AAD must use ACTUAL security level (5), not OTA value (0).
        let aad_len = nwk_consumed.saturating_add(sec_consumed);
        let mut aad: heapless::Vec<u8, KEY_WAIT_AAD_LEN> =
            mac_payload.iter().take(aad_len.min(KEY_WAIT_AAD_LEN)).copied().collect();
        if let Some(security_control) = aad.get_mut(nwk_consumed) {
            *security_control = (*security_control & !0x07) | 0x05;
        }
        let ciphertext = after_nwk.get(sec_consumed..)?;
        if let Some(plaintext) = self.zdo.aps_mut().nwk_mut().decrypt_nwk_frame(&aad, ciphertext, &key, &sec_hdr) {
            Some(plaintext.iter().take(KEY_WAIT_PAYLOAD_LEN).copied().collect())
        } else {
            self.steering_diagnostics.key_frame_result = KeyFrameResult::ActiveKeyDecryptFailed;
            log::warn!("[BDB:Steering] NWK decrypt failed");
            None
        }
    }

    /// Terminal failure after the deadline or an exhausted message budget.
    #[cfg(feature = "centralized-tclk")]
    async fn finalize_exchange_failure(&mut self, ex: &mut TclkExchange) -> TclkProgress {
        self.cancel_pending_tclk_response(ex);
        ex.stage = TclkStage::Failed;
        self.steering_diagnostics.stage = SteeringStage::TrustCenterLinkKeyExchangeFailed;
        self.attributes.commissioning_status = BdbCommissioningStatus::TcLinkKeyExchangeFailure;
        self.leave_after_initial_commissioning_failure(ex.tc_ieee).await;
        TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure)
    }

    /// Terminal failure caused by a durable-persistence error.
    #[cfg(feature = "centralized-tclk")]
    async fn finalize_persistence_failure(&mut self, ex: &mut TclkExchange) -> TclkProgress {
        self.cancel_pending_tclk_response(ex);
        ex.stage = TclkStage::Failed;
        self.steering_diagnostics.stage = SteeringStage::PersistenceFailed;
        self.leave_after_initial_commissioning_failure(ex.tc_ieee).await;
        TclkProgress::Failed(BdbStatus::PersistenceFailure)
    }

    /// Terminal failure because the local permit-joining request after a
    /// successful authentication was refused.
    #[cfg(all(feature = "centralized-tclk", any(feature = "router", test)))]
    async fn finalize_post_auth_steering_failure(&mut self, ex: &mut TclkExchange, status: BdbStatus) -> TclkProgress {
        self.cancel_pending_tclk_response(ex);
        ex.stage = TclkStage::Failed;
        self.steering_diagnostics.stage = SteeringStage::PermitJoiningFailed;
        self.attributes.commissioning_status = BdbCommissioningStatus::NoNetwork;
        self.leave_after_initial_commissioning_failure(ex.tc_ieee).await;
        TclkProgress::Failed(status)
    }

    /// Complete the exchange with a pre-R21 Trust Center, which keeps using
    /// the configured default Trust Center link key.
    #[cfg(feature = "centralized-tclk")]
    async fn finalize_pre_r21(
        &mut self,
        ex: &mut TclkExchange,
        mut persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        let state_to_commit = if let Some(store) = persistence.as_mut() {
            let key = *self.zdo.aps().security().default_tc_link_key();
            let mut state = TrustCenterLinkKeyState {
                partner_address: ex.tc_ieee,
                key,
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            };
            let reservation = match store.reserve_trust_center_link_key(&state) {
                Ok(reservation) if reservation.is_valid() => reservation,
                Ok(_) => {
                    log::error!("[BDB:Steering] Invalid pre-R21 TCLK counter reservation");
                    return self.finalize_persistence_failure(ex).await;
                },
                Err(error) => {
                    log::error!("[BDB:Steering] Failed to reserve pre-R21 Trust Center key: {error:?}");
                    return self.finalize_persistence_failure(ex).await;
                },
            };
            state.outgoing_frame_counter = reservation.current;
            if let Err(_entry) = self.zdo.aps_mut().security_mut().add_key(ApsLinkKeyEntry {
                partner_address: ex.tc_ieee,
                key,
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: reservation.current,
                outgoing_frame_counter_limit: reservation.limit,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }) {
                log::error!("[BDB:Steering] Failed to install pre-R21 Trust Center key");
                return self.finalize_persistence_failure(ex).await;
            }
            Some(state)
        } else {
            None
        };

        #[cfg(any(feature = "router", test))]
        if let Err(status) = self.activate_permit_joining_after_steering().await {
            return self.finalize_post_auth_steering_failure(ex, status).await;
        }

        if let (Some(store), Some(state)) = (persistence, state_to_commit)
            && let Err(error) = store.commit_network(&state)
        {
            log::error!("[BDB:Steering] Failed to commit pre-R21 commissioned network: {error:?}");
            return self.finalize_persistence_failure(ex).await;
        }
        self.mark_commissioned_success(ex)
    }

    /// Commit the commissioned network after a successful Confirm-Key.
    #[cfg(feature = "centralized-tclk")]
    async fn finalize_tclk_success(
        &mut self,
        ex: &mut TclkExchange,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        #[cfg(any(feature = "router", test))]
        if let Err(status) = self.activate_permit_joining_after_steering().await {
            return self.finalize_post_auth_steering_failure(ex, status).await;
        }
        if let Some(store) = persistence
            && let Err(error) = self.commit_persisted_network(store, ex.tc_ieee)
        {
            log::error!("[BDB:Steering] Failed to commit commissioned network: {error:?}");
            return self.finalize_persistence_failure(ex).await;
        }
        self.mark_commissioned_success(ex)
    }

    /// Parse a `Node_Desc_rsp` and decide the next stage: pre-R21 completes the
    /// exchange, R21+ proceeds to the unique-key request; a rejected or
    /// malformed response retransmits `Node_Desc` while its budget lasts.
    #[cfg(feature = "centralized-tclk")]
    async fn handle_node_desc_payload(
        &mut self,
        ex: &mut TclkExchange,
        payload: &[u8],
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        let node_desc = match NodeDescRsp::parse(payload) {
            Ok(response) => response,
            Err(error) => {
                self.steering_diagnostics.node_desc_parse_failures =
                    self.steering_diagnostics.node_desc_parse_failures.saturating_add(1);
                log::warn!("[BDB:Steering] Invalid Node_Desc_rsp: {error:?}");
                ex.enter(TclkStage::SendNodeDesc, now);
                return TclkProgress::InProgress;
            },
        };
        self.steering_diagnostics.last_node_desc_status = u8::from(node_desc.status);
        if node_desc.status != ZdpStatus::Success || node_desc.nwk_addr_of_interest != ex.tc_addr {
            log::warn!(
                "[BDB:Steering] Node_Desc_rsp rejected: status={:?} addr=0x{:04X}",
                node_desc.status,
                node_desc.nwk_addr_of_interest.get(),
            );
            ex.enter(TclkStage::SendNodeDesc, now);
            return TclkProgress::InProgress;
        }
        let Some(node_descriptor) = node_desc.node_descriptor else {
            self.steering_diagnostics.node_desc_parse_failures =
                self.steering_diagnostics.node_desc_parse_failures.saturating_add(1);
            ex.enter(TclkStage::SendNodeDesc, now);
            return TclkProgress::InProgress;
        };
        let stack_revision = node_descriptor.stack_revision();
        self.steering_diagnostics.trust_center_server_mask = node_descriptor.server_mask;
        self.steering_diagnostics.trust_center_stack_revision = stack_revision;
        log::info!(
            "[BDB:Steering] Trust Center stack revision {} (server mask 0x{:04X})",
            stack_revision,
            node_descriptor.server_mask,
        );

        if stack_revision < TCLK_MIN_STACK_REVISION {
            log::info!("[BDB:Steering] Pre-R21 Trust Center; unique link-key exchange not required");
            return self.finalize_pre_r21(ex, persistence).await;
        }

        ex.enter(TclkStage::SendRequestKey, now);
        TclkProgress::InProgress
    }

    /// Whether the Trust Center has installed a *replacement* link key.
    ///
    /// Neither the global `ZigBeeAlliance09` key, the configured preconfigured
    /// (e.g. install-code-derived) key, nor the key the node joined with is a
    /// unique TCLK obtained by the exchange: BDB v3.0.1 §10.2.5 requires the
    /// joiner to request and verify a new key on every centralized join, so a
    /// node that joined with an install-code key must still go through
    /// `Node_Desc` → Request-Key → Verify-Key instead of "verifying" the
    /// initial key (which a Trust Center rejects).
    #[cfg(feature = "centralized-tclk")]
    fn has_replacement_tc_link_key(&self, ex: &TclkExchange) -> bool {
        let preconfigured = *self.zdo.aps().security().default_tc_link_key();
        self.zdo.aps().security().find_key(&ex.tc_ieee, ApsKeyType::TrustCenterLinkKey).is_some_and(|entry| {
            entry.key != DEFAULT_TC_LINK_KEY && entry.key != preconfigured && entry.key != ex.join_link_key
        })
    }

    /// Join `network` and secure the join: wait for the Transport-Key,
    /// reserve the network security, announce the device and arm the
    /// unique-TCLK exchange.
    ///
    /// `Continue` moves on to the next candidate; `Break` carries the
    /// steering result.
    async fn join_candidate<T>(
        &mut self,
        network: &NetworkDescriptor,
        mut persistence: Option<&mut (dyn SecurityPersistence + '_)>,
        announce: &mut T,
    ) -> ControlFlow<Result<(), BdbStatus>>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        self.steering_diagnostics.stage = SteeringStage::Joining;
        self.steering_diagnostics.join_attempts = self.steering_diagnostics.join_attempts.saturating_add(1);
        self.steering_diagnostics.channel = network.logical_channel;
        self.steering_diagnostics.pan_id = network.pan_id.get();
        self.steering_diagnostics.parent_address = network.router_address.get();
        self.steering_diagnostics.parent_lqi = network.lqi;
        self.steering_diagnostics.parent_depth = network.depth;
        // One attempt per parent — avoid polluting TC state with repeated
        // join/leave
        log::info!(
            "[BDB:Steering] Joining PAN 0x{:04X} ch {} LQI {} depth {} via 0x{:04X}",
            network.pan_id.get(),
            network.logical_channel,
            network.lqi,
            network.depth,
            network.router_address.get(),
        );

        // Step 3: Attempt join
        let nwk_addr = match self.zdo.nlme_join(network).await {
            Ok(addr) => addr,
            Err(error) => {
                self.steering_diagnostics.last_join_status = u8::from(error);
                log::warn!("[BDB:Steering] Join failed: {error:?}");
                return ControlFlow::Continue(());
            },
        };
        self.steering_diagnostics.association_complete_us = self.zdo.aps().nwk().mac().monotonic_micros();
        self.steering_diagnostics.join_successes = self.steering_diagnostics.join_successes.saturating_add(1);
        self.steering_diagnostics.last_join_status = 0;
        self.steering_diagnostics.assigned_address = nwk_addr.get();
        let ieee = self.zdo.nwk().nib().ieee_address;

        // Step 5b: TC link key exchange
        // After joining, the coordinator sends Transport-Key (with
        // NWK key) encrypted with the well-known TC link key
        // (ZigBeeAlliance09). We must receive and process it before
        // declaring success. Then send APSME-REQUEST-KEY(0x04) so
        // Z2M establishes a unique TC link key.
        log::info!("[BDB:Steering] Waiting for Transport-Key from TC...");
        self.steering_diagnostics.stage = SteeringStage::WaitingForTransportKey;

        if !self.wait_for_transport_key().await {
            self.steering_diagnostics.stage = SteeringStage::TransportKeyMissing;
            log::warn!(
                "[BDB:Steering] Transport-Key not received — resetting and trying next parent on PAN 0x{:04X}",
                network.pan_id.get(),
            );
            // We cannot send a proper encrypted leave without the
            // network key. Clear local NWK/MAC state and try the
            // next beacon candidate; declaring success here leaves
            // us unable to decrypt ZHA interview traffic.
            self.reset_network_locally();
            return ControlFlow::Continue(());
        }

        self.steering_diagnostics.stage = SteeringStage::TransportKeyReceived;
        self.steering_diagnostics.transport_key_received = true;
        self.steering_diagnostics.transport_key_received_us = self.zdo.aps().nwk().mac().monotonic_micros();
        #[cfg_attr(
            not(feature = "centralized-tclk"),
            expect(unused_variables, reason = "only the unique-TCLK exchange tells its replacement from the join key")
        )]
        let join_link_key = match self.capture_join_link_key_type() {
            Ok(key) => key,
            Err(status) => return ControlFlow::Break(Err(self.abort_unauthorised_join(status))),
        };

        if let Some(store) = persistence.as_mut() {
            if let Err(error) = self.reserve_network_security(&mut **store) {
                self.steering_diagnostics.stage = SteeringStage::PersistenceFailed;
                log::error!("[BDB:Steering] Failed to persist network security: {error:?}");
                self.reset_network_locally();
                return ControlFlow::Break(Err(BdbStatus::PersistenceFailure));
            }
            self.steering_diagnostics.security_reserved_us = self.zdo.aps().nwk().mac().monotonic_micros();
        }

        // Step 5b': a router starts routing (beacons, relaying,
        // admitting children) only once it is authorised, i.e.
        // after the network key was delivered and reserved —
        // never while it is still an unauthenticated joiner.
        #[cfg(any(feature = "router", test))]
        if self.zdo.nwk().device_type() == DeviceType::Router
            && let Err(status) = self.zdo.nlme_start_router().await
        {
            log::warn!("[BDB:Steering] NLME-START-ROUTER failed: {status:?}");
        }

        // Step 5c: Send Device_annce now that we have the NWK key
        self.steering_diagnostics.stage = SteeringStage::Announcing;
        self.zdo.set_local_nwk_addr(nwk_addr);
        self.zdo.set_local_ieee_addr(ieee);
        // The join, the installed network key and the reserved
        // security counters survive a failed announce: retry the
        // broadcast in place and fail commissioning explicitly only
        // once the budget is exhausted. Never reset/rejoin here —
        // that would re-associate, re-authenticate and discard
        // already reserved outgoing frame-counter space.
        if let Err(status) = self.announce_with_retry(announce, nwk_addr, ieee).await {
            self.attributes.commissioning_status = BdbCommissioningStatus::NoNetwork;
            log::error!(
                "[BDB:Steering] Device_annce failed after {DEVICE_ANNCE_ATTEMPTS} attempts ({status:?}) — \
                 keeping association/key/counters, commissioning failed",
            );
            return ControlFlow::Break(Err(BdbStatus::SteeringFailure));
        }
        self.steering_diagnostics.device_annce_sent_us = self.zdo.aps().nwk().mac().monotonic_micros();

        let tc_ieee = match self.bring_network_up() {
            Ok(tc_ieee) => tc_ieee,
            Err(status) => return ControlFlow::Break(Err(status)),
        };
        #[cfg(any(feature = "distributed-security", test))]
        if self.attributes.node_join_link_key_type.is_distributed() {
            return ControlFlow::Break(self.complete_distributed_join(nwk_addr, persistence).await);
        }
        // Without the unique-TCLK exchange a centralized network cannot be
        // authenticated: leave it again.
        #[cfg(not(feature = "centralized-tclk"))]
        let result = {
            self.steering_diagnostics.stage = SteeringStage::TrustCenterLinkKeyExchangeFailed;
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            self.leave_after_initial_commissioning_failure(tc_ieee).await;
            Err(BdbStatus::NotPermitted)
        };
        #[cfg(feature = "centralized-tclk")]
        let result = {
            self.arm_tclk_exchange(nwk_addr, tc_ieee, join_link_key);
            Ok(())
        };
        ControlFlow::Break(result)
    }

    /// Try the join candidates among the `networks` of one channel set,
    /// routers before the coordinator, until one join ends steering.
    ///
    /// `Break` carries the steering result; `Continue` carries the number of
    /// joins attempted on this channel set.
    async fn join_first_candidate<T>(
        &mut self,
        set_name: &str,
        networks: &[NetworkDescriptor],
        mut persistence: Option<&mut (dyn SecurityPersistence + '_)>,
        announce: &mut T,
    ) -> ControlFlow<Result<(), BdbStatus>, u16>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        // Step 2: Filter by extended PAN ID if configured
        let use_epid = self.zdo.aps().aib().aps_use_extended_pan_id;
        let has_epid_filter = use_epid != [0_u8; 8];
        let mut epid_rejects: u16 = 0;
        let mut permit_closed_rejects: u16 = 0;
        let mut pass_skips: u16 = 0;
        let mut set_attempted_joins: u16 = 0;

        // Debug: show all discovered networks
        for (index, network) in networks.iter().enumerate() {
            log::info!(
                "[BDB:Steering] net[{}] PAN=0x{:04X} ch={} d={} permit={} LQI={} via 0x{:04X}",
                index,
                network.pan_id.get(),
                network.logical_channel,
                network.depth,
                network.permit_joining,
                network.lqi,
                network.router_address.get(),
            );
        }

        // Step 3: Try routers before the coordinator. Coordinators often
        // have a small or saturated child table, while nearby routers are
        // the normal parents for sleepy devices. Keep the coordinator as
        // a fallback for sparse networks without an eligible router.
        for prefer_coordinator in [false, true] {
            for network in networks {
                // Apply extended PAN ID filter
                if has_epid_filter && network.extended_pan_id != use_epid {
                    epid_rejects = epid_rejects.saturating_add(1);
                    log::debug!("[BDB:Steering] Skipping PAN 0x{:04X} — EPID mismatch", network.pan_id.get());
                    continue;
                }

                // Must have permit joining enabled
                if !network.permit_joining {
                    permit_closed_rejects = permit_closed_rejects.saturating_add(1);
                    self.steering_diagnostics.permit_closed_rejects =
                        self.steering_diagnostics.permit_closed_rejects.saturating_add(1);
                    continue;
                }

                // Two-pass: routers first, then coordinator fallback (a
                // coordinator was already skipped in the router pass).
                let is_coordinator = network.depth == 0;
                if prefer_coordinator != is_coordinator {
                    pass_skips = pass_skips.saturating_add(1);
                    continue;
                }

                set_attempted_joins = set_attempted_joins.saturating_add(1);
                self.join_candidate(network, persistence.as_deref_mut(), announce).await?;
            }
        }

        if !networks.is_empty() {
            log::info!(
                "[BDB:Steering] {} summary: total={} attempted={} reject_epid={} reject_permit_closed={} pass_skips={}",
                set_name,
                networks.len(),
                set_attempted_joins,
                epid_rejects,
                permit_closed_rejects,
                pass_skips,
            );
            if set_attempted_joins == 0 {
                log::warn!(
                    "[BDB:Steering] {set_name}: discovered networks but none were join candidates (all filtered)"
                );
            }
        }
        ControlFlow::Continue(set_attempted_joins)
    }

    /// Leave the network and clean up after a failed initial authentication.
    ///
    /// GSDK's network-steering plugin calls `emberLeaveNetwork()` before
    /// `sli_zigbee_af_network_steering_cleanup()` when the TCLK update or its
    /// verification fails during initial steering, so the Trust Center learns
    /// the device is gone instead of keeping a half-authenticated child. The
    /// secured NWK Leave is best effort: if it cannot be sent (no key, already
    /// down, radio error) the local stack is still reset so the device never
    /// stays commissioned after a failed R21+ initial join.
    async fn leave_after_initial_commissioning_failure(&mut self, tc_ieee: IeeeAddress) {
        match self.zdo.nlme_leave(false).await {
            Ok(()) => {
                log::info!("[BDB:Steering] Left the network after commissioning failure");
            },
            Err(status) => {
                log::warn!("[BDB:Steering] Secured Leave failed ({status:?}) — resetting the stack locally");
                self.reset_network_locally();
            },
        }
        self.zdo.aps_mut().security_mut().remove_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey);
        // The next steering may find another network.
        self.zdo.aps_mut().aib_mut().forget_trust_center();
        self.attributes.node_is_on_a_network = false;
    }

    /// Common success finalisation shared by the pre-R21 and confirmed paths.
    #[cfg(feature = "centralized-tclk")]
    fn mark_commissioned_success(&mut self, ex: &mut TclkExchange) -> TclkProgress {
        self.attributes.node_is_on_a_network = true;
        self.attributes.commissioning_status = BdbCommissioningStatus::Success;
        self.steering_diagnostics.stage = SteeringStage::Complete;
        self.steering_diagnostics.tclk_complete_us = self.zdo.aps().nwk().mac().monotonic_micros();
        ex.stage = TclkStage::Complete;
        log::info!("[BDB:Steering] Commissioning security complete");
        TclkProgress::Complete
    }

    /// Execute the Network Steering procedure (BDB spec §§8.1–8.2).
    ///
    /// Behaviour depends on `bdbNodeIsOnANetwork`:
    /// - **Not on network**: scan → join → announce → TC key exchange
    /// - **On network**: open permit joining → broadcast
    ///   `Mgmt_Permit_Joining_req`
    ///
    /// Runs the pre-network work (scan → join → Transport-Key →
    /// `Device_annce`) and arms the post-network unique-TCLK exchange. It
    /// returns once the network is up; the caller must continue normal stack
    /// processing and call [`Self::advance_tclk_exchange`] until completion.
    ///
    /// # Errors
    ///
    /// No network could be joined and secured, or the local permit-joining
    /// request was refused.
    #[inline]
    pub async fn network_steering(&mut self) -> Result<(), BdbStatus> {
        self.network_steering_inner(None, &mut ZdoDeviceAnnce).await
    }

    /// Network Steering with an optional persistence and an injectable
    /// `Device_annce` transmitter.
    async fn network_steering_inner<T>(
        &mut self,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
        announce: &mut T,
    ) -> Result<(), BdbStatus>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        self.steering_diagnostics = SteeringDiagnostics::default();
        #[cfg(feature = "centralized-tclk")]
        self.discard_tclk_exchange();
        if !self.attributes.node_is_on_a_network {
            self.attributes.node_join_link_key_type = NodeJoinLinkKeyType::DefaultGlobalTrustCenterLinkKey;
        }
        self.attributes.commissioning_status = BdbCommissioningStatus::InProgress;
        if self.attributes.node_is_on_a_network {
            self.steer_on_network().await
        } else {
            self.steer_off_network(persistence, announce).await
        }
    }

    /// Run off-network steering with an injected `Device_annce` transmitter.
    ///
    /// Test-only entry point: it exercises exactly the production path of
    /// [`Self::network_steering`] while letting a test choose which announce
    /// attempts fail.
    #[cfg(all(test, feature = "centralized-tclk"))]
    async fn network_steering_with_announce_for_test<T>(
        &mut self,
        persistence: &mut dyn SecurityPersistence,
        announce: &mut T,
    ) -> Result<(), BdbStatus>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        self.network_steering_inner(Some(persistence), announce).await
    }

    /// Event-driven Network Steering with synchronous security persistence.
    ///
    /// Network security is reserved before `Device_annce`; the unique TCLK and
    /// its counter are reserved before Verify-Key and the network is committed
    /// only after Confirm-Key while advancing the exchange.
    ///
    /// # Errors
    ///
    /// As [`Self::network_steering`], and
    /// [`BdbStatus::PersistenceFailure`] when the network security could not
    /// be reserved durably.
    #[inline]
    pub async fn network_steering_with_persistence(
        &mut self,
        persistence: &mut dyn SecurityPersistence,
    ) -> Result<(), BdbStatus> {
        self.network_steering_inner(Some(persistence), &mut ZdoDeviceAnnce).await
    }

    /// Process a received MAC frame during Transport-Key wait.
    ///
    /// Parses NWK header and security, attempts decrypt if needed, then
    /// processes via APS layer. Returns `Some(true)` if NWK key was installed
    /// (Transport-Key received), `Some(false)` if frame was processed but no
    /// key, `None` if parsing/decrypt failed.
    fn process_key_wait_frame(
        &mut self,
        mac_payload: &[u8],
        nwk_hdr: &NwkHeader,
        nwk_consumed: usize,
        lqi: u8,
    ) -> Option<bool> {
        let after_nwk = mac_payload.get(nwk_consumed..)?;
        let payload: heapless::Vec<u8, KEY_WAIT_PAYLOAD_LEN> = if nwk_hdr.frame_control.security() {
            self.decrypt_key_wait_frame(mac_payload, nwk_consumed)?
        } else {
            // NWK security OFF — this is what Transport-Key looks like
            log::info!("[BDB:Steering] NWK unsecured frame! {} bytes — possible Transport-Key", after_nwk.len());
            self.steering_diagnostics.key_frame_result = KeyFrameResult::UnsecuredAps;
            after_nwk.iter().take(KEY_WAIT_PAYLOAD_LEN).copied().collect()
        };

        let mut aps_buf = ApsFrameBuffer::new();
        // Log the first bytes for debugging APS parsing
        if let &[first, second, third, fourth, ..] = payload.as_slice() {
            log::info!(
                "[BDB:Steering] APS payload hex: {:02X} {:02X} {:02X} {:02X} (len={})",
                first,
                second,
                third,
                fourth,
                payload.len(),
            );
        }

        let received = self.zdo.aps_mut().process_incoming_aps_frame(
            &payload,
            nwk_hdr.src_addr,
            nwk_hdr.dst_addr,
            lqi,
            IncomingNwkSecurity::new(nwk_hdr.frame_control.security(), None),
            &mut aps_buf,
        );
        if let Some(indication) = received {
            self.zdo.deliver_client_response(&indication);
        }

        if self.zdo.aps().nwk().security().active_key().is_some() {
            self.steering_diagnostics.key_frame_result = KeyFrameResult::KeyInstalled;
            log::info!("[BDB:Steering] NWK key received from TC!");
            return Some(true);
        }
        self.steering_diagnostics.key_frame_result = KeyFrameResult::ApsProcessedNoKey;
        log::info!("[BDB:Steering] APS processed but no key installed yet");
        Some(false)
    }

    /// Mirror the APS Confirm-Key counters into the steering diagnostics and
    /// return them.
    #[cfg(feature = "centralized-tclk")]
    const fn record_confirm_key_stats(&mut self) -> ApsSecurityHandshakeStats {
        let stats = self.zdo.aps().security_handshake_stats();
        self.steering_diagnostics.confirm_key_frames = stats.confirm_key_received;
        self.steering_diagnostics.confirm_key_successes = stats.confirm_key_successes;
        self.steering_diagnostics.confirm_key_rejections = stats.confirm_key_rejections;
        self.steering_diagnostics.last_confirm_key_status = stats.last_confirm_key_status;
        stats
    }

    /// Persist the joined network's identity and key and install the
    /// reserved outgoing NWK frame-counter range.
    fn reserve_network_security(
        &mut self,
        persistence: &mut dyn SecurityPersistence,
    ) -> Result<(), SecurityPersistenceError> {
        let (network_key, key_sequence) = self
            .zdo
            .nwk()
            .security()
            .active_key()
            .map(|entry| (entry.key, entry.seq_number))
            .ok_or(SecurityPersistenceError::InvalidState)?;
        let nib = self.zdo.nwk().nib();
        let state = NetworkSecurityState {
            extended_pan_id: nib.extended_pan_id,
            pan_id: nib.pan_id.get(),
            short_address: nib.network_address.get(),
            ieee_address: nib.ieee_address,
            channel: nib.logical_channel,
            depth: nib.depth,
            parent_address: nib.parent_address.get(),
            update_id: nib.update_id,
            update_id_valid: nib.update_id_valid,
            network_key,
            key_sequence,
            outgoing_frame_counter: nib.outgoing_frame_counter,
            trust_center_address: self.zdo.aps().aib().aps_trust_center_address,
            node_join_link_key_type: self.attributes.node_join_link_key_type,
        };
        let reservation = persistence.reserve_network_security(&state)?;
        if !reservation.is_valid() || reservation.current < state.outgoing_frame_counter {
            return Err(SecurityPersistenceError::InvalidState);
        }
        if !self.zdo.nwk_mut().nib_mut().set_frame_counter_reservation(reservation.current, reservation.limit) {
            return Err(SecurityPersistenceError::InvalidState);
        }
        Ok(())
    }

    /// Persist the Trust Center link key installed for `trust_center` and
    /// install its reserved outgoing frame-counter range.
    #[cfg(feature = "centralized-tclk")]
    fn reserve_trust_center_link_key(
        &mut self,
        persistence: &mut dyn SecurityPersistence,
        trust_center: IeeeAddress,
    ) -> Result<(), SecurityPersistenceError> {
        let state = self.trust_center_link_key_state(trust_center)?;
        let reservation = persistence.reserve_trust_center_link_key(&state)?;
        if !reservation.is_valid() || reservation.current < state.outgoing_frame_counter {
            return Err(SecurityPersistenceError::InvalidState);
        }
        let entry = self
            .zdo
            .aps_mut()
            .security_mut()
            .find_key_mut(&trust_center, ApsKeyType::TrustCenterLinkKey)
            .ok_or(SecurityPersistenceError::InvalidState)?;
        entry.outgoing_frame_counter = reservation.current;
        entry.outgoing_frame_counter_limit = reservation.limit;
        Ok(())
    }

    /// Reset NWK/MAC locally without transmitting (NLME-RESET).
    fn reset_network_locally(&mut self) {
        if let Err(status) = self.zdo.nlme_reset(false) {
            log::warn!("[BDB:Steering] NLME-RESET failed: {status:?}");
        }
    }

    /// Whether the Transport-Key wait that started at `started` is over.
    fn security_exchange_timed_out(&self, started: u32) -> bool {
        self.zdo.aps().nwk().mac().monotonic_micros().wrapping_sub(started) >= TRANSPORT_KEY_WAIT_US
    }

    /// Steering when the device is NOT on a network — join an existing PAN.
    async fn steer_off_network<T>(
        &mut self,
        mut persistence: Option<&mut (dyn SecurityPersistence + '_)>,
        announce: &mut T,
    ) -> Result<(), BdbStatus>
    where
        T: DeviceAnnceTransmitter<M>,
    {
        // Only the APS Request-Key exchange is implemented. Refuse to join
        // rather than claim CBKE and silently run a different procedure.
        #[cfg(feature = "centralized-tclk")]
        if self.attributes.tc_link_key_exchange_method == TcLinkKeyExchangeMethod::CertificateBasedKeyExchange {
            log::warn!("[BDB:Steering] CBKE TC link-key exchange is not supported");
            self.attributes.commissioning_status = BdbCommissioningStatus::TcLinkKeyExchangeFailure;
            return Err(BdbStatus::TrustCenterLinkKeyExchangeFailure);
        }
        self.steering_diagnostics.attempt_started_us = self.zdo.aps().nwk().mac().monotonic_micros();
        self.steering_diagnostics.stage = SteeringStage::Scanning;
        let mut discovered_any = false;
        let mut discovered_networks_total: u16 = 0;
        let mut attempted_joins: u16 = 0;

        // Reset retry budget at the start of each commissioning attempt
        if self.attributes.steering_attempts_remaining == 0 {
            self.attributes.steering_attempts_remaining = 5;
        }
        self.attributes.steering_attempts_remaining = self.attributes.steering_attempts_remaining.saturating_sub(1);

        log::info!(
            "[BDB:Steering] Scanning for open networks… (attempts left: {})",
            self.attributes.steering_attempts_remaining,
        );

        // Give channel 15 a short dedicated first chance, then scan the rest
        // of the primary set and finally the non-overlapping secondary set.
        let channel_sets =
            ordered_steering_channel_sets(self.attributes.primary_channel_set, self.attributes.secondary_channel_set);

        for (channel_mask, set_name) in channel_sets.into_iter().zip(["channel 15", "preferred", "fallback"]) {
            if channel_mask.bits() == 0 {
                continue;
            }
            log::debug!("[BDB:Steering] Scanning {} channels: 0x{:08X}", set_name, channel_mask.bits());

            // Step 1: Network discovery
            self.steering_diagnostics.scan_requests = self.steering_diagnostics.scan_requests.saturating_add(1);
            let Ok(networks) = self.zdo.nlme_network_discovery(channel_mask, self.attributes.scan_duration).await
            else {
                log::debug!("[BDB:Steering] No networks on {set_name} channels");
                continue;
            };

            log::info!("[BDB:Steering] Found {} network(s)", networks.len());
            discovered_any = discovered_any || !networks.is_empty();
            let found = u16::try_from(networks.len()).unwrap_or(u16::MAX);
            discovered_networks_total = discovered_networks_total.saturating_add(found);
            self.steering_diagnostics.networks_discovered =
                self.steering_diagnostics.networks_discovered.saturating_add(found);

            match self.join_first_candidate(set_name, &networks, persistence.as_deref_mut(), announce).await {
                ControlFlow::Break(result) => return result,
                ControlFlow::Continue(set_attempted_joins) => {
                    attempted_joins = attempted_joins.saturating_add(set_attempted_joins);
                },
            }
        }

        // All attempts exhausted
        if discovered_any {
            log::warn!(
                "[BDB:Steering] Exhausted steering with {discovered_networks_total} discovered network(s) but {attempted_joins} join attempt(s)"
            );
        }
        if self.steering_diagnostics.join_successes != 0 {
            self.steering_diagnostics.stage = SteeringStage::TransportKeyMissing;
        } else if attempted_joins != 0 {
            self.steering_diagnostics.stage = SteeringStage::JoinFailed;
        } else if discovered_any {
            self.steering_diagnostics.stage = SteeringStage::NoJoinCandidate;
        } else {
            self.steering_diagnostics.stage = SteeringStage::NoNetworks;
        }
        self.attributes.commissioning_status = BdbCommissioningStatus::NoNetwork;
        Err(BdbStatus::NoScanResponse)
    }

    /// Steering when the device IS already on a network.
    ///
    /// BDB v3.0.1 §8.2: every node type — end devices included — broadcasts
    /// `Mgmt_Permit_Joining_req` to all routers and the coordinator; only a
    /// router or coordinator additionally opens its own association flag.
    async fn steer_on_network(&mut self) -> Result<(), BdbStatus> {
        log::info!("[BDB:Steering] Already on network \u{2014} opening permit joining");

        if let Err(status) = self.activate_permit_joining_after_steering().await {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(status);
        }

        self.attributes.commissioning_status = BdbCommissioningStatus::Success;

        log::info!("[BDB:Steering] Permit joining requested for {PERMIT_JOINING_DURATION_S}s");
        Ok(())
    }

    /// Advance the exchange by one bounded step. See
    /// [`Self::advance_tclk_exchange`] for the public contract.
    ///
    /// Retries are budgeted **per message type** (GSDK
    /// `emberUpdateTcLinkKey(maxAttempts)`): a lost `Node_Desc_rsp` retransmits
    /// only `Node_Desc`, a missing Transport-Key retransmits only Request-Key,
    /// and a lost Confirm-Key retransmits only Verify-Key while keeping the
    /// unique key the Trust Center already installed.
    #[cfg(feature = "centralized-tclk")]
    async fn step_tclk_exchange(
        &mut self,
        ex: &mut TclkExchange,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        let now = self.zdo.aps().nwk().mac().monotonic_micros();

        // The overall deadline is strict: no stage may keep running past it,
        // and a transport acknowledgement never substitutes for Confirm-Key.
        if !ex.stage.is_terminal() && ex.deadline_expired(now) {
            log::warn!("[BDB:Steering] Unique TCLK exchange deadline expired in stage {:?}", ex.stage);
            return self.finalize_exchange_failure(ex).await;
        }

        match ex.stage {
            TclkStage::StartDelay => {
                if ex.start_delay_elapsed(now) {
                    ex.enter(TclkStage::SendNodeDesc, now);
                }
                TclkProgress::InProgress
            },
            TclkStage::SendNodeDesc => self.tclk_send_node_desc(ex, now, persistence).await,
            TclkStage::RetryNodeDesc => resume_after_backoff(ex, now, TclkStage::SendNodeDesc),
            TclkStage::AwaitNodeDesc => self.tclk_await_node_desc(ex, now, persistence).await,
            TclkStage::SendRequestKey => self.tclk_send_request_key(ex).await,
            TclkStage::RetryRequestKey => resume_after_backoff(ex, now, TclkStage::SendRequestKey),
            TclkStage::AwaitTclk => self.tclk_await_tclk(ex, now, persistence).await,
            TclkStage::SendVerifyKey => self.tclk_send_verify_key(ex, now, persistence).await,
            TclkStage::RetryVerifyKey => resume_after_backoff(ex, now, TclkStage::SendVerifyKey),
            TclkStage::AwaitConfirmKey => self.tclk_await_confirm_key(ex, now, persistence).await,
            TclkStage::Complete => TclkProgress::Complete,
            TclkStage::Failed => TclkProgress::Failed(BdbStatus::TrustCenterLinkKeyExchangeFailure),
        }
    }

    /// `AwaitConfirmKey`: complete on a successful Confirm-Key, or
    /// retransmit Verify-Key after a rejection or an expired window.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_await_confirm_key(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        self.steering_diagnostics.stage = SteeringStage::WaitingForConfirmKey;
        let stats = self.record_confirm_key_stats();

        if stats.confirm_key_successes > ex.confirm_success_baseline {
            return self.finalize_tclk_success(ex, persistence).await;
        }
        if stats.confirm_key_rejections > ex.confirm_reject_baseline {
            // The installed unique key stays: only the Verify-Key
            // message is retransmitted, after the short scheduled
            // retry delay used for synchronous transmit failures.
            log::warn!("[BDB:Steering] Confirm-Key rejected \u{2014} retransmitting Verify-Key");
            ex.confirm_success_baseline = stats.confirm_key_successes;
            ex.confirm_reject_baseline = stats.confirm_key_rejections;
            let next = if ex.has_verify_key_attempt() { TclkStage::RetryVerifyKey } else { TclkStage::SendVerifyKey };
            ex.enter(next, now);
            return TclkProgress::InProgress;
        }
        if ex.stage_timed_out(now) {
            log::warn!("[BDB:Steering] Confirm-Key not received \u{2014} retransmitting Verify-Key");
            ex.enter(TclkStage::SendVerifyKey, now);
        }
        TclkProgress::InProgress
    }

    /// `AwaitNodeDesc`: handle the `Node_Desc_rsp`, or retransmit
    /// `Node_Desc` once its window expired.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_await_node_desc(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        let Some(slot) = ex.node_desc_slot else {
            ex.enter(TclkStage::SendNodeDesc, now);
            return TclkProgress::InProgress;
        };
        if let Some(payload) = self.zdo.take_response(slot) {
            ex.node_desc_slot = None;
            self.steering_diagnostics.node_desc_responses =
                self.steering_diagnostics.node_desc_responses.saturating_add(1);
            return self.handle_node_desc_payload(ex, &payload, now, persistence).await;
        }
        if ex.stage_timed_out(now) {
            self.zdo.cancel_pending(slot);
            ex.node_desc_slot = None;
            self.steering_diagnostics.node_desc_timeouts =
                self.steering_diagnostics.node_desc_timeouts.saturating_add(1);
            log::warn!("[BDB:Steering] Node_Desc_rsp timed out \u{2014} retransmitting Node_Desc");
            ex.enter(TclkStage::SendNodeDesc, now);
        }
        TclkProgress::InProgress
    }

    /// `AwaitTclk`: verify the unique key once the Trust Center installed
    /// it, or retransmit Request-Key once its window expired.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_await_tclk(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        self.steering_diagnostics.stage = SteeringStage::WaitingForTrustCenterLinkKey;
        if self.has_replacement_tc_link_key(ex) {
            return self.verify_installed_tc_link_key(ex, now, persistence).await;
        }
        if ex.stage_timed_out(now) {
            log::warn!(
                "[BDB:Steering] Unique TC link key was not received \u{2014} retransmitting \
                 Request-Key"
            );
            ex.enter(TclkStage::SendRequestKey, now);
        }
        TclkProgress::InProgress
    }

    /// `SendNodeDesc`: verify a unique key the Trust Center already pushed,
    /// or probe the Trust Center's node descriptor.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_send_node_desc(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        // Never erase security material here. If the Trust Center
        // already pushed a unique key (some coordinators transport it
        // unsolicited right after the join), reserve it and prove
        // possession instead of throwing it away and re-probing.
        if self.has_replacement_tc_link_key(ex) {
            log::info!("[BDB:Steering] Unique TC link key already installed \u{2014} verifying it");
            return self.verify_installed_tc_link_key(ex, now, persistence).await;
        }
        if !ex.take_node_desc_attempt() {
            log::warn!("[BDB:Steering] Node_Desc_req budget exhausted");
            return self.finalize_exchange_failure(ex).await;
        }
        self.steering_diagnostics.stage = SteeringStage::QueryingTrustCenterNodeDescriptor;
        self.steering_diagnostics.node_desc_requests = self.steering_diagnostics.node_desc_requests.saturating_add(1);
        match self.zdo.start_node_desc_req(ex.tc_addr).await {
            Ok(slot) => {
                ex.node_desc_slot = Some(slot);
                let sent_at = self.zdo.aps().nwk().mac().monotonic_micros();
                ex.enter(TclkStage::AwaitNodeDesc, sent_at);
            },
            Err(error) => {
                self.steering_diagnostics.node_desc_send_failures =
                    self.steering_diagnostics.node_desc_send_failures.saturating_add(1);
                self.steering_diagnostics.last_node_desc_status = u8::from(error);
                log::warn!("[BDB:Steering] Node_Desc_req failed: {error:?}");
                if ex.has_node_desc_attempt() {
                    let failed_at = self.zdo.aps().nwk().mac().monotonic_micros();
                    ex.enter(TclkStage::RetryNodeDesc, failed_at);
                }
            },
        }
        TclkProgress::InProgress
    }

    /// `SendRequestKey`: ask the Trust Center for a unique link key.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_send_request_key(&mut self, ex: &mut TclkExchange) -> TclkProgress {
        if !ex.take_request_key_attempt() {
            log::warn!("[BDB:Steering] Request-Key budget exhausted");
            return self.finalize_exchange_failure(ex).await;
        }
        self.steering_diagnostics.stage = SteeringStage::RequestingTrustCenterLinkKey;
        self.steering_diagnostics.request_key_attempts =
            self.steering_diagnostics.request_key_attempts.saturating_add(1);
        match self.zdo.aps_mut().send_request_key(ex.tc_addr).await {
            Ok(()) => {
                let sent_at = self.zdo.aps().nwk().mac().monotonic_micros();
                self.steering_diagnostics.request_key_send_successes =
                    self.steering_diagnostics.request_key_send_successes.saturating_add(1);
                self.steering_diagnostics.request_key_error = 0;
                ex.enter(TclkStage::AwaitTclk, sent_at);
            },
            Err(error) => {
                self.steering_diagnostics.request_key_send_failures =
                    self.steering_diagnostics.request_key_send_failures.saturating_add(1);
                self.steering_diagnostics.request_key_error = u8::from(error);
                log::warn!("[BDB:Steering] Request-Key failed: {error:?}");
                if ex.has_request_key_attempt() {
                    let failed_at = self.zdo.aps().nwk().mac().monotonic_micros();
                    ex.enter(TclkStage::RetryRequestKey, failed_at);
                }
            },
        }
        TclkProgress::InProgress
    }

    /// `SendVerifyKey`: consume a late Confirm-Key, then send Verify-Key
    /// while its budget lasts.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_send_verify_key(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        // A valid Confirm-Key may arrive after the response window
        // expired but before this resend step runs. Consume that
        // authenticated result before re-baselining for another
        // transmission, otherwise the late success would be hidden.
        let stats = self.record_confirm_key_stats();
        if ex.verify_key_was_sent() && stats.confirm_key_successes > ex.confirm_success_baseline {
            return self.finalize_tclk_success(ex, persistence).await;
        }
        if ex.verify_key_was_sent() && stats.confirm_key_rejections > ex.confirm_reject_baseline {
            ex.confirm_success_baseline = stats.confirm_key_successes;
            ex.confirm_reject_baseline = stats.confirm_key_rejections;
            if ex.has_verify_key_attempt() {
                log::warn!("[BDB:Steering] Late Confirm-Key rejection \u{2014} pacing Verify-Key retry");
                ex.enter(TclkStage::RetryVerifyKey, now);
                return TclkProgress::InProgress;
            }
        }
        if !ex.take_verify_key_attempt() {
            return self.tclk_verify_key_budget_exhausted(ex, now).await;
        }
        self.steering_diagnostics.stage = SteeringStage::VerifyingLinkKey;
        self.steering_diagnostics.verify_key_attempts = self.steering_diagnostics.verify_key_attempts.saturating_add(1);
        // Re-baseline the Confirm-Key counters for *this* transmission
        // so a previous rejection cannot be mistaken for the answer to
        // the retransmission.
        let baseline = self.zdo.aps().security_handshake_stats();
        ex.confirm_success_baseline = baseline.confirm_key_successes;
        ex.confirm_reject_baseline = baseline.confirm_key_rejections;
        match self.zdo.aps_mut().send_tc_verify_key(ex.tc_addr).await {
            Ok(()) => {
                let sent_at = self.zdo.aps().nwk().mac().monotonic_micros();
                ex.mark_verify_key_sent();
                self.steering_diagnostics.verify_key_successes =
                    self.steering_diagnostics.verify_key_successes.saturating_add(1);
                self.steering_diagnostics.verify_key_error = 0;
                ex.enter(TclkStage::AwaitConfirmKey, sent_at);
            },
            Err(error) => {
                self.steering_diagnostics.verify_key_error = u8::from(error);
                log::warn!("[BDB:Steering] Verify-Key failed: {error:?}");
                if ex.has_verify_key_attempt() {
                    let failed_at = self.zdo.aps().nwk().mac().monotonic_micros();
                    ex.enter(TclkStage::RetryVerifyKey, failed_at);
                }
            },
        }
        TclkProgress::InProgress
    }

    /// The Verify-Key budget is spent: request a replacement key while the
    /// Request-Key budget lasts, otherwise fail the exchange.
    #[cfg(feature = "centralized-tclk")]
    async fn tclk_verify_key_budget_exhausted(&mut self, ex: &mut TclkExchange, now: u32) -> TclkProgress {
        // GSDK budgets Verify-Key separately from Request-Key, so
        // ask for a replacement key while that budget lasts — and
        // only then drop the unconfirmed key.
        if ex.has_request_key_attempt() {
            log::warn!(
                "[BDB:Steering] Verify-Key budget exhausted \u{2014} requesting a \
                 replacement unique key"
            );
            self.clear_unconfirmed_tc_link_key(ex);
            ex.reset_verify_key_budget();
            ex.enter(TclkStage::SendRequestKey, now);
            return TclkProgress::InProgress;
        }
        log::warn!("[BDB:Steering] Verify-Key budget exhausted");
        self.finalize_exchange_failure(ex).await
    }

    /// The persisted form of the Trust Center link key installed for
    /// `trust_center`.
    #[cfg(feature = "centralized-tclk")]
    fn trust_center_link_key_state(
        &self,
        trust_center: IeeeAddress,
    ) -> Result<TrustCenterLinkKeyState, SecurityPersistenceError> {
        self.zdo
            .aps()
            .security()
            .find_key(&trust_center, ApsKeyType::TrustCenterLinkKey)
            .map(|entry| TrustCenterLinkKeyState {
                partner_address: entry.partner_address,
                key: entry.key,
                key_type: entry.key_type,
                outgoing_frame_counter: entry.outgoing_frame_counter,
                incoming_frame_counter: entry.incoming_frame_counter,
                incoming_frame_counter_valid: entry.incoming_frame_counter_valid,
            })
            .ok_or(SecurityPersistenceError::InvalidState)
    }

    /// Record a MAC payload as the last received frame, parse it, log
    /// diagnostics, and attempt Transport-Key extraction.
    /// Returns `Some(true)` if the NWK key was installed.
    fn try_process_frame(&mut self, mac_payload: &[u8]) -> Option<bool> {
        self.steering_diagnostics.last_frame_len = u8::try_from(mac_payload.len()).unwrap_or(u8::MAX);
        for (slot, byte) in self.steering_diagnostics.last_frame_prefix.iter_mut().zip(mac_payload) {
            *slot = *byte;
        }
        if let Some((nwk_hdr, nwk_consumed)) = NwkHeader::parse(mac_payload) {
            self.steering_diagnostics.nwk_header_len = u8::try_from(nwk_consumed).unwrap_or(u8::MAX);
            self.steering_diagnostics.nwk_security = nwk_hdr.frame_control.security();
            log::info!(
                "[BDB:Steering] NWK: type={} src=0x{:04X} dst=0x{:04X} sec={}",
                nwk_hdr.frame_control.frame_type(),
                nwk_hdr.src_addr.get(),
                nwk_hdr.dst_addr.get(),
                nwk_hdr.frame_control.security(),
            );
            // Build the hex dump inside `log::info!` so its existing
            // compile-time level guard removes the formatter completely when
            // production selects `release_max_level_off`.
            if nwk_hdr.src_addr.get() == 0x0000 {
                log::info!(
                    "[BDB:Steering] COORD hex: {}",
                    hex_prefix::<96>(mac_payload.iter().take(COORDINATOR_HEX_BYTES))
                );
            }
            self.process_key_wait_frame(mac_payload, &nwk_hdr, nwk_consumed, 0)
        } else if mac_payload.len() > 2 {
            self.steering_diagnostics.key_frame_result = KeyFrameResult::NwkParseFailed;
            log::warn!(
                "[BDB:Steering] NWK parse FAIL: len={} {}",
                mac_payload.len(),
                hex_prefix::<60>(mac_payload.iter().take(UNPARSED_HEX_BYTES))
            );
            None
        } else {
            None
        }
    }

    /// Reserve the installed unique TCLK and its counter, then prove
    /// possession with Verify-Key.
    #[cfg(feature = "centralized-tclk")]
    async fn verify_installed_tc_link_key(
        &mut self,
        ex: &mut TclkExchange,
        now: u32,
        persistence: Option<&mut (dyn SecurityPersistence + '_)>,
    ) -> TclkProgress {
        self.steering_diagnostics.tclk_installations = self.steering_diagnostics.tclk_installations.saturating_add(1);
        // Reserve the unique TCLK/counter *before* Verify-Key.
        if let Some(store) = persistence
            && let Err(error) = self.reserve_trust_center_link_key(store, ex.tc_ieee)
        {
            log::error!("[BDB:Steering] Failed to persist Trust Center link key: {error:?}");
            return self.finalize_persistence_failure(ex).await;
        }
        ex.enter(TclkStage::SendVerifyKey, now);
        TclkProgress::InProgress
    }

    /// Wait out the spacing between two `Device_annce` attempts.
    ///
    /// Each bounded slice polls for a sleepy device or receives otherwise, then
    /// asynchronously delays for any unconsumed part of that slice. This keeps
    /// the parent link serviced while enforcing the full monotonic interval
    /// even when the MAC reports "no data" immediately. There is no blocking
    /// sleep and no unbounded loop.
    async fn wait_before_announce_retry(&mut self) {
        let started = self.zdo.aps().nwk().mac().monotonic_micros();
        let rx_on = self.zdo.nwk().rx_on_when_idle();
        for slice_index in 1..=DEVICE_ANNCE_RETRY_SLICES {
            let elapsed = self.zdo.aps().nwk().mac().monotonic_micros().wrapping_sub(started);
            let Some(remaining) = DEVICE_ANNCE_RETRY_INTERVAL_US.checked_sub(elapsed) else {
                break;
            };
            if remaining == 0 {
                break;
            }
            let slice = DEVICE_ANNCE_RETRY_SLICE_US.min(remaining);
            if rx_on {
                if let Ok(indication) = self.zdo.aps_mut().nwk_mut().mac_mut().mcps_data_indication_timeout(slice).await
                {
                    self.steering_diagnostics.passive_rx_frames =
                        self.steering_diagnostics.passive_rx_frames.saturating_add(1);
                    self.try_process_frame(indication.payload.as_slice());
                }
            } else {
                self.steering_diagnostics.poll_attempts = self.steering_diagnostics.poll_attempts.saturating_add(1);
                match self.zdo.aps_mut().nwk_mut().mac_mut().mlme_poll_timeout(slice).await {
                    Ok(Some(frame)) => {
                        self.steering_diagnostics.poll_data_frames =
                            self.steering_diagnostics.poll_data_frames.saturating_add(1);
                        self.try_process_frame(frame.as_slice());
                    },
                    Ok(None) => {},
                    Err(_) => {
                        self.steering_diagnostics.poll_errors = self.steering_diagnostics.poll_errors.saturating_add(1);
                    },
                }
            }

            let target_elapsed = u32::from(slice_index).saturating_mul(DEVICE_ANNCE_RETRY_SLICE_US);
            let spent = self.zdo.aps().nwk().mac().monotonic_micros().wrapping_sub(started);
            let rest = target_elapsed.saturating_sub(spent);
            if rest > 0 {
                self.zdo.aps_mut().nwk_mut().mac_mut().delay_micros(rest).await;
            }
        }
    }

    /// Wait, bounded, for the Trust Center's initial Transport-Key; `true`
    /// once the network key is installed.
    pub(crate) async fn wait_for_transport_key(&mut self) -> bool {
        // A sleepy child polls: its parent buffers the Transport-Key as an
        // indirect transaction. A receiver-on child also polls (some parents
        // queue the key by EUI-64), but its key normally arrives directly,
        // so every round without a polled frame then listens. A poll does not
        // read frames that arrived while it was on air, and a parent that
        // answers with Frame Pending clear ends it at once: before this
        // listen, 128 back-to-back polls (about 1-2 s, far short of
        // `TRANSPORT_KEY_WAIT_US`) never read a directly delivered key (ESP32
        // hwlab session `2026-11-01T171249Z-esp32h2-ed-v3-join`). The listen
        // also paces the polls.
        /// Upper bound of poll rounds.
        const MAX_TOTAL_ROUNDS: usize = 128;
        /// Upper bound of consecutive rounds without a frame.
        const MAX_EMPTY_ROUNDS: u16 = 128;
        /// Bound of one poll.
        const POLL_TIMEOUT_US: u32 = 500_000;
        /// Listen window of a receiver-on child after an empty poll.
        const RX_ON_LISTEN_US: u32 = 100_000;
        let mut key_received = false;
        let rx_on = self.zdo.nwk().rx_on_when_idle();
        let mut empty_count: u16 = 0;
        let mut total_rounds: usize = 0;
        let mut data_frames: usize = 0;
        let transport_key_wait_started = self.zdo.aps().nwk().mac().monotonic_micros();

        while !key_received
            && total_rounds < MAX_TOTAL_ROUNDS
            && empty_count < MAX_EMPTY_ROUNDS
            && !self.security_exchange_timed_out(transport_key_wait_started)
        {
            total_rounds = total_rounds.saturating_add(1);
            let elapsed = self.zdo.aps().nwk().mac().monotonic_micros().wrapping_sub(transport_key_wait_started);
            let remaining = TRANSPORT_KEY_WAIT_US.saturating_sub(elapsed);

            self.steering_diagnostics.poll_attempts = self.steering_diagnostics.poll_attempts.saturating_add(1);
            // Each frame is processed where it was received, so the polled
            // and the heard frame never occupy the stack at the same time.
            let mut heard =
                match self.zdo.aps_mut().nwk_mut().mac_mut().mlme_poll_timeout(POLL_TIMEOUT_US.min(remaining)).await {
                    Ok(Some(mac_frame)) => {
                        self.steering_diagnostics.poll_data_frames =
                            self.steering_diagnostics.poll_data_frames.saturating_add(1);
                        log::info!("[BDB:Steering] P-Poll {}: {} bytes", total_rounds, mac_frame.len());
                        Some(self.try_process_frame(mac_frame.as_slice()) == Some(true))
                    },
                    Ok(None) => None,
                    Err(error) => {
                        self.steering_diagnostics.poll_errors = self.steering_diagnostics.poll_errors.saturating_add(1);
                        log::warn!("[BDB:Steering] P-Poll {total_rounds}: err {error:?}");
                        None
                    },
                };
            if heard.is_none()
                && rx_on
                && let Ok(indication) = self
                    .zdo
                    .aps_mut()
                    .nwk_mut()
                    .mac_mut()
                    .mcps_data_indication_timeout(RX_ON_LISTEN_US.min(remaining))
                    .await
            {
                self.steering_diagnostics.passive_rx_frames =
                    self.steering_diagnostics.passive_rx_frames.saturating_add(1);
                heard = Some(self.try_process_frame(indication.payload.as_slice()) == Some(true));
            }

            if let Some(key) = heard {
                empty_count = 0;
                data_frames = data_frames.saturating_add(1);
                key_received = key;
            } else {
                empty_count = empty_count.saturating_add(1);
            }
        }

        log::info!(
            "[BDB:Steering] Transport-Key wait done: key={key_received} rounds={total_rounds} frames={data_frames} empty={empty_count}"
        );
        key_received
    }
}

/// Upper-case hex digits of `bytes`, as many as fit into `N` characters.
fn hex_prefix<'bytes, const N: usize>(bytes: impl Iterator<Item = &'bytes u8>) -> heapless::String<N> {
    let mut hex = heapless::String::new();
    for byte in bytes {
        if write!(hex, "{byte:02X}").is_err() {
            break;
        }
    }
    hex
}

/// The channel sets steering scans in order: channel 15 alone when it is
/// primary, the rest of the primary set, then the secondary channels that
/// are not primary.
const fn ordered_steering_channel_sets(primary: ChannelMask, secondary: ChannelMask) -> [ChannelMask; 3] {
    let first_channel_bit = 1_u32 << FIRST_SCAN_CHANNEL;
    let first = ChannelMask::new(primary.bits() & first_channel_bit);
    let preferred = ChannelMask::new(primary.bits() & !first_channel_bit);
    let fallback = ChannelMask::new(secondary.bits() & !primary.bits());
    [first, preferred, fallback]
}

/// Move a paced retry stage on to `next` once its backoff elapsed.
#[cfg(feature = "centralized-tclk")]
const fn resume_after_backoff(ex: &mut TclkExchange, now: u32, next: TclkStage) -> TclkProgress {
    if ex.stage_timed_out(now) {
        ex.enter(next, now);
    }
    TclkProgress::InProgress
}
