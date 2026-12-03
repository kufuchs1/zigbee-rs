//! Finding & Binding commissioning — EZ-Mode (BDB v3.0.1 spec §§8.4–8.5).
//!
//! Finding & Binding (F&B) automatically creates bindings between
//! compatible endpoints on different devices. It uses the Identify
//! cluster to discover targets and ZDP `Simple_Desc` / `Bind_req` to
//! match clusters and install bindings.
//!
//! ## Roles
//!
//! ### Initiator (the device that creates bindings)
//! 1. Enter Finding & Binding mode on a local endpoint
//! 2. Broadcast Identify Query to 0xFFFF
//! 3. For each responding (identifying) target: a. Get `Simple_Desc` for each
//!    active endpoint b. Match client clusters (our output) ↔ server clusters
//!    (their input) c. Create a binding entry for each matching cluster
//! 4. Exit F&B mode after `bdbcMinCommissioningTime` (180 s)
//!
//! ### Target (the device that gets bound TO)
//! 1. Enter Identify mode (LED blink, etc.) on a local endpoint
//! 2. Respond to Identify Query requests
//! 3. Allow initiator to read `Simple_Desc` and create bindings
//! 4. Exit Identify mode after timeout
//!
//! ## Cluster matching algorithm
//! A binding is created when the initiator's **output** cluster matches
//! the target's **input** cluster (or vice versa), and both endpoints
//! share the same application profile ID.

use crate::{
    BdbLayer,
    BdbStatus,
    attributes::{BDB_MIN_COMMISSIONING_TIME, BdbCommissioningStatus},
};
use core::future::ready;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_aps::apsde::ApsdeDataRequest;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_aps::binding::BindingEntry;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_aps::{ApsAddress, ApsAddressMode, ApsTxOptions};
use zigbee_mac::MacDriver;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_types::ShortAddress;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zcl::ClusterDirection;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zcl::clusters::groups::CMD_ADD_GROUP;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zcl::frame::{ZclFrameHeader, ZclFrameType};
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zdo::ZdpStatus;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zdo::descriptors::SimpleDescriptor;
#[cfg(any(feature = "finding-binding", test))]
use zigbee_zdo::discovery::{IeeeAddrRsp, SimpleDescRsp};

// ── Identify / Groups cluster constants ─────────────────────

/// ZCL Identify cluster ID.
const CLUSTER_IDENTIFY: u16 = 0x0003;

/// ZCL Groups cluster ID.
#[cfg(any(feature = "finding-binding", test))]
const CLUSTER_GROUPS: u16 = 0x0004;

/// Identify Query command ID (cluster-specific, client → server).
#[cfg(any(feature = "finding-binding", test))]
const CMD_IDENTIFY_QUERY: u8 = 0x01;

/// Default F&B window (seconds) — spec says minimum 180 s.
#[cfg(any(feature = "finding-binding", test))]
const FB_WINDOW_SECONDS: u16 = BDB_MIN_COMMISSIONING_TIME;

/// Bounded response window for the event-driven `IEEE_addr_req` /
/// `Simple_Desc_req` pending slots used while processing an identifying
/// target. Not a BDB-defined constant — chosen to match the other 5 s
/// ZDP-class response budgets already used across this stack (see
/// `BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US`), long enough for one APS-acked
/// unicast round trip plus normal processing/queueing delay, but always
/// bounded so a silent target can never wedge the initiator procedure.
#[cfg(any(feature = "finding-binding", test))]
const FB_ZDP_RESPONSE_TIMEOUT_US: u32 = 5_000_000;

/// A single (`nwk_addr`, `endpoint`) that responded to our Identify Query.
#[cfg(any(feature = "finding-binding", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FbTarget {
    /// APS source endpoint that sent the Identify Query Response.
    endpoint: u8,
    /// NWK short address of the responding node.
    short:    ShortAddress,
}

/// Stage of the event-driven F&B initiator descriptor/binding state machine.
///
/// Advances by exactly one bounded action per
/// [`BdbLayer::tick_finding_binding`] call: a single non-blocking cache lookup,
/// a single bounded transmit, or a single non-blocking check of an
/// already-delivered ZDP response. Normal ZDO/ZCL/APS traffic (including the
/// asynchronous `IEEE_addr_rsp` / `Simple_Desc_rsp` themselves, delivered by
/// the runtime via [`zigbee_zdo::ZdoLayer::deliver_client_response`]) keeps
/// flowing between steps.
#[cfg(any(feature = "finding-binding", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FbStage {
    /// Waiting for an in-flight `IEEE_addr_rsp` on the given pending slot.
    AwaitIeee {
        /// The ZDO request-response slot of the `IEEE_addr_req`.
        slot:       usize,
        /// When the request was sent, in monotonic microseconds.
        sent_at_us: u32,
    },
    /// Waiting for an in-flight `Simple_Desc_rsp` on the given pending slot.
    AwaitSimpleDesc {
        /// The ZDO request-response slot of the `Simple_Desc_req`.
        slot:       usize,
        /// When the request was sent, in monotonic microseconds.
        sent_at_us: u32,
    },
    /// Broadcast sent; collecting Identify Query Responses until
    /// `fb_window_remaining` reaches zero.
    Collecting,
    /// No initiator procedure running.
    Idle,
    /// IEEE address known; about to send `Simple_Desc_req`.
    RequestSimpleDesc,
    /// About to resolve `fb_current`'s IEEE address (cache check or request).
    ResolveIeee,
}

#[cfg(any(feature = "finding-binding", test))]
impl FbStage {
    /// The ZDO request-response slot an awaiting stage still owns.
    pub(crate) const fn pending_slot(self) -> Option<usize> {
        match self {
            Self::AwaitIeee { slot, sent_at_us: _ } | Self::AwaitSimpleDesc { slot, sent_at_us: _ } => Some(slot),
            Self::Idle | Self::Collecting | Self::ResolveIeee | Self::RequestSimpleDesc => None,
        }
    }
}

// ── Initiator ───────────────────────────────────────────────

#[cfg(any(feature = "finding-binding", test))]
impl<M: MacDriver> BdbLayer<M> {
    /// Pop the next queued target (if any) into `fb_current` and arm IEEE
    /// resolution for it; otherwise finish the procedure with SUCCESS.
    ///
    /// At least one Identify Query Response was received to reach this point,
    /// so per BDB v3.0.1 §8.5 the procedure completes with SUCCESS once every
    /// target has been processed — regardless of whether any of them actually
    /// matched a cluster — unless the binding table filled up first (that
    /// path returns `BdbStatus::BindingTableFull` directly and never calls
    /// this function again).
    fn advance_to_next_target(&mut self) -> bool {
        if self.fb_targets.is_empty() {
            self.fb_current = None;
            self.fb_current_ieee = None;
            self.fb_stage = FbStage::Idle;
            self.attributes.commissioning_status = BdbCommissioningStatus::Success;
            return true;
        }
        let target = self.fb_targets.remove(0);
        self.fb_current = Some(target);
        self.fb_current_ieee = None;
        self.fb_stage = FbStage::ResolveIeee;
        false
    }

    /// Check for the in-flight `IEEE_addr_rsp` of `target` on `slot`, sent
    /// at `sent_at_us`: adopt a valid address, or move on to the next target
    /// on an invalid response or a timeout.
    fn await_ieee_addr_rsp(&mut self, target: FbTarget, slot: usize, sent_at_us: u32) -> bool {
        if let Some(payload) = self.zdo.take_response(slot) {
            return match IeeeAddrRsp::parse(&payload) {
                Ok(rsp)
                    if rsp.status == ZdpStatus::Success
                        && rsp.nwk_addr == target.short
                        && rsp.ieee_addr != [0_u8; 8] =>
                {
                    self.fb_current_ieee = Some(rsp.ieee_addr);
                    self.fb_stage = FbStage::RequestSimpleDesc;
                    false
                },
                Ok(_) | Err(_) => {
                    log::debug!("[BDB:F&B] IEEE_addr_rsp invalid/mismatched for 0x{:04X}", target.short.0);
                    self.advance_to_next_target()
                },
            };
        }
        let now = self.zdo.aps().nwk().mac().monotonic_micros();
        if now.wrapping_sub(sent_at_us) < FB_ZDP_RESPONSE_TIMEOUT_US {
            return false;
        }
        self.zdo.cancel_pending(slot);
        log::debug!("[BDB:F&B] IEEE_addr_rsp timeout for 0x{:04X}", target.short.0);
        self.advance_to_next_target()
    }

    /// Check for the in-flight `Simple_Desc_rsp` of `target` on `slot`, sent
    /// at `sent_at_us`: match and bind a valid descriptor, then move on to
    /// the next target (also on an invalid response or a timeout).
    async fn await_simple_desc_rsp(&mut self, target: FbTarget, slot: usize, sent_at_us: u32) -> bool {
        if let Some(payload) = self.zdo.take_response(slot) {
            // Parse and consume the descriptor in this single bounded step —
            // it is never stored across ticks.
            if let Ok(rsp) = SimpleDescRsp::parse(&payload)
                && rsp.status == ZdpStatus::Success
                && rsp.nwk_addr_of_interest == target.short
                && let Some(remote_desc) = rsp.simple_descriptor
                && remote_desc.endpoint == target.endpoint
            {
                match self.process_descriptor(target, &remote_desc).await {
                    Err(BdbStatus::BindingTableFull) => {
                        self.fail_binding_table_full();
                        return true;
                    },
                    Ok(0) | Err(_) => {},
                    Ok(count) => {
                        log::info!(
                            "[BDB:F&B] Created {count} binding(s) with 0x{:04X} ep {}",
                            target.short.0,
                            target.endpoint
                        );
                    },
                }
            } else {
                log::debug!(
                    "[BDB:F&B] Simple_Desc_rsp invalid/mismatched for 0x{:04X} ep {}",
                    target.short.0,
                    target.endpoint
                );
            }
            return self.advance_to_next_target();
        }
        let now = self.zdo.aps().nwk().mac().monotonic_micros();
        if now.wrapping_sub(sent_at_us) < FB_ZDP_RESPONSE_TIMEOUT_US {
            return false;
        }
        self.zdo.cancel_pending(slot);
        log::debug!("[BDB:F&B] Simple_Desc_rsp timeout for 0x{:04X} ep {}", target.short.0, target.endpoint);
        self.advance_to_next_target()
    }

    /// Install a binding entry in the local APS binding table. Returns
    /// `Ok(true)` if a new entry was created, `Ok(false)` if it was already
    /// present (not an error — just nothing new to report), or
    /// `Err(BdbStatus::BindingTableFull)` if the table has no room.
    ///
    /// Does **not** send a remote ZDP `Bind_req`: BDB v3.0.1 §8.5 creates
    /// bindings in the initiator's own APS binding table only. A non-normative
    /// remote `Bind_req` naming the initiator as source serves no protocol
    /// purpose here and would leak a ZDO pending-response slot that nothing
    /// ever consumes.
    fn create_binding(&mut self, entry: &BindingEntry) -> Result<bool, BdbStatus> {
        let already_present = self
            .zdo
            .aps()
            .binding_table()
            .find_by_source(&entry.src_addr, entry.src_endpoint, entry.cluster_id)
            .any(|existing| existing.dst == entry.dst);
        if already_present {
            return Ok(false);
        }
        if self.zdo.aps().binding_table().is_full() {
            return Err(BdbStatus::BindingTableFull);
        }

        match self.zdo.aps_mut().binding_table_mut().add(entry.clone()) {
            Ok(()) => {
                log::debug!("[BDB:F&B] Binding created: ep {} cluster 0x{:04X}", entry.src_endpoint, entry.cluster_id);
                Ok(true)
            },
            Err(_) => Err(BdbStatus::BindingTableFull),
        }
    }

    /// Install every binding of `entries` (see [`Self::create_binding`]).
    /// How many of them are new, or `Err(BdbStatus::BindingTableFull)` as
    /// soon as the table has no room.
    fn create_bindings<I>(&mut self, entries: I) -> Result<usize, BdbStatus>
    where
        I: IntoIterator<Item = BindingEntry>,
    {
        let mut count = 0_usize;
        for entry in entries {
            match self.create_binding(&entry) {
                Ok(true) => count = count.saturating_add(1),
                Err(BdbStatus::BindingTableFull) => return Err(BdbStatus::BindingTableFull),
                Ok(false) | Err(_) => {},
            }
        }
        Ok(count)
    }

    /// Abort the whole initiator procedure immediately because the binding
    /// table is full (BDB v3.0.1 §8.5: `TABLE_FULL` terminates the procedure).
    fn fail_binding_table_full(&mut self) {
        self.fb_stage = FbStage::Idle;
        self.fb_current = None;
        self.fb_current_ieee = None;
        self.fb_targets.clear();
        self.attributes.commissioning_status = BdbCommissioningStatus::BindingTableFull;
    }

    /// Run Finding & Binding as **initiator** on the given local endpoint.
    ///
    /// Broadcasts an Identify Query from `local_endpoint` (using that
    /// endpoint's own application profile) to NWK broadcast `0xFFFF`, then
    /// starts a response collection window. Responses arrive asynchronously
    /// via the runtime's ZCL dispatch into `fb_identify_responses`.
    ///
    /// Call [`BdbLayer::tick_finding_binding`] once per second from the event
    /// loop. Once the window expires, each distinct `(nwk_addr, endpoint)`
    /// that responded is resolved and bound one bounded tick step at a time:
    /// IEEE address (cache or `IEEE_addr_req`), then `Simple_Desc_req`, then
    /// cluster matching / binding creation.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotOnNetwork`] when the node is not on a network;
    /// [`BdbStatus::NotPermitted`] when an initiator procedure is already
    /// running, `local_endpoint` has no simple descriptor or the Identify
    /// Query could not be broadcast.
    #[inline]
    pub async fn finding_binding_initiator(&mut self, local_endpoint: u8) -> Result<(), BdbStatus> {
        if !self.attributes.node_is_on_a_network {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotOnANetwork;
            return Err(BdbStatus::NotOnNetwork);
        }
        if self.fb_stage != FbStage::Idle {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(BdbStatus::NotPermitted);
        }

        // Verify we have a local simple descriptor for this endpoint, and
        // capture its profile ID — the Identify Query must be sent from the
        // actual initiator endpoint using that endpoint's real profile, not
        // a hard-coded endpoint/profile.
        let Some(local_desc) = self.zdo.get_local_descriptor(local_endpoint) else {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(BdbStatus::NotPermitted);
        };
        let profile_id = local_desc.profile_id;
        let out_cluster_count = local_desc.output_clusters.len();
        self.attributes.commissioning_status = BdbCommissioningStatus::InProgress;

        log::info!(
            "[BDB:F&B] Initiator start on ep {local_endpoint} (profile=0x{profile_id:04X}, \
             out_clusters={out_cluster_count})"
        );

        // Clear stale responses/targets and send the Identify Query broadcast.
        self.fb_identify_responses.clear();
        self.fb_targets.clear();
        self.fb_current = None;
        self.fb_current_ieee = None;
        self.send_identify_query_broadcast(local_endpoint, profile_id).await?;

        // Start the response collection window.
        self.fb_window_remaining = FB_WINDOW_SECONDS;
        self.fb_initiator_endpoint = local_endpoint;
        self.fb_stage = FbStage::Collecting;

        // Descriptor resolution and binding creation happen one bounded step
        // at a time from tick_finding_binding() once the window expires.
        Ok(())
    }

    /// Cluster matching algorithm (BDB spec §8.5).
    ///
    /// Creates bindings where:
    /// - Our **output** cluster matches their **input** cluster
    /// - Our **input** cluster matches their **output** cluster
    ///
    /// If a group binding is configured (`bdbCommissioningGroupID != 0xFFFF`)
    /// and at least one group binding link was actually created for this
    /// respondent endpoint, sends a unicast Groups `Add Group` command to it
    /// (BDB v3.0.1 §8.5 step 12/13) — never claims group-binding success
    /// without having created an entry.
    async fn match_and_bind(
        &mut self,
        local: &SimpleDescriptor,
        remote: &SimpleDescriptor,
        remote_addr: ShortAddress,
    ) -> Result<usize, BdbStatus> {
        let our_ieee = self.zdo.nwk().nib().ieee_address;
        // Our output clusters → their input clusters (client → server).
        let client_to_server =
            local.output_clusters.iter().copied().filter(|cluster| remote.input_clusters.contains(cluster));

        if self.attributes.commissioning_group_id == 0xFFFF {
            // A unicast binding SHALL NOT be created without a real IEEE
            // address. Group mode deliberately skips IEEE resolution.
            let Some(remote_ieee) = self.fb_current_ieee else {
                log::warn!(
                    "[BDB:F&B] Refusing to bind 0x{:04X} ep {} without a resolved IEEE address",
                    remote_addr.0,
                    remote.endpoint
                );
                return Ok(0);
            };
            let unicast =
                |cluster| BindingEntry::unicast(our_ieee, local.endpoint, cluster, remote_ieee, remote.endpoint);
            let forward = self.create_bindings(client_to_server.map(unicast))?;
            // Our input clusters → their output clusters (server → client).
            let server_to_client =
                local.input_clusters.iter().copied().filter(|cluster| remote.output_clusters.contains(cluster));
            let reverse = self.create_bindings(server_to_client.map(unicast))?;
            return Ok(forward.saturating_add(reverse));
        }

        let group_id = self.attributes.commissioning_group_id;
        let count = self.create_bindings(
            client_to_server.map(|cluster| BindingEntry::group(our_ieee, local.endpoint, cluster, group_id)),
        )?;
        // Only announce the group once a link was actually created for this
        // respondent endpoint — never report binding success without having
        // created a binding.
        if count > 0 {
            self.send_add_group(remote_addr, remote.endpoint, remote.profile_id, group_id).await;
        }
        Ok(count)
    }

    /// Match clusters against a freshly-received remote descriptor and create
    /// bindings for `fb_current`. The descriptor itself is a stack-local
    /// borrow — never stored in `self`.
    async fn process_descriptor(&mut self, target: FbTarget, remote: &SimpleDescriptor) -> Result<usize, BdbStatus> {
        let Some(local) = self.zdo.get_local_descriptor(self.fb_initiator_endpoint) else {
            return Ok(0);
        };
        // Profile must match (or one must be wildcard 0xFFFF).
        if local.profile_id != remote.profile_id && local.profile_id != 0xFFFF && remote.profile_id != 0xFFFF {
            return Ok(0);
        }
        let local_desc = local.clone();

        self.match_and_bind(&local_desc, remote, target.short).await
    }

    /// Send the `Simple_Desc_req` for `target`.
    async fn request_simple_desc(&mut self, target: FbTarget) -> bool {
        match self.zdo.start_simple_desc_req(target.short, target.endpoint).await {
            Ok((slot, _tsn)) => {
                let now = self.zdo.aps().nwk().mac().monotonic_micros();
                self.fb_stage = FbStage::AwaitSimpleDesc { slot, sent_at_us: now };
                false
            },
            Err(error) => {
                log::debug!(
                    "[BDB:F&B] Simple_Desc_req send failed for 0x{:04X} ep {}: {error:?}",
                    target.short.0,
                    target.endpoint
                );
                self.advance_to_next_target()
            },
        }
    }

    /// Resolve the IEEE address of `target`: from the cache, or with an
    /// `IEEE_addr_req`.
    async fn resolve_ieee(&mut self, target: FbTarget) -> bool {
        // Group bindings address the configured group directly and therefore
        // do not depend on the respondent's IEEE address.
        if self.attributes.commissioning_group_id != 0xFFFF {
            self.fb_stage = FbStage::RequestSimpleDesc;
            return false;
        }

        // Prefer an already-cached IEEE address (e.g. from a prior
        // `Device_annce` or neighbor entry) and never fabricate one. A stored
        // `[0; 8]` is not a real address — treat it exactly like "unresolved"
        // rather than trusting it as a binding destination.
        if let Some(ieee) = self.zdo.nwk().find_ieee_by_short(target.short)
            && ieee != [0_u8; 8]
        {
            self.fb_current_ieee = Some(ieee);
            self.fb_stage = FbStage::RequestSimpleDesc;
            return false;
        }
        match self.zdo.start_ieee_addr_req(target.short).await {
            Ok((slot, _tsn)) => {
                let now = self.zdo.aps().nwk().mac().monotonic_micros();
                self.fb_stage = FbStage::AwaitIeee { slot, sent_at_us: now };
                false
            },
            Err(error) => {
                log::debug!("[BDB:F&B] IEEE_addr_req send failed for 0x{:04X}: {error:?}", target.short.0);
                self.advance_to_next_target()
            },
        }
    }

    /// Send a unicast ZCL Groups `Add Group` command to the respondent
    /// endpoint, using that remote descriptor's profile and the real local
    /// initiator endpoint as source (BDB v3.0.1 §8.5).
    async fn send_add_group(&mut self, dst: ShortAddress, dst_endpoint: u8, profile_id: u16, group_id: u16) {
        let frame_control = ZclFrameHeader::build_frame_control(
            ZclFrameType::ClusterSpecific,
            false,
            ClusterDirection::ClientToServer,
            true,
        );
        let seq = self.zdo.next_seq();
        let [group_low, group_high] = group_id.to_le_bytes();
        // header(3) + group_id(2) + zero-length group-name string(1)
        let zcl_frame = [frame_control, seq, CMD_ADD_GROUP.0, group_low, group_high, 0];

        let req = ApsdeDataRequest {
            dst_addr_mode: ApsAddressMode::Short,
            dst_address: ApsAddress::Short(dst),
            dst_endpoint,
            profile_id,
            cluster_id: CLUSTER_GROUPS,
            src_endpoint: self.fb_initiator_endpoint,
            payload: &zcl_frame,
            tx_options: ApsTxOptions { use_nwk_key: true, ack_request: true, ..ApsTxOptions::default() },
            radius: 0,
            alias_src_addr: None,
            alias_seq: None,
        };

        match self.zdo.aps_mut().apsde_data_request(&req).await {
            Ok(_) => {
                log::debug!("[BDB:F&B] Groups Add Group 0x{group_id:04X} sent to 0x{:04X} ep {dst_endpoint}", dst.0);
            },
            Err(error) => {
                log::warn!("[BDB:F&B] Groups Add Group send to 0x{:04X} ep {dst_endpoint} failed: {error:?}", dst.0);
            },
        }
    }

    /// Broadcast Identify Query to find F&B targets.
    ///
    /// BDB v3.0.1 §8.5: sent from the actual initiator endpoint, using that
    /// endpoint's own application profile, to NWK broadcast `0xFFFF` (all
    /// devices — including sleepy end devices — not `0xFFFD`), destination
    /// endpoint `0xFF` (broadcast to all endpoints).
    async fn send_identify_query_broadcast(&mut self, local_endpoint: u8, profile_id: u16) -> Result<(), BdbStatus> {
        log::debug!(
            "[BDB:F&B] Broadcasting Identify Query from ep {local_endpoint} profile=0x{profile_id:04X} \
             (window={BDB_MIN_COMMISSIONING_TIME}s)"
        );

        // Build ZCL Identify Query frame:
        // Frame control: cluster-specific, client-to-server, disable default
        // response
        let frame_control = ZclFrameHeader::build_frame_control(
            ZclFrameType::ClusterSpecific,
            false,
            ClusterDirection::ClientToServer,
            true,
        );
        let seq = self.zdo.next_seq();
        let zcl_frame = [frame_control, seq, CMD_IDENTIFY_QUERY];

        let req = ApsdeDataRequest {
            dst_addr_mode: ApsAddressMode::Short,
            dst_address: ApsAddress::Short(ShortAddress(0xFFFF)),
            dst_endpoint: 0xFF,
            profile_id,
            cluster_id: CLUSTER_IDENTIFY,
            src_endpoint: local_endpoint,
            payload: &zcl_frame,
            tx_options: ApsTxOptions { use_nwk_key: true, ..ApsTxOptions::default() },
            radius: 0,
            alias_src_addr: None,
            alias_seq: None,
        };

        match self.zdo.aps_mut().apsde_data_request(&req).await {
            Ok(_) => {
                log::debug!("[BDB:F&B] Identify Query broadcast sent");
                Ok(())
            },
            Err(error) => {
                log::warn!("[BDB:F&B] Identify Query broadcast failed: {error:?}");
                Err(BdbStatus::NotPermitted)
            },
        }
    }

    /// Collecting-window bounded step: only decrements the countdown and,
    /// once it expires, builds the deduplicated target queue.
    fn tick_collecting(&mut self, elapsed_secs: u16) -> bool {
        self.fb_window_remaining = self.fb_window_remaining.saturating_sub(elapsed_secs);
        if self.fb_window_remaining > 0 {
            return false;
        }

        log::info!("[BDB:F&B] Window expired — {} response(s) collected", self.fb_identify_responses.len());

        // Deduplicate (short, endpoint) pairs — a retransmitted or repeated
        // Identify Query Response must not be processed twice.
        self.fb_targets.clear();
        for &(addr, endpoint) in &self.fb_identify_responses {
            let target = FbTarget { endpoint, short: ShortAddress(addr) };
            // Both queues hold 8 entries, so a deduplicated target always fits.
            if !self.fb_targets.contains(&target) && self.fb_targets.push(target).is_err() {
                log::warn!("[BDB:F&B] Target queue full, dropping 0x{addr:04X} ep {endpoint}");
            }
        }
        self.fb_identify_responses.clear();

        if self.fb_targets.is_empty() {
            self.fb_stage = FbStage::Idle;
            self.attributes.commissioning_status = BdbCommissioningStatus::NoIdentifyQueryResponse;
            return true;
        }

        self.advance_to_next_target()
    }

    /// Advance the F&B initiator state machine by exactly one bounded step.
    /// Call once per second (`elapsed_secs` granularity is only used for the
    /// response-collection window; per-request timeouts use the monotonic
    /// clock) from the event loop.
    ///
    /// Returns `true` if the F&B procedure just reached a terminal state
    /// (success, no response, or binding table full) this call.
    #[inline]
    pub async fn tick_finding_binding(&mut self, elapsed_secs: u16) -> bool {
        if self.fb_target_remaining.is_some() {
            return self.tick_finding_binding_target(elapsed_secs);
        }

        match (self.fb_stage, self.fb_current) {
            (FbStage::Idle, _) => false,
            (FbStage::Collecting, _) => self.tick_collecting(elapsed_secs),
            (
                FbStage::ResolveIeee
                | FbStage::AwaitIeee { slot: _, sent_at_us: _ }
                | FbStage::RequestSimpleDesc
                | FbStage::AwaitSimpleDesc { slot: _, sent_at_us: _ },
                None,
            ) => {
                // Defensive: no current target while in a processing stage
                // should not happen, but never spin — return to Idle.
                self.fb_stage = FbStage::Idle;
                true
            },
            (FbStage::ResolveIeee, Some(target)) => self.resolve_ieee(target).await,
            (FbStage::AwaitIeee { slot, sent_at_us }, Some(target)) => {
                self.await_ieee_addr_rsp(target, slot, sent_at_us)
            },
            (FbStage::RequestSimpleDesc, Some(target)) => self.request_simple_desc(target).await,
            (FbStage::AwaitSimpleDesc { slot, sent_at_us }, Some(target)) => {
                self.await_simple_desc_rsp(target, slot, sent_at_us).await
            },
        }
    }
}

// ── Target ──────────────────────────────────────────────────

impl<M: MacDriver> BdbLayer<M> {
    /// Enter Finding & Binding as **target** on the given local endpoint.
    ///
    /// The target enters Identify mode so that initiators can discover it.
    /// It responds to Identify Query and allows initiators to read its
    /// simple descriptor and create bindings.
    ///
    /// The target stays in Identify mode for [`BDB_MIN_COMMISSIONING_TIME`]
    /// seconds (180 s). The same awaitable entry point as
    /// [`Self::finding_binding_initiator`], already resolved.
    ///
    /// # Errors
    ///
    /// [`BdbStatus::NotOnNetwork`] when the node is not on a network;
    /// [`BdbStatus::NotPermitted`] when `local_endpoint` has no Identify
    /// server.
    #[inline]
    pub fn finding_binding_target(&mut self, local_endpoint: u8) -> impl Future<Output = Result<(), BdbStatus>> {
        ready(self.start_finding_binding_target(local_endpoint))
    }

    /// Request the target's Identify interval on `local_endpoint` (see
    /// [`Self::finding_binding_target`]).
    fn start_finding_binding_target(&mut self, local_endpoint: u8) -> Result<(), BdbStatus> {
        if !self.attributes.node_is_on_a_network {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotOnANetwork;
            return Err(BdbStatus::NotOnNetwork);
        }

        // A target must expose the Identify server on this endpoint. This also
        // makes consumption of the queued `IdentifyTime` write a valid success
        // signal rather than merely evidence that a request was dequeued.
        let Some(descriptor) = self.zdo.get_local_descriptor(local_endpoint) else {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(BdbStatus::NotPermitted);
        };
        if !descriptor.input_clusters.contains(&CLUSTER_IDENTIFY) {
            self.attributes.commissioning_status = BdbCommissioningStatus::NotPermitted;
            return Err(BdbStatus::NotPermitted);
        }
        self.attributes.commissioning_status = BdbCommissioningStatus::InProgress;

        log::info!("[BDB:F&B] Target mode on ep {local_endpoint} for {BDB_MIN_COMMISSIONING_TIME}s");

        // Request the runtime to set IdentifyTime on the Identify cluster
        // for this endpoint to bdbcMinCommissioningTime (180 s).
        // The runtime reads this and writes the attribute on the next tick.
        self.fb_target_request = Some((local_endpoint, BDB_MIN_COMMISSIONING_TIME));

        // The device's normal APS/ZCL processing handles incoming
        // Simple_Desc_req and Bind_req from the initiator.

        // This is only an in-flight completion marker. IdentifyTime itself is
        // owned and decremented by the ZCL Identify cluster.
        self.fb_target_remaining = Some(0);
        Ok(())
    }

    /// Complete the target half once the runtime has applied `IdentifyTime`.
    ///
    /// The Identify cluster owns the actual `IdentifyTime` countdown. BDB only
    /// waits for the queued attribute write to be consumed successfully; it
    /// must not maintain a second timer that can drift from the ZCL attribute.
    #[inline]
    pub const fn tick_finding_binding_target(&mut self, _elapsed_secs: u16) -> bool {
        if self.fb_target_remaining.is_none() || self.fb_target_request.is_some() {
            return false;
        }

        self.fb_target_remaining = None;
        self.attributes.commissioning_status = BdbCommissioningStatus::Success;
        true
    }
}

// ── Tests ─────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use core::{
        future::Future,
        iter::once,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use zigbee_aps::{
        ApsLayer,
        apsde::ApsdeDataIndication,
        binding::{BindingDst, MAX_BINDING_ENTRIES},
        frames::ApsHeader,
    };
    use zigbee_mac::{PlatformServices as _, mock::MockMac};
    use zigbee_nwk::{
        DeviceType,
        NwkLayer,
        frames::NwkHeader,
        security::{NwkSecurity, NwkSecurityHeader},
    };
    use zigbee_types::IeeeAddress;
    use zigbee_zdo::{
        IEEE_ADDR_REQ,
        IEEE_ADDR_RSP,
        SIMPLE_DESC_REQ,
        SIMPLE_DESC_RSP,
        ZDO_ENDPOINT,
        ZDP_PROFILE_ID,
        ZdoLayer,
    };

    const LOCAL_IEEE: IeeeAddress = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const LOCAL_EP: u8 = 1;
    const TARGET_SHORT: ShortAddress = ShortAddress(0xBEEF);
    const TARGET_EP: u8 = 2;
    const TARGET_IEEE: IeeeAddress = [0xAA; 8];
    const NETWORK_KEY: [u8; 16] = [0x5A; 16];
    const ON_OFF_CLUSTER: u16 = 0x0006;
    const PROFILE_HA: u16 = 0x0104;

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

    fn fb_ready_bdb() -> BdbLayer<MockMac> { fb_ready_bdb_with_output_clusters(&[ON_OFF_CLUSTER]) }

    fn fb_ready_bdb_with_output_clusters(clusters: &[u16]) -> BdbLayer<MockMac> {
        fb_ready_bdb_with_clusters(&[], clusters)
    }

    fn fb_ready_bdb_with_clusters(input_clusters: &[u16], output_clusters: &[u16]) -> BdbLayer<MockMac> {
        let mac = MockMac::new(LOCAL_IEEE);
        let mut nwk = NwkLayer::new(mac, DeviceType::Router);
        nwk.set_joined(true);
        nwk.security_mut().set_network_key(NETWORK_KEY, 0);
        let nib = nwk.nib_mut();
        nib.network_address = ShortAddress(0x0001);
        nib.ieee_address = LOCAL_IEEE;
        nib.security_enabled = true;
        nib.outgoing_frame_counter_limit = 0x400;
        // A NWK built without `zigbee-nwk/router` (the end-device graph,
        // e.g. `cargo test -p zigbee-bdb` without features) sends every
        // unicast through its parent; a routing NWK reaches the target
        // as a neighbour. Either way the NWK header names the target,
        // which is what these tests inspect.
        nib.parent_address = ShortAddress::COORDINATOR;
        let aps = ApsLayer::new(nwk);
        let mut zdo = ZdoLayer::new(aps);
        zdo.set_local_nwk_addr(ShortAddress(0x0001));
        zdo.set_local_ieee_addr(LOCAL_IEEE);

        let local_desc = SimpleDescriptor {
            endpoint:        LOCAL_EP,
            profile_id:      PROFILE_HA,
            device_id:       0x0000,
            device_version:  0,
            input_clusters:  input_clusters.iter().copied().collect(),
            output_clusters: output_clusters.iter().copied().collect(),
        };
        assert_eq!(zdo.register_endpoint(local_desc), Ok(()), "register local endpoint");

        let mut bdb = BdbLayer::new(zdo);
        bdb.attributes_mut().node_is_on_a_network = true;
        bdb
    }

    /// Advance the mock MAC's monotonic clock, as the runtime's own scheduler
    /// would between ticks.
    fn advance_time(bdb: &mut BdbLayer<MockMac>, micros: u32) {
        block_on(bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().delay_micros(micros));
    }

    fn remote_desc_with_input(endpoint: u8, profile_id: u16, cluster: u16) -> SimpleDescriptor {
        SimpleDescriptor {
            endpoint,
            profile_id,
            device_id: 0x0000,
            device_version: 0,
            input_clusters: once(cluster).collect(),
            output_clusters: heapless::Vec::new(),
        }
    }

    fn remote_desc_with_output(endpoint: u8, profile_id: u16, cluster: u16) -> SimpleDescriptor {
        SimpleDescriptor {
            endpoint,
            profile_id,
            device_id: 0x0000,
            device_version: 0,
            input_clusters: heapless::Vec::new(),
            output_clusters: once(cluster).collect(),
        }
    }

    /// Parse the NWK destination, APS header, and trailing ZCL/ZDP payload of
    /// the transmitted frame `index`, returning owned copies so the caller
    /// need not juggle borrows of `bdb`; `None` when there is no such frame
    /// or it does not parse or authenticate.
    fn parsed_frame(
        bdb: &BdbLayer<MockMac>,
        index: usize,
    ) -> Option<(ShortAddress, ApsHeader, heapless::Vec<u8, 128>)> {
        let record = bdb.zdo().nwk().mac().tx_history().get(index)?;
        let bytes = record.payload.as_slice();
        let (nwk_header, nwk_len) = NwkHeader::parse(bytes)?;
        assert!(nwk_header.frame_control.security, "F&B traffic on an authenticated network must be NWK-secured");
        let (security_header, security_len) = NwkSecurityHeader::parse(bytes.get(nwk_len..)?)?;
        let aad_len = nwk_len.checked_add(security_len)?;
        let mut aad_buffer = [0_u8; 64];
        let aad = aad_buffer.get_mut(..aad_len)?;
        aad.copy_from_slice(bytes.get(..aad_len)?);
        let security_control = aad.get_mut(nwk_len)?;
        *security_control = (*security_control & !0x07) | 0x05;
        let plaintext = NwkSecurity::new().decrypt(aad, bytes.get(aad_len..)?, &NETWORK_KEY, &security_header)?;
        let (aps_header, aps_len) = ApsHeader::parse(&plaintext)?;
        let tail = heapless::Vec::from_slice(plaintext.get(aps_len..)?).ok()?;
        Some((nwk_header.dst_addr, aps_header, tail))
    }

    /// Simulate an asynchronous ZDP response arriving from `src`, exactly as
    /// the runtime would deliver real incoming APS traffic.
    fn deliver_zdp_response(
        bdb: &mut BdbLayer<MockMac>,
        src: ShortAddress,
        cluster: u16,
        tsn: u8,
        body: &[u8],
    ) -> bool {
        let payload: heapless::Vec<u8, 128> = once(tsn).chain(body.iter().copied()).collect();
        let indication = ApsdeDataIndication {
            dst_addr_mode:   ApsAddressMode::Short,
            dst_address:     ApsAddress::Short(bdb.zdo().local_nwk_addr()),
            dst_endpoint:    ZDO_ENDPOINT,
            src_addr_mode:   ApsAddressMode::Short,
            src_address:     ApsAddress::Short(src),
            src_endpoint:    ZDO_ENDPOINT,
            profile_id:      ZDP_PROFILE_ID,
            cluster_id:      cluster,
            payload:         payload.as_slice(),
            aps_counter:     0,
            security_status: false,
            lqi:             200,
        };
        bdb.zdo_mut().deliver_client_response(&indication)
    }

    /// Give the mock NWK layer a resolvable route to `TARGET_SHORT` without
    /// caching a real IEEE address for it — the neighbor table doubles as
    /// this stack's short→IEEE cache, so a `[0; 8]` placeholder here models a
    /// device that is routable (e.g. a known child) but whose IEEE address
    /// has not actually been learned yet.
    fn make_target_routable_without_cached_ieee(bdb: &mut BdbLayer<MockMac>) {
        bdb.zdo_mut().nwk_mut().update_neighbor_address(TARGET_SHORT, [0_u8; 8]);
    }

    #[test]
    fn identify_query_broadcast_uses_nwk_ffff_actual_endpoint_and_profile() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        assert_eq!(bdb.zdo().nwk().mac().tx_history().len(), 1);

        let (dst, aps_header, zcl) = assert_some!(parsed_frame(&bdb, 0));
        assert_eq!(dst, ShortAddress(0xFFFF), "must broadcast to all devices, not 0xFFFD");
        assert_eq!(aps_header.dst_endpoint, Some(0xFF));
        assert_eq!(aps_header.src_endpoint, Some(LOCAL_EP), "must originate from the actual initiator endpoint");
        assert_eq!(
            aps_header.profile_id,
            Some(PROFILE_HA),
            "must use the initiator endpoint's own profile, not a hard-coded one"
        );
        assert_eq!(aps_header.cluster_id, Some(CLUSTER_IDENTIFY));
        assert_eq!(zcl.get(2), Some(&CMD_IDENTIFY_QUERY));
    }

    #[test]
    fn missing_ieee_cache_triggers_ieee_addr_req_before_simple_desc_req() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();

        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert_eq!(bdb.fb_stage, FbStage::ResolveIeee);

        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert!(
            matches!(bdb.fb_stage, FbStage::AwaitIeee { slot: _, sent_at_us: _ }),
            "no cached IEEE address must resolve it before any Simple_Desc_req"
        );

        assert_eq!(bdb.zdo().nwk().mac().tx_history().len(), 1);
        let (dst, aps_header, _zcl) = assert_some!(parsed_frame(&bdb, 0));
        assert_eq!(dst, TARGET_SHORT);
        assert_eq!(aps_header.cluster_id, Some(IEEE_ADDR_REQ), "must request the IEEE address before Simple_Desc_req");

        assert!(
            bdb.zdo().aps().binding_table().is_empty(),
            "no binding may exist before the target's IEEE address is known"
        );

        // The response never arrives: the bounded timeout must cancel the
        // slot and complete the procedure without ever binding to [0;8].
        let slot = assert_some!(bdb.fb_stage.pending_slot());
        advance_time(&mut bdb, FB_ZDP_RESPONSE_TIMEOUT_US);
        assert!(block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.fb_stage, FbStage::Idle);
        assert!(bdb.zdo().pending_tsn(slot).is_none(), "the timed-out slot must not leak");
        assert!(
            bdb.zdo().aps().binding_table().is_empty(),
            "a missing IEEE address must never fall back to a [0;8] binding"
        );
        assert_eq!(
            bdb.attributes().commissioning_status,
            BdbCommissioningStatus::Success,
            "at least one Identify Query Response was received, so a descriptor timeout still completes with SUCCESS"
        );
    }

    /// PROTO-01 reachability: a malformed/adversarial peer answers our Single
    /// `IEEE_addr_req` with a 12-octet frame carrying `NumAssocDev = 0`. R22
    /// requires a Single response to omit `NumAssocDev`, `StartIndex` and
    /// `NWKAddrAssocDevList`, so this is not a conformant reply; it proves the
    /// initiator's parser cannot panic on it. F&B only consumes the IEEE
    /// address, so the current tolerant behaviour lets the stage advance.
    #[test]
    fn a_twelve_octet_ieee_addr_rsp_from_the_target_does_not_panic_finding_binding() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert!(matches!(bdb.fb_stage, FbStage::AwaitIeee { slot: _, sent_at_us: _ }));

        let slot = assert_some!(bdb.fb_stage.pending_slot());
        let tsn = assert_some!(bdb.zdo().pending_tsn(slot));
        // NumAssocDev = 0, no StartIndex, no list.
        let rsp: heapless::Vec<u8, 12> = once(u8::from(ZdpStatus::Success))
            .chain(TARGET_IEEE)
            .chain(TARGET_SHORT.0.to_le_bytes())
            .chain(once(0))
            .collect();
        assert_eq!(rsp.len(), 12);
        assert!(deliver_zdp_response(&mut bdb, TARGET_SHORT, IEEE_ADDR_RSP, tsn, &rsp));

        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.fb_stage, FbStage::RequestSimpleDesc);
    }

    #[test]
    fn async_ieee_and_simple_desc_responses_create_the_expected_binding() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert!(matches!(bdb.fb_stage, FbStage::AwaitIeee { slot: _, sent_at_us: _ }));

        // Deliver IEEE_addr_rsp asynchronously.
        let ieee_slot = assert_some!(bdb.fb_stage.pending_slot());
        let ieee_tsn = assert_some!(bdb.zdo().pending_tsn(ieee_slot), "pending IEEE_addr_req must be registered");
        let ieee_rsp = IeeeAddrRsp {
            status:         ZdpStatus::Success,
            ieee_addr:      TARGET_IEEE,
            nwk_addr:       TARGET_SHORT,
            num_assoc_dev:  0,
            start_index:    0,
            assoc_dev_list: heapless::Vec::new(),
        };
        let mut ieee_body = [0_u8; 32];
        let ieee_len = assert_ok!(ieee_rsp.serialize(&mut ieee_body));
        let ieee_payload = assert_some!(ieee_body.get(..ieee_len));
        assert!(deliver_zdp_response(&mut bdb, TARGET_SHORT, IEEE_ADDR_RSP, ieee_tsn, ieee_payload));

        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.fb_stage, FbStage::RequestSimpleDesc);
        assert!(!block_on(bdb.tick_finding_binding(0)));
        assert!(matches!(bdb.fb_stage, FbStage::AwaitSimpleDesc { slot: _, sent_at_us: _ }));

        let (dst, aps_header, _zcl) = assert_some!(parsed_frame(&bdb, 2));
        assert_eq!(dst, TARGET_SHORT);
        assert_eq!(aps_header.cluster_id, Some(SIMPLE_DESC_REQ));

        // Deliver Simple_Desc_rsp asynchronously.
        let desc_slot = assert_some!(bdb.fb_stage.pending_slot());
        let desc_tsn = assert_some!(bdb.zdo().pending_tsn(desc_slot), "pending Simple_Desc_req must be registered");
        let remote = remote_desc_with_input(TARGET_EP, PROFILE_HA, ON_OFF_CLUSTER);
        let desc_rsp = SimpleDescRsp {
            status:               ZdpStatus::Success,
            nwk_addr_of_interest: TARGET_SHORT,
            simple_descriptor:    Some(remote),
        };
        let mut desc_body = [0_u8; 64];
        let desc_len = assert_ok!(desc_rsp.serialize(&mut desc_body));
        let desc_payload = assert_some!(desc_body.get(..desc_len));
        assert!(deliver_zdp_response(&mut bdb, TARGET_SHORT, SIMPLE_DESC_RSP, desc_tsn, desc_payload));

        assert!(block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.fb_stage, FbStage::Idle);
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success);

        let entries = bdb.zdo().aps().binding_table().entries();
        assert_eq!(entries.len(), 1);
        let entry = assert_some!(entries.first());
        assert_eq!(entry.src_addr, LOCAL_IEEE);
        assert_eq!(entry.src_endpoint, LOCAL_EP);
        assert_eq!(entry.cluster_id, ON_OFF_CLUSTER);
        assert_eq!(entry.dst, BindingDst::Unicast { dst_addr: TARGET_IEEE, dst_endpoint: TARGET_EP });
    }

    #[test]
    fn local_input_matching_remote_output_creates_reverse_unicast_binding() {
        let mut bdb = fb_ready_bdb_with_clusters(&[ON_OFF_CLUSTER], &[]);
        bdb.fb_initiator_endpoint = LOCAL_EP;
        bdb.fb_current_ieee = Some(TARGET_IEEE);
        let target = FbTarget { endpoint: TARGET_EP, short: TARGET_SHORT };
        let remote = remote_desc_with_output(TARGET_EP, PROFILE_HA, ON_OFF_CLUSTER);

        assert_eq!(block_on(bdb.process_descriptor(target, &remote)), Ok(1));
        let entries = bdb.zdo().aps().binding_table().entries();
        assert_eq!(entries.len(), 1);
        let entry = assert_some!(entries.first());
        assert_eq!(entry.dst, BindingDst::Unicast { dst_addr: TARGET_IEEE, dst_endpoint: TARGET_EP });
        assert_eq!(entry.cluster_id, ON_OFF_CLUSTER);
    }

    #[test]
    fn zero_ieee_address_response_is_rejected_without_creating_a_binding() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert!(!block_on(bdb.tick_finding_binding(0)));

        let slot = assert_some!(bdb.fb_stage.pending_slot());
        let tsn = assert_some!(bdb.zdo().pending_tsn(slot));
        let response = IeeeAddrRsp {
            status:         ZdpStatus::Success,
            ieee_addr:      [0_u8; 8],
            nwk_addr:       TARGET_SHORT,
            num_assoc_dev:  0,
            start_index:    0,
            assoc_dev_list: heapless::Vec::new(),
        };
        let mut body = [0_u8; 32];
        let len = assert_ok!(response.serialize(&mut body));
        assert!(deliver_zdp_response(&mut bdb, TARGET_SHORT, IEEE_ADDR_RSP, tsn, assert_some!(body.get(..len))));

        assert!(block_on(bdb.tick_finding_binding(0)));
        assert!(bdb.zdo().aps().binding_table().is_empty());
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success);
    }

    #[test]
    fn repeated_identify_responses_for_the_same_target_are_deduplicated() {
        let mut bdb = fb_ready_bdb();
        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));

        let other = ShortAddress(0x9999);
        for response in [(TARGET_SHORT.0, TARGET_EP), (TARGET_SHORT.0, TARGET_EP), (TARGET_SHORT.0, TARGET_EP)] {
            assert_eq!(bdb.fb_identify_responses.push(response), Ok(()));
        }
        assert_eq!(bdb.fb_identify_responses.push((other.0, TARGET_EP)), Ok(()));

        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));

        // The first unique target is already popped into `fb_current`; only
        // the second distinct target remains queued — the three duplicate
        // reports of the first target must not appear three times.
        assert_eq!(bdb.fb_current, Some(FbTarget { endpoint: TARGET_EP, short: TARGET_SHORT }));
        assert_eq!(bdb.fb_targets.len(), 1);
        assert_eq!(bdb.fb_targets.first(), Some(&FbTarget { endpoint: TARGET_EP, short: other }));
    }

    #[test]
    fn group_binding_sends_groups_add_group_to_the_respondent_endpoint() {
        const GROUP_ID: u16 = 0x1234;
        let mut bdb = fb_ready_bdb();
        bdb.attributes_mut().commissioning_group_id = GROUP_ID;

        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert!(!block_on(bdb.tick_finding_binding(0))); // skip IEEE resolution
        assert!(bdb.zdo().nwk().mac().tx_history().is_empty());
        assert!(!block_on(bdb.tick_finding_binding(0))); // send Simple_Desc_req

        let desc_slot = assert_some!(bdb.fb_stage.pending_slot());
        let tsn = assert_some!(bdb.zdo().pending_tsn(desc_slot));
        let remote = remote_desc_with_input(TARGET_EP, PROFILE_HA, ON_OFF_CLUSTER);
        let desc_rsp = SimpleDescRsp {
            status:               ZdpStatus::Success,
            nwk_addr_of_interest: TARGET_SHORT,
            simple_descriptor:    Some(remote),
        };
        let mut body = [0_u8; 64];
        let len = assert_ok!(desc_rsp.serialize(&mut body));
        deliver_zdp_response(&mut bdb, TARGET_SHORT, SIMPLE_DESC_RSP, tsn, assert_some!(body.get(..len)));
        bdb.zdo_mut().aps_mut().nwk_mut().mac_mut().clear_tx_history();
        assert!(block_on(bdb.tick_finding_binding(0)));

        // A group binding entry must have been created ...
        let entries = bdb.zdo().aps().binding_table().entries();
        assert!(
            entries.iter().any(|entry| entry.dst == BindingDst::Group(GROUP_ID) && entry.cluster_id == ON_OFF_CLUSTER),
            "expected a group binding entry for group 0x{GROUP_ID:04X}"
        );
        assert_eq!(entries.len(), 1);

        // ... and exactly one Groups Add Group command must have been unicast
        // to the respondent endpoint, using its profile and our real
        // initiator endpoint as source.
        assert_eq!(bdb.zdo().nwk().mac().tx_history().len(), 1);
        let (dst, aps_header, zcl) = assert_some!(parsed_frame(&bdb, 0));
        assert_eq!(dst, TARGET_SHORT);
        assert_eq!(aps_header.dst_endpoint, Some(TARGET_EP));
        assert_eq!(aps_header.src_endpoint, Some(LOCAL_EP));
        assert_eq!(aps_header.profile_id, Some(PROFILE_HA));
        assert_eq!(aps_header.cluster_id, Some(CLUSTER_GROUPS));
        assert!(aps_header.frame_control.ack_request);
        assert_eq!(zcl.get(2), Some(&CMD_ADD_GROUP.0));
        assert_eq!(zcl.get(3..5), Some(GROUP_ID.to_le_bytes().as_slice()));
    }

    #[test]
    fn binding_table_full_terminates_with_binding_table_full() {
        const OVERFLOW_CLUSTER: u16 = 0x00AA;
        let mut bdb = fb_ready_bdb_with_output_clusters(&[ON_OFF_CLUSTER, OVERFLOW_CLUSTER]);
        // Fill the binding table completely with unrelated entries.
        for cluster in (0_u16..).take(MAX_BINDING_ENTRIES) {
            let entry = BindingEntry::unicast(LOCAL_IEEE, LOCAL_EP, cluster, [0xCC; 8], 9);
            assert_eq!(
                bdb.zdo_mut().aps_mut().binding_table_mut().add(entry),
                Ok(()),
                "table must accept entries up to capacity"
            );
        }
        assert!(bdb.zdo().aps().binding_table().is_full());

        assert_eq!(block_on(bdb.finding_binding_initiator(LOCAL_EP)), Ok(()));
        make_target_routable_without_cached_ieee(&mut bdb);
        assert_eq!(bdb.fb_identify_responses.push((TARGET_SHORT.0, TARGET_EP)), Ok(()));
        assert!(!block_on(bdb.tick_finding_binding(FB_WINDOW_SECONDS)));
        assert!(!block_on(bdb.tick_finding_binding(0))); // send IEEE_addr_req

        let ieee_slot = assert_some!(bdb.fb_stage.pending_slot());
        let ieee_tsn = assert_some!(bdb.zdo().pending_tsn(ieee_slot));
        let ieee_rsp = IeeeAddrRsp {
            status:         ZdpStatus::Success,
            ieee_addr:      TARGET_IEEE,
            nwk_addr:       TARGET_SHORT,
            num_assoc_dev:  0,
            start_index:    0,
            assoc_dev_list: heapless::Vec::new(),
        };
        let mut ieee_body = [0_u8; 32];
        let ieee_len = assert_ok!(ieee_rsp.serialize(&mut ieee_body));
        deliver_zdp_response(&mut bdb, TARGET_SHORT, IEEE_ADDR_RSP, ieee_tsn, assert_some!(ieee_body.get(..ieee_len)));
        assert!(!block_on(bdb.tick_finding_binding(0))); // -> RequestSimpleDesc
        assert!(!block_on(bdb.tick_finding_binding(0))); // send Simple_Desc_req

        let desc_slot = assert_some!(bdb.fb_stage.pending_slot());
        let desc_tsn = assert_some!(bdb.zdo().pending_tsn(desc_slot));
        let remote = remote_desc_with_input(TARGET_EP, PROFILE_HA, OVERFLOW_CLUSTER);
        let desc_rsp = SimpleDescRsp {
            status:               ZdpStatus::Success,
            nwk_addr_of_interest: TARGET_SHORT,
            simple_descriptor:    Some(remote),
        };
        let mut desc_body = [0_u8; 64];
        let desc_len = assert_ok!(desc_rsp.serialize(&mut desc_body));
        deliver_zdp_response(
            &mut bdb,
            TARGET_SHORT,
            SIMPLE_DESC_RSP,
            desc_tsn,
            assert_some!(desc_body.get(..desc_len)),
        );

        assert!(block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.fb_stage, FbStage::Idle);
        assert!(bdb.fb_targets.is_empty());
        assert!(bdb.fb_current.is_none());
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::BindingTableFull);
    }

    #[test]
    fn target_completion_follows_identify_time_application() {
        let mut bdb = fb_ready_bdb_with_clusters(&[CLUSTER_IDENTIFY], &[ON_OFF_CLUSTER]);

        assert_eq!(block_on(bdb.finding_binding_target(LOCAL_EP)), Ok(()));
        assert_eq!(bdb.fb_target_request, Some((LOCAL_EP, BDB_MIN_COMMISSIONING_TIME)));
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::InProgress);

        // Elapsed time alone cannot complete target commissioning: the ZCL
        // Identify cluster owns that timer, and the write is still pending.
        assert!(!block_on(bdb.tick_finding_binding(BDB_MIN_COMMISSIONING_TIME)));
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::InProgress);

        // Consuming the request models a successful IdentifyTime write by the
        // runtime. BDB completes immediately instead of running a shadow timer.
        assert!(bdb.fb_target_request.take().is_some());
        assert!(block_on(bdb.tick_finding_binding(0)));
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::Success);
        assert!(bdb.fb_target_remaining.is_none());
    }

    #[test]
    fn target_rejects_an_endpoint_without_an_identify_server() {
        let mut bdb = fb_ready_bdb();

        assert_eq!(block_on(bdb.finding_binding_target(LOCAL_EP)), Err(BdbStatus::NotPermitted));
        assert!(bdb.fb_target_request.is_none());
        assert_eq!(bdb.attributes().commissioning_status, BdbCommissioningStatus::NotPermitted);
    }
}
