//! NLME — NWK Layer Management Entity.
//!
//! Implements all NWK management primitives:
//! - NLME-NETWORK-DISCOVERY — find available networks
//! - NLME-NETWORK-FORMATION — create a new PAN (coordinator)
//! - NLME-JOIN — join a network (association or rejoin)
//! - NLME-LEAVE — leave the network
//! - NLME-PERMIT-JOINING — open/close joining
//! - NLME-START-ROUTER — start routing (router)
//! - NLME-ED-SCAN — energy detection scan
//! - NLME-RESET — reset NWK layer

use crate::{
    DeviceType,
    NwkLayer,
    NwkStatus,
    frames::{ED_TIMEOUT_ENUM_DEFAULT, LeaveCommand, NwkCommandId, NwkFrameControl, NwkFrameType, NwkHeader},
    indirect,
    neighbor::{self, Relationship, link_cost_from_lqi},
    nib::Nib,
    nwk_commands::mac_refused,
    security::{self, NwkReplayCounter, NwkSecurityHeader, ReplayAdmission},
};
use zigbee_crypto::key_fingerprint;
use zigbee_mac::{
    AddressMode,
    MacDriver,
    MacError,
    McpsDataRequest,
    TxOptions,
    pib,
    primitives::{
        AssociationStatus,
        CapabilityInfo,
        DisassociateReason,
        MlmeAssociateRequest,
        MlmeDisassociateRequest,
        MlmeScanConfirm,
        MlmeScanRequest,
        MlmeStartRequest,
        PanDescriptor,
        ScanType,
    },
};
use zigbee_types::{ChannelMask, IeeeAddress, MacAddress, PanId, ShortAddress};

/// Highest link cost that R22 §3.6.1.4.1/§3.6.1.4.2 accept for a prospective
/// parent.
///
/// Link costs are derived from beacon LQI via
/// [`link_cost_from_lqi`] and run from `1`
/// (best) to `7` (worst); anything above this bound is not usable as a parent.
pub const MAX_PARENT_LINK_COST: u8 = 3;
/// How long a device waits for the Rejoin Response: `aResponseWaitTime`,
/// about 492 ms at 2.4 GHz.
const REJOIN_RESPONSE_WAIT_US: u32 = 491_520;
/// Interval at which a sleepy end device polls the prospective parent for
/// its Rejoin Response.
const REJOIN_SLEEPY_POLL_INTERVAL_US: u32 = 50_000;
/// Upper bound on the frames received or polled for while waiting for the
/// Rejoin Response.
const MAX_REJOIN_RX_ATTEMPTS: usize = 64;
/// Highest link cost a valid link can have.
const WORST_LINK_COST: u8 = 7;

/// Network descriptor — result of network discovery.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NetworkDescriptor {
    /// Beacon order of the network.
    pub beacon_order:        u8,
    /// Network depth of the beacon sender (from Zigbee beacon payload).
    pub depth:               u8,
    /// Whether the beacon sender accepts end-device children.
    pub end_device_capacity: bool,
    /// Extended PAN ID of the network.
    pub extended_pan_id:     IeeeAddress,
    /// Channel the network operates on.
    pub logical_channel:     u8,
    /// LQI to the coordinator/router.
    pub lqi:                 u8,
    /// PAN ID of the network.
    pub pan_id:              PanId,
    /// Whether the beacon sender permits association.
    pub permit_joining:      bool,
    /// Short address of the beacon sender (coordinator or router).
    pub router_address:      ShortAddress,
    /// Whether the beacon sender accepts router children.
    pub router_capacity:     bool,
    /// Zigbee stack profile of the network.
    pub stack_profile:       u8,
    /// Superframe order of the network.
    pub superframe_order:    u8,
    /// `nwkUpdateId` advertised by the beacon sender.
    pub update_id:           u8,
    /// Zigbee protocol version of the network.
    pub zigbee_version:      u8,
}

impl From<&PanDescriptor> for NetworkDescriptor {
    #[inline]
    fn from(pd: &PanDescriptor) -> Self {
        // An extended coordinator address leaves the router address unknown.
        let router_address =
            if let MacAddress::Short(_, addr) = pd.coord_address { addr } else { ShortAddress::BROADCAST };
        Self {
            beacon_order: pd.superframe_spec.beacon_order,
            depth: pd.zigbee_beacon.device_depth,
            end_device_capacity: pd.zigbee_beacon.end_device_capacity,
            extended_pan_id: pd.zigbee_beacon.extended_pan_id,
            logical_channel: pd.channel,
            lqi: pd.lqi,
            pan_id: pd.coord_address.pan_id(),
            permit_joining: pd.superframe_spec.association_permit,
            router_address,
            router_capacity: pd.zigbee_beacon.router_capacity,
            stack_profile: pd.zigbee_beacon.stack_profile,
            superframe_order: pd.superframe_spec.superframe_order,
            update_id: pd.zigbee_beacon.update_id,
            zigbee_version: pd.zigbee_beacon.protocol_version,
        }
    }
}

/// R22 rejoin parent-candidate eligibility and ordering (§3.6.1.4.2, which
/// reuses the association procedure of §3.6.1.4.1 with MAC association
/// replaced by the NWK Rejoin Request/Response exchange).
///
/// The normative filter after the scan keeps a candidate only when it
///
/// - belongs to the network we are rejoining (`nwkExtendedPANID`);
/// - advertises capacity **for the device type being requested** —
///   `router_capacity` when rejoining as a router, `end_device_capacity` when
///   rejoining as an end device;
/// - carries an `nwkUpdateId` that is not older than the one we hold
///   (wrap-aware serial-number comparison, §3.6.1.4.1) and, among the
///   candidates that survive the above, is the **most recent** one seen in this
///   scan;
/// - has a link cost of at most [`MAX_PARENT_LINK_COST`].
///
/// Of the resulting suitable parents the normative choice is the one at
/// **minimum depth**. Everything below depth in [`Self::precedes`] is an
/// implementation tie-break, chosen only to make selection deterministic.
///
/// Unlike association, rejoin deliberately does **not** require
/// `permit_joining`: §3.6.1.4.2 explicitly allows a rejoin into a closed
/// network. Capacity, however, is still required by the same text.
///
/// # Unknown local update state
///
/// The staleness comparison is only defined against a *known-good* local
/// `nwkUpdateId` (see [`Nib::nwk_update_id`](crate::nib::Nib::nwk_update_id)).
/// A device that has never held authoritative update state — factory-new, or
/// restored from a record that predates the item — carries
/// [`None`] here. In that case no candidate is rejected as stale; the scan's
/// most recent update ID is still narrowed down to a single deterministic
/// value, and a successful rejoin makes it authoritative.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RejoinParentCriteria {
    /// Device type we are requesting to rejoin as. Selects which beacon
    /// capacity bit a candidate must advertise.
    pub device_type:        DeviceType,
    /// Extended PAN ID of the network we are rejoining (`nwkExtendedPANID`).
    pub extended_pan_id:    IeeeAddress,
    /// Highest link cost accepted by the current selection pass. Starts at
    /// [`MAX_PARENT_LINK_COST`]; only [`Self::select`]'s poor-link fallback
    /// raises it.
    pub max_link_cost:      u8,
    /// Our own `nwkUpdateId` when it is known-good; candidates older than it
    /// are stale. `None` when this device holds no authoritative update state,
    /// which disables the staleness gate rather than defaulting it to `0`.
    pub nwk_update_id:      Option<u8>,
    /// When no candidate meets [`MAX_PARENT_LINK_COST`], retry the selection
    /// accepting any valid link cost (1..=7), still ranked by depth then cost.
    ///
    /// This is an implementation recovery policy, not R22 text: association
    /// (§3.6.1.4.1) on this stack applies no link-cost gate either, and a
    /// device whose only reachable parents are marginal is better served by a
    /// poor parent than by staying orphaned. Every other R22 gate (network,
    /// capacity, update id) still applies. Enabled by default.
    pub poor_link_fallback: bool,
    /// Parent we were attached to. Implementation tie-break only.
    pub previous_parent:    Option<ShortAddress>,
}

impl RejoinParentCriteria {
    /// Distance of `candidate`'s network update state ahead of ours, when ours
    /// is known.
    ///
    /// Only meaningful for base-eligible candidates, where it is bounded by
    /// `127` and therefore a totally ordered freshness key (larger is
    /// fresher) even across a wrap of the 8-bit serial number. `None` when the
    /// local update state is unknown, where no such total order exists; see
    /// [`Self::most_recent_update_id`].
    #[inline]
    #[must_use = "the distance is the only result"]
    pub const fn freshness(&self, candidate: &NetworkDescriptor) -> Option<u8> {
        self.nwk_update_id.map(const |local| candidate.update_id.wrapping_sub(local))
    }

    /// Whether `candidate` advertises capacity for the requested device type.
    ///
    /// A coordinator does not rejoin; should one ever be configured this way
    /// it is an FFD and is checked against the router capacity bit.
    #[inline]
    #[must_use = "the check is the only result"]
    pub const fn has_required_capacity(&self, candidate: &NetworkDescriptor) -> bool {
        match self.device_type {
            DeviceType::EndDevice => candidate.end_device_capacity,
            DeviceType::Router | DeviceType::Coordinator => candidate.router_capacity,
        }
    }

    /// Per-candidate ("base") eligibility: everything R22 requires that can be
    /// decided from a single beacon without seeing the rest of the scan.
    ///
    /// Network identity, capacity for the requested device type, a
    /// non-stale `nwkUpdateId` (only enforced when ours is known) and a usable
    /// link cost. The "most recent update ID in the scan" rule is *not* part
    /// of this; see [`Self::is_suitable`].
    #[inline]
    #[must_use = "the check is the only result"]
    pub const fn is_base_eligible(&self, candidate: &NetworkDescriptor) -> bool {
        candidate.extended_pan_id == self.extended_pan_id
            && self.has_required_capacity(candidate)
            && self.update_id_is_acceptable(candidate)
            && self.link_cost(candidate).is_some()
    }

    /// Whether `candidate` is a suitable rejoin parent, given the most recent
    /// update ID discovered in the same scan.
    ///
    /// Base-eligible candidates that carry an older (but still non-stale)
    /// update ID are excluded: R22 keeps only the most recent one.
    #[inline]
    #[must_use = "the check is the only result"]
    pub const fn is_suitable(&self, candidate: &NetworkDescriptor, most_recent_update_id: u8) -> bool {
        self.is_base_eligible(candidate) && candidate.update_id == most_recent_update_id
    }

    /// Link cost of `candidate`, or `None` when it is invalid or unusable.
    ///
    /// A cost of `0` is invalid (link costs start at `1`) and a cost above
    /// [`Self::max_link_cost`] (normally [`MAX_PARENT_LINK_COST`]) is too poor
    /// to parent us.
    #[inline]
    #[must_use = "the cost is the only result"]
    pub const fn link_cost(&self, candidate: &NetworkDescriptor) -> Option<u8> {
        let cost = link_cost_from_lqi(candidate.lqi);
        if cost == 0 || cost > self.max_link_cost {
            return None;
        }
        Some(cost)
    }

    /// The single most recent `nwkUpdateId` advertised by a base-eligible
    /// candidate in `networks`, or `None` when there is no such candidate.
    ///
    /// With a known local update state, freshness is the wrap-aware distance
    /// ahead of it, which is bounded by `127` for base-eligible candidates, so
    /// the maximum is well defined and deterministic even across a wrap.
    ///
    /// With an unknown local update state there is no reference point and
    /// therefore no total order — serial-number comparison is not transitive
    /// over an arbitrary set. The result is instead the fixed point of a
    /// left-to-right fold that only ever moves forward: the first base-eligible
    /// candidate in discovery order seeds the answer, and a later candidate
    /// replaces it only when it is strictly newer under
    /// [`nwk_update_id_is_newer`]. Older and ambiguous (half-window) values
    /// leave the answer untouched, so discovery order breaks every tie and the
    /// outcome is deterministic for a given scan.
    #[inline]
    #[must_use = "the update ID is the only result"]
    pub fn most_recent_update_id(&self, networks: &[NetworkDescriptor]) -> Option<u8> {
        let mut eligible = networks.iter().filter(|candidate| self.is_base_eligible(candidate));

        if let Some(local) = self.nwk_update_id {
            eligible
                .filter_map(|candidate| self.freshness(candidate))
                .max()
                .map(|freshness| local.wrapping_add(freshness))
        } else {
            let mut most_recent = eligible.next()?.update_id;
            for candidate in eligible {
                if nwk_update_id_is_newer(candidate.update_id, most_recent) {
                    most_recent = candidate.update_id;
                }
            }
            Some(most_recent)
        }
    }

    /// Criteria for rejoining `extended_pan_id` as `device_type` while holding
    /// the network update state `nwk_update_id`.
    ///
    /// Pass `None` for `nwk_update_id` when the local update state is not
    /// known-good; pass the value from
    /// [`Nib::nwk_update_id`](crate::nib::Nib::nwk_update_id) otherwise.
    #[inline]
    #[must_use = "criteria do nothing until candidates are checked against them"]
    pub const fn new(extended_pan_id: IeeeAddress, nwk_update_id: Option<u8>, device_type: DeviceType) -> Self {
        Self {
            device_type,
            extended_pan_id,
            max_link_cost: MAX_PARENT_LINK_COST,
            nwk_update_id,
            poor_link_fallback: true,
            previous_parent: None,
        }
    }

    /// Strict ordering used to rank candidates: `true` when `candidate`
    /// outranks `other`.
    ///
    /// Normative part:
    /// 1. suitable candidates before unsuitable ones;
    /// 2. **minimum depth** — the only preference R22 states among suitable
    ///    parents.
    ///
    /// Implementation tie-breaks, applied only at equal depth to keep the
    /// attempt order deterministic:
    /// 3. lower link cost;
    /// 4. the previous parent, when configured;
    /// 5. discovery order (the sort is stable).
    #[inline]
    #[must_use = "the ordering is the only result"]
    pub fn precedes(
        &self,
        candidate: &NetworkDescriptor,
        other: &NetworkDescriptor,
        most_recent_update_id: u8,
    ) -> bool {
        let candidate_suitable = self.is_suitable(candidate, most_recent_update_id);
        if candidate_suitable != self.is_suitable(other, most_recent_update_id) {
            return candidate_suitable;
        }
        if !candidate_suitable {
            return false;
        }

        // Normative: minimum depth wins.
        if candidate.depth != other.depth {
            return candidate.depth < other.depth;
        }

        // Implementation tie-breaks below this line.
        let candidate_cost = self.link_cost(candidate).unwrap_or(u8::MAX);
        let other_cost = self.link_cost(other).unwrap_or(u8::MAX);
        if candidate_cost != other_cost {
            return candidate_cost < other_cost;
        }

        self.previous_parent
            .is_some_and(|previous| candidate.router_address == previous && other.router_address != previous)
    }

    /// Order `networks` in place and return how many leading entries are
    /// suitable rejoin parents.
    ///
    /// Unsuitable entries are kept at the tail in discovery order rather than
    /// dropped, so callers can still report them as diagnostics.
    ///
    /// When no candidate is suitable at [`MAX_PARENT_LINK_COST`] and
    /// [`Self::poor_link_fallback`] is set, a second pass accepts any valid
    /// link cost.
    #[inline]
    pub fn select(&self, networks: &mut [NetworkDescriptor]) -> usize {
        let suitable = self.select_pass(networks);
        if suitable == 0 && self.poor_link_fallback && self.max_link_cost < WORST_LINK_COST {
            return Self { max_link_cost: WORST_LINK_COST, ..*self }.select_pass(networks);
        }
        suitable
    }

    /// One pass of [`Self::select`] at the current [`Self::max_link_cost`].
    fn select_pass(&self, networks: &mut [NetworkDescriptor]) -> usize {
        let Some(most_recent_update_id) = self.most_recent_update_id(networks) else {
            return 0;
        };
        sort_network_descriptors_by(networks, |candidate, other| {
            self.precedes(candidate, other, most_recent_update_id)
        });
        networks.iter().position(|network| !self.is_suitable(network, most_recent_update_id)).unwrap_or(networks.len())
    }

    /// Whether `candidate`'s advertised `nwkUpdateId` is not older than ours.
    ///
    /// Always `true` when the local update state is unknown: without a
    /// reference there is no defensible way to call a candidate stale, and
    /// rejecting on a fabricated reference of `0` would strand the device.
    #[inline]
    #[must_use = "the check is the only result"]
    pub const fn update_id_is_acceptable(&self, candidate: &NetworkDescriptor) -> bool {
        self.nwk_update_id.is_none_or(const |local| nwk_update_id_is_current(candidate.update_id, local))
    }

    /// Enable or disable the poor-link fallback of [`Self::select`].
    #[inline]
    #[must_use = "the changed criteria are returned, not stored"]
    pub const fn with_poor_link_fallback(mut self, enabled: bool) -> Self {
        self.poor_link_fallback = enabled;
        self
    }

    /// Prefer `parent` when every other criterion ties.
    ///
    /// This is an implementation tie-break, not a normative priority.
    #[inline]
    #[must_use = "the changed criteria are returned, not stored"]
    pub const fn with_previous_parent(mut self, parent: ShortAddress) -> Self {
        self.previous_parent = Some(parent);
        self
    }
}

/// Join method.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum JoinMethod {
    /// MAC-level association (normal first join).
    Association,
    /// Direct join (coordinator adds device without association).
    Direct,
    /// NWK rejoin using network key (after losing parent).
    Rejoin,
    /// Unsecured NWK rejoin followed by centralized Trust Center authorization.
    TrustCenterRejoin,
}

/// NLME management primitive implementations.
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Count a rejoin attempt through `network` and refuse a candidate that
    /// fails the per-candidate R22 rules.
    fn admit_rejoin_candidate(&mut self, network: &NetworkDescriptor) -> Result<(), NwkStatus> {
        self.rejoin_diagnostics.stage = 1;
        self.rejoin_diagnostics.candidate_attempts = self.rejoin_diagnostics.candidate_attempts.saturating_add(1);
        self.rejoin_diagnostics.last_parent = network.router_address.get();

        // R22 §3.6.1.4.1/§3.6.1.4.2 — never rejoin through a candidate that is
        // on another network, does not advertise capacity for our device type,
        // advertises a stale nwkUpdateId, or has an unusable link cost.
        //
        // The staleness part of that gate only applies when our own update
        // state is known-good; `RejoinParentCriteria` carries that validity,
        // so an unknown local state skips the comparison here exactly as it
        // does in whole-scan selection.
        //
        // This is the mechanical, per-candidate part of the rule only. The
        // "most recent update ID in the scan" and the minimum-depth preference
        // are policy over the whole discovery result and cannot be decided
        // here; callers rank candidates with `select_rejoin_parents` first.
        let criteria = self.rejoin_parent_criteria();
        if criteria.is_base_eligible(network) {
            return Ok(());
        }
        match criteria.nwk_update_id {
            Some(local) => log::warn!(
                "[NWK] Rejoin candidate 0x{:04X} rejected: update_id={} (local {}) lqi={} router_cap={} ed_cap={}",
                network.router_address.get(),
                network.update_id,
                local,
                network.lqi,
                network.router_capacity,
                network.end_device_capacity,
            ),
            None => log::warn!(
                "[NWK] Rejoin candidate 0x{:04X} rejected: update_id={} (local unknown) lqi={} router_cap={} \
                 ed_cap={}",
                network.router_address.get(),
                network.update_id,
                network.lqi,
                network.router_capacity,
                network.end_device_capacity,
            ),
        }
        self.rejoin_diagnostics.last_status = u8::from(NwkStatus::InvalidRequest);
        Err(NwkStatus::InvalidRequest)
    }

    /// Act on a Rejoin Response `command` from the parent `parent`
    /// (`parent_ieee`): adopt the network address it assigns, or report its
    /// refusal. `None` when `command` is no Rejoin Response.
    async fn conclude_rejoin(
        &mut self,
        network: &NetworkDescriptor,
        parent: ShortAddress,
        parent_ieee: IeeeAddress,
        command: &[u8],
    ) -> Option<Result<ShortAddress, NwkStatus>> {
        // Rejoin Response: cmd_id(0x07) + new_short_addr(2) + rejoin_status(1)
        let [command_id, address_low, address_high, rejoin_status, ..] = *command else {
            return None;
        };
        if command_id != u8::from(NwkCommandId::RejoinResponse) {
            return None;
        }
        let new_addr = u16::from_le_bytes([address_low, address_high]);
        if rejoin_status != 0x00 || !(0x0001..=0xFFF7).contains(&new_addr) {
            self.rejoin_diagnostics.stage = 6;
            self.rejoin_diagnostics.last_status = rejoin_status;
            log::warn!("[NWK] Rejoin rejected (status=0x{rejoin_status:02X})");
            return Some(Err(NwkStatus::NotPermitted));
        }

        self.rejoin_diagnostics.stage = 5;
        self.rejoin_diagnostics.last_status = 0;
        log::info!("[NWK] Rejoin accepted, new addr=0x{new_addr:04X}");
        self.nib.network_address = ShortAddress::new(new_addr);
        // Refresh parent address to the sender of the rejoin response
        self.nib.parent_address = parent;
        // Authoritative parent assignment — renegotiate the R22 End Device
        // Timeout with the parent that accepted us.
        self.nib.reset_end_device_timeout_negotiation();
        self.nib.extended_pan_id = network.extended_pan_id;
        self.nib.pan_id = network.pan_id;
        self.nib.logical_channel = network.logical_channel;
        // The parent accepted the rejoin, so the update state we rejoined
        // against is now authoritative — including the case where we started
        // from an unknown local state and picked this candidate's ID by
        // discovery order.
        self.nib.set_nwk_update_id(network.update_id);
        // Update depth from beacon (parent depth + 1)
        self.nib.depth = network.depth.saturating_add(1);
        self.set_pib_best_effort(
            pib::Attribute::MacShortAddress,
            pib::Value::ShortAddress(ShortAddress::new(new_addr)),
        )
        .await;
        self.set_pib_best_effort(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(parent)).await;
        self.set_pib_best_effort(pib::Attribute::MacAssociatedPanCoord, pib::Value::Bool(true)).await;
        // Update parent neighbor entry
        self.record_parent(parent_entry(network, parent, parent_ieee));
        self.joined = true;
        Some(Ok(ShortAddress::new(new_addr)))
    }

    /// Decrypt and replay-check the secured Rejoin Response `data` (its NWK
    /// header is `consumed` bytes long) from the prospective parent
    /// `parent_ieee`, committing its frame counter through `replay_commit`
    /// before it is accepted. `None` for a frame that must be ignored.
    fn decrypt_rejoin_response(
        &mut self,
        data: &[u8],
        consumed: usize,
        parent_ieee: IeeeAddress,
        attempt: usize,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) -> Option<heapless::Vec<u8, 128>> {
        let after_hdr = data.get(consumed..)?;
        let Some((sec_hdr, sec_consumed)) = NwkSecurityHeader::parse(after_hdr) else {
            log::warn!("[NWK] Rejoin RX #{attempt}: bad security header");
            return None;
        };
        if sec_hdr.source_address != parent_ieee
            || self.incoming_replay_admission(
                sec_hdr.source_address,
                sec_hdr.key_seq_number,
                sec_hdr.frame_counter,
                Some(&parent_ieee),
            ) != ReplayAdmission::Fresh
        {
            log::warn!("[NWK] Rejoin RX #{}: replay or source mismatch (fc={})", attempt, sec_hdr.frame_counter);
            return None;
        }
        let Some(key) = self.security.key_by_seq(sec_hdr.key_seq_number).map(|entry| entry.key) else {
            log::warn!("[NWK] Rejoin RX #{}: unknown key seq {}", attempt, sec_hdr.key_seq_number);
            return None;
        };
        // AAD must use ACTUAL security level (5), not OTA value (0). Patch the
        // security control byte (first byte after NWK header).
        let mut aad_buf = [0_u8; 64];
        let copy_len = consumed.saturating_add(sec_consumed).min(aad_buf.len());
        if let (Some(aad), Some(received)) = (aad_buf.get_mut(..copy_len), data.get(..copy_len)) {
            aad.copy_from_slice(received);
        }
        if let Some(security_control) = aad_buf.get_mut(consumed) {
            *security_control = (*security_control & !0x07) | 0x05;
        }
        let Some(plaintext) = self.security.decrypt_with(
            &mut self.mac,
            aad_buf.get(..copy_len)?,
            after_hdr.get(sec_consumed..)?,
            &key,
            &sec_hdr,
        ) else {
            log::warn!("[NWK] Rejoin RX #{}: decrypt failed (fc={})", attempt, sec_hdr.frame_counter);
            return None;
        };
        let replay = NwkReplayCounter {
            counter:         sec_hdr.frame_counter,
            key_fingerprint: key_fingerprint(&key),
            key_sequence:    sec_hdr.key_seq_number,
            source:          sec_hdr.source_address,
        };
        if !replay_commit(replay) {
            log::error!("[NWK] Rejoin RX #{attempt}: durable replay commit failed");
            return None;
        }
        if !self.commit_replay_floor(replay, Some(&parent_ieee)) {
            return None;
        }
        Some(plaintext)
    }

    /// Reset the NWK state that belongs to the network being left; a final
    /// leave (`rejoin` false) also forgets the network itself.
    fn finish_leave(&mut self, rejoin: bool) {
        self.joined = false;
        self.neighbors.reset();
        self.address_map.clear();
        self.routing.clear();
        self.source_route_table.clear();
        // Conflict work belongs to the network being left: an address-conflict
        // announcement names an address this device no longer holds, and a
        // deferred PAN identifier switch would retune the radio away from
        // whatever network it joins next (R22 §3.6.1.9.3, §3.6.1.13.3).
        self.pending_conflicts.clear();
        #[cfg(feature = "router")]
        {
            self.broadcast_tx.clear();
            self.retries.clear();
            self.route_waits.clear();
            self.stray_pollers.clear();
            self.held_broadcast = None;
        };
        self.pending_pan_id_update = None;
        self.pending_channel_change = None;
        self.pending_pan_id_broadcast = None;
        // Reports counted towards the PAN identifier threshold too; the
        // threshold itself is the application's and stays.
        self.pan_id_conflict_reports.restart();
        self.abort_lifecycle_persistence();
        self.nib.device_announce_pending = false;
        self.nib.parent_link_provisional = false;
        if !rejoin {
            self.nib.network_address = ShortAddress::new(0xFFFF);
            self.nib.pan_id = PanId::new(0xFFFF);
            self.nib.parent_address = ShortAddress::new(0xFFFF);
            self.nib.logical_channel = 0;
            self.nib.depth = 0;
            self.nib.extended_pan_id = [0_u8; 8];
            // We no longer belong to any network, so the update state we held
            // describes nothing. Clearing it (rather than leaving a stale
            // byte behind) keeps a later rejoin from filtering candidates
            // against a network we have left.
            self.nib.clear_nwk_update_id();
            self.security = security::Context::new();
            // The parent relationship is gone: no advertised keepalive method
            // survives a full leave.
            self.nib.reset_end_device_timeout_negotiation();
        }
    }

    /// Join by MAC association through the parent that sent the beacon of
    /// `network`.
    async fn join_via_association(&mut self, network: &NetworkDescriptor) -> Result<ShortAddress, NwkStatus> {
        // Check capacity
        let has_capacity = match self.device_type {
            DeviceType::Router => network.router_capacity,
            DeviceType::EndDevice => network.end_device_capacity,
            DeviceType::Coordinator => true,
        };
        if !has_capacity {
            return Err(NwkStatus::NotPermitted);
        }
        if !network.permit_joining {
            return Err(NwkStatus::NotPermitted);
        }

        // Build capability info. The requested receiver mode must not depend
        // on diagnostic features; sleepy devices can still obtain indirect
        // Transport-Key frames through MAC polling.
        let cap = zigbee_capability_info(self.device_type, self.rx_on_when_idle);

        // Perform MAC association
        let join_target =
            if network.router_address.get() == 0xFFFF { ShortAddress::COORDINATOR } else { network.router_address };
        let coord_addr = MacAddress::Short(network.pan_id, join_target);
        let result = self
            .mac
            .mlme_associate(MlmeAssociateRequest::new(cap, network.logical_channel, coord_addr))
            .await
            .map_err(
                |error| {
                    if error == MacError::NoAck { NwkStatus::NoNetworks } else { NwkStatus::StartupFailure }
                },
            )?;

        if result.status != AssociationStatus::Success {
            return Err(NwkStatus::NotPermitted);
        }

        // Update NIB with assigned address
        self.nib.network_address = result.short_address;
        self.nib.pan_id = network.pan_id;
        self.nib.logical_channel = network.logical_channel;
        self.nib.extended_pan_id = network.extended_pan_id;
        // A successful association is an authoritative statement of the
        // network's update state: adopt the parent's beacon value and mark it
        // known-good.
        self.nib.set_nwk_update_id(network.update_id);
        self.nib.stack_profile = network.stack_profile;
        self.nib.parent_address = join_target;
        // Authoritative parent assignment: the R22 End Device Timeout has to
        // be renegotiated with this parent before any of its keepalive
        // advertisements may be trusted again.
        self.nib.reset_end_device_timeout_negotiation();

        // Set macCoordShortAddress so MAC layer knows the parent for mlme_poll
        self.set_pib_best_effort(pib::Attribute::MacCoordShortAddress, pib::Value::ShortAddress(join_target)).await;

        // Set MAC PAN ID — critical for outgoing frames to have correct PAN
        self.set_pib_best_effort(pib::Attribute::MacPanId, pib::Value::PanId(network.pan_id)).await;

        // Set our MAC short address — needed for source addressing in TX frames
        self.set_pib_best_effort(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(result.short_address)).await;

        // Read our IEEE address
        if let Ok(pib::Value::ExtendedAddress(addr)) = self.mac.mlme_get(pib::Attribute::MacExtendedAddress).await {
            self.nib.ieee_address = addr;
        }

        // Set depth from beacon's device_depth + 1 (our depth is one hop deeper
        // than parent)
        self.nib.depth = network.depth.saturating_add(1);

        // Update MAC PIB
        self.set_pib_best_effort(pib::Attribute::MacRxOnWhenIdle, pib::Value::Bool(self.rx_on_when_idle)).await;

        // Add parent to neighbor table — use actual join target info
        // Try to get coordinator IEEE from MAC PIB (cached from association)
        let parent_ieee = match self.mac.mlme_get(pib::Attribute::MacCoordExtendedAddress).await {
            Ok(pib::Value::ExtendedAddress(addr)) => addr,
            // Will be updated when we receive a frame with source IEEE
            Ok(_) | Err(_) => [0; 8],
        };
        self.record_parent(parent_entry(network, join_target, parent_ieee));

        self.joined = true;

        log::info!(
            "[NWK] Joined PAN 0x{:04X} ch {} as 0x{:04X}",
            network.pan_id.get(),
            network.logical_channel,
            result.short_address.get()
        );

        Ok(result.short_address)
    }

    /// The replay-commit hook is *type-erased* here on purpose.
    ///
    /// Every caller supplies a different closure — the runtime's security
    /// journal commit, BDB's Trust Center rejoin hook, a test's volatile
    /// no-op — and a generic parameter would give each of them its own full
    /// copy of this rejoin state machine (~2.6 KiB per copy on Cortex-M,
    /// ~4.9 KiB on TC32). Rejoin is a cold path, so one indirect call per
    /// committed counter is a good trade for a single monomorphization.
    async fn join_via_rejoin(
        &mut self,
        network: &NetworkDescriptor,
        secured: bool,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) -> Result<ShortAddress, NwkStatus> {
        self.admit_rejoin_candidate(network)?;

        // A secured rejoin proves possession of the active NWK key. A Trust
        // Center rejoin deliberately sends the same command unsecured so a
        // centralized network can return the current key under the device's
        // APS link key.
        self.send_rejoin_request(network, secured).await?;
        self.rejoin_diagnostics.stage = 3;

        // A sleepy end device receives the Rejoin Response indirectly and
        // must poll the prospective parent during aResponseWaitTime
        // (approximately 492 ms at 2.4 GHz).
        let sleepy = self.device_type == DeviceType::EndDevice && !self.rx_on_when_idle;
        let response_wait_started = self.mac.monotonic_micros();
        let mut attempt = 0_usize;

        while attempt < MAX_REJOIN_RX_ATTEMPTS {
            let elapsed = self.mac.monotonic_micros().wrapping_sub(response_wait_started);
            if elapsed >= REJOIN_RESPONSE_WAIT_US {
                break;
            }
            let response_time_remaining = REJOIN_RESPONSE_WAIT_US.saturating_sub(elapsed);
            attempt = attempt.saturating_add(1);
            self.rejoin_diagnostics.poll_attempts = self.rejoin_diagnostics.poll_attempts.saturating_add(1);

            let frame = if sleepy {
                if let Ok(Some(frame)) = self.mac.mlme_poll_timeout(response_time_remaining).await {
                    frame
                } else {
                    let waited = self.mac.monotonic_micros().wrapping_sub(response_wait_started);
                    let remaining = REJOIN_RESPONSE_WAIT_US.saturating_sub(waited);
                    self.mac.delay_micros(REJOIN_SLEEPY_POLL_INTERVAL_US.min(remaining)).await;
                    continue;
                }
            } else {
                match self.mac.mcps_data_indication_timeout(response_time_remaining).await {
                    Ok(indication) => indication.payload,
                    Err(_) => break,
                }
            };
            self.rejoin_diagnostics.rx_frames = self.rejoin_diagnostics.rx_frames.saturating_add(1);

            let Some((parent, parent_ieee, command)) =
                self.rejoin_response_command(network, secured, frame.as_slice(), attempt, replay_commit)
            else {
                continue;
            };
            log::info!(
                "[NWK] Rejoin RX #{}: decrypted cmd_id=0x{:02X} len={}",
                attempt,
                command.first().copied().unwrap_or(0xFF),
                command.len()
            );
            if let Some(outcome) = self.conclude_rejoin(network, parent, parent_ieee, &command).await {
                return outcome;
            }
        }

        log::warn!("[NWK] Rejoin response not received after {attempt} attempts");
        self.rejoin_diagnostics.stage = 4;
        self.rejoin_diagnostics.last_status = u8::from(NwkStatus::NoNetworks);
        Err(NwkStatus::NoNetworks)
    }

    /// Check whether the parent is still reachable.
    ///
    /// Returns `false` if the parent entry is missing from the neighbor
    /// table or has an age value indicating staleness.
    #[inline]
    #[must_use = "the check is the only result"]
    pub fn nlme_check_parent_alive(&self) -> bool {
        self.joined && self.neighbors.parent().is_some_and(|entry| entry.age < 255)
    }

    /// Perform an energy-detection scan on the specified channels.
    ///
    /// Returns the scan result with energy readings per channel.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` when the MAC refuses the scan.
    #[inline]
    pub async fn nlme_ed_scan(
        &mut self,
        channel_mask: ChannelMask,
        scan_duration: u8,
    ) -> Result<MlmeScanConfirm, NwkStatus> {
        self.mac
            .mlme_scan(MlmeScanRequest::new(channel_mask, scan_duration, ScanType::Ed))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))
    }

    /// Join a discovered network.
    ///
    /// Uses MAC association to join the network described by `network`.
    /// On success, we receive a short address and become part of the PAN.
    ///
    /// # Errors
    ///
    /// As [`Self::nlme_join_with_replay_commit`] fails.
    #[inline]
    pub async fn nlme_join(
        &mut self,
        network: &NetworkDescriptor,
        method: JoinMethod,
    ) -> Result<ShortAddress, NwkStatus> {
        let mut volatile_commit = |_| true;
        self.nlme_join_with_replay_commit(network, method, &mut volatile_commit).await
    }

    /// Join by MAC association.
    ///
    /// Association is the only join method that carries no secured Rejoin
    /// Response, so it has no NWK replay counter to commit and needs no
    /// persistence callback. Callers that only ever associate must use this
    /// entry point rather than [`Self::nlme_join`] with
    /// [`JoinMethod::Association`]: `method` is a runtime value, so the
    /// generic dispatcher instantiates `join_via_rejoin` with a *volatile*
    /// commit closure as well — a second full copy of the rejoin path in every
    /// image, beside the durable one the stack actually uses.
    ///
    /// # Errors
    ///
    /// `NotPermitted` when the parent has no capacity for this device type,
    /// does not permit joining or denies the association; `NoNetworks` when
    /// it does not acknowledge the request and `StartupFailure` when the
    /// association fails otherwise.
    #[inline]
    pub async fn nlme_join_association(&mut self, network: &NetworkDescriptor) -> Result<ShortAddress, NwkStatus> {
        self.join_via_association(network).await
    }

    /// Join while durably committing any secured Rejoin Response before it
    /// changes the live parent/network relationship.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` for a direct join, which this primitive does not
    /// perform, and for a rejoin candidate that fails the R22 parent rules or
    /// a secured rejoin without a usable network key; `NotPermitted` when the
    /// parent refuses the join; `NoNetworks` when it does not answer; and
    /// `StartupFailure` or `FrameTooLong` when the request cannot be sent.
    #[inline]
    pub async fn nlme_join_with_replay_commit<F>(
        &mut self,
        network: &NetworkDescriptor,
        method: JoinMethod,
        replay_commit: &mut F,
    ) -> Result<ShortAddress, NwkStatus>
    where
        F: FnMut(NwkReplayCounter) -> bool,
    {
        match method {
            JoinMethod::Association => self.join_via_association(network).await,
            JoinMethod::Rejoin => self.join_via_rejoin(network, true, replay_commit).await,
            JoinMethod::TrustCenterRejoin => self.join_via_rejoin(network, false, replay_commit).await,
            JoinMethod::Direct => Err(NwkStatus::InvalidRequest),
        }
    }

    /// Leave the current network.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` while not joined or when no frame counter is left;
    /// `NoKey` without an active network key; `BadCcmOutput` when the Leave
    /// command cannot be secured; `FrameTooLong` when it does not fit its
    /// frame; `SyncFailure` when the MAC fails to transmit it.
    #[inline]
    pub async fn nlme_leave(&mut self, rejoin: bool) -> Result<(), NwkStatus> {
        if !self.joined {
            return Err(NwkStatus::InvalidRequest);
        }

        // Send NWK Leave command
        let seq = self.nib.next_seq();
        let mut buf = [0_u8; 128];
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(self.nib.security_enabled)
                .with_src_ieee_present(true),
            dst_addr:          ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            src_addr:          self.nib.network_address,
            radius:            1,
            seq_number:        seq,
            dst_ieee:          None,
            src_ieee:          Some(self.nib.ieee_address),
            multicast_control: None,
            source_route:      None,
        };
        let hdr_len = header.serialize(&mut buf);

        // Leave command payload: command ID + options byte
        let leave_cmd = LeaveCommand { rejoin, remove_children: false, request: false };
        let command = [u8::from(NwkCommandId::Leave), leave_cmd.serialize()];

        // Apply NWK security — same path as rejoin and data frames
        let total_len = self.secure_command(
            &mut buf,
            hdr_len,
            &command,
            self.nib.security_enabled,
            NwkStatus::NoKey,
            NwkStatus::BadCcmOutput,
        )?;

        self.mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(self.nib.pan_id, ShortAddress::BROADCAST),
                seq,
                buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?,
                AddressMode::Short,
                TxOptions::new(),
            ))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::SyncFailure))?;

        // MAC disassociation
        if let Err(error) = self
            .mac
            .mlme_disassociate(MlmeDisassociateRequest::new(
                MacAddress::Short(self.nib.pan_id, self.nib.parent_address),
                DisassociateReason::DeviceLeave,
                false,
            ))
            .await
        {
            log::debug!("[NWK] MAC disassociation failed: {error:?}");
        }

        self.finish_leave(rejoin);

        log::info!("[NWK] Left network, rejoin={rejoin}");

        Ok(())
    }

    /// Discover available Zigbee networks on the given channels.
    ///
    /// Performs an active scan via MAC, then filters and converts beacon
    /// responses into network descriptors.
    ///
    /// # Errors
    ///
    /// `NoNetworks` when the scan fails or finds no Zigbee PRO network.
    #[inline]
    pub async fn nlme_network_discovery(
        &mut self,
        channel_mask: ChannelMask,
        scan_duration: u8,
    ) -> Result<heapless::Vec<NetworkDescriptor, 16>, NwkStatus> {
        // Set macAutoRequest = false during scan
        self.set_pib_best_effort(pib::Attribute::MacAutoRequest, pib::Value::Bool(false)).await;

        let scan_result = self
            .mac
            .mlme_scan(MlmeScanRequest::new(channel_mask, scan_duration, ScanType::Active))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::NoNetworks))?;

        // Restore macAutoRequest
        self.set_pib_best_effort(pib::Attribute::MacAutoRequest, pib::Value::Bool(true)).await;

        let mut networks: heapless::Vec<NetworkDescriptor, 16> = heapless::Vec::new();
        for pd in &scan_result.pan_descriptors {
            // Filter: only Zigbee PRO beacons (protocol_id = 0, stack_profile =
            // 2)
            if pd.zigbee_beacon.protocol_id != 0 {
                continue;
            }
            if pd.zigbee_beacon.stack_profile != 2 {
                log::info!("[NWK] Skipping non-PRO beacon (stack_profile={})", pd.zigbee_beacon.stack_profile);
                continue;
            }
            let mut descriptor = NetworkDescriptor::from(pd);
            let duplicate = networks.iter_mut().find(|existing| {
                existing.logical_channel == descriptor.logical_channel
                    && existing.pan_id == descriptor.pan_id
                    && existing.router_address == descriptor.router_address
            });
            match duplicate {
                Some(existing) => {
                    descriptor.lqi = descriptor.lqi.max(existing.lqi);
                    *existing = descriptor;
                },
                None => {
                    if networks.push(descriptor).is_err() {
                        log::debug!("[NWK] Discovery list full: beacon dropped");
                    }
                },
            }
        }

        if networks.is_empty() {
            return Err(NwkStatus::NoNetworks);
        }

        sort_network_descriptors_by(&mut networks, |candidate, current| candidate.lqi > current.lqi);

        Ok(networks)
    }

    /// Form a new Zigbee network as a PAN-owning coordinator or distributed
    /// security router.
    ///
    /// 1. ED scan to find quietest channel
    /// 2. Choose PAN ID (random, avoid conflicts)
    /// 3. Set MAC PIB and start PAN
    ///
    /// # Errors
    ///
    /// `InvalidRequest` on an end device or a MAC that cannot coordinate;
    /// `StartupFailure` when the MAC fails a step of the formation.
    #[inline]
    pub async fn nlme_network_formation(
        &mut self,
        channel_mask: ChannelMask,
        scan_duration: u8,
    ) -> Result<(), NwkStatus> {
        if self.device_type == DeviceType::EndDevice || !self.mac.capabilities().coordinator {
            return Err(NwkStatus::InvalidRequest);
        }

        // ED scan to find quietest channel
        let ed_result = self
            .mac
            .mlme_scan(MlmeScanRequest::new(channel_mask, scan_duration, ScanType::Ed))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;

        // Pick channel with lowest energy
        let best_channel = ed_result.energy_list.iter().min_by_key(|ed| ed.energy).map_or(15, |ed| ed.channel); // Default to ch 15

        // Generate a PAN ID from the platform entropy source.
        let mut pan_id_bytes = [0_u8; 2];
        self.mac.fill_random(&mut pan_id_bytes).map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;
        let pan_id = PanId::new(u16::from_le_bytes(pan_id_bytes) & 0x3FFF);

        // Configure MAC
        self.mac
            .mlme_set(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::COORDINATOR))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;
        self.mac
            .mlme_set(pib::Attribute::MacPanId, pib::Value::PanId(pan_id))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;
        self.mac
            .mlme_set(pib::Attribute::MacRxOnWhenIdle, pib::Value::Bool(true))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;

        // Start PAN
        self.mac
            // Beacon order and superframe order 15: non-beacon mode.
            .mlme_start(MlmeStartRequest::new(false, 15, best_channel, true, pan_id, 15))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;

        // Update NIB
        self.nib.pan_id = pan_id;
        self.nib.logical_channel = best_channel;
        self.nib.network_address = ShortAddress::COORDINATOR;
        self.nib.depth = 0;
        // The coordinator defines the network's update state, so forming one
        // makes the local `nwkUpdateId` authoritative from `0` onwards. The
        // beacon payload we start advertising carries this value.
        self.nib.set_nwk_update_id(0);

        // Read our IEEE address from MAC
        if let Ok(pib::Value::ExtendedAddress(addr)) = self.mac.mlme_get(pib::Attribute::MacExtendedAddress).await {
            self.nib.ieee_address = addr;
            self.nib.extended_pan_id = addr; // Use own IEEE as extended PAN ID
        }

        self.joined = true;
        log::info!("[NWK] Network formed: PAN 0x{:04X} ch {} addr 0x{:04X}", pan_id.get(), best_channel, 0x0000_u16);

        Ok(())
    }

    /// Attempt to recover from parent loss via orphan rejoin.
    ///
    /// Scans for the original network (matched by extended PAN ID) and
    /// attempts an NWK-level rejoin.  Channels are tried in order:
    /// current → primary (11, 15, 20, 25) → all 2.4 GHz.
    ///
    /// # Errors
    ///
    /// `NoNetworks` when no suitable parent of the network accepts a rejoin.
    #[inline]
    pub async fn nlme_orphan_recovery(&mut self) -> Result<ShortAddress, NwkStatus> {
        self.joined = false;
        log::info!("[NWK] Parent lost \u{2014} starting orphan recovery");

        let saved_ext_pan = self.nib.extended_pan_id;
        let saved_channel = self.nib.logical_channel;

        // Helper closure-like search: try discovery on a channel mask and
        // rejoin the first network whose extended PAN ID matches.
        // Phase 1 — current channel only
        let current_mask = ChannelMask::new(1_u32 << saved_channel);
        if let Ok(addr) = self.try_rejoin_on_mask(current_mask, &saved_ext_pan).await {
            return Ok(addr);
        }

        // Phase 2 — primary Touchlink channels (11, 15, 20, 25)
        let primary_mask = ChannelMask::new((1_u32 << 11) | (1_u32 << 15) | (1_u32 << 20) | (1_u32 << 25));
        if let Ok(addr) = self.try_rejoin_on_mask(primary_mask, &saved_ext_pan).await {
            return Ok(addr);
        }

        // Phase 3 — all 2.4 GHz channels
        if let Ok(addr) = self.try_rejoin_on_mask(ChannelMask::ALL_2_4GHZ, &saved_ext_pan).await {
            return Ok(addr);
        }

        log::warn!("[NWK] Orphan recovery failed \u{2014} network not found");
        Err(NwkStatus::NoNetworks)
    }

    /// Open or close the network for joining.
    ///
    /// Duration: 0 = close, 0xFF = open permanently, 1-254 = open for N
    /// seconds.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` on an end device or when the MAC refuses the
    /// association permit.
    #[inline]
    pub async fn nlme_permit_joining(&mut self, duration: u8) -> Result<(), NwkStatus> {
        if self.device_type == DeviceType::EndDevice {
            return Err(NwkStatus::InvalidRequest);
        }

        // Commit the NIB only after the MAC accepts the matching PIB state so
        // policy and over-the-air association handling cannot diverge.
        self.mac
            .mlme_set(pib::Attribute::MacAssociationPermit, pib::Value::Bool(duration != 0))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        self.nib.permit_joining = duration != 0;
        self.nib.permit_joining_duration = duration;

        log::info!("[NWK] Permit joining: duration={duration}");
        Ok(())
    }

    /// Reset the NWK layer to initial state. The indirect transmission
    /// timeout stays (the MAC's persistence time with it).
    ///
    /// # Errors
    ///
    /// `InvalidRequest` when the MAC reset fails, or the MAC refuses the
    /// persistence time again after it.
    #[inline]
    pub fn nlme_reset(&mut self, warm_start: bool) -> Result<(), NwkStatus> {
        if !warm_start {
            self.nib = Nib::new();
            self.neighbors.reset();
            self.address_map.clear();
            self.routing.clear();
            self.source_route_table.clear();
            #[cfg(feature = "adaptive-policy")]
            self.mtorr.forget_history();
            self.security = security::Context::new();
            self.joined = false;
            self.pending_conflicts.clear();
            #[cfg(feature = "router")]
            {
                self.broadcast_tx.clear();
                self.retries.clear();
                self.route_waits.clear();
                self.stray_pollers.clear();
                self.held_broadcast = None;
            };
            self.pending_pan_id_update = None;
            self.pending_channel_change = None;
            self.pending_pan_id_broadcast = None;
            self.abort_lifecycle_persistence();
        }

        self.mac.mlme_reset(!warm_start).map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        // The default PIB holds the MAC's transactions for 7.68 s, the
        // indirect queue's default; a timeout set since stays the MAC's too.
        let hold_ms = self.indirect.hold_ms();
        if !warm_start && hold_ms != indirect::DEFAULT_HOLD_MS {
            self.mac
                .set_transaction_persistence_time(pib::transaction_persistence_units(hold_ms))
                .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        }

        Ok(())
    }

    /// Change the operating channel.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` when the MAC refuses the channel.
    #[inline]
    pub async fn nlme_set_channel(&mut self, channel: u8) -> Result<(), NwkStatus> {
        self.mac
            .mlme_set(pib::Attribute::PhyCurrentChannel, pib::Value::U8(channel))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        self.nib.logical_channel = channel;
        log::info!("[NWK] Channel changed to {channel}");
        Ok(())
    }

    /// Start operating as a router (after joining as router).
    ///
    /// # Errors
    ///
    /// `InvalidRequest` unless this device is a joined router;
    /// `StartupFailure` when the MAC refuses to start.
    #[inline]
    pub async fn nlme_start_router(&mut self) -> Result<(), NwkStatus> {
        if self.device_type != DeviceType::Router {
            return Err(NwkStatus::InvalidRequest);
        }
        if !self.joined {
            return Err(NwkStatus::InvalidRequest);
        }

        // Start MAC (non-beacon mode)
        self.mac
            // Beacon order and superframe order 15: non-beacon mode.
            .mlme_start(MlmeStartRequest::new(false, 15, self.nib.logical_channel, false, self.nib.pan_id, 15))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;

        // Ensure RX on when idle
        self.set_pib_best_effort(pib::Attribute::MacRxOnWhenIdle, pib::Value::Bool(true)).await;

        log::info!("[NWK] Router started on PAN 0x{:04X} ch {}", self.nib.pan_id.get(), self.nib.logical_channel);
        Ok(())
    }

    /// Record the parent this device just joined in the neighbor table.
    fn record_parent(&mut self, parent: neighbor::Entry) {
        let address = parent.network_address;
        if let Err(error) = self.neighbors.add_or_update(parent) {
            log::warn!("[NWK] Parent 0x{:04X} not recorded: {:?}", address.get(), error);
        }
    }

    /// Rejoin criteria for the network `extended_pan_id`, as the device type
    /// of this device, preferring the previous parent on ties.
    const fn rejoin_criteria_for(&self, extended_pan_id: IeeeAddress) -> RejoinParentCriteria {
        let criteria = RejoinParentCriteria::new(extended_pan_id, self.nib.nwk_update_id(), self.device_type);
        if self.nib.parent_address == ShortAddress::new(0xFFFF) {
            criteria
        } else {
            criteria.with_previous_parent(self.nib.parent_address)
        }
    }

    /// R22 rejoin parent criteria derived from the current NIB.
    ///
    /// Uses `nwkExtendedPANID`, the locally held `nwkUpdateId` — only when it
    /// is known-good, so an unknown state never rejects candidates as stale —
    /// and the device type we rejoin as (which selects the required beacon
    /// capacity bit), and keeps the previous parent as an implementation
    /// tie-break.
    #[inline]
    #[must_use = "criteria do nothing until candidates are checked against them"]
    pub const fn rejoin_parent_criteria(&self) -> RejoinParentCriteria {
        self.rejoin_criteria_for(self.nib.extended_pan_id)
    }

    /// The command that `data`, received while waiting for a Rejoin Response
    /// from the candidate `network`, carries from it, with the sender's short
    /// and IEEE addresses; `None` for a frame that is not part of the rejoin.
    fn rejoin_response_command(
        &mut self,
        network: &NetworkDescriptor,
        secured: bool,
        data: &[u8],
        attempt: usize,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) -> Option<(ShortAddress, IeeeAddress, heapless::Vec<u8, 128>)> {
        let Some((hdr, consumed)) = NwkHeader::parse(data) else {
            log::info!("[NWK] Rejoin RX #{}: not NWK ({} bytes)", attempt, data.len());
            return None;
        };

        let frame_type = hdr.frame_control.frame_type();
        log::info!(
            "[NWK] Rejoin RX #{}: ft={} src=0x{:04X} dst=0x{:04X} sec={}",
            attempt,
            frame_type,
            hdr.src_addr.get(),
            hdr.dst_addr.get(),
            hdr.frame_control.security()
        );

        // Must be a NWK Command frame
        if frame_type != u8::from(NwkFrameType::Command) {
            return None;
        }
        let parent_ieee = hdr.src_ieee?;
        if hdr.src_addr != network.router_address
            || hdr.dst_addr != self.nib.network_address
            || hdr.dst_ieee != Some(self.nib.ieee_address)
            || hdr.frame_control.security() != secured
        {
            log::warn!("[NWK] Rejoin RX #{attempt}: unrelated response");
            return None;
        }

        // Get command payload — may need NWK decryption
        let command = if hdr.frame_control.security() {
            self.decrypt_rejoin_response(data, consumed, parent_ieee, attempt, replay_commit)?
        } else {
            heapless::Vec::from_slice(data.get(consumed..)?).unwrap_or_default()
        };
        Some((hdr.src_addr, parent_ieee, command))
    }

    /// Append `command` to the NWK header already serialized at the start of
    /// `buf` (`hdr_len` bytes), secured with the active network key when
    /// `secured`, and return the frame length.
    ///
    /// `no_key` is the status for a missing network key and `ccm_failure`
    /// the one for a failed encryption.
    fn secure_command(
        &mut self,
        buf: &mut [u8],
        hdr_len: usize,
        command: &[u8],
        secured: bool,
        no_key: NwkStatus,
        ccm_failure: NwkStatus,
    ) -> Result<usize, NwkStatus> {
        if !secured {
            let total_len = hdr_len.checked_add(command.len()).ok_or(NwkStatus::FrameTooLong)?;
            buf.get_mut(hdr_len..total_len).ok_or(NwkStatus::FrameTooLong)?.copy_from_slice(command);
            return Ok(total_len);
        }

        // Key and sequence come from one entry; resolve them before a frame
        // counter is drawn.
        let Some((key, key_seq_number)) = self.active_tx_key() else {
            return Err(no_key);
        };
        let sec_hdr = NwkSecurityHeader {
            frame_counter: self.nib.next_frame_counter().ok_or(NwkStatus::InvalidRequest)?,
            key_seq_number,
            security_control: NwkSecurityHeader::ZIGBEE_DEFAULT,
            source_address: self.nib.ieee_address,
        };
        let sec_hdr_len = sec_hdr.serialize(buf.get_mut(hdr_len..).ok_or(NwkStatus::FrameTooLong)?);
        let aad_len = hdr_len.saturating_add(sec_hdr_len);

        let Some(encrypted) = self.security.encrypt_with(
            &mut self.mac,
            buf.get(..aad_len).ok_or(NwkStatus::FrameTooLong)?,
            command,
            &key,
            &sec_hdr,
        ) else {
            return Err(ccm_failure);
        };
        let total_len = aad_len.checked_add(encrypted.len()).ok_or(NwkStatus::FrameTooLong)?;
        buf.get_mut(aad_len..total_len).ok_or(NwkStatus::FrameTooLong)?.copy_from_slice(&encrypted);
        // Zigbee transmits security level 0 in the auxiliary header while
        // authenticating with the actual level 5.
        if let Some(security_control) = buf.get_mut(hdr_len) {
            *security_control &= !0x07;
        }
        Ok(total_len)
    }

    /// Order a discovery result for rejoin and return the suitable count.
    ///
    /// The first `n` returned entries are, in order, the rejoin parents this
    /// device may attach to; the remainder are retained for diagnostics only
    /// and must not be used as parents.
    #[inline]
    pub fn select_rejoin_parents(&self, networks: &mut [NetworkDescriptor]) -> usize {
        self.rejoin_parent_criteria().select(networks)
    }

    /// Tune the MAC to the rejoin candidate `network` and send it a Rejoin
    /// Request, secured with the active network key when `secured`.
    async fn send_rejoin_request(&mut self, network: &NetworkDescriptor, secured: bool) -> Result<(), NwkStatus> {
        // Switch to the target channel
        self.set_pib_best_effort(pib::Attribute::PhyCurrentChannel, pib::Value::U8(network.logical_channel)).await;
        self.set_pib_best_effort(pib::Attribute::MacPanId, pib::Value::PanId(network.pan_id)).await;
        // Set MAC short address so the MAC address filter accepts the
        // unicast Rejoin Response addressed to our restored NWK address.
        self.set_pib_best_effort(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(self.nib.network_address))
            .await;
        self.set_pib_best_effort(
            pib::Attribute::MacCoordShortAddress,
            pib::Value::ShortAddress(network.router_address),
        )
        .await;
        self.set_pib_best_effort(pib::Attribute::MacAssociatedPanCoord, pib::Value::Bool(true)).await;

        // Build NWK Rejoin Request frame
        let capability = zigbee_capability_info(self.device_type, self.rx_on_when_idle);

        let seq = self.nib.next_seq();
        let mut nwk_frame_buf = [0_u8; 64];
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(secured)
                .with_src_ieee_present(true),
            // EDI indicates forwarding on behalf of a child. A device
            // selecting a new prospective parent clears it during rejoin.
            dst_addr:          network.router_address,
            src_addr:          self.nib.network_address,
            radius:            1,
            seq_number:        seq,
            dst_ieee:          None,
            src_ieee:          Some(self.nib.ieee_address),
            multicast_control: None,
            source_route:      None,
        };

        let hdr_len = header.serialize(&mut nwk_frame_buf);

        // Rejoin Request command payload: command_id(1) + capability_info(1)
        let command = [u8::from(NwkCommandId::RejoinRequest), capability.to_byte()];
        let total_len = self.secure_command(
            &mut nwk_frame_buf,
            hdr_len,
            &command,
            secured,
            NwkStatus::InvalidRequest,
            NwkStatus::InvalidRequest,
        )?;

        // Send via MAC
        self.rejoin_diagnostics.tx_attempts = self.rejoin_diagnostics.tx_attempts.saturating_add(1);
        let tx_result = self
            .mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(network.pan_id, network.router_address),
                seq,
                nwk_frame_buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true),
            ))
            .await;
        if let Err(error) = tx_result {
            let diagnostics = &mut self.rejoin_diagnostics;
            let status = if error == MacError::NoAck {
                diagnostics.no_ack_failures = diagnostics.no_ack_failures.saturating_add(1);
                NwkStatus::NoNetworks
            } else if error == MacError::ChannelAccessFailure {
                diagnostics.channel_access_failures = diagnostics.channel_access_failures.saturating_add(1);
                NwkStatus::NoNetworks
            } else {
                diagnostics.other_tx_failures = diagnostics.other_tx_failures.saturating_add(1);
                NwkStatus::StartupFailure
            };
            diagnostics.stage = 2;
            diagnostics.last_status = u8::from(status);
            return Err(status);
        }
        Ok(())
    }

    /// Write a MAC PIB attribute whose failure the primitive tolerates: the
    /// value only refines what the MAC already holds, so a refusal is logged
    /// and the primitive goes on.
    async fn set_pib_best_effort(&mut self, attribute: pib::Attribute, value: pib::Value) {
        if let Err(error) = self.mac.mlme_set(attribute, value).await {
            log::debug!("[NWK] MAC PIB {attribute:?} not set: {error:?}");
        }
    }

    /// Age a finite permit-joining window and synchronize the MAC PIB when it
    /// closes. `0xFF` remains open indefinitely and `0` remains closed.
    ///
    /// Returns `true` only when this tick transitions the window to closed.
    ///
    /// # Errors
    ///
    /// As [`Self::nlme_permit_joining`] fails to close the window.
    #[inline]
    pub async fn tick_permit_joining(&mut self, elapsed_secs: u16) -> Result<bool, NwkStatus> {
        if !self.nib.permit_joining
            || self.nib.permit_joining_duration == 0
            || self.nib.permit_joining_duration == 0xFF
            || elapsed_secs == 0
        {
            return Ok(false);
        }
        let remaining = u16::from(self.nib.permit_joining_duration);
        if elapsed_secs < remaining {
            // Less than the remaining `u8` duration has elapsed, so the rest
            // fits a `u8`.
            self.nib.permit_joining_duration = remaining.saturating_sub(elapsed_secs).truncate();
            return Ok(false);
        }
        self.nlme_permit_joining(0).await?;
        Ok(true)
    }

    /// Scan on `mask` and attempt rejoin on the suitable parents of `ext_pan`,
    /// minimum depth first (R22 §3.6.1.4.2 ordering).
    async fn try_rejoin_on_mask(
        &mut self,
        mask: ChannelMask,
        ext_pan: &IeeeAddress,
    ) -> Result<ShortAddress, NwkStatus> {
        let mut networks = self.nlme_network_discovery(mask, 3).await?;
        let suitable = self.rejoin_criteria_for(*ext_pan).select(&mut networks);
        if suitable == 0 {
            log::warn!("[NWK] Orphan recovery: {} beacon(s), none suitable as rejoin parent", networks.len());
            return Err(NwkStatus::NoNetworks);
        }
        for net in networks.iter().take(suitable) {
            match self.nlme_join(net, JoinMethod::Rejoin).await {
                Ok(addr) => {
                    log::info!("[NWK] Orphan recovery succeeded — addr=0x{:04X}", addr.get());
                    return Ok(addr);
                },
                Err(error) => {
                    log::debug!("[NWK] Rejoin attempt failed: {error:?}");
                },
            }
        }
        Err(NwkStatus::NoNetworks)
    }
}

/// Wrap-aware "not stale" test for the 8-bit `nwkUpdateId`.
///
/// Returns `true` when `candidate` is equal to or newer than `reference`, the
/// comparison R22 §3.6.1.4.1 states for beacon `nwkUpdateId`. The ambiguous
/// half-window distance (`128`) is treated as stale, so a candidate whose
/// network update state cannot be ordered against ours is never preferred over
/// a candidate that can.
#[inline]
#[must_use = "the comparison is the only result"]
pub const fn nwk_update_id_is_current(candidate: u8, reference: u8) -> bool { candidate.wrapping_sub(reference) < 0x80 }

/// Wrap-aware "strictly newer" test for the 8-bit `nwkUpdateId`.
///
/// `nwkUpdateId` is a serial number, not an integer: it wraps from `0xFF` to
/// `0x00` while the network keeps moving forward. `candidate` is newer than
/// `reference` when it lies in the following half of the 8-bit circle, i.e.
/// `(candidate - reference) mod 256` is in `1..=127`.
///
/// The exact half-window distance (`128`) is ambiguous under serial-number
/// arithmetic and is deliberately reported as "not newer" in both directions.
///
/// Parent selection needs the "equal or newer" form
/// ([`nwk_update_id_is_current`]); this strict form is the comparison a NWK
/// Update / channel-change handler needs before adopting a new update state.
#[inline]
#[must_use = "the comparison is the only result"]
pub const fn nwk_update_id_is_newer(candidate: u8, reference: u8) -> bool {
    let delta = candidate.wrapping_sub(reference);
    delta != 0 && delta < 0x80
}

/// The neighbor table entry of the parent `network_address`
/// (`ieee_address`) this device just joined through `network`.
const fn parent_entry(
    network: &NetworkDescriptor,
    network_address: ShortAddress,
    ieee_address: IeeeAddress,
) -> neighbor::Entry {
    // Determine the device type from the address.
    let device_type = if network_address.get() == ShortAddress::COORDINATOR.get() {
        neighbor::DeviceType::Coordinator
    } else {
        neighbor::DeviceType::Router
    };
    neighbor::Entry {
        active: true,
        age: 0,
        #[cfg(feature = "router")]
        awaiting_link_status: false,
        #[cfg(feature = "router")]
        broadcast_pending: false,
        depth: network.depth,
        device_type,
        end_device_timeout: ED_TIMEOUT_ENUM_DEFAULT,
        extended_pan_id: network.extended_pan_id,
        ieee_address,
        // R22 §3.6.1.5: the outgoing cost is the neighbor's own measurement
        // and stays unknown until a Link Status naming this device arrives
        // (§3.6.3.4.2).
        incoming_cost: link_cost_from_lqi(network.lqi),
        keepalive_confirmed: false,
        keepalive_remaining_secs: 0,
        link_status_age: 0,
        lqi: network.lqi,
        network_address,
        outgoing_cost: 0,
        #[cfg(feature = "router")]
        parent_annce_pending: false,
        permit_joining: network.permit_joining,
        relationship: Relationship::Parent,
        rx_on_when_idle: true,
        security_capable: true,
    }
}

/// Sort the bounded network-discovery list with a compact stable insertion
/// sort.
#[inline]
pub fn sort_network_descriptors_by<F>(networks: &mut [NetworkDescriptor], mut precedes: F)
where
    F: FnMut(&NetworkDescriptor, &NetworkDescriptor) -> bool,
{
    for index in 1..networks.len() {
        let mut current = index;
        while let Some(previous) = current.checked_sub(1)
            && let (Some(candidate), Some(earlier)) = (networks.get(current), networks.get(previous))
            && precedes(candidate, earlier)
        {
            networks.swap(previous, current);
            current = previous;
        }
    }
}

/// The capability information this device requests when it joins as
/// `device_type`.
const fn zigbee_capability_info(device_type: DeviceType, rx_on_when_idle: bool) -> CapabilityInfo {
    // Zigbee PRO uses NWK/APS security, not IEEE 802.15.4 MAC security, so the
    // security capability stays clear. This matches the official Telink stack
    // and the working nRF backend.
    CapabilityInfo::new()
        .with_allocate_address(true)
        .with_device_type_ffd(device_type != DeviceType::EndDevice)
        .with_mains_powered(device_type != DeviceType::EndDevice)
        .with_rx_on_when_idle(rx_on_when_idle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::AesKey;
    #[cfg(not(feature = "router"))]
    use crate::security::MAX_FRAME_COUNTER_ENTRIES;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_mac::{McpsDataIndication, mock, primitives::MacFrame};

    // R22 rejoin parent selection (§3.6.1.4.2).

    /// LQI values whose derived link cost is unambiguous for these tests.
    const GOOD_LQI: u8 = 220; // cost 1
    const FAIR_LQI: u8 = 160; // cost 2
    const WEAK_LQI: u8 = 120; // cost 3
    const UNUSABLE_LQI: u8 = 100; // cost 5 — above MAX_PARENT_LINK_COST
    const REJOIN_EPID: IeeeAddress = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    const OTHER_EPID: IeeeAddress = [0x99; 8];

    /// IEEE address of the device in the rejoin exchange tests.
    const REJOIN_DEVICE_IEEE: IeeeAddress = [0x02, 0x55, 0x4E, 0x33, 0x39, 0x36, 0x34, 0x46];
    /// IEEE address of the prospective parent in the rejoin exchange tests.
    const REJOIN_PARENT_IEEE: IeeeAddress = [0x00, 0x12, 0x4B, 0x00, 0x01, 0xAA, 0xBB, 0xCC];
    /// Short address of the prospective parent in the rejoin exchange tests.
    const REJOIN_PARENT_ADDRESS: ShortAddress = ShortAddress::new(0x6B2F);
    /// PAN ID of the network rejoined in the rejoin exchange tests.
    const REJOIN_PAN_ID: PanId = PanId::new(0x5A3C);
    /// Network address the device rejoins from.
    const REJOINING_ADDRESS: ShortAddress = ShortAddress::new(0x07D6);
    /// Network address the prospective parent assigns.
    const REJOINED_ADDRESS: ShortAddress = ShortAddress::new(0x1234);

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
            thread::yield_now();
        }
    }

    /// A frame from the prospective parent, received directly by an RX-on
    /// device at `destination`.
    fn rejoin_indication(
        destination: ShortAddress,
        payload: MacFrame,
        lqi: u8,
        security_use: bool,
    ) -> McpsDataIndication {
        McpsDataIndication::new(
            MacAddress::Short(REJOIN_PAN_ID, destination),
            lqi,
            payload,
            security_use,
            MacAddress::Short(REJOIN_PAN_ID, REJOIN_PARENT_ADDRESS),
        )
    }

    /// The network that the rejoin exchange tests rejoin through the
    /// prospective parent.
    fn rejoin_network(update_id: u8, lqi: u8) -> NetworkDescriptor {
        NetworkDescriptor {
            beacon_order: 15,
            depth: 1,
            end_device_capacity: true,
            extended_pan_id: [0xAA; 8],
            logical_channel: 15,
            lqi,
            pan_id: REJOIN_PAN_ID,
            permit_joining: false,
            router_address: REJOIN_PARENT_ADDRESS,
            router_capacity: true,
            stack_profile: 2,
            superframe_order: 15,
            update_id,
            zigbee_version: 2,
        }
    }

    /// A Rejoin Response from the prospective parent to `destination` that
    /// assigns `address` with `status`, secured with the key and frame
    /// counter of `security` when given.
    fn rejoin_response(
        destination: ShortAddress,
        address: ShortAddress,
        status: u8,
        security: Option<(&AesKey, u32)>,
    ) -> Option<MacFrame> {
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(2)
                .with_security(security.is_some())
                .with_dst_ieee_present(true)
                .with_src_ieee_present(true),
            dst_addr:          destination,
            src_addr:          REJOIN_PARENT_ADDRESS,
            radius:            1,
            seq_number:        0x42,
            dst_ieee:          Some(REJOIN_DEVICE_IEEE),
            src_ieee:          Some(REJOIN_PARENT_IEEE),
            multicast_control: None,
            source_route:      None,
        };
        let [address_low, address_high] = address.get().to_le_bytes();
        let command = [u8::from(NwkCommandId::RejoinResponse), address_low, address_high, status];
        let mut buf = [0_u8; 128];
        let header_len = header.serialize(&mut buf);
        let Some((key, frame_counter)) = security else {
            let total_len = header_len.checked_add(command.len())?;
            buf.get_mut(header_len..total_len)?.copy_from_slice(&command);
            return MacFrame::from_slice(buf.get(..total_len)?);
        };
        let security_header = NwkSecurityHeader {
            frame_counter,
            key_seq_number: 0,
            security_control: NwkSecurityHeader::ZIGBEE_DEFAULT,
            source_address: REJOIN_PARENT_IEEE,
        };
        let aad_len = header_len.checked_add(security_header.serialize(buf.get_mut(header_len..)?))?;
        let encrypted = security::Context::new().encrypt(buf.get(..aad_len)?, &command, key, &security_header)?;
        let total_len = aad_len.checked_add(encrypted.len())?;
        buf.get_mut(aad_len..total_len)?.copy_from_slice(&encrypted);
        // The auxiliary header carries security level 0 on the air.
        *buf.get_mut(header_len)? &= !0x07;
        MacFrame::from_slice(buf.get(..total_len)?)
    }

    /// An end device on the PAN `pan_id` that holds the network key `key` and
    /// rejoins `network` from [`REJOINING_ADDRESS`].
    fn rejoining_end_device(
        mac: mock::Mac,
        network: &NetworkDescriptor,
        pan_id: PanId,
        key: AesKey,
    ) -> NwkLayer<mock::Mac> {
        let mut nwk = NwkLayer::new(mac, DeviceType::EndDevice);
        let nib = nwk.nib_mut();
        nib.extended_pan_id = network.extended_pan_id;
        nib.pan_id = pan_id;
        nib.network_address = REJOINING_ADDRESS;
        nib.logical_channel = network.logical_channel;
        nib.ieee_address = REJOIN_DEVICE_IEEE;
        nib.security_enabled = true;
        nib.active_key_seq_number = 0;
        nib.outgoing_frame_counter = 0x100;
        nib.outgoing_frame_counter_limit = 0x200;
        nwk.security_mut().set_network_key(key, 0);
        nwk
    }

    fn descriptor(router_address: u16, lqi: u8) -> NetworkDescriptor {
        NetworkDescriptor {
            extended_pan_id: [0; 8],
            pan_id: PanId::new(0x1234),
            logical_channel: 15,
            stack_profile: 2,
            zigbee_version: 2,
            beacon_order: 15,
            superframe_order: 15,
            permit_joining: true,
            router_capacity: true,
            end_device_capacity: true,
            update_id: 0,
            lqi,
            router_address: ShortAddress::new(router_address),
            depth: 1,
        }
    }

    #[test]
    fn bounded_descriptor_sort_orders_by_lqi_and_preserves_ties() {
        let mut networks =
            [descriptor(0x0001, 100), descriptor(0x0002, 200), descriptor(0x0003, 200), descriptor(0x0004, 50)];

        sort_network_descriptors_by(&mut networks, |candidate, current| candidate.lqi > current.lqi);

        assert_eq!(networks.map(|network| network.router_address), [
            ShortAddress::new(0x0002),
            ShortAddress::new(0x0003),
            ShortAddress::new(0x0001),
            ShortAddress::new(0x0004),
        ]);
    }

    #[test]
    fn bounded_descriptor_sort_supports_parent_preference() {
        let previous_parent = ShortAddress::new(0x0001);
        let mut networks = [descriptor(0x0002, 220), descriptor(0x0001, 80), descriptor(0x0003, 180)];

        sort_network_descriptors_by(&mut networks, |candidate, current| {
            match (candidate.router_address == previous_parent, current.router_address == previous_parent) {
                (true, false) => true,
                (false, true) => false,
                _ => candidate.lqi > current.lqi,
            }
        });

        assert_eq!(networks.map(|network| network.router_address), [
            ShortAddress::new(0x0001),
            ShortAddress::new(0x0002),
            ShortAddress::new(0x0003),
        ]);
    }

    fn candidate(
        router_address: u16,
        lqi: u8,
        update_id: u8,
        depth: u8,
        extended_pan_id: IeeeAddress,
    ) -> NetworkDescriptor {
        NetworkDescriptor {
            extended_pan_id,
            pan_id: PanId::new(0x1234),
            logical_channel: 15,
            stack_profile: 2,
            zigbee_version: 2,
            beacon_order: 15,
            superframe_order: 15,
            // Rejoin is allowed into a closed network, so every candidate in
            // these tests has joining closed.
            permit_joining: false,
            router_capacity: true,
            end_device_capacity: true,
            update_id,
            lqi,
            router_address: ShortAddress::new(router_address),
            depth,
        }
    }

    /// `candidate` with the advertised beacon capacity bits overridden.
    fn candidate_with_capacity(
        router_address: u16,
        lqi: u8,
        update_id: u8,
        depth: u8,
        router_capacity: bool,
        end_device_capacity: bool,
    ) -> NetworkDescriptor {
        NetworkDescriptor {
            end_device_capacity,
            router_capacity,
            ..candidate(router_address, lqi, update_id, depth, REJOIN_EPID)
        }
    }

    /// Criteria for an end device holding a *known-good* local update state.
    fn end_device_criteria(nwk_update_id: u8) -> RejoinParentCriteria {
        RejoinParentCriteria::new(REJOIN_EPID, Some(nwk_update_id), DeviceType::EndDevice)
    }

    /// Criteria for an end device that holds no authoritative update state.
    fn end_device_criteria_unknown() -> RejoinParentCriteria {
        RejoinParentCriteria::new(REJOIN_EPID, None, DeviceType::EndDevice)
    }

    fn addresses<const N: usize>(networks: &[NetworkDescriptor; N]) -> [u16; N] {
        networks.each_ref().map(|network| network.router_address.get())
    }

    #[test]
    fn update_id_comparison_wraps_in_both_directions() {
        // Forward wrap: 0x00 immediately follows 0xFF.
        assert!(nwk_update_id_is_newer(0x00, 0xFF));
        assert!(nwk_update_id_is_newer(0x02, 0xFE));
        // The same pair must not compare newer in the reverse direction.
        assert!(!nwk_update_id_is_newer(0xFF, 0x00));
        assert!(!nwk_update_id_is_newer(0xFE, 0x02));
        // Plain integer ordering would get both of these wrong.
        assert!(nwk_update_id_is_newer(0x80, 0x01));
        assert!(!nwk_update_id_is_newer(0x01, 0x80));
        // Equality is never "newer", in either direction.
        assert!(!nwk_update_id_is_newer(0x42, 0x42));
        // The ambiguous half-window (delta 128) is unordered: not newer and
        // stale in both directions, so it can never be selected.
        assert!(!nwk_update_id_is_newer(0x80, 0x00));
        assert!(!nwk_update_id_is_newer(0x00, 0x80));
        assert!(!nwk_update_id_is_current(0x80, 0x00));
        assert!(!nwk_update_id_is_current(0x00, 0x80));
        // "Current" accepts equal or newer.
        assert!(nwk_update_id_is_current(0x42, 0x42));
        assert!(nwk_update_id_is_current(0x00, 0xFF));
        assert!(!nwk_update_id_is_current(0xFF, 0x00));
    }

    #[test]
    fn rejoin_requires_capacity_for_the_requested_device_type() {
        let end_device = end_device_criteria(5);
        let router = RejoinParentCriteria::new(REJOIN_EPID, Some(5), DeviceType::Router);

        let both = candidate_with_capacity(0x0001, GOOD_LQI, 5, 1, true, true);
        let routers_only = candidate_with_capacity(0x0002, GOOD_LQI, 5, 1, true, false);
        let end_devices_only = candidate_with_capacity(0x0003, GOOD_LQI, 5, 1, false, true);
        let full = candidate_with_capacity(0x0004, GOOD_LQI, 5, 1, false, false);

        assert!(end_device.is_base_eligible(&both));
        assert!(!end_device.is_base_eligible(&routers_only));
        assert!(end_device.is_base_eligible(&end_devices_only));
        assert!(!end_device.is_base_eligible(&full));

        assert!(router.is_base_eligible(&both));
        assert!(router.is_base_eligible(&routers_only));
        assert!(!router.is_base_eligible(&end_devices_only));
        assert!(!router.is_base_eligible(&full));
    }

    #[test]
    fn rejoin_does_not_require_permit_joining() {
        // Every candidate built here has `permit_joining == false`; a closed
        // network must still be rejoinable (R22 §3.6.1.4.2).
        let criteria = end_device_criteria(5);
        let closed = candidate(0x0001, GOOD_LQI, 5, 1, REJOIN_EPID);
        assert!(!closed.permit_joining);
        assert!(criteria.is_base_eligible(&closed));

        let mut networks = [closed];
        assert_eq!(criteria.select(&mut networks), 1);
    }

    #[test]
    fn rejoin_rejects_stale_update_id_across_wrap() {
        // Local update id just after the wrap: 0xFF is one update behind us.
        let after_wrap = end_device_criteria(0x00);
        assert!(!after_wrap.is_base_eligible(&candidate(0x0001, GOOD_LQI, 0xFF, 1, REJOIN_EPID)));
        assert!(after_wrap.is_base_eligible(&candidate(0x0002, GOOD_LQI, 0x00, 1, REJOIN_EPID)));
        assert!(after_wrap.is_base_eligible(&candidate(0x0003, GOOD_LQI, 0x01, 1, REJOIN_EPID)));

        // Local update id just before the wrap: 0x00 is one update ahead.
        let before_wrap = end_device_criteria(0xFF);
        assert!(!before_wrap.is_base_eligible(&candidate(0x0001, GOOD_LQI, 0xFE, 1, REJOIN_EPID)));
        assert!(before_wrap.is_base_eligible(&candidate(0x0002, GOOD_LQI, 0xFF, 1, REJOIN_EPID)));
        assert!(before_wrap.is_base_eligible(&candidate(0x0003, GOOD_LQI, 0x00, 1, REJOIN_EPID)));
    }

    #[test]
    fn rejoin_rejects_other_networks_and_unusable_link_costs() {
        let criteria = end_device_criteria(0x05);

        // Another network is never a rejoin candidate.
        assert!(!criteria.is_base_eligible(&candidate(0x0001, GOOD_LQI, 0x05, 1, OTHER_EPID)));

        // Link cost above MAX_PARENT_LINK_COST is unusable — a hard gate, not
        // a ranking penalty.
        assert_eq!(criteria.link_cost(&candidate(0x0002, UNUSABLE_LQI, 0x05, 1, REJOIN_EPID)), None);
        assert!(!criteria.is_base_eligible(&candidate(0x0002, UNUSABLE_LQI, 0x05, 1, REJOIN_EPID)));
        // An unreported/zero LQI is not treated as a perfect link.
        assert!(!criteria.is_base_eligible(&candidate(0x0003, 0, 0x05, 1, REJOIN_EPID)));
        // The worst still-usable cost is accepted.
        assert_eq!(criteria.link_cost(&candidate(0x0004, WEAK_LQI, 0x05, 1, REJOIN_EPID)), Some(MAX_PARENT_LINK_COST));
        assert!(criteria.is_base_eligible(&candidate(0x0004, WEAK_LQI, 0x05, 1, REJOIN_EPID)));
    }

    #[test]
    fn rejoin_falls_back_to_poor_links_only_when_nothing_better_exists() {
        // Raw-scale LQI (as the ESP radio used to report) maps to cost 7 for
        // every router; strict R22 selection would strand the device.
        let mut poor = [
            candidate(0x0001, 9, 5, 2, REJOIN_EPID),
            candidate(0x0002, UNUSABLE_LQI, 5, 2, REJOIN_EPID),
            candidate(0x0003, UNUSABLE_LQI, 5, 1, OTHER_EPID),
            candidate_with_capacity(0x0004, UNUSABLE_LQI, 5, 0, false, false),
        ];
        let criteria = end_device_criteria(5);
        assert_eq!(criteria.with_poor_link_fallback(false).select(&mut poor.clone()), 0);
        // Fallback: other gates still apply, then depth, then link cost.
        assert_eq!(criteria.select(&mut poor), 2);
        assert_eq!(poor[0].router_address, ShortAddress::new(0x0002));
        assert_eq!(poor[1].router_address, ShortAddress::new(0x0001));

        // A single strictly usable parent wins outright; poor links are
        // not mixed in.
        let mut mixed =
            [candidate(0x0001, UNUSABLE_LQI, 5, 0, REJOIN_EPID), candidate(0x0002, WEAK_LQI, 5, 3, REJOIN_EPID)];
        assert_eq!(criteria.select(&mut mixed), 1);
        assert_eq!(mixed[0].router_address, ShortAddress::new(0x0002));
    }

    #[test]
    fn rejoin_keeps_only_the_most_recent_update_id() {
        let criteria = end_device_criteria(4);
        let mut networks = [
            // Base-eligible but one update behind the freshest beacon: still
            // "not stale", yet R22 keeps only the most recent update id.
            candidate(0x0001, GOOD_LQI, 4, 0, REJOIN_EPID),
            candidate(0x0002, WEAK_LQI, 5, 3, REJOIN_EPID),
            candidate(0x0003, FAIR_LQI, 5, 7, REJOIN_EPID),
        ];

        assert_eq!(criteria.most_recent_update_id(&networks), Some(5));
        assert!(criteria.is_base_eligible(&networks[0]));
        assert!(!criteria.is_suitable(&networks[0], 5));

        let suitable = criteria.select(&mut networks);

        assert_eq!(suitable, 2);
        assert_eq!(addresses(&networks), [0x0002, 0x0003, 0x0001]);
    }

    #[test]
    fn most_recent_update_id_is_deterministic_across_wrap() {
        let criteria = end_device_criteria(0xFE);
        let networks = [
            candidate(0x0001, GOOD_LQI, 0xFE, 0, REJOIN_EPID), // delta 0
            candidate(0x0002, GOOD_LQI, 0x01, 0, REJOIN_EPID), // delta 3 — freshest
            candidate(0x0003, GOOD_LQI, 0xFF, 0, REJOIN_EPID), // delta 1
            candidate(0x0004, GOOD_LQI, 0xFD, 0, REJOIN_EPID), // stale, ignored
            candidate(0x0005, GOOD_LQI, 0x02, 0, OTHER_EPID),  // other network
        ];

        assert_eq!(criteria.most_recent_update_id(&networks), Some(0x01));

        // Only stale / foreign / unusable candidates: nothing to select.
        let none = [
            candidate(0x0001, GOOD_LQI, 0xFD, 0, REJOIN_EPID),
            candidate(0x0002, UNUSABLE_LQI, 0x01, 0, REJOIN_EPID),
            candidate(0x0003, GOOD_LQI, 0x01, 0, OTHER_EPID),
        ];
        assert_eq!(criteria.most_recent_update_id(&none), None);
        let mut strict = none.clone();
        assert_eq!(criteria.with_poor_link_fallback(false).select(&mut strict), 0);
        // The poor-link fallback recovers only the unusable-cost candidate.
        let mut fallback = none;
        assert_eq!(criteria.select(&mut fallback), 1);
        assert_eq!(fallback[0].router_address, ShortAddress::new(0x0002));
    }

    // ── Unknown local nwkUpdateId ───────────────────────────

    /// A device that holds no authoritative update state must not reject
    /// candidates as stale. With a fabricated reference of `0`, every ID in
    /// `0x81..=0xFF` would look stale and the device could never get back on
    /// its own network.
    #[test]
    fn unknown_local_update_id_never_rejects_a_candidate_as_stale() {
        let criteria = end_device_criteria_unknown();
        assert_eq!(criteria.nwk_update_id, None);

        for update_id in [0x00_u8, 0x01, 0x7F, 0x80, 0x81, 0xFE, 0xFF] {
            let network = candidate(0x0001, GOOD_LQI, update_id, 1, REJOIN_EPID);
            assert!(
                criteria.update_id_is_acceptable(&network),
                "update id {update_id:#04X} must not be stale against an unknown local state"
            );
            assert!(criteria.is_base_eligible(&network));
            assert_eq!(criteria.freshness(&network), None);
        }

        // Every other gate still applies unchanged.
        assert!(!criteria.is_base_eligible(&candidate(0x0002, GOOD_LQI, 0x42, 1, OTHER_EPID)));
        assert!(!criteria.is_base_eligible(&candidate(0x0003, UNUSABLE_LQI, 0x42, 1, REJOIN_EPID)));
        assert!(!criteria.is_base_eligible(&candidate_with_capacity(0x0004, GOOD_LQI, 0x42, 1, true, false)));

        // The known-state gate is unchanged by all this.
        let known = end_device_criteria(0x00);
        assert!(!known.is_base_eligible(&candidate(0x0001, GOOD_LQI, 0xFF, 1, REJOIN_EPID)));
    }

    /// With no reference point the most recent ID is the fixed point of a
    /// forward-only pairwise fold in discovery order, and the selection still
    /// narrows to exactly one update ID.
    #[test]
    fn unknown_local_update_id_picks_a_deterministic_most_recent_across_wrap() {
        let criteria = end_device_criteria_unknown();

        // A chain that wraps: 0xFD -> 0xFE -> 0x02 are each strictly newer
        // than the one before, so the fold walks forward to 0x02.
        let networks = [
            candidate(0x0001, GOOD_LQI, 0xFD, 0, REJOIN_EPID),
            candidate(0x0002, GOOD_LQI, 0xFE, 0, REJOIN_EPID),
            candidate(0x0003, GOOD_LQI, 0x02, 0, REJOIN_EPID),
            // Older than the running answer: must not pull it back.
            candidate(0x0004, GOOD_LQI, 0xFF, 0, REJOIN_EPID),
        ];
        assert_eq!(criteria.most_recent_update_id(&networks), Some(0x02));

        // Discovery order does not change which ID wins when the set is
        // orderable end to end.
        let reordered = [
            candidate(0x0004, GOOD_LQI, 0xFF, 0, REJOIN_EPID),
            candidate(0x0003, GOOD_LQI, 0x02, 0, REJOIN_EPID),
            candidate(0x0001, GOOD_LQI, 0xFD, 0, REJOIN_EPID),
            candidate(0x0002, GOOD_LQI, 0xFE, 0, REJOIN_EPID),
        ];
        assert_eq!(criteria.most_recent_update_id(&reordered), Some(0x02));

        // Ambiguous half-window pair: neither is newer, so discovery order
        // decides — deterministically, and without inventing an ordering.
        let ambiguous =
            [candidate(0x0001, GOOD_LQI, 0x00, 0, REJOIN_EPID), candidate(0x0002, GOOD_LQI, 0x80, 0, REJOIN_EPID)];
        assert_eq!(criteria.most_recent_update_id(&ambiguous), Some(0x00));
        let ambiguous_reversed =
            [candidate(0x0002, GOOD_LQI, 0x80, 0, REJOIN_EPID), candidate(0x0001, GOOD_LQI, 0x00, 0, REJOIN_EPID)];
        assert_eq!(criteria.most_recent_update_id(&ambiguous_reversed), Some(0x80));

        // Ineligible candidates never seed or move the answer.
        let with_noise = [
            candidate(0x0009, GOOD_LQI, 0x7F, 0, OTHER_EPID),
            candidate(0x000A, UNUSABLE_LQI, 0x7E, 0, REJOIN_EPID),
            candidate(0x0001, GOOD_LQI, 0xFD, 0, REJOIN_EPID),
            candidate(0x0003, GOOD_LQI, 0x02, 0, REJOIN_EPID),
        ];
        assert_eq!(criteria.most_recent_update_id(&with_noise), Some(0x02));

        // No eligible candidate at all is still "nothing to select".
        assert_eq!(criteria.most_recent_update_id(&[candidate(0x0001, GOOD_LQI, 0x02, 0, OTHER_EPID)]), None);
    }

    /// Unknown local state still narrows the scan to one update ID and then
    /// ranks by the normative minimum-depth rule.
    #[test]
    fn unknown_local_update_id_still_keeps_only_one_update_id() {
        let criteria = end_device_criteria_unknown();
        let mut networks = [
            candidate(0x0001, GOOD_LQI, 0xFE, 0, REJOIN_EPID), // older
            candidate(0x0002, WEAK_LQI, 0x01, 3, REJOIN_EPID), // newest
            candidate(0x0003, GOOD_LQI, 0x01, 1, REJOIN_EPID), // newest, shallower
            candidate(0x0004, GOOD_LQI, 0x00, 0, REJOIN_EPID), // older
        ];

        let suitable = criteria.select(&mut networks);

        assert_eq!(suitable, 2);
        assert_eq!(addresses(&networks), [0x0003, 0x0002, 0x0001, 0x0004]);
    }

    /// The criteria derived from the NIB carry the validity flag, so an
    /// un-commissioned NIB never claims to hold update state `0`.
    #[test]
    fn rejoin_criteria_report_unknown_update_id_from_a_factory_new_nib() {
        let mut nwk = NwkLayer::new(mock::Mac::new([3; 8]), DeviceType::EndDevice);
        nwk.nib.extended_pan_id = REJOIN_EPID;

        assert_eq!(nwk.nib.nwk_update_id(), None);
        assert_eq!(nwk.rejoin_parent_criteria().nwk_update_id, None);

        // A beacon that a fabricated local `0` would have called stale.
        let stale_looking = candidate(0x0001, GOOD_LQI, 0xF0, 1, REJOIN_EPID);
        assert!(nwk.rejoin_parent_criteria().is_base_eligible(&stale_looking));

        // Adopting an update state switches the gate on.
        nwk.nib.set_nwk_update_id(0x00);
        assert_eq!(nwk.rejoin_parent_criteria().nwk_update_id, Some(0x00));
        assert!(!nwk.rejoin_parent_criteria().is_base_eligible(&stale_looking));

        // And clearing it takes the gate back off.
        nwk.nib.clear_nwk_update_id();
        assert_eq!(nwk.rejoin_parent_criteria().nwk_update_id, None);
    }

    /// A restore that carries no update state must land in the unknown state,
    /// not in a known `0`.
    #[test]
    fn restoring_an_absent_update_id_leaves_it_unknown() {
        let mut nib = Nib::new();

        nib.restore_nwk_update_id(Some(0x2A));
        assert_eq!(nib.nwk_update_id(), Some(0x2A));
        assert!(nib.update_id_valid);

        nib.restore_nwk_update_id(None);
        assert_eq!(nib.nwk_update_id(), None);
        assert!(!nib.update_id_valid);
        // The raw byte is reset too, so nothing can read a stale value.
        assert_eq!(nib.update_id, 0);

        // A known 0 and an unknown state are distinguishable.
        nib.set_nwk_update_id(0);
        assert_eq!(nib.nwk_update_id(), Some(0));
    }

    #[test]
    fn rejoin_orders_suitable_candidates_by_minimum_depth_first() {
        let criteria = end_device_criteria(7);
        let mut networks = [
            candidate(0x0001, GOOD_LQI, 7, 4, REJOIN_EPID),
            candidate(0x0002, WEAK_LQI, 7, 0, REJOIN_EPID),
            candidate(0x0003, GOOD_LQI, 7, 2, REJOIN_EPID),
            candidate(0x0004, FAIR_LQI, 7, 1, REJOIN_EPID),
        ];

        let suitable = criteria.select(&mut networks);

        // Depth is normative and outranks link cost: the deepest candidate
        // loses even with the best link, and the shallowest wins with the
        // worst still-usable link.
        assert_eq!(suitable, 4);
        assert_eq!(addresses(&networks), [0x0002, 0x0004, 0x0003, 0x0001]);
    }

    #[test]
    fn rejoin_ties_at_equal_depth_are_deterministic() {
        let criteria = end_device_criteria(3);
        // Implementation tie-break 1: lower link cost at equal depth.
        let mut networks = [
            candidate(0x0001, WEAK_LQI, 3, 2, REJOIN_EPID),
            candidate(0x0002, GOOD_LQI, 3, 2, REJOIN_EPID),
            candidate(0x0003, FAIR_LQI, 3, 2, REJOIN_EPID),
        ];
        assert_eq!(criteria.select(&mut networks), 3);
        assert_eq!(addresses(&networks), [0x0002, 0x0003, 0x0001]);

        // Implementation tie-break 2: scan order when nothing else differs.
        let identical = |address: u16| candidate(address, GOOD_LQI, 3, 2, REJOIN_EPID);
        let mut in_scan_order = [identical(0x0003), identical(0x0001), identical(0x0002)];
        assert_eq!(criteria.select(&mut in_scan_order), 3);
        assert_eq!(addresses(&in_scan_order), [0x0003, 0x0001, 0x0002]);

        // Implementation tie-break 3: previous parent, ahead of scan order but
        // behind depth and cost.
        let preferring_parent = criteria.with_previous_parent(ShortAddress::new(0x0002));
        let mut with_parent = [identical(0x0003), identical(0x0001), identical(0x0002)];
        assert_eq!(preferring_parent.select(&mut with_parent), 3);
        assert_eq!(addresses(&with_parent), [0x0002, 0x0003, 0x0001]);

        // The previous parent never beats the normative depth rule.
        let mut by_depth =
            [candidate(0x0002, GOOD_LQI, 3, 3, REJOIN_EPID), candidate(0x0001, WEAK_LQI, 3, 1, REJOIN_EPID)];
        assert_eq!(preferring_parent.select(&mut by_depth), 2);
        assert_eq!(addresses(&by_depth), [0x0001, 0x0002]);
    }

    #[test]
    fn rejoin_selection_keeps_unsuitable_candidates_at_the_tail() {
        let criteria = end_device_criteria(4);
        let mut networks = [
            candidate(0x0001, UNUSABLE_LQI, 4, 1, REJOIN_EPID), // link cost
            candidate(0x0002, GOOD_LQI, 3, 1, REJOIN_EPID),     // stale
            candidate(0x0003, GOOD_LQI, 4, 3, REJOIN_EPID),     // suitable
            candidate(0x0004, GOOD_LQI, 4, 1, OTHER_EPID),      // other network
            candidate(0x0005, FAIR_LQI, 4, 1, REJOIN_EPID),     // suitable
            candidate_with_capacity(0x0006, GOOD_LQI, 4, 0, true, false), // no ED capacity
        ];

        let suitable = criteria.select(&mut networks);

        // 0x0005 is shallower than 0x0003, so depth puts it first.
        assert_eq!(suitable, 2);
        assert_eq!(addresses(&networks), [0x0005, 0x0003, 0x0001, 0x0002, 0x0004, 0x0006]);
        let most_recent = assert_some!(criteria.most_recent_update_id(&networks), "a suitable candidate exists");
        assert!(networks.iter().take(suitable).all(|network| criteria.is_suitable(network, most_recent)));
        assert!(networks.iter().skip(suitable).all(|network| !criteria.is_suitable(network, most_recent)));
    }

    #[test]
    fn rejoin_criteria_track_the_nib() {
        let mut nwk = NwkLayer::new(mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]), DeviceType::EndDevice);
        nwk.nib.extended_pan_id = REJOIN_EPID;
        nwk.nib.set_nwk_update_id(9);

        // No parent yet — nothing to prefer on a tie.
        assert_eq!(nwk.rejoin_parent_criteria(), end_device_criteria(9));
        assert_eq!(nwk.rejoin_parent_criteria().device_type, DeviceType::EndDevice);

        nwk.nib.parent_address = ShortAddress::new(0x1234);
        assert_eq!(
            nwk.rejoin_parent_criteria(),
            end_device_criteria(9).with_previous_parent(ShortAddress::new(0x1234))
        );

        // A router rejoins against the router capacity bit instead.
        let mut router = NwkLayer::new(mock::Mac::new([2; 8]), DeviceType::Router);
        router.nib.extended_pan_id = REJOIN_EPID;
        router.nib.set_nwk_update_id(9);
        assert_eq!(
            router.rejoin_parent_criteria(),
            RejoinParentCriteria::new(REJOIN_EPID, Some(9), DeviceType::Router)
        );
    }

    #[test]
    fn zigbee_capability_bytes_match_reference_stack() {
        assert_eq!(zigbee_capability_info(DeviceType::EndDevice, false).to_byte(), 0x80);
        assert_eq!(zigbee_capability_info(DeviceType::EndDevice, true).to_byte(), 0x88);
        assert_eq!(zigbee_capability_info(DeviceType::Router, true).to_byte(), 0x8E);
    }

    #[test]
    fn rejoin_leave_preserves_previous_network_identity() {
        let mut nwk = NwkLayer::new(mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]), DeviceType::EndDevice);
        nwk.joined = true;
        nwk.nib.network_address = ShortAddress::new(0x1234);
        nwk.nib.pan_id = PanId::new(0xABCD);
        nwk.nib.parent_address = ShortAddress::new(0x0000);
        nwk.nib.logical_channel = 15;
        nwk.nib.extended_pan_id = [8, 7, 6, 5, 4, 3, 2, 1];

        nwk.finish_leave(true);

        assert!(!nwk.joined);
        assert_eq!(nwk.nib.network_address, ShortAddress::new(0x1234));
        assert_eq!(nwk.nib.pan_id, PanId::new(0xABCD));
        assert_eq!(nwk.nib.parent_address, ShortAddress::new(0x0000));
        assert_eq!(nwk.nib.logical_channel, 15);
        assert_eq!(nwk.nib.extended_pan_id, [8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn final_leave_clears_previous_network_identity() {
        let mut nwk = NwkLayer::new(mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]), DeviceType::EndDevice);
        nwk.joined = true;
        nwk.nib.network_address = ShortAddress::new(0x1234);
        nwk.nib.pan_id = PanId::new(0xABCD);
        nwk.nib.parent_address = ShortAddress::new(0x0000);
        nwk.nib.logical_channel = 15;
        nwk.nib.extended_pan_id = [8, 7, 6, 5, 4, 3, 2, 1];

        nwk.finish_leave(false);

        assert!(!nwk.joined);
        assert_eq!(nwk.nib.network_address, ShortAddress::new(0xFFFF));
        assert_eq!(nwk.nib.pan_id, PanId::new(0xFFFF));
        assert_eq!(nwk.nib.parent_address, ShortAddress::new(0xFFFF));
        assert_eq!(nwk.nib.logical_channel, 0);
        assert_eq!(nwk.nib.extended_pan_id, [0; 8]);
    }

    #[test]
    fn sleepy_secure_rejoin_unicasts_and_polls_selected_parent() {
        const KEY: AesKey =
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        const DIRECT_ADDRESS: ShortAddress = ShortAddress::new(0x2345);
        const LATE_ADDRESS: ShortAddress = ShortAddress::new(0x3456);

        // A secured response: destination, assigned address, status and frame
        // counter.
        let secured = |to, address, status, counter| rejoin_response(to, address, status, Some((&KEY, counter)));
        let network = rejoin_network(0, 200);
        let mut mac = mock::Mac::new(REJOIN_DEVICE_IEEE);
        mac.enqueue_poll_response(assert_some!(secured(REJOINING_ADDRESS, ShortAddress::new(0x2222), 0x00, 4)));
        mac.enqueue_poll_response(assert_some!(secured(REJOINING_ADDRESS, REJOINED_ADDRESS, 0x01, 6)));
        let mut nwk = rejoining_end_device(mac, &network, PanId::new(0x1234), KEY);
        nwk.set_rx_on_when_idle(false);
        nwk.security_mut().commit_frame_counter(&REJOIN_PARENT_IEEE, 5);

        // This NIB was never given an authoritative update state, so the
        // staleness gate is off and the candidate is attempted on its merits.
        assert_eq!(nwk.nib().nwk_update_id(), None);

        assert_eq!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin)), Err(NwkStatus::NotPermitted));
        assert_eq!(
            nwk.nib().nwk_update_id(),
            None,
            "a refused rejoin must not make the candidate's update id authoritative"
        );
        assert_eq!(nwk.mac().poll_count(), 2);
        // Rejoin polls keep the EUI-64 fallback (a Rejoin Response may be
        // queued by extended address): never the joined-device poll.
        assert_eq!(nwk.mac().joined_poll_count(), 0);
        assert!(!nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 6));
        assert!(nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 7));

        nwk.mac_mut().enqueue_poll_response(assert_some!(secured(REJOINING_ADDRESS, REJOINED_ADDRESS, 0x00, 7)));
        let mut attempted_replay = None;
        let mut reject_replay = |replay| {
            attempted_replay = Some(replay);
            false
        };
        assert_eq!(
            block_on(nwk.nlme_join_with_replay_commit(&network, JoinMethod::Rejoin, &mut reject_replay)),
            Err(NwkStatus::NoNetworks)
        );
        assert_eq!(
            attempted_replay,
            Some(NwkReplayCounter {
                counter:         7,
                key_fingerprint: key_fingerprint(&KEY),
                key_sequence:    0,
                source:          REJOIN_PARENT_IEEE,
            })
        );
        assert_eq!(nwk.nib().network_address, REJOINING_ADDRESS);
        assert!(
            nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 7),
            "failed durable commit must not consume the live replay counter"
        );

        nwk.mac_mut().enqueue_poll_response(assert_some!(secured(REJOINING_ADDRESS, REJOINED_ADDRESS, 0x00, 7)));
        assert_eq!(assert_ok!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin))), REJOINED_ADDRESS);
        let sleepy_poll_count = nwk.mac().poll_count();
        assert_eq!(nwk.nib().pan_id, REJOIN_PAN_ID);
        assert_eq!(
            nwk.nib().nwk_update_id(),
            Some(network.update_id),
            "the parent accepted us, so the update state we rejoined against \
             is now authoritative"
        );
        assert!(!nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 7));
        assert!(nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 8));

        let tx = assert_some!(nwk.mac().tx_history().first());
        assert_eq!(
            tx.dst,
            MacAddress::Short(REJOIN_PAN_ID, REJOIN_PARENT_ADDRESS),
            "rejoin must target the selected prospective parent"
        );
        assert!(tx.ack_requested);

        let (request_header, consumed) = assert_some!(NwkHeader::parse(tx.payload.as_slice()));
        assert_eq!(request_header.dst_addr, REJOIN_PARENT_ADDRESS);
        assert_eq!(request_header.src_addr, REJOINING_ADDRESS);
        assert!(!request_header.frame_control.end_device_initiator());
        assert!(request_header.frame_control.security());
        assert_eq!(request_header.src_ieee, Some(REJOIN_DEVICE_IEEE));
        assert_eq!(assert_some!(tx.payload.as_slice().get(consumed)) & 0x07, 0);

        nwk.set_rx_on_when_idle(true);
        let noise = assert_some!(MacFrame::from_slice(&[0x00]));
        nwk.mac_mut().enqueue_rx(rejoin_indication(REJOINED_ADDRESS, noise, 100, false));
        let direct = assert_some!(secured(REJOINED_ADDRESS, DIRECT_ADDRESS, 0x00, 8));
        nwk.mac_mut().enqueue_rx(rejoin_indication(REJOINED_ADDRESS, direct, 200, true));
        assert_eq!(assert_ok!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin))), DIRECT_ADDRESS);
        assert_eq!(nwk.mac().poll_count(), sleepy_poll_count, "RX-on devices must wait directly without polling");
        assert!(!nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 8));
        assert!(nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 9));

        let late = assert_some!(secured(DIRECT_ADDRESS, LATE_ADDRESS, 0x00, 9));
        nwk.mac_mut().enqueue_rx(rejoin_indication(DIRECT_ADDRESS, late, 200, true));
        nwk.mac_mut().set_rx_delay_us(REJOIN_RESPONSE_WAIT_US);
        assert_eq!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin)), Err(NwkStatus::NoNetworks));
        assert_eq!(nwk.nib().network_address, DIRECT_ADDRESS);
        assert!(
            nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 9),
            "a response at or after the deadline must not be authenticated"
        );

        nwk.set_rx_on_when_idle(false);
        nwk.mac_mut().enqueue_poll_response(assert_some!(secured(DIRECT_ADDRESS, LATE_ADDRESS, 0x00, 9)));
        nwk.mac_mut().set_poll_delay_us(REJOIN_RESPONSE_WAIT_US);
        assert_eq!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin)), Err(NwkStatus::NoNetworks));
        assert_eq!(nwk.nib().network_address, DIRECT_ADDRESS);
        assert!(
            nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 9),
            "a late indirect response must not be authenticated"
        );
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn a_secure_rejoin_admits_a_new_parent_to_a_full_end_device_replay_table() {
        const OLD_PARENT_IEEE: IeeeAddress = [0x0A; 8];
        const KEY: AesKey = [0x5A; 16];
        const OLD_PARENT_ADDRESS: ShortAddress = ShortAddress::new(0x0A0A);

        let network = rejoin_network(0, 200);
        let mut mac = mock::Mac::new(REJOIN_DEVICE_IEEE);
        mac.enqueue_poll_response(assert_some!(rejoin_response(
            REJOINING_ADDRESS,
            REJOINED_ADDRESS,
            0x00,
            Some((&KEY, 77))
        )));
        let mut nwk = rejoining_end_device(mac, &network, REJOIN_PAN_ID, KEY);
        nwk.set_rx_on_when_idle(false);
        let mut old_parent = neighbor::Entry::new_from_annce(OLD_PARENT_ADDRESS, OLD_PARENT_IEEE);
        old_parent.relationship = Relationship::Parent;
        old_parent.active = true;
        assert_ok!(nwk.neighbors.add_or_update(old_parent));
        // The old parent's floor was admitted first, then other neighbours
        // filled every remaining slot: the new parent has no free slot.
        let other_neighbours = || (0x11_u8..).take(MAX_FRAME_COUNTER_ENTRIES.saturating_sub(1)).map(|byte| [byte; 8]);
        assert!(nwk.security_mut().commit_frame_counter(&OLD_PARENT_IEEE, 10));
        for neighbour in other_neighbours() {
            assert!(nwk.security_mut().commit_frame_counter(&neighbour, 10));
        }

        assert_eq!(assert_ok!(block_on(nwk.nlme_join(&network, JoinMethod::Rejoin))), REJOINED_ADDRESS);
        // The new parent replaced the earliest-admitted floor (the former
        // parent, now an ordinary neighbour) and is authoritative.
        assert!(!nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 77));
        assert!(nwk.security().check_frame_counter(&REJOIN_PARENT_IEEE, 78));
        assert!(!nwk.security().has_frame_counter_for_key(&OLD_PARENT_IEEE, 0));
        for neighbour in other_neighbours() {
            assert!(nwk.security().has_frame_counter_for_key(&neighbour, 0));
        }
    }

    #[test]
    fn trust_center_rejoin_is_unsecured_even_with_a_stored_network_key() {
        let network = rejoin_network(3, 220);
        let response = assert_some!(rejoin_response(REJOINING_ADDRESS, REJOINED_ADDRESS, 0, None));
        let mut mac = mock::Mac::new(REJOIN_DEVICE_IEEE);
        mac.enqueue_rx(rejoin_indication(REJOINING_ADDRESS, response, 220, false));
        let mut nwk = rejoining_end_device(mac, &network, REJOIN_PAN_ID, [0x55; 16]);
        nwk.set_rx_on_when_idle(true);

        assert_eq!(assert_ok!(block_on(nwk.nlme_join(&network, JoinMethod::TrustCenterRejoin))), REJOINED_ADDRESS);
        let request = assert_some!(nwk.mac().tx_history().first());
        let (header, consumed) = assert_some!(NwkHeader::parse(request.payload.as_slice()));
        assert!(!header.frame_control.security());
        assert_eq!(
            request.payload.as_slice().get(consumed..),
            Some(&[u8::from(NwkCommandId::RejoinRequest), 0x88][..])
        );
    }

    /// The indirect transmission timeout holds the MAC's own transactions
    /// as long (whole unit periods, rounded up), through a reset of the
    /// MAC's PIB; a refused timeout changes neither.
    #[test]
    fn the_indirect_transmission_timeout_is_the_macs_persistence_time_too() {
        let mut nwk = NwkLayer::new(mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]), DeviceType::Coordinator);
        assert_eq!(nwk.indirect_transmission_timeout_ms(), indirect::DEFAULT_HOLD_MS);
        assert_eq!(nwk.mac().transaction_persistence_time(), pib::DEFAULT_TRANSACTION_PERSISTENCE_TIME);

        assert_ok!(nwk.set_indirect_transmission_timeout_ms(3_000));
        assert_eq!(nwk.indirect_transmission_timeout_ms(), 3_000);
        assert_eq!(nwk.mac().transaction_persistence_time(), 196);

        for refused in [0, indirect::MAX_HOLD_MS + 1] {
            assert_eq!(nwk.set_indirect_transmission_timeout_ms(refused), Err(NwkStatus::InvalidParameter));
        }
        assert_eq!(nwk.indirect_transmission_timeout_ms(), 3_000);
        assert_eq!(nwk.mac().transaction_persistence_time(), 196);

        assert_ok!(nwk.nlme_reset(false));
        assert_eq!(nwk.indirect_transmission_timeout_ms(), 3_000);
        assert_eq!(nwk.mac().transaction_persistence_time(), 196);

        assert_ok!(nwk.set_indirect_transmission_timeout_ms(indirect::DEFAULT_HOLD_MS));
        assert_eq!(nwk.mac().transaction_persistence_time(), pib::DEFAULT_TRANSACTION_PERSISTENCE_TIME);
        assert_ok!(nwk.set_indirect_transmission_timeout_ms(indirect::MAX_HOLD_MS));
        assert_eq!(nwk.mac().transaction_persistence_time(), 1_954);
    }
}
