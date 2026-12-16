//! R22 conflict management: address conflicts (§3.6.1.9) and PAN identifier
//! conflicts (§3.6.1.13).
//!
//! Two different identifiers can collide on a Zigbee network:
//!
//! * two devices can end up holding the same 16-bit `nwkNetworkAddress`,
//!   because stochastic address assignment does not coordinate;
//! * two *networks* can end up using the same 16-bit PAN identifier, because it
//!   is not globally unique.
//!
//! Both are resolved by NWK commands rather than by the application: an
//! address conflict by a Network Status command with status code `0x0D`, a PAN
//! identifier conflict by a Network Report (0x09) to the network manager and a
//! Network Update (0x0A) from it.
//!
//! # Trust
//!
//! Every conflict signal implemented here mutates network-defining state — the
//! device's own short address, or the PAN identifier it operates on. On a
//! secured network this module therefore only ever acts on frames that already
//! passed NWK CCM* authentication; the receive path applies that gate before
//! calling in. An unauthenticated "conflict" would otherwise be a one-frame
//! denial of service against any device in radio range.
//!
//! Authentication proves membership, not role. A Network Status `0x0D` from a
//! device this node knows to be an end device is ignored: R22 §3.6.1.9.3 only
//! lets routers and the coordinator announce a conflict on another device's
//! address, and an end device resolves its own conflict by rejoining.
//!
//! # Roles
//!
//! Detection of a conflict on the *local* address, and the resulting rejoin,
//! apply to every role including a sleepy end device. A device that discovers
//! its *own* address conflict also broadcasts the mandatory Network Status
//! before it rejoins. Everything that requires forwarding — broadcasting a
//! conflict on another device's behalf, reassigning a child, and receiving
//! Network Report — is a router and coordinator behavior and is gated on
//! [`NwkLayer::can_route`]. A Network Update, in contrast, is received by
//! every authenticated member of the network.

use crate::{
    DeviceType,
    NwkLayer,
    NwkStatus,
    PendingAddressConflict,
    PendingChannelChange,
    PendingPanIdUpdate,
    frames::{MAX_PAN_ID_CONFLICT_REPORT, PanIdConflictReport, PanIdUpdate},
    nib::AddressAssignMethod,
    nlde::{NwkCommandOutcome, is_unicast_address},
    nlme::nwk_update_id_is_newer,
    routing,
};
#[cfg(feature = "router")]
use crate::{
    NlmeNwkStatusIndication,
    frames::NetworkStatusCommand,
    neighbor::{self, Relationship},
};
use zigbee_mac::{MacDriver, pib};
use zigbee_types::{IeeeAddress, PanId, ShortAddress};

/// `nwkcMaxBroadcastJitter` — R22 Table 3-57 gives `0x7D0` octet durations,
/// which is 64 ms at the 2.4 GHz octet duration of 32 µs.
pub const MAX_BROADCAST_JITTER_US: u32 = 64_000;

/// `nwkNetworkBroadcastDeliveryTime` in microseconds.
///
/// R22 Table 3-58 derives it from `nwkPassiveAckTimeout` and
/// `nwkMaxBroadcastRetries`; the NIB default in this stack is 9 s, which is the
/// value a broadcast is allowed to take to reach the whole network. A PAN
/// identifier update may only take effect after that time so the broadcast that
/// announced it can still travel on the old PAN identifier (R22 §3.6.1.13.3).
pub const NETWORK_BROADCAST_DELIVERY_TIME_US: u32 = 9_000_000;

/// The default number of PAN identifier conflict reports that move the
/// network: the first one (R22 §3.6.1.13.2).
pub const DEFAULT_PAN_ID_CONFLICT_REPORT_THRESHOLD: u8 = 1;

/// The largest PAN identifier conflict report threshold
/// ([`NwkLayer::set_pan_id_conflict_report_threshold`], `EmberZNet`'s bound).
pub const MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD: u8 = 63;

/// How long the network manager adds up PAN identifier conflict reports
/// from the first one it counted: one minute, as `EmberZNet` does.
pub const PAN_ID_CONFLICT_REPORT_WINDOW_US: u32 = 60_000_000;

/// Reports from one reporter that move the network on their own.
///
/// Fewer distinct reporters than the threshold reported the conflict: a real
/// conflict that only one router can see (a network of one router, or the
/// foreign network at its edge) keeps being reported.
pub const PAN_ID_CONFLICT_SINGLE_REPORTER_REPORTS: u8 = 3;

/// How long the reports of [`PAN_ID_CONFLICT_SINGLE_REPORTER_REPORTS`] span
/// at least.
///
/// Ten minutes, so one burst from a buggy router, or a corrupt beacon it
/// heard again and again, does not move the network.
pub const PAN_ID_CONFLICT_SINGLE_REPORTER_SPAN_US: u32 = 600_000_000;

/// How long one reporter's reports count from the first of them: an hour (a
/// microsecond clock of 32 bits wraps after 71 minutes); a report later than
/// that starts its count over.
pub const PAN_ID_CONFLICT_SINGLE_REPORTER_HORIZON_US: u32 = 3_600_000_000;

/// Reporters whose repeated reports the network manager follows at a time.
const MAX_REPEATING_REPORTERS: usize = 4;

/// Distinct reporters counted in one window: the largest threshold
/// ([`MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD`]), which starts the count over.
const MAX_COUNTED_REPORTERS: usize = 63;

/// The IEEE address that means "unknown" in an address map entry.
const NULL_IEEE: IeeeAddress = [0_u8; 8];
/// The IEEE address a device uses when it has to name an unknown destination.
const BROADCAST_IEEE: IeeeAddress = [0xFF_u8; 8];

/// The result of checking a statement of identity against the address map.
///
/// A conflicting statement must not be recorded — the mapping this device
/// already holds stays until the conflict is resolved — so the caller needs to
/// tell "nothing to do" from "conflict handled here" even when the conflict
/// produced no work for the layer above.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressCheck {
    /// The pairing conflicts with a mapping this device already holds.
    Conflict {
        /// Lifecycle work this conflict creates for the layer above.
        outcome: Option<NwkCommandOutcome>,
    },
    /// The pairing agrees with the address map, or was recorded into it.
    Consistent,
}

/// What the network manager makes of a Network Report.
enum NetworkReport {
    /// Counted, below [`NwkLayer::pan_id_conflict_report_threshold`].
    Counted,
    /// Not acted on: malformed, for another network, not for this device,
    /// an update already in flight, or no replacement PAN identifier.
    Ignored,
    /// The update to broadcast.
    Update(PanIdUpdate),
}

/// The network manager's count of PAN identifier conflict reports: the
/// distinct reporters within [`PAN_ID_CONFLICT_REPORT_WINDOW_US`] of the
/// first one counted, against the threshold that moves the network, and
/// each reporter's repeated reports for the single-reporter fallback.
///
/// `EmberZNet` counts every report, so one router that keeps reporting (a
/// bug, or a corrupt beacon that passed its CRC check) moves the network,
/// the most disruptive event a home network can have. Here a report counts
/// once per reporter within the window; a conflict only one router sees
/// still moves the network once that router has reported it
/// [`PAN_ID_CONFLICT_SINGLE_REPORTER_REPORTS`] times over at least
/// [`PAN_ID_CONFLICT_SINGLE_REPORTER_SPAN_US`].
#[derive(Debug, Clone)]
pub(crate) struct PanIdConflictReports {
    /// Each reporter's reports, for the single-reporter fallback.
    repeats:         heapless::Vec<RepeatedReports, MAX_REPEATING_REPORTERS>,
    /// The distinct reporters of the current window.
    reporters:       heapless::Vec<ShortAddress, MAX_COUNTED_REPORTERS>,
    /// Distinct reporters that move the network (1 to
    /// [`MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD`]).
    threshold:       u8,
    /// Monotonic time of the first report of the current window, µs.
    window_start_us: u32,
}

/// One reporter's reports since the first of them.
#[derive(Debug, Clone, Copy)]
struct RepeatedReports {
    /// Monotonic time of the first report counted, µs.
    first_us: u32,
    /// The reporter: the Network Report's NWK source.
    reporter: ShortAddress,
    /// Reports counted since `first_us`.
    reports:  u8,
}

impl PanIdConflictReports {
    /// No report counted, the [`DEFAULT_PAN_ID_CONFLICT_REPORT_THRESHOLD`].
    pub(crate) const fn new() -> Self {
        Self {
            repeats:         heapless::Vec::new(),
            reporters:       heapless::Vec::new(),
            threshold:       DEFAULT_PAN_ID_CONFLICT_REPORT_THRESHOLD,
            window_start_us: 0,
        }
    }

    /// Count a report from `reporter` at `now_us`: whether it moves the
    /// network, which starts every count over. A report later than the
    /// window after the first one counted starts a new window.
    fn note(&mut self, reporter: ShortAddress, now_us: u32) -> bool {
        if self.reporters.is_empty() || now_us.wrapping_sub(self.window_start_us) >= PAN_ID_CONFLICT_REPORT_WINDOW_US {
            self.reporters.clear();
            self.window_start_us = now_us;
        }
        // The window holds fewer reporters than the largest threshold: the
        // one that reaches the threshold starts the count over.
        if !self.reporters.contains(&reporter) && self.reporters.push(reporter).is_err() {
            log::warn!("[NWK] PAN ID conflict reporters: no room for 0x{:04X}", reporter.get());
        }
        if self.reporters.len() >= usize::from(self.threshold) || self.single_reporter_repeats(reporter, now_us) {
            self.restart();
            return true;
        }
        false
    }

    /// Distinct reporters counted in the current window.
    const fn reporters(&self) -> usize { self.reporters.len() }

    /// Forget the reports counted so far.
    pub(crate) fn restart(&mut self) {
        self.reporters.clear();
        self.repeats.clear();
    }

    /// Count `reporter`'s report at `now_us` towards the single-reporter
    /// fallback: whether it has now reported often and long enough.
    fn single_reporter_repeats(&mut self, reporter: ShortAddress, now_us: u32) -> bool {
        let fresh = RepeatedReports { first_us: now_us, reporter, reports: 0 };
        let index = if let Some(index) = self.repeats.iter().position(|repeats| repeats.reporter == reporter) {
            index
        } else {
            if self.repeats.is_full()
                && let Some(oldest) = self
                    .repeats
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, repeats)| now_us.wrapping_sub(repeats.first_us))
                    .map(|(index, _)| index)
            {
                self.repeats.swap_remove(oldest);
            }
            // Room was made above.
            self.repeats.push(fresh).unwrap_or_default();
            self.repeats.len().saturating_sub(1)
        };
        let Some(repeats) = self.repeats.get_mut(index) else {
            return false;
        };
        if now_us.wrapping_sub(repeats.first_us) >= PAN_ID_CONFLICT_SINGLE_REPORTER_HORIZON_US {
            *repeats = fresh;
        }
        repeats.reports = repeats.reports.saturating_add(1);
        repeats.reports >= PAN_ID_CONFLICT_SINGLE_REPORTER_REPORTS
            && now_us.wrapping_sub(repeats.first_us) >= PAN_ID_CONFLICT_SINGLE_REPORTER_SPAN_US
    }
}

/// What resolving a conflict on this device's own address requires.
///
/// R22 §3.6.1.9.3: an end device — or any device whose address was assigned by
/// its parent rather than picked stochastically — rejoins to obtain a new
/// address; a stochastically addressed router picks a new one itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AddressConflictResolution {
    /// Pick a new address locally with
    /// [`NwkLayer::assign_new_local_address`].
    NewLocalAddress,
    /// Rejoin the network to be given a new address.
    Rejoin,
}

#[cfg_attr(
    feature = "host-passthrough",
    expect(
        clippy::multiple_inherent_impl,
        reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events)"
    )
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Whether this device detects and corrects address conflicts.
    ///
    /// R22 §3.6.1.9: conflict detection is enabled when `nwkUniqueAddr` is
    /// FALSE, which is the case whenever addresses are assigned stochastically
    /// rather than by tree assignment.
    #[inline]
    #[must_use = "a conflict check only matters when detection is enabled"]
    pub const fn address_conflict_detection_enabled(&self) -> bool {
        self.nib.address_assign == AddressAssignMethod::Stochastic
    }

    /// Whether `reporter` is a device this node knows to be an end device, and
    /// so cannot be the source of an actionable address-conflict report.
    ///
    /// R22 §3.6.1.9.3 gives the duty to announce a conflict on *another*
    /// device's address to a coordinator or router. The only status an end
    /// device may send names its own previous address, and it resolves that
    /// conflict itself by rejoining; R23 §3.6.1.10.5 goes further and says an
    /// end device shall not resolve any conflict at all. An end device's
    /// status therefore never obliges anybody else to move. `EmberZNet` sleepy
    /// end devices have been seen sending one that names their new parent
    /// right after a rejoin, with no second holder of that address anywhere
    /// in the network; honouring it renumbers a healthy router.
    ///
    /// A reporter that is not in the neighbour table cannot be classified and
    /// is trusted: a router that detects a conflict may be many hops away from
    /// either holder of the address.
    #[cfg(feature = "router")]
    pub(crate) fn address_conflict_reporter_is_end_device(&self, reporter: ShortAddress) -> bool {
        self.neighbors.find_by_short(reporter).is_some_and(|entry| entry.device_type == neighbor::DeviceType::EndDevice)
    }

    /// Arm a deferred channel change (R22 §2.4.3.3.9): an accepted
    /// `Mgmt_NWK_Update_req{ScanDuration 0xFE}` retunes the radio only after
    /// `nwkNetworkBroadcastDeliveryTime`, so that the broadcast that carried
    /// it can still cross the network on the old channel. Re-arming for the
    /// channel already pending keeps the original deadline (retransmissions).
    #[inline]
    pub fn arm_channel_change(&mut self, channel: u8) {
        if self.pending_channel_change.is_some_and(|pending| pending.channel == channel) {
            return;
        }
        let apply_at_us = self.mac.monotonic_micros().wrapping_add(NETWORK_BROADCAST_DELIVERY_TIME_US);
        self.pending_channel_change = Some(PendingChannelChange { apply_at_us, channel });
    }

    /// Arm the deferred PAN identifier switch.
    pub(crate) fn arm_pan_id_update(&mut self, new_pan_id: PanId) {
        let apply_at_us = self.mac.monotonic_micros().wrapping_add(NETWORK_BROADCAST_DELIVERY_TIME_US);
        self.pending_pan_id_update = Some(PendingPanIdUpdate { apply_at_us, new_pan_id });
    }

    /// Pick and apply a new short address after a local address conflict
    /// (R22 §3.6.1.9.3 stochastic branch).
    ///
    /// The replacement is chosen randomly while avoiding every address this
    /// device holds in NIB state — its own, its parent's, and every neighbor —
    /// as well as the reserved and broadcast ranges. The MAC PIB is retuned
    /// before the NIB so the radio can never be listening for the old address
    /// while the stack believes it owns the new one.
    ///
    /// The caller owns what comes next: persisting the new address and
    /// announcing it with a `Device_annce` (R22 §3.6.1.9.2 requires a
    /// `Device_annce` or a route discovery after an address change).
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when this device is not joined, when no
    /// free address turned up, or when the MAC refused the new address.
    #[inline]
    pub async fn assign_new_local_address(&mut self) -> Result<ShortAddress, NwkStatus> {
        if !self.joined {
            return Err(NwkStatus::InvalidRequest);
        }
        let previous = self.nib.network_address;
        let mut candidate = previous;
        // Bounded search: a neighbor table can only hold so many addresses, so
        // a handful of draws is always enough to miss all of them.
        for attempt in 0..16_u32 {
            let sample = routing::random_sample(
                self.mac.monotonic_micros().wrapping_add(attempt.wrapping_mul(0x9E37_79B9))
                    ^ (u32::from(previous.get()) << 16_u32),
            );
            let proposed = ShortAddress::new(sample.rem_euclid(0xFFF7).truncate());
            if proposed == previous
                || proposed == ShortAddress::COORDINATOR
                || !is_unicast_address(proposed)
                || proposed == self.nib.parent_address
                || self.neighbors.find_by_short(proposed).is_some()
                || self.routing.next_hop(proposed).is_some()
            {
                continue;
            }
            candidate = proposed;
            break;
        }
        if candidate == previous {
            log::error!("[NWK] No free short address found for conflict resolution");
            return Err(NwkStatus::InvalidRequest);
        }

        self.mac
            .mlme_set(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(candidate))
            .await
            .or(Err(NwkStatus::InvalidRequest))?;
        self.nib.network_address = candidate;
        // The old address is no longer ours: drop routing state that named it
        // so a stale entry cannot send our traffic to the offending device.
        self.routing.remove(previous);
        self.neighbors.remove(previous);
        // R22 §3.6.1.9.3: tell the next higher layer the address changed
        // (NLME-NWK-STATUS.indication, "network address update"), which it
        // answers with a Device_annce for the new address.
        #[cfg(feature = "router")]
        {
            self.pending_nwk_status = Some(NlmeNwkStatusIndication {
                network_addr: candidate,
                status:       NetworkStatusCommand::NETWORK_ADDRESS_UPDATE,
            });
        };
        log::warn!("[NWK] Short address changed 0x{:04X} -> 0x{:04X} after conflict", previous.get(), candidate.get());
        Ok(candidate)
    }

    /// Whether a beacon reveals a PAN identifier conflict (R22 §3.6.1.13.1).
    ///
    /// A conflict exists when a beacon carries this network's short PAN
    /// identifier but a different — or absent — extended PAN identifier.
    #[inline]
    #[must_use = "a revealed conflict is to be reported to the network manager"]
    pub fn beacon_reveals_pan_id_conflict(&self, pan_id: PanId, epid: Option<IeeeAddress>) -> bool {
        self.joined
            && pan_id == self.nib.pan_id
            && epid.is_none_or(|beacon_epid| beacon_epid != self.nib.extended_pan_id)
    }

    /// Drop a queued conflict broadcast for `address` (R22 §3.6.1.9.3 asks a
    /// device to cancel its own broadcast when an identical one arrives during
    /// the jitter window).
    fn cancel_address_conflict_broadcast(&mut self, address: ShortAddress) {
        if let Some(index) = self.pending_conflicts.iter().position(|pending| pending.address == address) {
            self.pending_conflicts.swap_remove(index);
        }
    }

    /// Drop a pending channel change (a newer update returned to the
    /// current channel).
    #[inline]
    pub const fn cancel_channel_change(&mut self) { self.pending_channel_change = None; }

    /// Note a conflict on this device's own address and report how it must be
    /// resolved (R22 §3.6.1.9.3).
    ///
    /// The device informs the network, naming its *previous* address, unless
    /// it learned of the conflict from a Network Status command that already
    /// carries exactly that payload — R22 only asks for the broadcast when the
    /// conflict was learned some other way. This includes an end device: it
    /// must announce its previous short address before rejoining.
    pub(crate) fn detect_local_address_conflict(&mut self) -> NwkCommandOutcome {
        let previous = self.nib.network_address;
        log::warn!("[NWK] Local address conflict on 0x{:04X}", previous.get());
        host_event!(self.host_note_conflict(previous));
        self.queue_address_conflict_broadcast(previous);
        NwkCommandOutcome::AddressConflict { previous, resolution: self.local_conflict_resolution() }
    }

    /// Handle a received Network Report command (R22 §3.6.1.13.2).
    ///
    /// Only the device named by `nwkManagerAddr` acts on it: it selects a
    /// replacement PAN identifier that appears neither in the report nor in its
    /// own neighborhood, increments `nwkUpdateId`, and broadcasts a Network
    /// Update. The switch itself is deferred by
    /// `nwkNetworkBroadcastDeliveryTime` for the manager as well, so that the
    /// update broadcast can still reach the network on the old PAN identifier.
    ///
    /// The manager acts once [`Self::pan_id_conflict_report_threshold`]
    /// distinct reporters (the reports' NWK sources) reported a conflict
    /// within [`PAN_ID_CONFLICT_REPORT_WINDOW_US`] of the first one counted
    /// (`EmberZNet`'s `PAN_ID_CONFLICT_REPORT_THRESHOLD`, which counts every
    /// report: a corrupt beacon that passed its CRC check makes one router
    /// report a conflict that is not there), or once one reporter repeated
    /// it often and long enough ([`PanIdConflictReports`]).
    ///
    /// Returns the update to broadcast, which the async command path sends.
    #[cfg(feature = "router")]
    pub(crate) fn handle_network_report(&mut self, reporter: ShortAddress, payload: &[u8]) -> Option<PanIdUpdate> {
        match self.network_report(reporter, payload) {
            NetworkReport::Update(update) => Some(update),
            NetworkReport::Counted | NetworkReport::Ignored => None,
        }
    }

    /// Handle a received Network Status command with status code `0x0D`
    /// (R22 §3.6.1.9.3) from `reporter`.
    ///
    /// A report from a known end device is ignored entirely (see
    /// [`Self::address_conflict_reporter_is_end_device`]). Otherwise three
    /// cases, in order:
    ///
    /// * the offending address is ours — we must change it, and we do *not*
    ///   rebroadcast, because the network has already been told;
    /// * the offending address belongs to an end device child of ours — we pick
    ///   a new address for it and tell it with an unsolicited rejoin response;
    /// * otherwise — somebody else already announced this exact conflict, so
    ///   any identical broadcast of our own is cancelled.
    pub(crate) fn handle_network_status_address_conflict(
        &mut self,
        reporter: ShortAddress,
        offending: ShortAddress,
    ) -> Option<NwkCommandOutcome> {
        if !self.address_conflict_detection_enabled() || !is_unicast_address(offending) {
            return None;
        }
        #[cfg(feature = "router")]
        if self.address_conflict_reporter_is_end_device(reporter) {
            log::warn!(
                "[NWK] Ignoring address conflict on 0x{:04X} reported by end device 0x{:04X}",
                offending.get(),
                reporter.get(),
            );
            return None;
        }
        // Only a router classifies the reporter.
        #[cfg(not(feature = "router"))]
        let _: ShortAddress = reporter;
        host_event!(self.host_note_conflict(offending));

        if offending == self.nib.network_address {
            let previous = self.nib.network_address;
            log::warn!("[NWK] Address conflict announced for our own address 0x{:04X}", previous.get());
            // Learned *from* a network status command: R22 asks for a broadcast
            // only when the conflict was learned another way, so nothing is
            // queued here.
            self.cancel_address_conflict_broadcast(offending);
            return Some(NwkCommandOutcome::AddressConflict { previous, resolution: self.local_conflict_resolution() });
        }

        // Somebody else announced it — our own identical broadcast is
        // redundant.
        self.cancel_address_conflict_broadcast(offending);

        #[cfg(not(feature = "router"))]
        return None;
        #[cfg(feature = "router")]
        {
            let child = self.neighbors.find_by_short(offending).filter(|entry| is_end_device_child(entry))?;
            Some(NwkCommandOutcome::ChildAddressConflict { child: offending, ieee: child.ieee_address })
        }
    }

    /// Handle a received Network Update command (R22 §3.6.1.13.3).
    ///
    /// The update is accepted when it names this network and carries a strictly
    /// newer `nwkUpdateId` than the one held locally — the manager increments
    /// it before sending, so a repeat of an update already in flight is
    /// idempotent and an older one is a stale replay. The new PAN identifier is
    /// adopted only after `nwkNetworkBroadcastDeliveryTime`, so the broadcast
    /// that carries it can still cross the network on the old PAN identifier.
    pub(crate) fn handle_network_update(&mut self, src: ShortAddress, payload: &[u8]) {
        if src != self.nib.nwk_manager_addr {
            log::warn!("[NWK] Network Update from non-manager 0x{:04X} ignored", src.get());
            return;
        }
        let Some(update) = PanIdUpdate::parse(payload) else {
            log::warn!("[NWK] Malformed Network Update from 0x{:04X}", src.get());
            return;
        };
        if update.epid != self.nib.extended_pan_id {
            log::debug!("[NWK] Network Update for another network ignored");
            return;
        }
        if update.new_pan_id == self.nib.pan_id {
            return;
        }
        if let Some(pending) = self.pending_pan_id_update
            && pending.new_pan_id == update.new_pan_id
        {
            // Retransmission of an update already being applied.
            return;
        }
        match self.nib.nwk_update_id() {
            Some(local) if !nwk_update_id_is_newer(update.update_id, local) => {
                log::warn!(
                    "[NWK] Stale Network Update from 0x{:04X}: update_id={} (local {})",
                    src.get(),
                    update.update_id,
                    local,
                );
                return;
            },
            _ => {},
        }

        log::warn!(
            "[NWK] Network Update from 0x{:04X}: PAN 0x{:04X} -> 0x{:04X} (update_id={})",
            src.get(),
            self.nib.pan_id.get(),
            update.new_pan_id.get(),
            update.update_id,
        );
        // R22 §3.6.1.13.3: the update id is stored on receipt; only the PAN
        // identifier itself waits for the delivery timer.
        self.nib.set_nwk_update_id(update.update_id);
        self.arm_pan_id_update(update.new_pan_id);
    }

    /// R22 §3.6.1.9.3 resolution branch for a conflict on the local address.
    const fn local_conflict_resolution(&self) -> AddressConflictResolution {
        if self.device_type == DeviceType::EndDevice || self.nib.address_assign != AddressAssignMethod::Stochastic {
            AddressConflictResolution::Rejoin
        } else if self.device_type == DeviceType::Coordinator {
            // The coordinator has no parent to rejoin through and 0x0000 is its
            // address by definition (R22 §3.6.1.7): the offending device is the
            // one that must move, which the broadcast above tells it to do.
            AddressConflictResolution::Rejoin
        } else {
            AddressConflictResolution::NewLocalAddress
        }
    }

    /// [`Self::handle_network_report`], with why there is no update.
    fn network_report(&mut self, reporter: ShortAddress, payload: &[u8]) -> NetworkReport {
        if !self.can_route() {
            return NetworkReport::Ignored;
        }
        let Some(report) = PanIdConflictReport::parse(payload) else {
            log::warn!("[NWK] Malformed Network Report");
            return NetworkReport::Ignored;
        };
        if report.epid != self.nib.extended_pan_id {
            log::debug!("[NWK] Network Report for another network ignored");
            return NetworkReport::Ignored;
        }
        if self.nib.network_address != self.nib.nwk_manager_addr {
            // Not the network manager: R22 §3.4.9.1 routes the report to the
            // manager, and only the manager selects a new PAN identifier.
            log::debug!("[NWK] Network Report ignored: this device is not the network manager");
            return NetworkReport::Ignored;
        }
        if self.pending_pan_id_update.is_some() {
            log::debug!("[NWK] PAN ID update already in flight; report ignored");
            return NetworkReport::Ignored;
        }
        let now_us = self.mac.monotonic_micros();
        if !self.pan_id_conflict_reports.note(reporter, now_us) {
            log::info!(
                "[NWK] PAN ID conflict reported by 0x{:04X}; {} of {} reporters within a minute",
                reporter.get(),
                self.pan_id_conflict_reports.reporters(),
                self.pan_id_conflict_reports.threshold,
            );
            return NetworkReport::Counted;
        }

        let Some(new_pan_id) = self.select_replacement_pan_id(&report.pan_ids) else {
            return NetworkReport::Ignored;
        };
        let update_id = self.nib.nwk_update_id().unwrap_or(self.nib.update_id).wrapping_add(1);
        self.nib.set_nwk_update_id(update_id);
        self.arm_pan_id_update(new_pan_id);
        log::warn!(
            "[NWK] PAN ID conflict reported; moving 0x{:04X} -> 0x{:04X} (update_id={})",
            self.nib.pan_id.get(),
            new_pan_id.get(),
            update_id,
        );
        NetworkReport::Update(PanIdUpdate { epid: self.nib.extended_pan_id, update_id, new_pan_id })
    }

    /// Record an authenticated (short address, IEEE address) pairing and report
    /// any address conflict it reveals (R22 §3.6.1.9.1, §3.6.1.9.2).
    ///
    /// The pairing may come from the source IEEE address field of a NWK header,
    /// from a `Device_annce`, or from any other authenticated statement of
    /// identity. Three outcomes are possible:
    ///
    /// * the address map holds no entry, or a null IEEE address — the mapping
    ///   is recorded, no conflict;
    /// * the address map holds the same IEEE address — nothing to do;
    /// * the address map holds a *different* non-null IEEE address — a conflict
    ///   exists elsewhere in the network, and a router or coordinator informs
    ///   the network about it.
    ///
    /// A pairing that names this device's own address with somebody else's IEEE
    /// address is a conflict on the *local* address and is reported to the
    /// caller instead, because resolving it changes this device's own identity.
    #[inline(never)]
    pub fn note_address_information(&mut self, address: ShortAddress, ieee: IeeeAddress) -> AddressCheck {
        if !self.joined
            || !self.address_conflict_detection_enabled()
            || !is_unicast_address(address)
            || ieee == NULL_IEEE
            || ieee == BROADCAST_IEEE
        {
            return AddressCheck::Consistent;
        }

        if address == self.nib.network_address {
            if ieee == self.nib.ieee_address {
                return AddressCheck::Consistent;
            }
            let outcome = self.detect_local_address_conflict();
            return AddressCheck::Conflict { outcome: Some(outcome) };
        }
        // Somebody else's IEEE address may not masquerade under our own IEEE
        // address either: that is the same conflict seen from the other side,
        // and the offender is the *other* short address.
        if ieee == self.nib.ieee_address {
            return AddressCheck::Consistent;
        }
        #[cfg(not(feature = "router"))]
        {
            // A non-routing build keeps no network-wide address map and never
            // announces another device's conflict — R22 §3.6.1.9.3 gives that
            // duty to a router or the coordinator. It still detects and
            // resolves a conflict on its *own* address, above, which is the
            // only resolution an end device can perform.
            AddressCheck::Consistent
        }

        #[cfg(feature = "router")]
        {
            let known = self.find_ieee_by_short(address);
            match known {
                Some(NULL_IEEE) | None => {
                    // Nothing recorded yet — learn the mapping. This is what
                    // makes the *next* statement of identity able to detect a
                    // conflict. It goes to the address map only: the device may
                    // be any number of hops away (R22 §3.6.1.5 vs.
                    // nwkAddressMap).
                    self.update_address_map(address, ieee);
                    AddressCheck::Consistent
                },
                Some(existing) if existing == ieee => AddressCheck::Consistent,
                Some(_) => {
                    log::warn!("[NWK] Address conflict on 0x{:04X}", address.get());
                    AddressCheck::Conflict { outcome: self.report_foreign_address_conflict(address, ieee) }
                },
            }
        }
    }

    /// The PAN identifier conflict reports within one minute that make the
    /// network manager move the network (`EmberZNet`'s
    /// `PAN_ID_CONFLICT_REPORT_THRESHOLD`).
    #[inline]
    #[must_use = "the threshold is only read"]
    pub const fn pan_id_conflict_report_threshold(&self) -> u8 { self.pan_id_conflict_reports.threshold }

    /// Whether this network manager still owes the corresponding update
    /// broadcast before applying the pending PAN identifier.
    #[inline]
    #[must_use = "a pending broadcast is to be persisted with the PAN identifier"]
    pub const fn pan_id_update_broadcast_pending(&self) -> bool { self.pending_pan_id_broadcast.is_some() }

    /// The channel this device is about to move to, if any. Persisted as the
    /// operating channel already, so that a reboot inside the delivery
    /// interval resumes where the network goes.
    #[inline]
    #[must_use = "a pending channel is the operating channel to persist"]
    pub const fn pending_channel_change(&self) -> Option<u8> {
        self.pending_channel_change.map(const |pending| pending.channel)
    }

    /// The PAN identifier this device is about to move to, if any.
    #[inline]
    #[must_use = "a pending PAN identifier is the network this device is moving to"]
    pub const fn pending_pan_id(&self) -> Option<PanId> {
        self.pending_pan_id_update.map(const |pending| pending.new_pan_id)
    }

    /// Short PAN identifier waiting for `nwkNetworkBroadcastDeliveryTime`.
    #[inline]
    #[must_use = "a pending PAN identifier is to be persisted"]
    pub const fn pending_pan_id_update(&self) -> Option<PanId> {
        self.pending_pan_id_update.map(const |pending| pending.new_pan_id)
    }

    /// Queue an address-conflict broadcast after a random jitter bounded by
    /// `nwkcMaxBroadcastJitter` (R22 §3.6.1.9.3).
    ///
    /// A conflict is usually seen by several routers at once. The jitter — plus
    /// cancellation when an identical broadcast arrives first, handled in
    /// [`Self::handle_network_status_address_conflict`] — keeps that from
    /// turning into a broadcast storm. Foreign conflicts only reach this
    /// helper through the router-gated
    /// [`Self::report_foreign_address_conflict`]; a leaf uses it solely for
    /// its own mandatory announcement.
    fn queue_address_conflict_broadcast(&mut self, address: ShortAddress) {
        if !is_unicast_address(address) {
            return;
        }
        if self.pending_conflicts.iter().any(|pending| pending.address == address) {
            return;
        }
        let now = self.mac.monotonic_micros();
        let jitter = routing::random_sample(
            now ^ (u32::from(self.nib.network_address.get()) << 16_u32) ^ u32::from(address.get()),
        )
        .rem_euclid(MAX_BROADCAST_JITTER_US);
        if self
            .pending_conflicts
            .push(PendingAddressConflict { address, send_after_us: now.wrapping_add(jitter) })
            .is_err()
        {
            log::warn!("[NWK] Address conflict queue full; 0x{:04X} not announced", address.get());
        }
    }

    /// Inform the network of a conflict on an address that is not our own
    /// (R22 §3.6.1.9.3), and reassign a conflicting child if we parent one.
    ///
    /// End devices never originate this broadcast: R22 gives the obligation to
    /// a "`ZigBee` coordinator or Router".
    #[cfg(feature = "router")]
    fn report_foreign_address_conflict(
        &mut self,
        address: ShortAddress,
        ieee: IeeeAddress,
    ) -> Option<NwkCommandOutcome> {
        if !self.can_route() {
            return None;
        }
        host_event!(self.host_note_conflict(address));
        self.queue_address_conflict_broadcast(address);

        // R22 §3.6.1.9.3: a parent that detects a conflict with the address of
        // one of its end device children picks a new address for that child and
        // tells it with an unsolicited rejoin response. The child keeps its own
        // IEEE address, so the entry that must move is the one whose IEEE
        // address is *not* the newly observed one.
        let child = self
            .neighbors
            .find_by_short(address)
            .filter(|entry| entry.ieee_address != ieee && is_end_device_child(entry))?;
        Some(NwkCommandOutcome::ChildAddressConflict { child: address, ieee: child.ieee_address })
    }

    /// Report a PAN identifier conflict to the network manager, or resolve it
    /// directly when this device *is* the manager (R22 §3.6.1.13.1).
    ///
    /// `observed` is the list of PAN identifiers seen in the neighborhood,
    /// which R22 recommends building from an active scan.
    ///
    /// The network manager counts its own report as one from a router, its
    /// own address the reporter ([`Self::pan_id_conflict_report_threshold`]):
    /// below the threshold nothing is sent.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when this device does not route, or when
    /// the network manager found no replacement; [`NwkStatus::FrameTooLong`]
    /// when the report does not fit a frame; otherwise the error of sending
    /// the report or the update.
    #[inline]
    pub async fn report_pan_id_conflict(&mut self, observed: &[PanId]) -> Result<(), NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        if self.nib.network_address == self.nib.nwk_manager_addr {
            let mut report = PanIdConflictReport { epid: self.nib.extended_pan_id, pan_ids: heapless::Vec::new() };
            for pan_id in observed {
                // A full report keeps the identifiers that fit.
                report.pan_ids.push(*pan_id).unwrap_or_else(drop);
            }
            let mut payload = [0_u8; 9 + 2 * MAX_PAN_ID_CONFLICT_REPORT];
            let len = report.serialize(&mut payload).ok_or(NwkStatus::FrameTooLong)?;
            let own = self.nib.network_address;
            return match self.network_report(own, payload.get(..len).ok_or(NwkStatus::FrameTooLong)?) {
                NetworkReport::Update(update) => self.send_pan_id_update(update).await,
                NetworkReport::Counted => Ok(()),
                NetworkReport::Ignored => Err(NwkStatus::InvalidRequest),
            };
        }
        self.send_pan_id_conflict_report(observed).await
    }

    /// Restore a crash-interrupted PAN identifier transition.
    ///
    /// The full delivery interval is re-armed after reboot. Repeating the
    /// delay is safe; applying the new identifier too early is not.
    #[inline]
    pub fn restore_pending_pan_id_update(&mut self, new_pan_id: PanId, broadcast_pending: bool) -> bool {
        if self.nib.nwk_update_id().is_none()
            || new_pan_id == self.nib.pan_id
            || new_pan_id.get() == 0
            || new_pan_id.get() == 0xFFFF
        {
            return false;
        }
        self.arm_pan_id_update(new_pan_id);
        self.pending_pan_id_broadcast = broadcast_pending.then_some(PanIdUpdate {
            epid: self.nib.extended_pan_id,
            update_id: self.nib.update_id,
            new_pan_id,
        });
        true
    }

    /// Choose a PAN identifier that is used neither by the reporter's
    /// neighborhood nor by ours (R22 §3.6.1.13.2).
    fn select_replacement_pan_id(&self, reported: &[PanId]) -> Option<PanId> {
        for attempt in 0..32_u32 {
            let sample = routing::random_sample(
                self.mac.monotonic_micros().wrapping_add(attempt.wrapping_mul(0x85EB_CA6B))
                    ^ (u32::from(self.nib.pan_id.get()) << 8_u32),
            );
            // 0xFFFF is the broadcast PAN identifier and 0x0000 is avoided so a
            // zeroed PIB can never look like a legitimate network.
            let candidate = PanId::new(sample.rem_euclid(0xFFFE).truncate::<u16>().wrapping_add(1));
            if candidate == self.nib.pan_id || reported.contains(&candidate) {
                continue;
            }
            return Some(candidate);
        }
        log::error!("[NWK] No replacement PAN ID found");
        None
    }

    /// Set [`Self::pan_id_conflict_report_threshold`]; the reports counted so
    /// far start over.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidParameter`] for 0 or more than
    /// [`MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD`]; nothing changes.
    #[inline]
    pub fn set_pan_id_conflict_report_threshold(&mut self, threshold: u8) -> Result<(), NwkStatus> {
        if threshold == 0 || threshold > MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD {
            return Err(NwkStatus::InvalidParameter);
        }
        self.pan_id_conflict_reports.threshold = threshold;
        self.pan_id_conflict_reports.restart();
        Ok(())
    }
}

/// Whether `entry` is an end device child of this device, authenticated or
/// not.
#[cfg(feature = "router")]
const fn is_end_device_child(entry: &neighbor::Entry) -> bool {
    matches!(entry.device_type, neighbor::DeviceType::EndDevice)
        && matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceType,
        frames::{
            LINK_STATUS_FIRST_FRAME,
            LINK_STATUS_LAST_FRAME,
            NetworkStatusCommand,
            NwkCommandId,
            NwkFrameControl,
            NwkFrameType,
            NwkHeader,
        },
        neighbor::{self, LINK_STATUS_PERIOD_SECS, ROUTER_AGE_LIMIT, Relationship},
        nlde::{NwkCommandOutcome, NwkIndication},
    };
    use alloc::vec::Vec;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_mac::{PlatformServices as _, mock};
    use zigbee_types::PanId;

    const OUR_ADDR: ShortAddress = ShortAddress::new(0x1111);
    const OUR_IEEE: IeeeAddress = [0x11; 8];
    const PEER: ShortAddress = ShortAddress::new(0x2222);
    const PEER_IEEE: IeeeAddress = [0x22; 8];
    const IMPOSTOR_IEEE: IeeeAddress = [0x99; 8];
    const CHILD: ShortAddress = ShortAddress::new(0x3333);
    const CHILD_IEEE: IeeeAddress = [0x33; 8];
    const PAN: PanId = PanId::new(0x1234);
    const EPID: IeeeAddress = [0xE0; 8];
    /// A second reporter of a PAN identifier conflict.
    #[cfg(feature = "router")]
    const OTHER_ROUTER: ShortAddress = ShortAddress::new(0x4444);
    #[cfg(feature = "router")]
    const OTHER_ROUTER_IEEE: IeeeAddress = [0x44; 8];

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

    fn node(device_type: DeviceType) -> NwkLayer<mock::Mac> {
        let mut nwk = NwkLayer::new(mock::Mac::new(OUR_IEEE), device_type);
        nwk.set_joined(true);
        let nib = nwk.nib_mut();
        nib.network_address = OUR_ADDR;
        nib.ieee_address = OUR_IEEE;
        nib.pan_id = PAN;
        nib.extended_pan_id = EPID;
        nib.nwk_manager_addr = ShortAddress::COORDINATOR;
        nib.security_enabled = false;
        nwk
    }

    fn router_neighbour(nwk: &mut NwkLayer<mock::Mac>, address: ShortAddress, ieee: IeeeAddress) {
        let mut entry = neighbor::Entry::new_from_annce(address, ieee);
        entry.device_type = neighbor::DeviceType::Router;
        entry.incoming_cost = 2;
        assert_ok!(nwk.neighbors.add_or_update(entry));
    }

    fn end_device_child(nwk: &mut NwkLayer<mock::Mac>, address: ShortAddress, ieee: IeeeAddress) {
        let mut entry = neighbor::Entry::new_from_annce(address, ieee);
        entry.device_type = neighbor::DeviceType::EndDevice;
        entry.relationship = Relationship::Child;
        assert_ok!(nwk.neighbors.add_or_update(entry));
    }

    /// Feed a NWK command frame in as if it arrived from `src`.
    fn deliver(nwk: &mut NwkLayer<mock::Mac>, src: ShortAddress, id: NwkCommandId, body: &[u8]) {
        deliver_numbered(nwk, src, id, body, 9);
    }

    /// [`deliver`] with NWK sequence number `seq_number` (a broadcast with
    /// a sequence number seen before is a duplicate).
    fn deliver_numbered(
        nwk: &mut NwkLayer<mock::Mac>,
        src: ShortAddress,
        id: NwkCommandId,
        body: &[u8],
        seq_number: u8,
    ) {
        let header = NwkHeader {
            frame_control: NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02),
            dst_addr: ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            src_addr: src,
            radius: 1,
            seq_number,
            dst_ieee: None,
            src_ieee: None,
            multicast_control: None,
            source_route: None,
        };
        let frame = frame(&header, &[u8::from(id)], body);
        assert!(block_on(nwk.process_incoming_nwk_frame(&frame, 200)).is_none());
    }

    /// The bytes of a frame with `header`, then `id` and `body`.
    fn frame(header: &NwkHeader, id: &[u8], body: &[u8]) -> Vec<u8> {
        let mut buf = [0_u8; 128];
        let header_len = header.serialize(&mut buf);
        buf.iter().take(header_len).chain(id).chain(body).copied().collect()
    }

    /// The header, command identifier and command payload of the NWK
    /// command frame `bytes`.
    fn parse_command(bytes: &[u8]) -> Option<(NwkHeader, u8, &[u8])> {
        let (header, consumed) = NwkHeader::parse(bytes)?;
        let (&id, payload) = bytes.get(consumed..)?.split_first()?;
        Some((header, id, payload))
    }

    fn address_conflict_body(offending: ShortAddress) -> [u8; 3] {
        let [lo, hi] = offending.get().to_le_bytes();
        [NetworkStatusCommand::ADDRESS_CONFLICT, lo, hi]
    }

    /// A one-entry Link Status naming `address` with `costs`.
    fn link_status_body(address: ShortAddress, costs: u8) -> [u8; 4] {
        let [lo, hi] = address.get().to_le_bytes();
        [LINK_STATUS_FIRST_FRAME | LINK_STATUS_LAST_FRAME | 1, lo, hi, costs]
    }

    // ── R22 §3.6.3.4.2 Link Status receive processing ───────────

    #[test]
    #[cfg(feature = "router")]
    fn a_listed_receiver_takes_its_outgoing_cost_from_the_entry() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        let body = link_status_body(OUR_ADDR, 0x04);
        deliver(&mut router, PEER, NwkCommandId::LinkStatus, &body);

        let neighbour = assert_some!(router.neighbors.find_by_short(PEER));
        assert_eq!(neighbour.outgoing_cost, 4);
        assert_eq!(neighbour.link_status_age, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unlisted_receiver_inside_the_range_loses_its_outgoing_cost() {
        // R22 §3.6.3.4.2: "If the receiver's address is not found, the outgoing
        // cost field is set to 0."
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        assert_some!(router.neighbors.find_by_short_mut(PEER)).outgoing_cost = 3;

        let body = link_status_body(ShortAddress::new(0x0001), 0x02);
        deliver(&mut router, PEER, NwkCommandId::LinkStatus, &body);
        assert_eq!(assert_some!(router.neighbors.find_by_short(PEER)).outgoing_cost, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_fragment_that_does_not_cover_us_leaves_the_cost_alone() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        let peer = assert_some!(router.neighbors.find_by_short_mut(PEER));
        peer.outgoing_cost = 3;
        peer.link_status_age = 2;

        // An intermediate fragment covering 0x0001..=0x0002 only. Our address
        // (0x1111) is outside it, so the frame says nothing about our link.
        let body = [2_u8, 0x01, 0x00, 0x02, 0x02, 0x00, 0x02];
        deliver(&mut router, PEER, NwkCommandId::LinkStatus, &body);

        let neighbour = assert_some!(router.neighbors.find_by_short(PEER));
        assert_eq!(neighbour.outgoing_cost, 3, "the cost is untouched");
        assert_eq!(neighbour.link_status_age, 0, "the frame itself is still proof the router is alive");
    }

    #[test]
    fn an_end_device_ignores_link_status_entirely() {
        // R22 §3.6.3.4.2: "End devices do not process link status command
        // frames."
        let mut end_device = node(DeviceType::EndDevice);
        router_neighbour(&mut end_device, PEER, PEER_IEEE);
        let body = link_status_body(OUR_ADDR, 0x04);
        deliver(&mut end_device, PEER, NwkCommandId::LinkStatus, &body);
        assert_eq!(assert_some!(end_device.neighbors.find_by_short(PEER)).outgoing_cost, 0);
    }

    #[test]
    fn a_router_neighbour_goes_stale_after_the_router_age_limit() {
        // R22 §3.6.3.4.3: after nwkRouterAgeLimit missed link status periods
        // the outgoing cost is discarded.
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        assert_some!(router.neighbors.find_by_short_mut(PEER)).outgoing_cost = 3;
        end_device_child(&mut router, CHILD, CHILD_IEEE);
        assert_some!(router.neighbors.find_by_short_mut(CHILD)).outgoing_cost = 1;

        for _ in 0..ROUTER_AGE_LIMIT {
            router.tick_router_maintenance(LINK_STATUS_PERIOD_SECS);
            assert_eq!(
                assert_some!(router.neighbors.find_by_short(PEER)).outgoing_cost,
                3,
                "the cost survives until the limit is exceeded",
            );
        }
        router.tick_router_maintenance(LINK_STATUS_PERIOD_SECS);
        assert_eq!(assert_some!(router.neighbors.find_by_short(PEER)).outgoing_cost, 0);
        assert_eq!(
            assert_some!(router.neighbors.find_by_short(CHILD)).outgoing_cost,
            1,
            "an end device never issues link status and is never aged this way",
        );
    }

    // ── R22 §3.6.1.9 address conflicts ──────────────────────────

    /// An unsecured unicast is still accepted on a secured network so pre-key
    /// APS commissioning traffic can arrive, and its NWK header is plaintext
    /// that any device in range can write. It must never be able to take a
    /// device off its address.
    #[test]
    fn an_unauthenticated_header_cannot_claim_an_address_conflict() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().security_enabled = true;
        router_neighbour(&mut router, PEER, PEER_IEEE);

        // A plaintext data frame addressed to our short address but to somebody
        // else's IEEE address — the strongest R22 §3.6.1.9.2 evidence there is,
        // forged by a device with no keys at all.
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Data))
                .with_protocol_version(0x02)
                .with_dst_ieee_present(true)
                .with_src_ieee_present(true),
            dst_addr:          OUR_ADDR,
            src_addr:          PEER,
            radius:            5,
            seq_number:        3,
            dst_ieee:          Some(IMPOSTOR_IEEE),
            src_ieee:          Some(IMPOSTOR_IEEE),
            multicast_control: None,
            source_route:      None,
        };
        let forged = frame(&header, &[], &[0xAA]);

        // Delivered or not, the frame must not be taken as a conflict.
        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&forged, 200));
        assert_eq!(router.take_command_outcome(), None, "an unauthenticated header is not evidence of a conflict");
        assert_eq!(router.nib().network_address, OUR_ADDR);

        // The same is true of an announcement carried by that frame.
        router.note_announced_address(OUR_ADDR, IMPOSTOR_IEEE);
        assert_eq!(router.take_command_outcome(), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_network_status_naming_our_address_asks_a_router_to_pick_a_new_one() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        deliver(&mut router, PEER, NwkCommandId::NetworkStatus, &address_conflict_body(OUR_ADDR));

        assert_eq!(
            router.take_command_outcome(),
            Some(NwkCommandOutcome::AddressConflict {
                previous:   OUR_ADDR,
                resolution: AddressConflictResolution::NewLocalAddress,
            }),
        );
        // Learned *from* a network status command: R22 §3.6.1.9.3 only asks for
        // a broadcast when the conflict was learned another way.
        block_on(router.process_pending_routing());
        assert!(router.mac().tx_history().is_empty(), "the announcement is not echoed back at the network");
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_end_device_report_never_moves_a_router_or_reassigns_a_child() {
        // R22 §3.6.1.9.3 gives the conflict announcement for another device's
        // address to routers and the coordinator; R23 §3.6.1.10.5 forbids end
        // devices from resolving conflicts at all.
        let mut parent = node(DeviceType::Router);
        end_device_child(&mut parent, CHILD, CHILD_IEEE);
        let other_child = ShortAddress::new(0x5555);
        end_device_child(&mut parent, other_child, [0x55; 8]);

        for offending in [OUR_ADDR, other_child, CHILD] {
            deliver(&mut parent, CHILD, NwkCommandId::NetworkStatus, &address_conflict_body(offending));
            assert_eq!(
                parent.take_command_outcome(),
                None,
                "an end device report on 0x{:04X} is not acted on",
                offending.get(),
            );
        }
        assert_eq!(parent.nib().network_address, OUR_ADDR);
        block_on(parent.mac_mut().delay_micros(MAX_BROADCAST_JITTER_US));
        block_on(parent.process_pending_routing());
        assert!(parent.mac().tx_history().is_empty(), "an ignored report starts no announcement of our own");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_report_from_beyond_the_neighbour_table_still_moves_a_router() {
        // The router that detects a conflict may be many hops from both
        // holders, so a reporter we cannot classify is not refused.
        let mut router = node(DeviceType::Router);
        deliver(&mut router, ShortAddress::new(0x6666), NwkCommandId::NetworkStatus, &address_conflict_body(OUR_ADDR));
        assert_eq!(
            router.take_command_outcome(),
            Some(NwkCommandOutcome::AddressConflict {
                previous:   OUR_ADDR,
                resolution: AddressConflictResolution::NewLocalAddress,
            }),
        );
    }

    #[test]
    fn an_end_device_resolves_its_own_conflict_by_rejoining() {
        let mut end_device = node(DeviceType::EndDevice);
        router_neighbour(&mut end_device, PEER, PEER_IEEE);
        deliver(&mut end_device, PEER, NwkCommandId::NetworkStatus, &address_conflict_body(OUR_ADDR));
        assert_eq!(
            end_device.take_command_outcome(),
            Some(NwkCommandOutcome::AddressConflict {
                previous:   OUR_ADDR,
                resolution: AddressConflictResolution::Rejoin,
            }),
        );
    }

    #[test]
    fn an_end_device_announces_a_locally_detected_conflict_before_rejoining() {
        let mut end_device = node(DeviceType::EndDevice);

        // A Device_annce is independent evidence of an address conflict, so it
        // must produce the 0x0D announcement that a Network Status-derived
        // conflict deliberately does not echo.
        end_device.note_announced_address(OUR_ADDR, IMPOSTOR_IEEE);
        assert_eq!(
            end_device.take_command_outcome(),
            Some(NwkCommandOutcome::AddressConflict {
                previous:   OUR_ADDR,
                resolution: AddressConflictResolution::Rejoin,
            }),
            "a leaf resolves its own conflict through rejoin",
        );
        assert!(
            end_device.mac().tx_history().is_empty(),
            "the mandatory status waits for its bounded broadcast jitter",
        );

        block_on(end_device.mac_mut().delay_micros(MAX_BROADCAST_JITTER_US));
        block_on(end_device.process_pending_end_device_lifecycle());

        let record = assert_some!(end_device.mac().tx_history().first(), "the end device announces the prior address");
        let (header, id, payload) = assert_some!(parse_command(record.payload.as_slice()), "the status frame parses");
        assert_eq!(header.dst_addr, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE);
        // R22 §3.4.3.2 / §3.6.1.9.1: the status carries the originator's IEEE
        // address, which is what lets receivers attribute the old address.
        assert!(header.frame_control.src_ieee_present());
        assert_eq!(header.src_ieee, Some(OUR_IEEE));
        assert_eq!(id, u8::from(NwkCommandId::NetworkStatus));
        assert_eq!(
            payload.get(..3),
            Some(address_conflict_body(OUR_ADDR).as_slice()),
            "the status names the address the end device is about to abandon",
        );
    }

    #[test]
    fn a_tree_addressed_device_rejoins_instead_of_picking_an_address() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().address_assign = AddressAssignMethod::TreeBased;
        // R22 §3.6.1.9: detection is only enabled when nwkUniqueAddr is FALSE,
        // which tree addressing turns off, so nothing is reported at all.
        assert_eq!(router.handle_network_status_address_conflict(PEER, OUR_ADDR), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_announced_address_held_by_another_ieee_is_announced_as_a_conflict() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);

        // A Device_annce claiming PEER's address under a different identity.
        router.note_announced_address(PEER, IMPOSTOR_IEEE);
        assert_eq!(
            assert_some!(router.neighbors.find_by_short(PEER)).ieee_address,
            PEER_IEEE,
            "a conflicting announcement does not overwrite the known mapping",
        );

        // R22 §3.6.1.9.3 delays the broadcast by a jitter bounded by
        // nwkcMaxBroadcastJitter.
        block_on(router.process_pending_routing());
        assert!(router.mac().tx_history().is_empty(), "the jitter is honoured");
        block_on(router.mac_mut().delay_micros(MAX_BROADCAST_JITTER_US));
        block_on(router.process_pending_routing());

        let record = assert_some!(router.mac().tx_history().first());
        let (header, id, payload) = assert_some!(parse_command(record.payload.as_slice()), "the frame parses");
        assert_eq!(header.dst_addr, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, "R22 3.6.1.9.3: broadcast to 0xFFFD");
        assert!(header.frame_control.src_ieee_present());
        assert_eq!(
            header.src_ieee,
            Some(OUR_IEEE),
            "R22 3.4.3.2: the reporting router's IEEE address is in the header",
        );
        assert_eq!(id, u8::from(NwkCommandId::NetworkStatus));
        assert_eq!(payload.get(..3), Some(address_conflict_body(PEER).as_slice()));
        assert_eq!(router.counters().address_conflicts_sent, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_identical_announcement_cancels_our_own_pending_broadcast() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        router_neighbour(&mut router, ShortAddress::new(0x4444), [0x44; 8]);
        router.note_announced_address(PEER, IMPOSTOR_IEEE);

        // Somebody else announced the same conflict first.
        deliver(&mut router, ShortAddress::new(0x4444), NwkCommandId::NetworkStatus, &address_conflict_body(PEER));
        block_on(router.mac_mut().delay_micros(MAX_BROADCAST_JITTER_US));
        block_on(router.process_pending_routing());
        assert!(router.mac().tx_history().is_empty(), "R22 3.6.1.9.3: an identical broadcast cancels ours");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_parent_is_told_to_reassign_a_conflicting_end_device_child() {
        let mut parent = node(DeviceType::Router);
        router_neighbour(&mut parent, PEER, PEER_IEEE);
        end_device_child(&mut parent, CHILD, CHILD_IEEE);

        deliver(&mut parent, PEER, NwkCommandId::NetworkStatus, &address_conflict_body(CHILD));
        assert_eq!(
            parent.take_command_outcome(),
            Some(NwkCommandOutcome::ChildAddressConflict { child: CHILD, ieee: CHILD_IEEE }),
        );
    }

    #[test]
    fn a_new_local_address_avoids_every_address_the_nib_already_holds() {
        let mut router = node(DeviceType::Router);
        router_neighbour(&mut router, PEER, PEER_IEEE);
        let assigned = assert_ok!(block_on(router.assign_new_local_address()), "an address is free");

        assert_ne!(assigned, OUR_ADDR);
        assert_ne!(assigned, PEER);
        assert_ne!(assigned, ShortAddress::COORDINATOR);
        assert!(assigned.get() < 0xFFF8);
        assert_eq!(router.nib().network_address, assigned);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_new_local_address_raises_a_network_address_update_status() {
        let mut router = node(DeviceType::Router);
        assert_eq!(router.take_nwk_status_indication(), None);
        let assigned = assert_ok!(block_on(router.assign_new_local_address()), "an address is free");
        assert_eq!(
            router.take_nwk_status_indication(),
            Some(NlmeNwkStatusIndication {
                network_addr: assigned,
                status:       NetworkStatusCommand::NETWORK_ADDRESS_UPDATE,
            }),
        );
        assert_eq!(router.take_nwk_status_indication(), None, "reported once");
    }

    // ── R22 §3.6.1.13 PAN identifier conflicts ──────────────────

    /// A Network Report payload of `epid` naming `pan_ids`, `None` when they
    /// do not fit one.
    #[cfg(feature = "router")]
    fn pan_id_report(epid: IeeeAddress, pan_ids: &[PanId]) -> Option<Vec<u8>> {
        let report = PanIdConflictReport { epid, pan_ids: heapless::Vec::from_slice(pan_ids).ok()? };
        let mut buf = [0_u8; 32];
        let len = report.serialize(&mut buf)?;
        Some(buf.get(..len)?.to_vec())
    }

    /// A Network Update payload, `None` when it does not fit.
    fn pan_id_update(epid: IeeeAddress, update_id: u8, new_pan_id: PanId) -> Option<[u8; 12]> {
        let mut buf = [0_u8; 12];
        PanIdUpdate { epid, new_pan_id, update_id }.serialize(&mut buf)?;
        Some(buf)
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_network_manager_answers_a_report_with_a_fresh_pan_id_and_update_id() {
        let mut manager = node(DeviceType::Coordinator);
        manager.nib_mut().network_address = ShortAddress::COORDINATOR;
        manager.nib_mut().set_nwk_update_id(4);
        router_neighbour(&mut manager, PEER, PEER_IEEE);

        let report = assert_some!(pan_id_report(EPID, &[PAN, PanId::new(0x4321)]));
        deliver(&mut manager, PEER, NwkCommandId::NetworkReport, &report);
        block_on(manager.process_pending_routing());

        assert_eq!(manager.nib().nwk_update_id(), Some(5), "R22 3.6.1.13.2: the manager increments nwkUpdateId");
        let new_pan_id = assert_some!(manager.pending_pan_id(), "a switch is armed");
        assert_ne!(new_pan_id, PAN);
        assert_ne!(new_pan_id, PanId::new(0x4321));

        let record = assert_some!(manager.mac().tx_history().first());
        let (header, id, payload) = assert_some!(parse_command(record.payload.as_slice()), "the frame parses");
        assert_eq!(header.dst_addr, ShortAddress::BROADCAST);
        assert_eq!(id, u8::from(NwkCommandId::NetworkUpdate));
        let update = assert_some!(PanIdUpdate::parse(payload), "the update parses");
        assert_eq!(update.update_id, 5);
        assert_eq!(update.new_pan_id, new_pan_id);
        assert_eq!(update.epid, EPID);

        // R22 §3.6.1.13.2: the manager itself only moves after the delivery
        // time, so the announcement can still cross the old PAN.
        assert_eq!(manager.nib().pan_id, PAN);
        block_on(manager.process_pending_routing());
        assert_eq!(manager.nib().pan_id, PAN);
        block_on(manager.mac_mut().delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US));
        block_on(manager.process_pending_routing());
        assert_eq!(manager.nib().pan_id, new_pan_id);
        assert!(manager.pending_pan_id().is_none());
    }

    /// A network manager with the threshold `threshold` and the router
    /// neighbours `PEER` and `OTHER_ROUTER`.
    #[cfg(feature = "router")]
    fn manager_with_threshold(threshold: u8) -> NwkLayer<mock::Mac> {
        let mut manager = node(DeviceType::Coordinator);
        manager.nib_mut().network_address = ShortAddress::COORDINATOR;
        manager.nib_mut().set_nwk_update_id(1);
        router_neighbour(&mut manager, PEER, PEER_IEEE);
        router_neighbour(&mut manager, OTHER_ROUTER, OTHER_ROUTER_IEEE);
        assert_eq!(manager.set_pan_id_conflict_report_threshold(threshold), Ok(()));
        manager
    }

    /// A network manager with a threshold of two (`EmberZNet`'s
    /// `PAN_ID_CONFLICT_REPORT_THRESHOLD`, bellows writes 2) moves the
    /// network once a second reporter reports within a minute of the first
    /// report, not at the first; reports further apart start the count
    /// over.
    #[test]
    #[cfg(feature = "router")]
    fn the_manager_moves_the_network_at_the_threshold_within_a_minute() {
        assert_eq!(node(DeviceType::Coordinator).pan_id_conflict_report_threshold(), 1);
        let mut manager = manager_with_threshold(2);
        assert_eq!(manager.pan_id_conflict_report_threshold(), 2);
        let report = assert_some!(pan_id_report(EPID, &[PAN]));

        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 1);
        assert!(manager.pending_pan_id_broadcast.is_none(), "one report is below the threshold");
        assert!(manager.pending_pan_id().is_none());
        assert_eq!(manager.nib().nwk_update_id(), Some(1));
        // The second reporter a minute later starts a new count.
        block_on(manager.mac_mut().delay_micros(PAN_ID_CONFLICT_REPORT_WINDOW_US));
        deliver_numbered(&mut manager, OTHER_ROUTER, NwkCommandId::NetworkReport, &report, 2);
        assert!(manager.pending_pan_id_broadcast.is_none(), "the first report's minute has passed");
        // Another reporter within its minute reaches the threshold.
        block_on(manager.mac_mut().delay_micros(PAN_ID_CONFLICT_REPORT_WINDOW_US - 1));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 3);
        assert!(manager.pending_pan_id_broadcast.is_some(), "two reporters within a minute");
        assert!(manager.pending_pan_id().is_some());
    }

    /// One router that keeps reporting a conflict within a minute (a bug, or
    /// a corrupt beacon it heard again and again) is one reporter: it does
    /// not move the network however often it reports (`EmberZNet` counts
    /// every report).
    #[test]
    #[cfg(feature = "router")]
    fn one_reporter_repeating_within_a_minute_does_not_move_the_network() {
        let mut manager = manager_with_threshold(2);
        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        for seq in 1..=10_u8 {
            deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, seq);
            block_on(manager.mac_mut().delay_micros(5_000_000));
        }
        assert!(manager.pending_pan_id_broadcast.is_none(), "one reporter is below the threshold");
        assert!(manager.pending_pan_id().is_none());
        assert_eq!(manager.nib().nwk_update_id(), Some(1));
        // A second reporter within the minute makes two.
        deliver_numbered(&mut manager, OTHER_ROUTER, NwkCommandId::NetworkReport, &report, 11);
        assert!(manager.pending_pan_id_broadcast.is_some(), "two reporters within a minute");
    }

    /// A conflict only one router sees still moves the network once that
    /// router has reported it three times over at least ten minutes, within
    /// an hour of its first report; three reports in a shorter span, or
    /// spread over more than an hour, do not.
    #[test]
    #[cfg(feature = "router")]
    fn one_reporter_repeating_over_ten_minutes_moves_the_network() {
        let mut manager = manager_with_threshold(2);
        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        let minutes = |count: u32| count * 60_000_000;

        // Three reports within nine minutes.
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 1);
        block_on(manager.mac_mut().delay_micros(minutes(4)));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 2);
        block_on(manager.mac_mut().delay_micros(minutes(5)));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 3);
        assert!(manager.pending_pan_id_broadcast.is_none(), "three reports within nine minutes");
        // Ten minutes after the first.
        block_on(manager.mac_mut().delay_micros(minutes(1)));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 4);
        assert!(manager.pending_pan_id_broadcast.is_some(), "a conflict the one reporter keeps seeing");
        assert_eq!(PAN_ID_CONFLICT_SINGLE_REPORTER_SPAN_US, minutes(10));

        // Reports an hour apart start over each time.
        let mut far_apart = manager_with_threshold(2);
        for seq in 1..=4_u8 {
            deliver_numbered(&mut far_apart, PEER, NwkCommandId::NetworkReport, &report, seq);
            block_on(far_apart.mac_mut().delay_micros(minutes(61)));
        }
        assert!(far_apart.pending_pan_id_broadcast.is_none(), "reports more than an hour apart");
        assert_eq!(PAN_ID_CONFLICT_SINGLE_REPORTER_HORIZON_US, minutes(60));
    }

    /// With the threshold of 1 (R22, and the NCP until the host writes one)
    /// the first report moves the network.
    #[test]
    #[cfg(feature = "router")]
    fn the_first_report_moves_the_network_at_a_threshold_of_one() {
        let mut manager = manager_with_threshold(DEFAULT_PAN_ID_CONFLICT_REPORT_THRESHOLD);
        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 1);
        assert!(manager.pending_pan_id_broadcast.is_some());
        assert_eq!(usize::from(MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD), MAX_COUNTED_REPORTERS);
    }

    /// The threshold takes 1 to 63 (`EmberZNet`'s bound); another value
    /// changes nothing.
    #[test]
    fn the_pan_id_conflict_report_threshold_is_bounded() {
        let mut manager = node(DeviceType::Coordinator);
        assert_eq!(manager.set_pan_id_conflict_report_threshold(0), Err(NwkStatus::InvalidParameter));
        assert_eq!(
            manager.set_pan_id_conflict_report_threshold(MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD + 1),
            Err(NwkStatus::InvalidParameter)
        );
        assert_eq!(manager.pan_id_conflict_report_threshold(), DEFAULT_PAN_ID_CONFLICT_REPORT_THRESHOLD);
        assert_eq!(manager.set_pan_id_conflict_report_threshold(MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD), Ok(()));
        assert_eq!(manager.pan_id_conflict_report_threshold(), MAX_PAN_ID_CONFLICT_REPORT_THRESHOLD);
    }

    /// The network manager's own conflict report counts as one from a
    /// router, itself the reporter: below the threshold it is counted,
    /// nothing is sent and no error is reported; its own report again is
    /// the same reporter, a router's report the second one, which moves the
    /// network.
    #[test]
    #[cfg(feature = "router")]
    fn the_manager_s_own_report_counts_towards_the_threshold() {
        let mut manager = manager_with_threshold(2);
        assert_eq!(block_on(manager.report_pan_id_conflict(&[PAN])), Ok(()));
        assert!(manager.mac().tx_history().is_empty(), "below the threshold nothing is sent");
        assert!(manager.pending_pan_id().is_none());
        assert_eq!(block_on(manager.report_pan_id_conflict(&[PAN])), Ok(()));
        assert!(manager.pending_pan_id().is_none(), "the same reporter again");
        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        deliver_numbered(&mut manager, PEER, NwkCommandId::NetworkReport, &report, 1);
        block_on(manager.process_pending_routing());
        let record = assert_some!(manager.mac().tx_history().first(), "the update is broadcast");
        let (_, id, _) = assert_some!(parse_command(record.payload.as_slice()), "the frame parses");
        assert_eq!(id, u8::from(NwkCommandId::NetworkUpdate));
    }

    /// A deferred PAN identifier switch and a queued conflict announcement both
    /// belong to the network being left; carrying them across a leave would
    /// retune the radio away from the next network, or announce an address this
    /// device no longer holds.
    #[test]
    #[cfg(feature = "router")]
    fn leaving_the_network_drops_deferred_conflict_work() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().set_nwk_update_id(1);
        router.nib_mut().nwk_manager_addr = PEER;
        router_neighbour(&mut router, PEER, PEER_IEEE);
        router.note_announced_address(PEER, IMPOSTOR_IEEE);
        deliver(
            &mut router,
            PEER,
            NwkCommandId::NetworkUpdate,
            &assert_some!(pan_id_update(EPID, 2, PanId::new(0xBEEF))),
        );
        assert!(router.pending_pan_id().is_some());

        assert!(block_on(router.nlme_leave(false)).is_ok(), "the leave is sent");
        assert!(router.pending_pan_id().is_none());

        block_on(router.mac_mut().delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US));
        router.set_joined(true);
        let before = router.mac().tx_history().len();
        block_on(router.process_pending_routing());
        assert_eq!(
            router.mac().tx_history().len(),
            before,
            "no conflict announcement and no PAN ID switch survive the leave",
        );
    }

    /// R22 §3.6.1.13.1 has *every* router that sees the conflict report it, so
    /// several reports arrive between maintenance passes. A later duplicate
    /// must not cancel the update the manager already owes the network — it
    /// would otherwise change PAN ID alone and strand itself.
    #[test]
    #[cfg(feature = "router")]
    fn a_second_report_does_not_cancel_the_update_the_manager_owes() {
        let mut manager = node(DeviceType::Coordinator);
        manager.nib_mut().network_address = ShortAddress::COORDINATOR;
        manager.nib_mut().set_nwk_update_id(1);
        router_neighbour(&mut manager, PEER, PEER_IEEE);

        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        deliver(&mut manager, PEER, NwkCommandId::NetworkReport, &report);
        let selected = assert_some!(manager.pending_pan_id_broadcast, "the update broadcast is queued").new_pan_id;
        assert_eq!(
            manager.pending_pan_id(),
            Some(selected),
            "the selected PAN is staged, but cannot run before its broadcast",
        );
        // A second report, before the first update went out.
        deliver(&mut manager, PEER, NwkCommandId::NetworkReport, &report);
        assert_eq!(
            assert_some!(manager.pending_pan_id_broadcast, "the original update remains queued").new_pan_id,
            selected
        );
        assert_eq!(manager.pending_pan_id(), Some(selected));

        block_on(manager.process_pending_routing());
        assert_eq!(manager.pending_pan_id(), Some(selected));
        let record = assert_some!(manager.mac().tx_history().first(), "the network update is still broadcast");
        let (_, id, payload) = assert_some!(parse_command(record.payload.as_slice()), "the frame parses");
        assert_eq!(id, u8::from(NwkCommandId::NetworkUpdate));
        let update = assert_some!(PanIdUpdate::parse(payload), "the update parses");
        assert_eq!(update.new_pan_id, selected);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_adopts_a_newer_pan_id_update_after_the_delivery_time() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().set_nwk_update_id(7);
        router.nib_mut().nwk_manager_addr = PEER;
        router_neighbour(&mut router, PEER, PEER_IEEE);

        deliver(
            &mut router,
            PEER,
            NwkCommandId::NetworkUpdate,
            &assert_some!(pan_id_update(EPID, 8, PanId::new(0xBEEF))),
        );
        // R22 §3.6.1.13.3: the update id is stored on receipt, the PAN ID
        // waits.
        assert_eq!(router.nib().nwk_update_id(), Some(8));
        assert_eq!(router.nib().pan_id, PAN);

        block_on(router.process_pending_routing());
        assert_eq!(router.nib().pan_id, PAN);
        block_on(router.mac_mut().delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US));
        block_on(router.process_pending_routing());
        assert_eq!(router.nib().pan_id, PanId::new(0xBEEF));
    }

    #[test]
    fn an_end_device_adopts_a_wrap_aware_pan_id_update_after_the_delivery_time() {
        let mut end_device = node(DeviceType::EndDevice);
        end_device.nib_mut().set_nwk_update_id(0xFF);
        end_device.nib_mut().nwk_manager_addr = PEER;

        deliver(
            &mut end_device,
            PEER,
            NwkCommandId::NetworkUpdate,
            &assert_some!(pan_id_update(EPID, 0, PanId::new(0xBEEF))),
        );
        assert_eq!(end_device.nib().nwk_update_id(), Some(0), "0 follows 0xFF in the nwkUpdateId serial-number space");
        assert_eq!(end_device.nib().pan_id, PAN);
        assert_eq!(end_device.pending_pan_id(), Some(PanId::new(0xBEEF)));

        block_on(end_device.process_pending_end_device_lifecycle());
        assert_eq!(end_device.nib().pan_id, PAN);
        block_on(end_device.mac_mut().delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US));
        block_on(end_device.process_pending_end_device_lifecycle());
        assert_eq!(end_device.nib().pan_id, PanId::new(0xBEEF));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_stale_or_foreign_pan_id_update_is_refused() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().set_nwk_update_id(7);
        router.nib_mut().nwk_manager_addr = PEER;
        router_neighbour(&mut router, PEER, PEER_IEEE);

        // Older update state.
        deliver(
            &mut router,
            PEER,
            NwkCommandId::NetworkUpdate,
            &assert_some!(pan_id_update(EPID, 6, PanId::new(0xBEEF))),
        );
        assert!(router.pending_pan_id().is_none());
        assert_eq!(router.nib().nwk_update_id(), Some(7));

        // Another network's EPID.
        deliver(
            &mut router,
            PEER,
            NwkCommandId::NetworkUpdate,
            &assert_some!(pan_id_update([0xAB; 8], 9, PanId::new(0xBEEF))),
        );
        assert!(router.pending_pan_id().is_none());
        assert_eq!(router.nib().nwk_update_id(), Some(7));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_report_is_ignored_by_a_device_that_is_not_the_network_manager() {
        let mut router = node(DeviceType::Router);
        router.nib_mut().set_nwk_update_id(3);
        router_neighbour(&mut router, PEER, PEER_IEEE);

        let report = assert_some!(pan_id_report(EPID, &[PAN]));
        deliver(&mut router, PEER, NwkCommandId::NetworkReport, &report);
        block_on(router.process_pending_routing());

        assert!(router.pending_pan_id().is_none());
        assert_eq!(router.nib().nwk_update_id(), Some(3));
        assert!(router.mac().tx_history().is_empty());
    }

    #[test]
    fn beacon_conflict_detection_matches_the_r22_rule() {
        let router = node(DeviceType::Router);
        // Same PAN ID, different EPID — a conflict.
        assert!(router.beacon_reveals_pan_id_conflict(PAN, Some([0xAB; 8])));
        // Same PAN ID, no EPID in the beacon payload — also a conflict.
        assert!(router.beacon_reveals_pan_id_conflict(PAN, None));
        // Our own network.
        assert!(!router.beacon_reveals_pan_id_conflict(PAN, Some(EPID)));
        // A different network on a different PAN ID.
        assert!(!router.beacon_reveals_pan_id_conflict(PanId::new(0x4321), Some([0xAB; 8])));
    }
}
