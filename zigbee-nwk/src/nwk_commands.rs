//! NWK command frame send helpers.
//!
//! Provides methods on `NwkLayer` to build and transmit NWK command frames
//! (Route Request, Route Reply, Link Status, Route Record).

use crate::{
    DeviceType,
    IndirectFrameKind,
    LeaveRequestDelivery,
    NwkLayer,
    NwkStatus,
    frames::{
        EdTimeoutRequest,
        LINK_STATUS_ENTRIES_PER_FRAME,
        LeaveCommand,
        LinkStatusCommand,
        MAX_PAN_ID_CONFLICT_REPORT,
        NetworkStatusCommand,
        NwkCommandId,
        NwkFrameControl,
        NwkFrameType,
        NwkHeader,
        PanIdConflictReport,
        PanIdUpdate,
        RouteReply,
        RouteRequest,
    },
    neighbor::Relationship,
    nlde::{MAX_NWK_FRAME, is_nwk_broadcast, is_unicast_address},
    routing::{MAX_SOURCE_ROUTE_RELAYS, RouteDiscovery},
};
#[cfg(feature = "router")]
use crate::{
    QueuedRreqForward,
    routing::{PendingBroadcast, routing_random_sample},
};
use core::iter;
#[cfg(feature = "router")]
use zigbee_mac::MlmeStartRequest;
#[cfg(not(feature = "router"))]
use zigbee_mac::{AddressMode, McpsDataRequest, TxOptions};
use zigbee_mac::{MacDriver, MacError, PibAttribute, PibValue};
use zigbee_types::{IeeeAddress, MacAddress, PanId, ShortAddress, await_out_of_line};

/// The broadcast address of every router and the coordinator.
const ALL_ROUTERS_AND_COORDINATOR: ShortAddress = ShortAddress::new(0xFFFC);
/// Half the range of the 32-bit microsecond clock: a deadline that lies less
/// than this far behind the current time has passed.
const HALF_CLOCK_RANGE_US: u32 = u32::MAX >> 1_u32;
/// R22 §3.4.8.2 — a Link Status frame is a one-hop broadcast.
const LINK_STATUS_RADIUS: u8 = 1;
/// `nwkcRREQRetries`.
#[cfg(feature = "router")]
const RREQ_RELAY_RETRIES: u8 = 2;
/// `nwkcInitialRREQRetries`: repeats of a Route Request this device
/// originates (R22 §3.6.3.5.1, Table 3-57).
#[cfg(feature = "router")]
pub(crate) const RREQ_INITIAL_RETRIES: u8 = 3;
/// Radius of an originated unicast Route Request: `2 * nwkMaxDepth`, the
/// default broadcast radius.
#[cfg(feature = "router")]
const RREQ_RADIUS: u8 = 30;
/// `nwkcRREQRetryInterval`.
#[cfg(feature = "router")]
pub(crate) const RREQ_RETRY_INTERVAL_US: u32 = 254_000;
/// Lower bound of the random half-delay before a Route Request is relayed
/// (R22 §3.6.3.5.2: the relay waits 2*R[2,128] ms).
#[cfg(feature = "router")]
const MIN_RREQ_JITTER_MS: u32 = 2;
/// Upper bound of that half-delay.
#[cfg(feature = "router")]
const MAX_RREQ_JITTER_MS: u32 = 128;
/// Number of possible half-delays.
#[cfg(feature = "router")]
const RREQ_JITTER_SPAN_MS: u32 = MAX_RREQ_JITTER_MS - MIN_RREQ_JITTER_MS + 1;
/// Route Record payload: the relay count and up to
/// [`MAX_SOURCE_ROUTE_RELAYS`] relay addresses.
const ROUTE_RECORD_PAYLOAD: usize = 1 + 2 * MAX_SOURCE_ROUTE_RELAYS;
/// Radius of a unicast NWK command this device originates.
const UNICAST_COMMAND_RADIUS: u8 = 10;
/// Radius of a broadcast NWK command this device originates: `2 *
/// nwkMaxDepth`, the default broadcast radius.
const BROADCAST_COMMAND_RADIUS: u8 = 30;

/// Where a NWK command frame goes, and on whose behalf.
#[derive(Clone, Copy)]
struct CommandAddressing {
    /// NWK destination.
    dst_addr: ShortAddress,
    /// Destination IEEE address carried in the header, if any.
    dst_ieee: Option<IeeeAddress>,
    /// MAC next hop that overrides the routing decision: the neighbour a
    /// Route Reply answers, or the random router a many-to-one route failure
    /// is injected through.
    next_hop: Option<ShortAddress>,
    /// NWK radius.
    radius:   u8,
    /// NWK source.
    src_addr: ShortAddress,
    /// Source IEEE address carried in the header, if any.
    src_ieee: Option<IeeeAddress>,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Adopt a new short PAN identifier at the MAC and in the NIB.
    ///
    /// R22 §3.6.1.13.2 has the coordinator reissue `MLME-START.request` with
    /// the new PAN identifier; a router only has to retune the MAC PIB, since
    /// it is not the beacon-issuing PAN coordinator.
    async fn apply_pan_id(&mut self, new_pan_id: PanId) -> Result<(), NwkStatus> {
        #[cfg(feature = "router")]
        if self.device_type == crate::DeviceType::Coordinator {
            self.mac
                .mlme_start(MlmeStartRequest {
                    pan_id:           new_pan_id,
                    channel:          self.nib.logical_channel,
                    beacon_order:     15,
                    superframe_order: 15,
                    pan_coordinator:  true,
                    battery_life_ext: false,
                })
                .await
                .map_err(|error| mac_refused(error, NwkStatus::StartupFailure))?;
        } else {
            self.mac
                .mlme_set(PibAttribute::MacPanId, PibValue::PanId(new_pan_id))
                .await
                .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        }
        #[cfg(not(feature = "router"))]
        self.mac
            .mlme_set(PibAttribute::MacPanId, PibValue::PanId(new_pan_id))
            .await
            .map_err(|error| mac_refused(error, NwkStatus::InvalidRequest))?;
        log::warn!("[NWK] PAN ID changed 0x{:04X} -> 0x{:04X}", self.nib.pan_id.get(), new_pan_id.get());
        self.nib.pan_id = new_pan_id;
        Ok(())
    }

    /// Stop accepting a response for the current End Device Timeout Request.
    ///
    /// Used when the runtime exhausts its bounded response retries. A late
    /// response after that point belongs to an abandoned negotiation round and
    /// must not change the selected timeout or keepalive method.
    #[inline]
    pub const fn cancel_ed_timeout_response_wait(&mut self) { self.nib.clear_end_device_timeout_response_pending(); }

    /// Finish an end device's locally detected address-conflict announcement.
    ///
    /// The caller invokes this only after the receive path made the rejoin
    /// intent and authenticated replay floor durable. Waiting here keeps the
    /// bounded R22 broadcast jitter out of the generic receive path while
    /// ensuring the `0x0D` status is sent before the caller exposes the rejoin
    /// event to a composition root.
    #[inline]
    pub async fn complete_pending_end_device_conflict_announcement(&mut self) {
        if self.device_type != DeviceType::EndDevice {
            return;
        }
        let Some(pending) = self.pending_conflicts.first().copied() else {
            return;
        };
        let remaining = pending.send_after_us.wrapping_sub(self.mac.monotonic_micros());
        if remaining != 0 && remaining < HALF_CLOCK_RANGE_US {
            self.mac.delay_micros(remaining).await;
        }
        self.process_pending_conflicts().await;
    }

    /// Start an AODV route discovery for `dest`.
    ///
    /// Records the pending discovery before transmitting so repeated data
    /// requests for the same destination do not flood the network with Route
    /// Requests; the record is failed again by
    /// [`NwkLayer::tick_router_maintenance`] after
    /// [`crate::routing::ROUTE_DISCOVERY_TIMEOUT_US`].
    ///
    /// If the Route Request never reaches the air — no network key, an
    /// exhausted frame-counter reservation, a MAC transmit error — that record
    /// is withdrawn again and the original error is returned, so the caller
    /// may retry immediately instead of waiting out a discovery that was never
    /// started.
    ///
    /// Returns the allocated route request ID.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` on a device that cannot route, `InvalidParameter` for a
    /// destination that is not another unicast device, `RouteDiscoveryFailed`
    /// when the discovery table is full, or the error that kept the Route
    /// Request off the air (the discovery record is then withdrawn).
    #[inline]
    pub async fn discover_route(&mut self, dest: ShortAddress) -> Result<u8, NwkStatus> {
        if !self.can_route() {
            // Non-routing builds and end devices have no routing table to
            // install the answer into — fail instead of broadcasting a RREQ
            // whose Route Reply would be discarded.
            return Err(NwkStatus::InvalidRequest);
        }
        if !is_unicast_address(dest) || dest == self.nib.network_address {
            // Broadcast, reserved and unassigned destinations name no device
            // that a Route Reply could ever come back from.
            return Err(NwkStatus::InvalidParameter);
        }

        let rreq_id = self.nib.next_route_request_id();
        let now = self.mac.monotonic_micros();
        if self
            .routing
            .add_discovery(RouteDiscovery {
                request_id:    rreq_id,
                originator:    self.nib.network_address,
                destination:   dest,
                sender:        self.nib.network_address,
                forward_cost:  0,
                residual_cost: 0xFF,
                timestamp:     now,
                active:        true,
            })
            .is_err()
        {
            log::warn!("[NWK] Route discovery table full for 0x{:04X}", dest.get());
            return Err(NwkStatus::RouteDiscoveryFailed);
        }

        if let Err(error) = self.send_route_request_with_id(rreq_id, dest, 0).await {
            // Nothing was broadcast, so nothing may be waited for: withdraw
            // the record this call installed and report why the discovery
            // could not be started.
            self.routing.fail_discovery_for(self.nib.network_address, rreq_id);
            log::warn!("[NWK] Route Request for 0x{:04X} not sent ({:?}); discovery withdrawn", dest.get(), error);
            return Err(error);
        }
        Ok(rreq_id)
    }

    /// Put an originated Route Request on air and schedule its
    /// `nwkcInitialRREQRetries` repeats (see
    /// [`Self::send_route_request_with_id`]).
    ///
    /// A full broadcast schedule costs the repeats, not the request: the
    /// first copy has already gone out and the discovery stands.
    #[cfg(feature = "router")]
    async fn originate_route_request(&mut self, rreq_payload: &[u8]) -> Result<(), NwkStatus> {
        if !self.joined {
            return Err(NwkStatus::InvalidRequest);
        }
        let seq = self.nib.next_seq();
        // The header and the assembled command are dead once the frame is
        // built; scoping them keeps them out of the state saved across the
        // MAC transmission below (the same as the generic command path).
        let mut buf = [0_u8; MAX_NWK_FRAME];
        let total_len = {
            let header = NwkHeader {
                frame_control:     NwkFrameControl {
                    frame_type:           u8::from(NwkFrameType::Command),
                    protocol_version:     0x02,
                    discover_route:       0,
                    multicast:            false,
                    security:             self.nib.security_enabled,
                    source_route:         false,
                    dst_ieee_present:     false,
                    src_ieee_present:     true,
                    end_device_initiator: false,
                },
                dst_addr:          ALL_ROUTERS_AND_COORDINATOR,
                src_addr:          self.nib.network_address,
                radius:            RREQ_RADIUS,
                seq_number:        seq,
                dst_ieee:          None,
                src_ieee:          Some(self.nib.ieee_address),
                multicast_control: None,
                source_route:      None,
            };
            let command = command_frame::<16>(NwkCommandId::RouteRequest, rreq_payload)?;
            self.build_nwk_frame(&header, &command, &mut buf)?
        };
        let frame = buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?;

        let request = self.hop_request(ShortAddress::BROADCAST, frame, seq);
        self.mac.mcps_data(request).await.map_err(transmit_failure)?;

        let deadline_us = self.mac.monotonic_micros().wrapping_add(RREQ_RETRY_INTERVAL_US);
        if self
            .schedule_broadcast(
                PendingBroadcast {
                    deadline_us,
                    frame: heapless::Vec::new(),
                    handle: seq,
                    heard: heapless::Vec::new(),
                    retries_left: RREQ_INITIAL_RETRIES,
                    rreq: true,
                    sent: true,
                    seq,
                    src: self.nib.network_address,
                },
                frame,
            )
            .is_err()
        {
            log::warn!("[NWK] Broadcast schedule full: Route Request sent without its repeats");
        }
        Ok(())
    }

    /// The addressing of a command this device originates to `dst_addr`:
    /// its own short and IEEE source addresses, routed normally.
    const fn own_command(&self, dst_addr: ShortAddress, radius: u8) -> CommandAddressing {
        CommandAddressing {
            dst_addr,
            dst_ieee: None,
            next_hop: None,
            radius,
            src_addr: self.nib.network_address,
            src_ieee: Some(self.nib.ieee_address),
        }
    }

    /// Transmit address-conflict broadcasts and apply PAN identifier updates
    /// whose deadlines have passed.
    ///
    /// Channel changes accepted from `Mgmt_NWK_Update_req` follow the same
    /// delivery timer (R22 §2.4.3.3.9).
    ///
    /// Both are deferred by design: R22 §3.6.1.9.3 requires a random jitter
    /// before an address-conflict broadcast (cancelled if an identical one is
    /// heard first), and §3.6.1.13.3 requires the new PAN identifier to be
    /// adopted only after `nwkNetworkBroadcastDeliveryTime`, so that the
    /// broadcast that announced it can still reach the whole network on the
    /// old PAN identifier.
    async fn process_pending_conflicts(&mut self) {
        if !self.joined {
            return;
        }
        let now = self.mac.monotonic_micros();

        // The network manager owes the network a Network Update after it
        // accepted a PAN identifier conflict report (R22 §3.6.1.13.2).
        #[cfg(feature = "router")]
        if let Some(update) = self.pending_pan_id_broadcast {
            match self.send_pan_id_update(update).await {
                Ok(()) => self.pending_pan_id_broadcast = None,
                Err(error) => {
                    log::warn!("[NWK] Failed to broadcast PAN ID update: {error:?}");
                },
            }
        }

        while let Some(index) = self
            .pending_conflicts
            .iter()
            .position(|pending| now.wrapping_sub(pending.send_after_us) < HALF_CLOCK_RANGE_US)
        {
            let pending = self.pending_conflicts.swap_remove(index);
            if let Err(error) = self.send_address_conflict_status(pending.address).await {
                log::warn!("[NWK] Address conflict broadcast for 0x{:04X} failed: {:?}", pending.address.get(), error);
            }
        }

        #[cfg(feature = "router")]
        let may_apply_pan_id_update = self.pending_pan_id_broadcast.is_none();
        #[cfg(not(feature = "router"))]
        let may_apply_pan_id_update = true;
        if may_apply_pan_id_update
            && let Some(pending) = self.pending_pan_id_update
            && now.wrapping_sub(pending.apply_at_us) < HALF_CLOCK_RANGE_US
        {
            self.pending_pan_id_update = None;
            if let Err(error) = self.apply_pan_id(pending.new_pan_id).await {
                log::error!("[NWK] PAN ID switch to 0x{:04X} failed: {:?}", pending.new_pan_id.get(), error);
                self.arm_pan_id_update(pending.new_pan_id);
            }
        }

        // R22 §2.4.3.3.9: the channel named by an accepted Mgmt_NWK_Update_req
        // once nwkNetworkBroadcastDeliveryTime has passed.
        if let Some(pending) = self.pending_channel_change
            && now.wrapping_sub(pending.apply_at_us) < HALF_CLOCK_RANGE_US
        {
            self.pending_channel_change = None;
            if let Err(error) = self.nlme_set_channel(pending.channel).await {
                log::error!("[NWK] Channel change to {} failed: {:?}", pending.channel, error);
                self.arm_channel_change(pending.channel);
            }
        }
    }

    /// Apply deferred end-device NWK lifecycle work.
    ///
    /// An end device neither relays nor maintains routes, but it still has two
    /// bounded deferred NWK obligations: announce a locally detected address
    /// conflict to `0xFFFD`, and switch to an authenticated Network Update's
    /// PAN ID after `nwkNetworkBroadcastDeliveryTime`. Keep this separate from
    /// router maintenance so a leaf never links the routing subgraph.
    #[inline]
    pub async fn process_pending_end_device_lifecycle(&mut self) {
        if self.device_type == DeviceType::EndDevice {
            self.process_pending_conflicts().await;
        }
    }

    /// Drain and send all queued route replies and Route Request forwards.
    ///
    /// Call this after `process_incoming_nwk_frame` returns so that
    /// deferred RREPs and RREQs (generated in sync command handlers) get
    /// transmitted asynchronously.
    #[inline]
    pub async fn process_pending_routing(&mut self) {
        while let Some(pending) = self.pending_route_replies.pop() {
            let rrep = RouteReply {
                command_options:  0x00,
                route_request_id: pending.route_request_id,
                originator:       pending.originator,
                responder:        pending.responder,
                path_cost:        pending.path_cost,
                originator_ieee:  None,
                responder_ieee:   None,
            };
            if let Err(error) = await_out_of_line!(self.send_route_reply_frame(pending.next_hop, &rrep)) {
                log::warn!("[NWK] Failed to send queued RREP to 0x{:04X}: {:?}", pending.next_hop.get(), error);
            }
        }

        // Schedule accepted Route Request forwards. One that finds the
        // broadcast schedule short of room stays queued for a later pass:
        // forwards always leave one entry for an ordinary relay, which has no
        // queue of its own and would otherwise be dropped (R22 §3.6.5 "every
        // router shall buffer at least 1 frame").
        #[cfg(feature = "router")]
        while self.broadcast_tx.can_schedule_route_request()
            && let Some(pending) = self.pending_rreq_forwards.pop()
        {
            if let Err(error) = self.schedule_route_request_forward(&pending) {
                log::warn!("[NWK] Failed to forward RREQ for 0x{:04X}: {:?}", pending.rreq_dst.get(), error);
            }
        }

        // Transmit relays whose jitter elapsed, and broadcast / Route Request
        // retries that are due.
        #[cfg(feature = "router")]
        await_out_of_line!(self.service_broadcast_tx());

        // Send link status if due
        if self.link_status.due {
            self.link_status.due = false;
            if let Err(error) = self.send_link_status().await {
                log::warn!("[NWK] Failed to send periodic link status: {error:?}");
            }
        }

        // Drain pending Network Status (route error) notifications
        while let Some(pending) = self.pending_route_errors.pop() {
            let result = if let Some(next_hop) = pending.next_hop {
                await_out_of_line!(self.send_network_status_via(
                    pending.destination,
                    pending.status_code,
                    pending.failed_destination,
                    next_hop,
                ))
            } else {
                await_out_of_line!(self.send_network_status(
                    pending.destination,
                    pending.status_code,
                    pending.failed_destination,
                ))
            };
            if let Err(error) = result {
                log::warn!("[NWK] Failed to send NetworkStatus to 0x{:04X}: {:?}", pending.destination.get(), error);
            }
        }

        // Send concentrator many-to-one RREQ if due
        if self.concentrator.rreq_due && self.joined {
            self.concentrator.rreq_due = false;
            if let Err(error) = self.send_many_to_one_rreq().await {
                log::warn!("[NWK] Failed to send concentrator RREQ: {error:?}");
            }
        }

        // R22 §3.6.1.9.3 address-conflict broadcasts whose jitter has elapsed,
        // and §3.6.1.13.2/§3.6.1.13.3 PAN identifier switches whose
        // nwkNetworkBroadcastDeliveryTime timer has expired.
        self.process_pending_conflicts().await;
    }

    /// Queue a manager-generated Network Update without committing its local
    /// transition before the asynchronous send path runs.
    ///
    /// `handle_network_report` also performs the receive-side transition used
    /// by ordinary Network Update consumers. For a manager originating the
    /// command that ordering is too early, so preserve the chosen update
    /// payload while restoring the pre-report NIB state. The pending PAN slot
    /// also retains the selected identifier for crash-safe persistence, but it
    /// is not eligible to run while the outbound broadcast remains pending.
    #[cfg(feature = "router")]
    pub(crate) fn queue_pan_id_update_from_report(&mut self, payload: &[u8]) {
        if self.pending_pan_id_broadcast.is_some() {
            return;
        }

        let previous_update_id = self.nib.nwk_update_id();
        if let Some(update) = self.handle_network_report(payload) {
            self.nib.restore_nwk_update_id(previous_update_id);
            self.pending_pan_id_broadcast = Some(update);
        }
    }

    /// Forward an accepted Route Request one hop further.
    ///
    /// The frame that goes on air is the *originator's* broadcast, not a new
    /// one of ours:
    ///
    /// - the NWK source address stays the originator's, so every receiver's
    ///   broadcast transaction record recognises the copies that come back
    ///   through other neighbours and suppresses them;
    /// - the NWK sequence number and the end-device-initiator bit are preserved
    ///   for the same reason, and because they belong to the originator's
    ///   broadcast rather than to this hop;
    /// - the radius is the received one minus one, so the flood stays inside
    ///   the bound the originator set;
    /// - only the RREQ path cost changes, carrying the cost of the path this
    ///   request travelled to reach the next hop.
    ///
    /// NWK security is hop by hop, so the frame is re-secured through the
    /// shared builder with *this* device's IEEE address and a fresh durable
    /// frame counter over the header that actually goes on air.
    ///
    /// The frame is only scheduled here: R22 §3.6.3.5.2 delays the relay by
    /// 2*R[2,128] ms and repeats it `nwkcRREQRetries` (2) times at
    /// `nwkcRREQRetryInterval`, and [`Self::service_broadcast_tx`] carries
    /// out those transmissions while the receive loop keeps running.
    #[cfg(feature = "router")]
    fn schedule_route_request_forward(&mut self, pending: &QueuedRreqForward) -> Result<(), NwkStatus> {
        if !self.can_route() {
            // Membership can end between accepting the request and this
            // maintenance pass (a Leave, or a failed rejoin).
            return Err(NwkStatus::InvalidRequest);
        }

        let header = NwkHeader {
            frame_control:     NwkFrameControl {
                frame_type:           u8::from(NwkFrameType::Command),
                protocol_version:     pending.frame_control.protocol_version,
                discover_route:       pending.frame_control.discover_route,
                // A Route Request is a plain broadcast: neither subframe is
                // carried, so their flags are cleared rather than preserved
                // over a header that no longer has them.
                multicast:            false,
                security:             pending.frame_control.security,
                source_route:         false,
                dst_ieee_present:     false,
                src_ieee_present:     pending.src_ieee.is_some(),
                end_device_initiator: pending.frame_control.end_device_initiator,
            },
            dst_addr:          pending.dst_addr,
            src_addr:          pending.originator,
            radius:            pending.radius,
            seq_number:        pending.seq_number,
            dst_ieee:          None,
            src_ieee:          pending.src_ieee,
            multicast_control: None,
            source_route:      None,
        };

        let rreq = RouteRequest {
            command_options:  pending.command_options,
            route_request_id: pending.route_request_id,
            dst_addr:         pending.rreq_dst,
            path_cost:        pending.path_cost,
            dst_ieee:         pending.rreq_dst_ieee,
        };
        let mut payload = [0_u8; 15];
        let len = rreq.serialize(&mut payload);
        let command = command_frame::<16>(NwkCommandId::RouteRequest, written(&payload, len)?)?;

        let mut buf = [0_u8; MAX_NWK_FRAME];
        let total_len = self.build_nwk_frame(&header, &command, &mut buf)?;
        let frame = buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?;

        // The same NWK frame and MAC handle serve all three MAC broadcasts:
        // they are retries of one discovery, not new NWK/security
        // transactions. The NWK sequence number in the header stays the
        // originator's.
        let now = self.mac.monotonic_micros();
        let sample = routing_random_sample(
            now ^ (u32::from(self.nib.network_address.get()) << 16)
                ^ u32::from(pending.originator.get())
                ^ (u32::from(pending.route_request_id) << 8)
                ^ (u32::from(pending.path_cost) << 24)
                ^ u32::from(pending.seq_number),
        );
        let jitter_ms = MIN_RREQ_JITTER_MS.saturating_add(sample.rem_euclid(RREQ_JITTER_SPAN_MS)).saturating_mul(2);

        self.schedule_broadcast(
            PendingBroadcast {
                deadline_us:  now.wrapping_add(jitter_ms.saturating_mul(1_000)),
                frame:        heapless::Vec::new(),
                handle:       0,
                heard:        heapless::Vec::new(),
                retries_left: RREQ_RELAY_RETRIES,
                rreq:         true,
                sent:         false,
                seq:          pending.seq_number,
                src:          pending.originator,
            },
            frame,
        )
    }

    /// Broadcast a Network Status command reporting an address conflict.
    ///
    /// R22 §3.6.1.9.3: the offending 16-bit address goes in the command's
    /// destination address field and the frame is broadcast to `0xFFFD`, i.e.
    /// every device with `macRxOnWhenIdle = TRUE`. A router/coordinator reports
    /// foreign conflicts; any device, including an end device, reports a
    /// conflict on its own address before it changes/rejoins.
    pub(crate) async fn send_address_conflict_status(
        &mut self,
        offending_address: ShortAddress,
    ) -> Result<(), NwkStatus> {
        let ns = NetworkStatusCommand {
            status_code: NetworkStatusCommand::ADDRESS_CONFLICT,
            destination: offending_address,
        };
        let mut payload = [0_u8; 4];
        let len = ns.serialize(&mut payload);

        log::warn!("[NWK] Broadcasting address conflict for 0x{:04X}", offending_address.get());
        self.send_nwk_command(
            ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            NwkCommandId::NetworkStatus,
            written(&payload, len)?,
        )
        .await
    }

    /// Send an End Device Timeout Request (0x0B) to the current parent.
    ///
    /// The requested enumeration comes from
    /// [`Nib::requested_end_device_timeout`](crate::nib::Nib::requested_end_device_timeout):
    /// a fresh join or secured rejoin asks for the long enumeration 14
    /// (≈ 11 days) and a parent that answers `INCORRECT_VALUE` walks it down
    /// towards the default enumeration 8.
    ///
    /// Only end devices negotiate a timeout for themselves; a router or
    /// coordinator returns `Ok(())` without transmitting.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` for an undefined requested timeout enumeration;
    /// otherwise as any NWK command: `InvalidRequest` while not joined,
    /// `FrameTooLong` for a payload that does not fit, a security error from
    /// building the frame, a routing error when no next hop is known, or
    /// `RouteError` when the MAC fails to transmit it.
    #[inline]
    pub async fn send_ed_timeout_request(&mut self) -> Result<(), NwkStatus> {
        if self.device_type != DeviceType::EndDevice {
            return Ok(()); // Only end devices send this
        }
        let requested = self.nib.requested_end_device_timeout;
        // An out-of-range NIB value would otherwise put an undefined
        // enumeration on the wire; refuse instead of clamping so the caller's
        // retry/fallback path runs.
        let Some(req) = EdTimeoutRequest::new(requested) else {
            log::error!("[NWK] Refusing undefined ED Timeout enum {requested}");
            return Err(NwkStatus::InvalidRequest);
        };
        let mut payload = [0_u8; 2];
        let len = req.serialize(&mut payload);
        log::info!(
            "[NWK] Sending ED Timeout Request (enum={}) to parent 0x{:04X}",
            req.requested_timeout,
            self.nib.parent_address.get()
        );
        let result = self
            .send_nwk_command(self.nib.parent_address, NwkCommandId::EdTimeoutRequest, written(&payload, len)?)
            .await;
        if result.is_ok() {
            self.nib.mark_end_device_timeout_response_pending();
        }
        result
    }

    /// Send a secured NWK Leave request to a child or router.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` for a destination that is not a unicast address or
    /// while not joined, `FrameNotBuffered` when a sleepy child's indirect
    /// queue has no room, a security error from building the frame, a routing
    /// error when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_leave_request(
        &mut self,
        destination: ShortAddress,
        remove_children: bool,
        rejoin: bool,
    ) -> Result<LeaveRequestDelivery, NwkStatus> {
        if !is_unicast_address(destination) {
            return Err(NwkStatus::InvalidRequest);
        }
        let command = LeaveCommand { remove_children, request: true, rejoin };
        let indirect =
            self.send_nwk_command_with_delivery(destination, NwkCommandId::Leave, &[command.serialize()]).await?;
        Ok(if indirect { LeaveRequestDelivery::Indirect } else { LeaveRequestDelivery::Direct })
    }

    /// Send this device's Link Status (R22 §3.4.8, §3.6.3.4.1).
    ///
    /// The link status list holds one entry per **router** neighbor, sorted
    /// ascending by network address. Each entry advertises this device's own
    /// estimate of the incoming link cost and the outgoing cost currently held
    /// in the neighbor table, so the receiving router learns the reverse cost
    /// of the link it shares with us.
    ///
    /// The list is fragmented when it does not fit in one frame. R22
    /// §3.4.8.3.2 requires consecutive frames to overlap by one entry — the
    /// last address of frame N is the first address of frame N+1 — so the
    /// address ranges the receiver derives from the first/last flags are
    /// contiguous. A single frame sets both the first-frame and last-frame
    /// bits.
    ///
    /// Each frame is a one-hop broadcast to the router-only broadcast address
    /// with radius 1 and no MAC retries. End devices do not send Link Status
    /// frames (R22 §3.6.3.4.1), so this is a no-op for them.
    ///
    /// # Errors
    ///
    /// `FrameTooLong` when a fragment does not fit its frame; otherwise the
    /// first error sending a fragment, as for any NWK command: `InvalidRequest`
    /// while not joined, `FrameTooLong` for a payload that does not fit, a
    /// security error from building the frame, a routing error when no next hop
    /// is known, or `RouteError` when the MAC fails to transmit it.
    #[inline]
    pub async fn send_link_status(&mut self) -> Result<(), NwkStatus> {
        if self.device_type == DeviceType::EndDevice {
            return Ok(());
        }

        let entries = self.neighbors.router_link_status_entries();
        let mut payload = [0_u8; 1 + 3 * LINK_STATUS_ENTRIES_PER_FRAME];
        let mut sent = 0_usize;
        let mut first_entry = 0_usize;
        loop {
            let mut frame = LinkStatusCommand::new(first_entry == 0, true);
            // `take` keeps the fragment within the frame's capacity.
            frame.entries.extend(entries.iter().skip(first_entry).take(LINK_STATUS_ENTRIES_PER_FRAME).copied());
            // The next fragment repeats this fragment's last entry, so a
            // fragment is final only when it reached the end of the list.
            let next_entry = first_entry.saturating_add(frame.entries.len());
            frame.last_frame = next_entry >= entries.len();

            let Some(len) = frame.serialize(&mut payload) else {
                return Err(NwkStatus::FrameTooLong);
            };
            self.send_nwk_command_with_radius(
                ALL_ROUTERS_AND_COORDINATOR,
                NwkCommandId::LinkStatus,
                written(&payload, len)?,
                LINK_STATUS_RADIUS,
            )
            .await?;
            sent = sent.saturating_add(1);

            if frame.last_frame {
                break;
            }
            // R22 §3.4.8.3.2 one-entry overlap between consecutive frames. The
            // `max` keeps the walk strictly forward: with a one-entry frame the
            // overlap alone would never advance and the loop would not end.
            first_entry = next_entry.saturating_sub(1).max(first_entry.saturating_add(1));
        }

        log::debug!("[NWK] Link Status sent in {sent} frame(s)");
        Ok(())
    }

    /// Send a Many-to-One Route Request (RREQ) broadcast.
    ///
    /// Used by concentrators (coordinators) to establish reverse routes
    /// from all routers back to the concentrator.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` while not joined, `FrameTooLong` for a payload that
    /// does not fit, a security error from building the frame, a routing error
    /// when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_many_to_one_rreq(&mut self) -> Result<(), NwkStatus> {
        self.concentrator.rreq_due = false;
        self.concentrator.counter = 0;
        let rreq_id = self.nib.next_route_request_id();
        let rreq = RouteRequest {
            command_options:  self.concentrator.kind.rreq_options(),
            route_request_id: rreq_id,
            dst_addr:         ALL_ROUTERS_AND_COORDINATOR,
            path_cost:        0,
            dst_ieee:         None,
        };
        let mut payload = [0_u8; 16];
        let len = rreq.serialize(&mut payload);

        log::info!(
            "[NWK] Sending many-to-one RREQ (id={}, addr=0x{:04X}, {:?})",
            rreq_id,
            self.nib.network_address.get(),
            self.concentrator.kind,
        );

        // Use concentrator_radius instead of default broadcast radius
        let radius = self.concentrator.radius;
        self.send_nwk_command_with_radius(
            ALL_ROUTERS_AND_COORDINATOR,
            NwkCommandId::RouteRequest,
            written(&payload, len)?,
            radius,
        )
        .await
    }

    /// Send a Network Status command (NWK command 0x03) for route errors.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` while not joined, `FrameTooLong` for a payload that
    /// does not fit, a security error from building the frame, a routing error
    /// when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_network_status(
        &mut self,
        dest: ShortAddress,
        status_code: u8,
        failed_destination: ShortAddress,
    ) -> Result<(), NwkStatus> {
        let ns = NetworkStatusCommand { status_code, destination: failed_destination };
        let mut payload = [0_u8; 4];
        let len = ns.serialize(&mut payload);
        let dst_ieee = self.find_ieee_by_short(dest);

        let addressing = CommandAddressing { dst_ieee, ..self.own_command(dest, UNICAST_COMMAND_RADIUS) };
        self.send_nwk_command_addressed(addressing, NwkCommandId::NetworkStatus, written(&payload, len)?).await
    }

    /// Send a Network Status command through an explicit MAC next hop.
    pub(crate) async fn send_network_status_via(
        &mut self,
        dest: ShortAddress,
        status_code: u8,
        failed_destination: ShortAddress,
        next_hop: ShortAddress,
    ) -> Result<(), NwkStatus> {
        let ns = NetworkStatusCommand { status_code, destination: failed_destination };
        let mut payload = [0_u8; 4];
        let len = ns.serialize(&mut payload);
        let dst_ieee = self.find_ieee_by_short(dest);

        let addressing =
            CommandAddressing { dst_ieee, next_hop: Some(next_hop), ..self.own_command(dest, UNICAST_COMMAND_RADIUS) };
        self.send_nwk_command_addressed(addressing, NwkCommandId::NetworkStatus, written(&payload, len)?).await
    }

    /// Build and send a NWK command frame from this device.
    async fn send_nwk_command(
        &mut self,
        dst_addr: ShortAddress,
        cmd_id: NwkCommandId,
        cmd_payload: &[u8],
    ) -> Result<(), NwkStatus> {
        self.send_nwk_command_with_delivery(dst_addr, cmd_id, cmd_payload).await.map(drop)
    }

    /// Build and send a NWK command with an explicit NWK source and optional
    /// MAC next hop.
    ///
    /// The explicit source is required for a parent-generated Route Record on
    /// behalf of its end-device child. The next-hop override is required for a
    /// many-to-one route failure, which R22 injects through a random router
    /// neighbor instead of consulting the failed route.
    async fn send_nwk_command_addressed(
        &mut self,
        addressing: CommandAddressing,
        cmd_id: NwkCommandId,
        cmd_payload: &[u8],
    ) -> Result<(), NwkStatus> {
        self.send_nwk_command_addressed_delivery(addressing, cmd_id, cmd_payload).await.map(drop)
    }

    /// [`Self::send_nwk_command_addressed`], reporting `true` when the frame
    /// was queued for a sleepy child instead of sent.
    async fn send_nwk_command_addressed_delivery(
        &mut self,
        addressing: CommandAddressing,
        cmd_id: NwkCommandId,
        cmd_payload: &[u8],
    ) -> Result<bool, NwkStatus> {
        if !self.joined {
            return Err(NwkStatus::InvalidRequest);
        }
        let CommandAddressing { dst_addr, dst_ieee, next_hop: explicit_next_hop, radius, src_addr, src_ieee } =
            addressing;

        let seq = self.nib.next_seq();

        // The header and the assembled command are dead once the frame is
        // built; scoping them keeps them out of the state saved across the
        // MAC transmission below.
        let mut buf = [0_u8; MAX_NWK_FRAME];
        let total_len = {
            let header = NwkHeader {
                frame_control: NwkFrameControl {
                    frame_type:           u8::from(NwkFrameType::Command),
                    protocol_version:     0x02,
                    discover_route:       0,
                    multicast:            false,
                    security:             self.nib.security_enabled,
                    source_route:         false,
                    dst_ieee_present:     dst_ieee.is_some(),
                    src_ieee_present:     src_ieee.is_some(),
                    end_device_initiator: false,
                },
                dst_addr,
                src_addr,
                radius,
                seq_number: seq,
                dst_ieee,
                src_ieee,
                multicast_control: None,
                source_route: None,
            };

            // The shared builder owns header serialization, key selection, the
            // durable frame-counter reservation and CCM*, so commands, data and
            // relayed frames are all secured the same way.
            let command = command_frame::<80>(cmd_id, cmd_payload)?;
            self.build_nwk_frame(&header, &command, &mut buf)?
        };
        let frame = buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?;

        let next_hop = match explicit_next_hop {
            Some(next_hop) => next_hop,
            None => self.resolve_next_hop(dst_addr)?,
        };

        let sleepy_direct_child = explicit_next_hop.is_none()
            && next_hop == dst_addr
            && self
                .neighbors
                .find_by_short(next_hop)
                .is_some_and(|entry| entry.relationship == Relationship::Child && !entry.rx_on_when_idle);
        if sleepy_direct_child {
            let kind = if cmd_id == NwkCommandId::Leave { IndirectFrameKind::Leave } else { IndirectFrameKind::Data };
            let Some(slot) = self.indirect.enqueue_tagged_with_slot(next_hop, frame, kind) else {
                return Err(NwkStatus::FrameNotBuffered);
            };
            if self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, next_hop), true).is_err() {
                self.indirect.remove_slot(slot);
                return Err(NwkStatus::FrameNotBuffered);
            }
            return Ok(true);
        }

        #[cfg(feature = "router")]
        {
            let first_request = self.hop_request(next_hop, frame, seq);
            let mut result = self.mac.mcps_data(first_request).await.map(drop);
            // As for data (R22 §3.6.3.7): penalise a failed link and offer
            // the command once to a routing-table alternative.
            if explicit_next_hop.is_none()
                && let Some(alternate) = self.noack_alternate(result, dst_addr, next_hop)
            {
                let retry_request = self.hop_request(alternate, frame, seq);
                result = self.mac.mcps_data(retry_request).await.map(drop);
            }
            result.map_err(transmit_failure)?;
        };
        #[cfg(not(feature = "router"))]
        self.mac
            .mcps_data(McpsDataRequest {
                src_addr_mode: AddressMode::Short,
                dst_address:   MacAddress::Short(self.nib.pan_id, next_hop),
                payload:       frame,
                msdu_handle:   seq,
                tx_options:    TxOptions { ack_tx: next_hop != ShortAddress::BROADCAST, ..Default::default() },
            })
            .await
            .map_err(transmit_failure)?;

        Ok(false)
    }

    /// Build and send a NWK command frame from this device; `true` when it
    /// was queued for a sleepy child instead of sent.
    async fn send_nwk_command_with_delivery(
        &mut self,
        dst_addr: ShortAddress,
        cmd_id: NwkCommandId,
        cmd_payload: &[u8],
    ) -> Result<bool, NwkStatus> {
        let radius = if is_nwk_broadcast(dst_addr) { BROADCAST_COMMAND_RADIUS } else { UNICAST_COMMAND_RADIUS };
        self.send_nwk_command_addressed_delivery(self.own_command(dst_addr, radius), cmd_id, cmd_payload).await
    }

    /// Build and send a NWK command frame from this device with an explicit
    /// radius.
    async fn send_nwk_command_with_radius(
        &mut self,
        dst_addr: ShortAddress,
        cmd_id: NwkCommandId,
        cmd_payload: &[u8],
        radius: u8,
    ) -> Result<(), NwkStatus> {
        self.send_nwk_command_addressed(self.own_command(dst_addr, radius), cmd_id, cmd_payload).await
    }

    /// Unicast a Network Report of type PAN identifier conflict to the network
    /// manager (R22 §3.4.9, §3.6.1.13.1).
    ///
    /// `observed` lists the 16-bit PAN identifiers seen in this device's
    /// neighborhood; the manager picks a replacement that appears in neither
    /// that list nor its own neighborhood. The report carries this network's
    /// EPID and, when known, the manager's IEEE address in the NWK header so a
    /// device that has taken over the manager address cannot absorb it.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` on a device that cannot route or when there is no other
    /// network manager to report to; otherwise as any NWK command:
    /// `InvalidRequest` while not joined, `FrameTooLong` for a payload that
    /// does not fit, a security error from building the frame, a routing error
    /// when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_pan_id_conflict_report(&mut self, observed: &[PanId]) -> Result<(), NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        let manager = self.nib.nwk_manager_addr;
        if !is_unicast_address(manager) || manager == self.nib.network_address {
            // Nothing to report to: either the manager address is unusable or
            // this device *is* the manager and resolves the conflict itself.
            return Err(NwkStatus::InvalidRequest);
        }

        let mut report = PanIdConflictReport { epid: self.nib.extended_pan_id, pan_ids: heapless::Vec::new() };
        for pan_id in observed {
            if report.pan_ids.contains(pan_id) {
                continue;
            }
            if report.pan_ids.push(*pan_id).is_err() {
                break;
            }
        }
        let mut payload = [0_u8; 9 + 2 * MAX_PAN_ID_CONFLICT_REPORT];
        let Some(len) = report.serialize(&mut payload) else {
            return Err(NwkStatus::FrameTooLong);
        };
        let manager_ieee = self.find_ieee_by_short(manager);

        log::info!(
            "[NWK] Reporting PAN ID conflict ({} PAN IDs) to manager 0x{:04X}",
            report.pan_ids.len(),
            manager.get()
        );
        let addressing =
            CommandAddressing { dst_ieee: manager_ieee, ..self.own_command(manager, UNICAST_COMMAND_RADIUS) };
        self.send_nwk_command_addressed(addressing, NwkCommandId::NetworkReport, written(&payload, len)?).await
    }

    /// Broadcast a Network Update of type PAN identifier update
    /// (R22 §3.4.10, §3.6.1.13.2).
    ///
    /// Sent by the network manager only. The NWK destination is the `0xFFFF`
    /// broadcast address so the coordinator and every router receive it, and
    /// the payload carries the manager's freshly incremented `nwkUpdateId`.
    ///
    /// The local transition is committed only after the MAC accepts the
    /// broadcast. `handle_network_report` prepares the same transition for the
    /// direct manager API, so undo that preparation before awaiting the send;
    /// a failed request must leave the PAN identifier, channel, update ID and
    /// delivery timer exactly where they were.
    pub(crate) async fn send_pan_id_update(&mut self, mut update: PanIdUpdate) -> Result<(), NwkStatus> {
        let queued_broadcast = self
            .pending_pan_id_broadcast
            .is_some_and(|pending| pending.epid == update.epid && pending.new_pan_id == update.new_pan_id);
        if queued_broadcast && self.nib.nwk_update_id() == Some(update.update_id) {
            // A crash-safe restore stores the pre-send update ID together with
            // the staged PAN identifier. Reconstruct the command's next serial
            // number without advancing the local NIB before MAC acceptance.
            update.update_id = update.update_id.wrapping_add(1);
        }
        let transition_was_prepared = !queued_broadcast
            && self.nib.nwk_update_id() == Some(update.update_id)
            && self.pending_pan_id_update.is_some_and(|pending| pending.new_pan_id == update.new_pan_id);
        if transition_was_prepared {
            // A joined network manager has an authoritative update ID. The
            // prepared value is exactly one serial-number step ahead, including
            // the 0xFF -> 0x00 wrap.
            self.nib.set_nwk_update_id(update.update_id.wrapping_sub(1));
            self.pending_pan_id_update = None;
        }

        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        let mut payload = [0_u8; PanIdUpdate::WIRE_SIZE];
        let Some(len) = update.serialize(&mut payload) else {
            return Err(NwkStatus::FrameTooLong);
        };
        log::info!(
            "[NWK] Broadcasting PAN ID update to 0x{:04X} (update_id={})",
            update.new_pan_id.get(),
            update.update_id,
        );
        let result =
            self.send_nwk_command(ShortAddress::BROADCAST, NwkCommandId::NetworkUpdate, written(&payload, len)?).await;
        if result.is_ok() {
            self.nib.set_nwk_update_id(update.update_id);
            self.arm_pan_id_update(update.new_pan_id);
        }
        result
    }

    /// Send a Route Record unicast to the destination.
    ///
    /// The originator normally passes an empty relay list: every router the
    /// record passes through appends itself (see
    /// [`NwkLayer::process_incoming_nwk_frame`]), and the concentrator stores
    /// the path it finally receives.
    ///
    /// # Errors
    ///
    /// `FrameTooLong` for a relay list longer than [`MAX_SOURCE_ROUTE_RELAYS`];
    /// otherwise as any NWK command: `InvalidRequest` while not joined,
    /// `FrameTooLong` for a payload that does not fit, a security error from
    /// building the frame, a routing error when no next hop is known, or
    /// `RouteError` when the MAC fails to transmit it.
    #[inline]
    pub async fn send_route_record(
        &mut self,
        dest: ShortAddress,
        relay_list: &[ShortAddress],
    ) -> Result<(), NwkStatus> {
        self.send_route_record_from(dest, self.nib.network_address, self.nib.ieee_address, relay_list).await
    }

    /// Send a Route Record whose NWK source is another local device.
    ///
    /// R22 requires a parent forwarding an end-device child's traffic over a
    /// many-to-one route to originate a Route Record with the child's short
    /// and IEEE addresses and with the parent as the first relay.
    pub(crate) async fn send_route_record_from(
        &mut self,
        dest: ShortAddress,
        source: ShortAddress,
        source_ieee: IeeeAddress,
        relay_list: &[ShortAddress],
    ) -> Result<(), NwkStatus> {
        // The path is bounded by what a concentrator can store and
        // source-route over. A longer one is refused rather than silently
        // truncated into a record that names the wrong hops.
        if relay_list.len() > MAX_SOURCE_ROUTE_RELAYS {
            return Err(NwkStatus::FrameTooLong);
        }
        let relay_count = u8::try_from(relay_list.len()).map_err(|error| {
            log::warn!("[NWK] Route Record relay count does not fit its field: {error}");
            NwkStatus::FrameTooLong
        })?;
        // The relay count is checked above, so the record fits its buffer.
        let payload: heapless::Vec<u8, ROUTE_RECORD_PAYLOAD> =
            iter::once(relay_count).chain(relay_list.iter().flat_map(|relay| relay.get().to_le_bytes())).collect();

        let addressing = CommandAddressing {
            dst_addr: dest,
            dst_ieee: None,
            next_hop: None,
            radius:   UNICAST_COMMAND_RADIUS,
            src_addr: source,
            src_ieee: Some(source_ieee),
        };
        self.send_nwk_command_addressed(addressing, NwkCommandId::RouteRecord, &payload).await
    }

    /// Send a Route Reply (RREP) unicast toward the originator.
    ///
    /// The reply names the route request ID of the discovery this device —
    /// as its destination — recorded for `originator`; a reply cannot be
    /// correlated without it, so `InvalidRequest` is returned when no such
    /// discovery is known. Prefer [`Self::send_route_reply_with_id`].
    ///
    /// # Errors
    ///
    /// `InvalidRequest` when no discovery for `originator` names this device as
    /// destination; otherwise as [`Self::send_route_reply_with_id`] fails.
    #[inline]
    pub async fn send_route_reply(
        &mut self,
        dest: ShortAddress,
        originator: ShortAddress,
        path_cost: u8,
    ) -> Result<(), NwkStatus> {
        let our_addr = self.nib.network_address;
        let Some(route_request_id) = self
            .routing
            .discoveries()
            .find(|discovery| discovery.originator == originator && discovery.destination == our_addr)
            .map(|discovery| discovery.request_id)
        else {
            return Err(NwkStatus::InvalidRequest);
        };
        self.send_route_reply_with_id(dest, originator, route_request_id, path_cost).await
    }

    /// Unicast a Route Reply to the neighbour `next_hop`.
    ///
    /// A Route Reply always travels exactly one hop — to the neighbour the
    /// best copy of the request was heard from — and each hop re-issues it
    /// (R22 §3.6.3.5.2/3), so the NWK destination is that neighbour and the
    /// frame is handed to the MAC for it directly. That neighbour is known to
    /// be in range because its request was just received, even when it has
    /// not been entered into the neighbour table.
    async fn send_route_reply_frame(&mut self, next_hop: ShortAddress, rrep: &RouteReply) -> Result<(), NwkStatus> {
        let mut payload = [0_u8; 32];
        let len = rrep.serialize(&mut payload);
        let addressing = CommandAddressing { next_hop: Some(next_hop), ..self.own_command(next_hop, 1) };
        self.send_nwk_command_addressed(addressing, NwkCommandId::RouteReply, written(&payload, len)?).await
    }

    /// Send a Route Reply (RREP) for discovery (`originator`,
    /// `route_request_id`) with this device as responder, unicast to the
    /// next hop `dest` toward the originator (R22 §3.4.2).
    ///
    /// # Errors
    ///
    /// `InvalidRequest` while not joined, `FrameTooLong` for a payload that
    /// does not fit, a security error from building the frame, a routing error
    /// when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_route_reply_with_id(
        &mut self,
        dest: ShortAddress,
        originator: ShortAddress,
        route_request_id: u8,
        path_cost: u8,
    ) -> Result<(), NwkStatus> {
        let rrep = RouteReply {
            command_options: 0x00,
            route_request_id,
            originator,
            responder: self.nib.network_address,
            path_cost,
            originator_ieee: None,
            responder_ieee: None,
        };
        self.send_route_reply_frame(dest, &rrep).await
    }

    /// Send a Route Request (RREQ) broadcast.
    ///
    /// # Errors
    ///
    /// `InvalidRequest` while not joined, `FrameTooLong` for a payload that
    /// does not fit, a security error from building the frame, a routing error
    /// when no next hop is known, or `RouteError` when the MAC fails to
    /// transmit it.
    #[inline]
    pub async fn send_route_request(&mut self, dest: ShortAddress, path_cost: u8) -> Result<(), NwkStatus> {
        let rreq_id = self.nib.next_route_request_id();
        self.send_route_request_with_id(rreq_id, dest, path_cost).await
    }

    /// Send a Route Request (RREQ) broadcast with a caller-chosen request ID.
    ///
    /// The frame follows R22:
    ///
    /// - §3.4.1.2: the NWK destination is `0xFFFC`, the broadcast address for
    ///   all routers and the coordinator, and the header carries the
    ///   originator's IEEE address. (End devices drop a Route Request anyway,
    ///   §3.6.3.5.2; an `0xFFFF` copy would only be buffered for sleepy
    ///   children by their parents.)
    /// - §3.4.1.3.1: the destination IEEE address is added when this device
    ///   knows it ("should always be added if it is known").
    /// - §3.6.3.5.1: a router or coordinator repeats the broadcast
    ///   `nwkcInitialRREQRetries` (3) times, `nwkcRREQRetryInterval` (254 ms)
    ///   apart. The first copy goes on air here, so a MAC failure is still
    ///   reported to the caller; the repeats are the same frame and MAC handle,
    ///   carried by [`Self::service_broadcast_tx`] while the receive loop keeps
    ///   running.
    async fn send_route_request_with_id(
        &mut self,
        rreq_id: u8,
        dest: ShortAddress,
        path_cost: u8,
    ) -> Result<(), NwkStatus> {
        // Only the serialized payload lives across the transmission below.
        let mut payload = [0_u8; 16];
        let len = {
            let dst_ieee = if is_unicast_address(dest) {
                self.find_ieee_by_short(dest).filter(|ieee| *ieee != [0; 8] && *ieee != [0xFF; 8])
            } else {
                None
            };
            RouteRequest { command_options: 0x00, route_request_id: rreq_id, dst_addr: dest, path_cost, dst_ieee }
                .serialize(&mut payload)
        };

        // Mark discovery in routing table
        self.routing.mark_discovery(dest);

        let rreq_payload = written(&payload, len)?;
        #[cfg(feature = "router")]
        {
            self.originate_route_request(rreq_payload).await
        }
        #[cfg(not(feature = "router"))]
        self.send_nwk_command(ALL_ROUTERS_AND_COORDINATOR, NwkCommandId::RouteRequest, rreq_payload).await
    }
}

/// Assemble a NWK command, its identifier followed by its payload, in a
/// buffer of `N` bytes.
fn command_frame<const N: usize>(cmd_id: NwkCommandId, cmd_payload: &[u8]) -> Result<heapless::Vec<u8, N>, NwkStatus> {
    let mut command = heapless::Vec::new();
    if command.push(u8::from(cmd_id)).is_err() || command.extend_from_slice(cmd_payload).is_err() {
        return Err(NwkStatus::FrameTooLong);
    }
    Ok(command)
}

/// The NWK status for a MAC request that the MAC refused.
pub(crate) fn mac_refused(error: MacError, status: NwkStatus) -> NwkStatus {
    log::warn!("[NWK] MAC refused the request: {error:?}");
    status
}

/// The NWK status for a command frame the MAC failed to transmit.
fn transmit_failure(error: MacError) -> NwkStatus {
    log::debug!("[NWK] Command transmission failed: {error:?}");
    NwkStatus::RouteError
}

/// The first `len` bytes of `payload`: the part a serializer wrote.
fn written(payload: &[u8], len: usize) -> Result<&[u8], NwkStatus> { payload.get(..len).ok_or(NwkStatus::FrameTooLong) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceType,
        frames::{LinkStatusReport, NwkHeader},
        neighbor::{NeighborDeviceType, NeighborEntry, Relationship},
    };
    use alloc::vec::Vec;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_mac::mock::MockMac;

    const OUR_ADDR: ShortAddress = ShortAddress::new(0x1111);
    const PAN: PanId = PanId::new(0x1234);

    /// Assert that a device put exactly the NWK commands `expected` on air,
    /// with each header checked against R22 §3.6.1.9.1 and the per-command
    /// §3.4.x.2 rules: the source IEEE address flag is set and the field
    /// holds the originator's address.
    fn assert_originated(nwk: &NwkLayer<MockMac>, ieee: IeeeAddress, expected: &[u8]) {
        let mut commands = Vec::new();
        for record in nwk.mac().tx_history() {
            let bytes = record.payload.as_slice();
            let (header, consumed) = assert_some!(NwkHeader::parse(bytes), "the command parses");
            let command = assert_some!(bytes.get(consumed).copied(), "the frame carries a command");
            assert!(header.frame_control.src_ieee_present, "command 0x{command:02X} sets the source IEEE address flag");
            assert_eq!(header.src_addr, nwk.nib().network_address);
            assert_eq!(header.src_ieee, Some(ieee), "command 0x{command:02X} carries the originator's IEEE address");
            commands.push(command);
        }
        assert_eq!(commands, expected);
    }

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

    /// The Link Status payloads a device put on air, in transmission order.
    fn link_status_frames(nwk: &NwkLayer<MockMac>) -> Vec<Vec<u8>> {
        nwk.mac()
            .tx_history()
            .iter()
            .filter_map(|record| {
                let bytes = record.payload.as_slice();
                let (header, consumed) = NwkHeader::parse(bytes)?;
                if bytes.get(consumed).copied()? != u8::from(NwkCommandId::LinkStatus) {
                    return None;
                }
                assert_eq!(
                    header.dst_addr, ALL_ROUTERS_AND_COORDINATOR,
                    "R22 \u{a7}3.4.8.2: the destination is the router-only broadcast address"
                );
                assert_eq!(header.radius, 1, "R22 \u{a7}3.4.8.2: the radius is 1");
                assert!(header.src_ieee.is_some(), "R22 \u{a7}3.4.8.2: the source IEEE address is present");
                Some(bytes.get(consumed.saturating_add(1)..)?.to_vec())
            })
            .collect()
    }

    /// Add a neighbour of the given type with a known incoming cost and an
    /// outgoing cost as if a Link Status had already reported it.
    fn neighbour(
        nwk: &mut NwkLayer<MockMac>,
        address: ShortAddress,
        device_type: NeighborDeviceType,
        incoming_cost: u8,
        outgoing_cost: u8,
    ) {
        let mut entry = NeighborEntry::new_from_annce(address, [address.get().truncate(); 8]);
        entry.device_type = device_type;
        entry.relationship = Relationship::Sibling;
        entry.incoming_cost = incoming_cost;
        entry.outgoing_cost = outgoing_cost;
        assert_ok!(nwk.neighbors.add_or_update(entry), "the neighbour table has room");
    }

    fn node(device_type: DeviceType) -> NwkLayer<MockMac> {
        let mut nwk = NwkLayer::new(MockMac::new([1, 2, 3, 4, 5, 6, 7, 8]), device_type);
        nwk.set_joined(true);
        nwk.nib_mut().network_address = OUR_ADDR;
        nwk.nib_mut().pan_id = PAN;
        nwk.nib_mut().security_enabled = false;
        nwk
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_command_that_a_direct_neighbour_never_acks_takes_the_route() {
        // A Leave or Network Status reply to the coordinator must not die on a
        // link the coordinator cannot hear us over (R22 §3.6.3.7).
        let coordinator = ShortAddress::new(0x0000);
        let relay = ShortAddress::new(0x4444);
        let mut router = node(DeviceType::Router);
        neighbour(&mut router, coordinator, NeighborDeviceType::Coordinator, 2, 2);
        assert_ok!(router.routing.update_route(coordinator, relay, 2));
        router.mac_mut().set_tx_failures(1);

        assert_ok!(
            block_on(router.send_nwk_command(coordinator, NwkCommandId::NetworkStatus, &[0x00, 0x00])),
            "the alternative route delivers the command"
        );

        let history = router.mac().tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(assert_some!(history.first()).dst, MacAddress::Short(PAN, relay));
        assert_eq!(
            assert_some!(router.neighbors.find_by_short(coordinator)).outgoing_cost,
            0,
            "the failed link waits for the coordinator's next Link Status"
        );
    }

    #[test]
    fn an_end_device_never_sends_link_status() {
        // R22 §3.6.3.4.1: "End devices do not send link status command frames."
        let mut end_device = node(DeviceType::EndDevice);
        neighbour(&mut end_device, ShortAddress::new(0x0000), NeighborDeviceType::Coordinator, 1, 1);
        assert_ok!(block_on(end_device.send_link_status()), "the call is a no-op");
        assert!(end_device.mac().tx_history().is_empty());
    }

    #[test]
    fn an_end_device_timeout_request_carries_the_requesters_ieee_address() {
        // R22 §3.4.11.2.
        const OUR_IEEE: IeeeAddress = [0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88];
        let mut end_device = node(DeviceType::EndDevice);
        end_device.nib_mut().ieee_address = OUR_IEEE;
        end_device.nib_mut().parent_address = ShortAddress::new(0x0000);

        assert_ok!(block_on(end_device.send_ed_timeout_request()));

        assert_originated(&end_device, OUR_IEEE, &[u8::from(NwkCommandId::EdTimeoutRequest)]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn every_command_a_router_originates_carries_its_ieee_address() {
        const OUR_IEEE: IeeeAddress = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        const PEER: ShortAddress = ShortAddress::new(0x2222);
        let mut router = node(DeviceType::Router);
        router.nib_mut().ieee_address = OUR_IEEE;
        neighbour(&mut router, PEER, NeighborDeviceType::Router, 1, 1);

        assert_ok!(block_on(router.send_leave_request(PEER, false, false)));
        assert_ok!(block_on(router.send_route_request(ShortAddress::new(0x4444), 0)));
        assert_ok!(block_on(router.send_network_status(
            PEER,
            NetworkStatusCommand::NO_ROUTE_AVAILABLE,
            ShortAddress::new(0x4444)
        )));
        assert_ok!(block_on(router.send_route_record(PEER, &[])));
        assert_ok!(block_on(router.send_link_status()));

        assert_originated(&router, OUR_IEEE, &[
            u8::from(NwkCommandId::Leave),
            u8::from(NwkCommandId::RouteRequest),
            u8::from(NwkCommandId::NetworkStatus),
            u8::from(NwkCommandId::RouteRecord),
            u8::from(NwkCommandId::LinkStatus),
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn link_status_fragments_overlap_by_one_entry() {
        let mut router = node(DeviceType::Router);
        let count = LINK_STATUS_ENTRIES_PER_FRAME + 3;
        let addresses = || (0x0100_u16..).take(count).map(ShortAddress::new);
        for address in addresses() {
            neighbour(&mut router, address, NeighborDeviceType::Router, 2, 3);
        }

        assert_ok!(block_on(router.send_link_status()), "the link status is sent");
        let frames = link_status_frames(&router);
        assert_eq!(frames.len(), 2, "17+ entries need two frames");

        let first = assert_some!(LinkStatusReport::parse(assert_some!(frames.first())), "the first frame parses");
        let second = assert_some!(LinkStatusReport::parse(assert_some!(frames.get(1))), "the second frame parses");
        assert!(first.first_frame() && !first.last_frame());
        assert!(!second.first_frame() && second.last_frame());
        assert_eq!(first.len(), LINK_STATUS_ENTRIES_PER_FRAME);

        let first_entries: Vec<_> = first.iter().collect();
        let second_entries: Vec<_> = second.iter().collect();
        assert_eq!(
            assert_some!(first_entries.last()).address,
            assert_some!(second_entries.first()).address,
            "R22 \u{a7}3.4.8.3.2: consecutive frames share one address"
        );
        // Every neighbour is covered exactly once across the pair, and the two
        // ranges join without a gap.
        assert_eq!(
            first_entries.len().saturating_add(second_entries.len()).saturating_sub(1),
            count,
            "every router neighbour is listed"
        );
        assert!(first.covers(ShortAddress::new(0x0100)));
        assert!(second.covers(assert_some!(addresses().last())));
    }

    #[test]
    fn link_status_lists_only_router_neighbours_sorted_by_address() {
        let mut router = node(DeviceType::Router);
        neighbour(&mut router, ShortAddress::new(0x4444), NeighborDeviceType::Router, 3, 2);
        neighbour(&mut router, ShortAddress::new(0x2222), NeighborDeviceType::Coordinator, 1, 0);
        // An end device neither routes nor exchanges link status frames.
        neighbour(&mut router, ShortAddress::new(0x3333), NeighborDeviceType::EndDevice, 1, 1);
        // A device only known from a Device_annce is not a proven neighbour.
        neighbour(&mut router, ShortAddress::new(0x5555), NeighborDeviceType::Unknown, 1, 1);

        assert_ok!(block_on(router.send_link_status()), "the link status is sent");
        let frames = link_status_frames(&router);
        assert_eq!(frames.len(), 1, "three entries fit in one frame");

        let report = assert_some!(LinkStatusReport::parse(assert_some!(frames.first())), "the frame parses");
        assert!(
            report.first_frame() && report.last_frame(),
            "R22 \u{a7}3.4.8.3.1: a single-frame list sets both flags"
        );
        let mut entries = report.iter();
        let low = assert_some!(entries.next());
        let high = assert_some!(entries.next());
        assert!(entries.next().is_none(), "only the two router neighbours are listed");
        assert_eq!(low.address, ShortAddress::new(0x2222));
        assert_eq!(high.address, ShortAddress::new(0x4444));
        // R22 §3.4.8.3.2: our own estimate outbound, the neighbour table's
        // outgoing cost verbatim — including 0 for "never heard from".
        assert_eq!(low.incoming_cost, 1);
        assert_eq!(low.outgoing_cost, 0);
        assert_eq!(high.incoming_cost, 3);
        assert_eq!(high.outgoing_cost, 2);
    }
}
