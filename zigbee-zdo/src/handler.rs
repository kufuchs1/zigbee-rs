//! ZDP request / response dispatcher.
//!
//! Routes incoming APS frames on endpoint 0 to the appropriate ZDP handler,
//! builds the response, and sends it back through the APS layer.

#[cfg(any(not(feature = "end-device"), feature = "router"))]
use crate::network_mgmt::{
    MgmtLqiReq,
    MgmtNwkUpdateReq,
    MgmtNwkUpdateRsp,
    MgmtPermitJoiningReq,
    MgmtRtgReq,
    NeighborTableRecord,
    RoutingTableRecord,
};
use crate::{
    ACTIVE_EP_REQ,
    ACTIVE_EP_RSP,
    BIND_REQ,
    BIND_RSP,
    DEVICE_ANNCE,
    IEEE_ADDR_REQ,
    MATCH_DESC_REQ,
    MATCH_DESC_RSP,
    MGMT_BIND_REQ,
    MGMT_BIND_RSP,
    MGMT_LEAVE_REQ,
    MGMT_LEAVE_RSP,
    MGMT_LQI_REQ,
    MGMT_NWK_UPDATE_REQ,
    MGMT_PERMIT_JOINING_REQ,
    MGMT_RTG_REQ,
    NODE_DESC_REQ,
    NODE_DESC_RSP,
    NWK_ADDR_REQ,
    PARENT_ANNCE,
    POWER_DESC_REQ,
    POWER_DESC_RSP,
    SIMPLE_DESC_REQ,
    SIMPLE_DESC_RSP,
    UNBIND_REQ,
    UNBIND_RSP,
    ZDO_ENDPOINT,
    ZDP_MAX_PAYLOAD,
    ZDP_SOURCE_ROUTE_RESERVE,
    ZdoError,
    ZdoLayer,
    ZdpStatus,
    binding_mgmt::{BindDstMode, BindReq, BindTarget},
    codec::{Reader, Writer},
    discovery::{
        ActiveEpRsp,
        MatchDescReq,
        MatchDescRsp,
        NodeDescReq,
        NodeDescRsp,
        NwkAddrRsp,
        PowerDescRsp,
        RequestType,
        SimpleDescReq,
        SimpleDescRsp,
    },
    network_mgmt::{BindingTableRecord, MgmtBindReq, MgmtLeaveReq},
};
#[cfg(feature = "router")]
use crate::{BROADCAST_ROUTERS, PARENT_ANNCE_RSP};
#[cfg(any(not(feature = "end-device"), feature = "router"))]
use crate::{MGMT_LQI_RSP, MGMT_NWK_UPDATE_RSP, MGMT_PERMIT_JOINING_RSP, MGMT_RTG_RSP};
use heapless::Vec;
use zigbee_aps::{
    ApsAddress,
    ApsAddressMode,
    apsde::ApsdeDataIndication,
    binding::{BindingDst, BindingEntry},
};
use zigbee_mac::MacDriver;
use zigbee_nwk::DeviceType;
#[cfg(any(not(feature = "end-device"), feature = "router", test))]
use zigbee_nwk::nlme::nwk_update_id_is_newer;
#[cfg(any(not(feature = "end-device"), feature = "router"))]
use zigbee_nwk::{
    neighbor::{NeighborDeviceType, Relationship},
    routing::RouteStatus,
};
#[cfg(any(not(feature = "end-device"), feature = "router"))]
use zigbee_types::ChannelMask;
#[cfg(feature = "router")]
use zigbee_types::IeeeAddress;
use zigbee_types::ShortAddress;

/// Bit 15 of a ZDP cluster identifier: set on responses, clear on requests.
///
/// A ZDP response cluster is always `request | ZDP_RESPONSE_BIT` (R22 2.4.4).
const ZDP_RESPONSE_BIT: u16 = 0x8000;

/// R22 Table 2-145 `NOT_AUTHORIZED`.
///
/// Trust Center policy procedures return APS-internal status values to the
/// ZDO implementation. Those values are not valid ZDP status encodings, so a
/// policy denial is exposed on the wire as the standard ZDP security denial.
#[cfg(any(not(feature = "end-device"), feature = "router"))]
const ZDP_STATUS_NOT_AUTHORIZED: u8 = 0x8D;

/// `Status | TotalEntries | StartIndex | ListCount` prefix of the Mgmt
/// LQI/Rtg/Bind responses.
const MGMT_LIST_HEADER_LEN: usize = 4;

/// Size of the dispatcher's response buffer, TSN included.
const RESPONSE_BUFFER_LEN: usize = 256;

/// Capacity of the endpoint lists of `Active_EP_rsp` and `Match_Desc_rsp`.
const MAX_ENDPOINT_LIST: usize = 32;

/// Capacity of the energy list of `Mgmt_NWK_Update_notify`.
#[cfg(any(not(feature = "end-device"), feature = "router"))]
const MAX_ENERGY_VALUES: usize = 16;

/// Highest IEEE 802.15.4 channel number a channel mask can name.
#[cfg(any(not(feature = "end-device"), feature = "router"))]
const MAX_CHANNEL: u32 = 26;

/// An already-applied Bind/Unbind result whose transmission is owned by the
/// caller. Persist the binding table before releasing this response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreparedBindingResponse {
    /// Response cluster (`Bind_rsp` or `Unbind_rsp`).
    cluster: u16,
    /// TSN and status of the response.
    payload: [u8; 2],
    /// Requester the response goes to.
    source:  ShortAddress,
}

/// Outcome of validating an incoming `nwkUpdateId` against the local one.
#[cfg(any(not(feature = "end-device"), feature = "router", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UpdateIdAdoption {
    /// Adopt the incoming update state and apply the requested change.
    Adopt,
    /// Same update state and the requested change is already in effect: a
    /// retransmission. Answer SUCCESS but change nothing.
    AlreadyApplied,
    /// Stale, ambiguous, or an equal update ID demanding a *different*
    /// configuration. Answer with the invalid-request status and change
    /// nothing.
    Reject,
}

// ── Main dispatcher and individual handlers ─────────────────────
//
// Each `handle_*_req` method writes the response payload (after the TSN)
// into `rsp` and returns the number of bytes written.

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the ZDO layer's services live in one module each (`Device_annce`, ZDP dispatcher, `Parent_annce`, host endpoints)"
)]
impl<M: MacDriver> ZdoLayer<M> {
    /// Classify a `Mgmt_Leave` request using ZDO-owned source and target
    /// policy.
    ///
    /// `Ok(Some(request))` means the request is well formed, authorized, and
    /// targets this device, so the runtime must execute it even if transmitting
    /// `Mgmt_Leave_rsp` fails. `Ok(None)` is a valid authorized request this
    /// device does not execute (answered `NOT_SUPPORTED`): one for a different
    /// device, or one asking a PAN coordinator to leave its own network. A
    /// coordinator ignores Leave requests (R22 §3.6.1.10.3.1, the NWK command
    /// this asks the NLME to act out); it leaves only on a local request, so a
    /// joined node cannot take the network down.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for a malformed request,
    /// [`ZdoError::InvalidData`] for an end device's request from a node
    /// other than its parent or the coordinator.
    #[inline]
    pub fn classify_mgmt_leave_request(
        &self,
        src: ShortAddress,
        payload: &[u8],
    ) -> Result<Option<MgmtLeaveReq>, ZdoError> {
        let request = MgmtLeaveReq::parse(payload)?;
        if self.nwk().device_type() == DeviceType::EndDevice
            && src != self.nwk().nib().parent_address
            && src != ShortAddress::COORDINATOR
        {
            return Err(ZdoError::InvalidData);
        }
        let local_ieee = self.nwk().nib().ieee_address;
        let executed_here = (request.device_address == [0; 8] || request.device_address == local_ieee)
            && self.nwk().device_type() != DeviceType::Coordinator;
        Ok(executed_here.then_some(request))
    }

    /// Count `cluster` in the diagnostics of received indications.
    const fn count_indication(&mut self, cluster: u16) {
        let diagnostics = &mut self.diagnostics;
        diagnostics.indications = diagnostics.indications.wrapping_add(1);
        diagnostics.last_cluster = cluster;
        match cluster {
            NODE_DESC_REQ => diagnostics.node_desc_requests = diagnostics.node_desc_requests.wrapping_add(1),
            ACTIVE_EP_REQ => diagnostics.active_ep_requests = diagnostics.active_ep_requests.wrapping_add(1),
            SIMPLE_DESC_REQ => diagnostics.simple_desc_requests = diagnostics.simple_desc_requests.wrapping_add(1),
            _ => {},
        }
    }

    /// Count the outcome of a response transmission in the diagnostics.
    const fn count_response(&mut self, rsp_cluster: u16, sent: bool) {
        let diagnostics = &mut self.diagnostics;
        diagnostics.response_attempts = diagnostics.response_attempts.wrapping_add(1);
        diagnostics.last_response_cluster = rsp_cluster;
        if sent {
            diagnostics.response_successes = diagnostics.response_successes.wrapping_add(1);
        } else {
            diagnostics.response_failures = diagnostics.response_failures.wrapping_add(1);
        }
    }

    /// Answer a request by its cluster: discovery, binding and the network
    /// management every device serves (R22 2.4.3, 2.4.4); an unknown
    /// request is answered `NOT_SUPPORTED`.
    ///
    /// Returns the response cluster and payload length, or `None` when the
    /// request is answered with silence.
    fn dispatch_request(
        &mut self,
        cluster: u16,
        unicast: bool,
        src_short: ShortAddress,
        payload: &[u8],
        rsp: &mut [u8],
    ) -> Result<Option<(u16, usize)>, ZdoError> {
        let (rsp_cluster, result) = match cluster {
            // ── Discovery ───────────────────────────────────────
            NWK_ADDR_REQ | IEEE_ADDR_REQ => {
                let capacity = self.zdp_response_capacity();
                let frame = rsp.get_mut(..capacity).ok_or(ZdoError::BufferTooSmall)?;
                let result = self.handle_addr_req(cluster == IEEE_ADDR_REQ, unicast, payload, frame);
                // Only the device that owns (or parents) the address of
                // interest answers a broadcast (R22 2.4.3.1.1/2).
                if !unicast && result.is_ok() && frame.first() == Some(&u8::from(ZdpStatus::DeviceNotFound)) {
                    log_zdp_exception(cluster, "broadcast address miss - silent");
                    return Ok(None);
                }
                (cluster | ZDP_RESPONSE_BIT, result)
            },
            NODE_DESC_REQ => (NODE_DESC_RSP, self.handle_node_desc_req(payload, rsp)),
            POWER_DESC_REQ => (POWER_DESC_RSP, self.handle_power_desc_req(payload, rsp)),
            SIMPLE_DESC_REQ => (SIMPLE_DESC_RSP, self.handle_simple_desc_req(payload, rsp)),
            ACTIVE_EP_REQ => (ACTIVE_EP_RSP, self.handle_active_ep_req(payload, rsp)),
            MATCH_DESC_REQ => match self.handle_match_desc_req(payload, unicast, rsp) {
                // A broadcast Match_Desc_req that this node cannot satisfy is
                // answered with silence, not with NO_MATCH.
                Ok(None) => {
                    log_zdp_exception(cluster, "broadcast without match - silent");
                    return Ok(None);
                },
                Ok(Some(len)) => (MATCH_DESC_RSP, Ok(len)),
                Err(error) => (MATCH_DESC_RSP, Err(error)),
            },

            // ── Binding management ──────────────────────────────
            BIND_REQ => (BIND_RSP, self.handle_bind_req(payload, rsp)),
            UNBIND_REQ => (UNBIND_RSP, self.handle_unbind_req(payload, rsp)),

            // ── Network management ──────────────────────────────
            MGMT_BIND_REQ => {
                let capacity = self.zdp_response_capacity();
                let frame = rsp.get_mut(..capacity).ok_or(ZdoError::BufferTooSmall)?;
                (MGMT_BIND_RSP, self.handle_mgmt_bind_req(payload, frame))
            },
            MGMT_LEAVE_REQ => (MGMT_LEAVE_RSP, self.handle_mgmt_leave_req(src_short, payload, rsp)),

            // ── Everything else ─────────────────────────────────
            //
            // Any other request cluster is one this stack does not implement.
            // R22 2.4.5 requires the matching response cluster carrying
            // NOT_SUPPORTED for a unicast request; broadcast and group
            // requests are dropped.
            _ => {
                if !unicast {
                    log_zdp_exception(cluster, "unsupported broadcast - dropped");
                    return Ok(None);
                }
                log_zdp_exception(cluster, "unsupported unicast - NOT_SUPPORTED");
                (cluster | ZDP_RESPONSE_BIT, write_status(rsp, ZdpStatus::NotSupported))
            },
        };
        reply(cluster, unicast, rsp_cluster, result)
    }

    /// Dispatch the network management requests only a router or a
    /// coordinator serves: `Mgmt_Lqi_req`, `Mgmt_Rtg_req`,
    /// `Mgmt_Permit_Joining_req` and `Mgmt_NWK_Update_req`.
    ///
    /// Returns the response cluster and payload length, or `None` when the
    /// request is answered with silence.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    async fn dispatch_router_management(
        &mut self,
        cluster: u16,
        unicast: bool,
        payload: &[u8],
        rsp: &mut [u8],
    ) -> Result<Option<(u16, usize)>, ZdoError> {
        let (rsp_cluster, result) = match cluster {
            MGMT_LQI_REQ => {
                let capacity = self.zdp_response_capacity();
                let frame = rsp.get_mut(..capacity).ok_or(ZdoError::BufferTooSmall)?;
                (MGMT_LQI_RSP, self.handle_mgmt_lqi_req(payload, frame))
            },
            MGMT_RTG_REQ => {
                let capacity = self.zdp_response_capacity();
                let frame = rsp.get_mut(..capacity).ok_or(ZdoError::BufferTooSmall)?;
                (MGMT_RTG_RSP, self.handle_mgmt_rtg_req(payload, frame))
            },
            MGMT_PERMIT_JOINING_REQ => {
                let result = self.handle_mgmt_permit_joining_req(payload, rsp).await;
                if !unicast {
                    return match result {
                        Ok(_) | Err(ZdoError::InvalidLength | ZdoError::InvalidData) => Ok(None),
                        Err(error) => Err(error),
                    };
                }
                (MGMT_PERMIT_JOINING_RSP, result)
            },
            _ => (MGMT_NWK_UPDATE_RSP, self.handle_mgmt_nwk_update_req(payload, rsp).await),
        };
        reply(cluster, unicast, rsp_cluster, result)
    }

    /// Address pair of an end-device child this router answers for.
    #[cfg(feature = "router")]
    fn end_device_child_address(
        &self,
        by_nwk_addr: bool,
        ieee: IeeeAddress,
        short: ShortAddress,
    ) -> Option<(IeeeAddress, ShortAddress)> {
        let table = self.nwk().neighbor_table();
        let entry = if by_nwk_addr { table.find_by_short(short) } else { table.find_by_ieee(&ieee) }?;
        (entry.relationship == Relationship::Child && entry.device_type == NeighborDeviceType::EndDevice)
            .then_some((entry.ieee_address, entry.network_address))
    }

    /// `Active_EP_req`: the endpoints of this node.
    fn handle_active_ep_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = NodeDescReq::parse(payload)?; // same layout
        let rsp_data = if req.nwk_addr_of_interest == self.local_short_address() {
            ActiveEpRsp {
                active_ep_list:       self
                    .endpoints()
                    .iter()
                    .map(|descriptor| descriptor.endpoint)
                    .take(MAX_ENDPOINT_LIST)
                    .collect(),
                nwk_addr_of_interest: self.local_short_address(),
                status:               ZdpStatus::Success,
            }
        } else {
            ActiveEpRsp {
                active_ep_list:       Vec::new(),
                nwk_addr_of_interest: req.nwk_addr_of_interest,
                status:               ZdpStatus::DeviceNotFound,
            }
        };
        rsp_data.serialize(rsp)
    }

    /// `NWK_addr_req` / `IEEE_addr_req` (R22 2.4.3.1.1-2, 2.4.4.2.1-2).
    ///
    /// The node answers for itself and, on a router, for its end-device
    /// children. An unknown `RequestType` is answered with `INV_REQUESTTYPE`
    /// when the request was unicast or names an address this node answers
    /// for; an Extended request appends the associated-device list (children
    /// of this router) starting at `StartIndex`, as many as fit the frame.
    fn handle_addr_req(
        &self,
        by_nwk_addr: bool,
        unicast: bool,
        payload: &[u8],
        rsp: &mut [u8],
    ) -> Result<usize, ZdoError> {
        // IEEE_addr_req: NWKAddrOfInterest(2) | RequestType(1) | StartIndex(1)
        // NWK_addr_req:  IEEEAddr(8)          | RequestType(1) | StartIndex(1)
        let mut reader = Reader::new(payload);
        let (requested_ieee, requested_short) =
            if by_nwk_addr { ([0_u8; 8], reader.short_address()?) } else { (reader.array()?, ShortAddress(0x0000)) };
        let [request_type, start_index] = reader.array()?;
        if rsp.len() < NwkAddrRsp::MIN_SIZE.saturating_add(2) {
            return Err(ZdoError::BufferTooSmall);
        }
        let local_short = self.local_short_address();
        let local_ieee = self.local_ieee_addr();
        let local_match = if by_nwk_addr { requested_short == local_short } else { requested_ieee == local_ieee };
        #[cfg(feature = "router")]
        let matched = if local_match {
            Some((local_ieee, local_short))
        } else {
            self.end_device_child_address(by_nwk_addr, requested_ieee, requested_short)
        };
        #[cfg(not(feature = "router"))]
        let matched = local_match.then_some((local_ieee, local_short));

        let known_type = request_type <= u8::from(RequestType::Extended);
        let (status, ieee, short) = match matched {
            Some((ieee, short)) if known_type => (ZdpStatus::Success, ieee, short),
            Some((ieee, short)) => (ZdpStatus::InvRequestType, ieee, short),
            None if !known_type && unicast => (ZdpStatus::InvRequestType, requested_ieee, requested_short),
            None => (ZdpStatus::DeviceNotFound, requested_ieee, requested_short),
        };
        let mut writer = Writer::new(rsp);
        writer.byte(status.into())?;
        writer.put(&ieee)?;
        writer.short_address(short)?;
        if status != ZdpStatus::Success || request_type != u8::from(RequestType::Extended) {
            return Ok(writer.len());
        }

        // Extended response. Only a router/coordinator answering for itself
        // has associated devices; an end device, or a parent answering for
        // a child, reports NumAssocDev = 0 without StartIndex or list.
        #[cfg(feature = "router")]
        if local_match {
            let len = self.write_associated_devices(start_index, writer.tail())?;
            writer.skip(len)?;
            return Ok(writer.len());
        }
        #[cfg(not(feature = "router"))]
        let _: u8 = start_index;
        writer.byte(0)?;
        Ok(writer.len())
    }

    /// `Bind_req`: add the binding (R22 2.4.3.2.2).
    fn handle_bind_req(&mut self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let status = match self.parse_binding_request(payload)? {
            Ok(req) => {
                let entry = bind_req_to_entry(&req);
                let table = self.aps_mut().binding_table_mut();
                // A coordinator re-binding an existing entry (every ZHA
                // reconfigure) must see SUCCESS, not a spurious TABLE_FULL.
                if table.entries().contains(&entry) || table.add(entry).is_ok() {
                    ZdpStatus::Success
                } else {
                    ZdpStatus::TableFull
                }
            },
            Err(status) => status,
        };
        write_status(rsp, status)
    }

    /// Process an incoming APS indication addressed to the ZDO endpoint.
    ///
    /// Returns `Ok(())` if the frame was handled (or silently ignored).
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] or [`ZdoError::InvalidData`] for a
    /// malformed unicast request (a malformed broadcast is dropped), the APS
    /// layer's error when the response cannot be sent.
    #[inline]
    pub async fn handle_indication(&mut self, ind: &ApsdeDataIndication<'_>) -> Result<(), ZdoError> {
        // Only handle ZDO endpoint
        if ind.dst_endpoint != ZDO_ENDPOINT {
            return Ok(());
        }
        let (&tsn, payload) = ind.payload.split_first().ok_or(ZdoError::InvalidLength)?;
        let cluster = ind.cluster_id;
        // Source short address for the reply
        let src_short = short_address(ind.src_address).unwrap_or(ShortAddress(0x0000));

        self.count_indication(cluster);
        log::info!(
            "[ZDO RX] {} cluster=0x{:04X} tsn={} from=0x{:04X} ep={}",
            zdp_cluster_name(cluster),
            cluster,
            tsn,
            src_short.0,
            ind.src_endpoint
        );

        // --- Device_annce is fire-and-forget (no response) ---
        if cluster == DEVICE_ANNCE {
            if self.process_device_annce(payload).is_err() {
                log_zdp_exception(cluster, "malformed Device_annce - dropped");
            }
            return Ok(());
        }

        // --- R22 Parent Announce (router/coordinator child reconciliation) ---
        #[cfg(feature = "router")]
        if cluster == PARENT_ANNCE || cluster == PARENT_ANNCE_RSP {
            return self.handle_parent_annce_frame(ind, tsn, payload).await;
        }

        // --- Check if this is a response to a pending client request ---
        if self.deliver_response_from(short_address(ind.src_address), cluster, tsn, payload) {
            log::info!("[ZDO] Consumed as client response: cluster=0x{cluster:04X} tsn={tsn}");
            return Ok(());
        }

        // --- Never answer a response cluster ---
        //
        // Bit 15 marks a ZDP response. Anything that reaches this point is an
        // unsolicited response (no pending request matched it): it must be
        // dropped, never turned into a request/response of our own.
        if cluster & ZDP_RESPONSE_BIT != 0 {
            log_zdp_exception(cluster, "unsolicited response - dropped");
            return Ok(());
        }

        // Whether this request was addressed to this node individually.
        // Broadcast and group requests must only be answered when this node
        // actually has something to say (R22 2.4.3): a "not supported" or
        // "no match" reply from every receiver is a broadcast storm.
        let unicast = self.indication_is_unicast(ind);

        // --- Build response in a stack buffer, echoing the TSN ---
        let mut rsp_buf = [0_u8; RESPONSE_BUFFER_LEN];
        let (rsp_tsn, rsp_payload) = rsp_buf.split_first_mut().ok_or(ZdoError::BufferTooSmall)?;
        *rsp_tsn = tsn;
        #[cfg(any(not(feature = "end-device"), feature = "router"))]
        let answer = if matches!(cluster, MGMT_LQI_REQ | MGMT_RTG_REQ | MGMT_PERMIT_JOINING_REQ | MGMT_NWK_UPDATE_REQ) {
            self.dispatch_router_management(cluster, unicast, payload, rsp_payload).await?
        } else {
            self.dispatch_request(cluster, unicast, src_short, payload, rsp_payload)?
        };
        // The router-only management requests are unknown requests here.
        #[cfg(all(feature = "end-device", not(feature = "router")))]
        let answer = self.dispatch_request(cluster, unicast, src_short, payload, rsp_payload)?;
        let Some((rsp_cluster, len)) = answer else {
            return Ok(());
        };
        let frame = rsp_buf.get(..=len).ok_or(ZdoError::BufferTooSmall)?;
        self.send_response(src_short, rsp_cluster, frame).await
    }

    /// `Match_Desc_req`.
    ///
    /// Returns `Ok(None)` when the request must be answered with silence: a
    /// broadcast `Match_Desc_req` is only answered by devices that actually
    /// match (R22 2.4.3.1.7), so neither `NO_MATCH` nor `DEVICE_NOT_FOUND`
    /// may be unicast back to the requester in that case. Unicast requests
    /// keep their explicit status response.
    fn handle_match_desc_req(&self, payload: &[u8], unicast: bool, rsp: &mut [u8]) -> Result<Option<usize>, ZdoError> {
        let req = MatchDescReq::parse(payload)?;
        if req.nwk_addr_of_interest != self.local_short_address()
            && req.nwk_addr_of_interest != self.local_nwk_addr()
            && !is_broadcast_short(req.nwk_addr_of_interest)
        {
            if !unicast {
                return Ok(None);
            }
            let rsp_data = MatchDescRsp::new(ZdpStatus::DeviceNotFound, req.nwk_addr_of_interest, Vec::new());
            return rsp_data.serialize(rsp).map(Some);
        }
        let matches: Vec<u8, MAX_ENDPOINT_LIST> = self
            .endpoints()
            .iter()
            .filter(|descriptor| {
                descriptor.profile_id == req.profile_id
                    && (req.input_clusters.iter().any(|cluster| descriptor.input_clusters.contains(cluster))
                        || req.output_clusters.iter().any(|cluster| descriptor.output_clusters.contains(cluster)))
            })
            .map(|descriptor| descriptor.endpoint)
            .take(MAX_ENDPOINT_LIST)
            .collect();
        let status = if matches.is_empty() {
            // Broadcast probes that this node cannot satisfy stay silent.
            if !unicast {
                return Ok(None);
            }
            ZdpStatus::NoMatch
        } else {
            ZdpStatus::Success
        };
        MatchDescRsp::new(status, self.local_short_address(), matches).serialize(rsp).map(Some)
    }

    /// `Mgmt_Bind_req`: as many 14/21-byte binding records as fit `rsp`.
    ///
    /// Records are emitted contiguously from `StartIndex`; the first record
    /// that does not fit ends the list so the requester can continue from
    /// `StartIndex + ListCount`.
    fn handle_mgmt_bind_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = MgmtBindReq::parse(payload)?;
        let (header, mut writer) = mgmt_list(rsp)?;
        let entries = self.aps().binding_table().entries();
        let mut count = 0_u8;
        for entry in entries.iter().skip(req.start_index.widen()) {
            let record = aps_binding_to_record(entry);
            if writer.tail().len() < record.wire_size() {
                break;
            }
            let len = record.serialize(writer.tail())?;
            writer.skip(len)?;
            count = count.saturating_add(1);
        }
        *header = mgmt_list_header(entries.len(), req.start_index, count);
        Ok(writer.len().saturating_add(MGMT_LIST_HEADER_LEN))
    }

    /// `Mgmt_Leave_req`: validate the request and answer whether this node
    /// leaves.
    fn handle_mgmt_leave_req(&self, src: ShortAddress, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        // Note: actual leave is triggered by setting a flag that the runtime
        // polls. We can't call async nlme_leave from a sync context, and the
        // leave needs to happen AFTER we've attempted the response. Validate
        // here with the same classifier the runtime uses to decide whether the
        // request was accepted independently of response delivery.
        let targets_local_device = match self.classify_mgmt_leave_request(src, payload) {
            Ok(request) => request.is_some(),
            Err(error @ ZdoError::InvalidData) => {
                log::warn!("[ZDO] Ignoring Mgmt_Leave_req from unauthorized source 0x{:04X}", src.0);
                return Err(error);
            },
            Err(error) => return Err(error),
        };
        log::info!("[ZDO] Mgmt_Leave_req received - leave will be executed after response attempt");
        write_status(rsp, if targets_local_device { ZdpStatus::Success } else { ZdpStatus::NotSupported })
    }

    /// `Mgmt_Lqi_req`: as many 22-byte neighbor records as fit `rsp`.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn handle_mgmt_lqi_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = MgmtLqiReq::parse(payload)?;
        let (header, mut writer) = mgmt_list(rsp)?;
        let neighbor_table = self.nwk().neighbor_table();
        let mut count = 0_u8;
        for entry in neighbor_table.iter().skip(req.start_index.widen()) {
            if writer.tail().len() < NeighborTableRecord::WIRE_SIZE {
                break;
            }
            let device_type = match entry.device_type {
                NeighborDeviceType::Coordinator => 0,
                NeighborDeviceType::Router => 1,
                NeighborDeviceType::EndDevice => 2,
                NeighborDeviceType::Unknown => 3,
            };
            let relationship = match entry.relationship {
                Relationship::Parent => 0,
                Relationship::Child => 1,
                Relationship::Sibling => 2,
                Relationship::PreviousChild => 4,
                Relationship::UnauthenticatedChild => 3,
            };
            let len = NeighborTableRecord {
                extended_pan_id: entry.extended_pan_id,
                extended_addr: entry.ieee_address,
                network_addr: entry.network_address,
                device_type,
                rx_on_when_idle: u8::from(entry.rx_on_when_idle),
                relationship,
                permit_joining: u8::from(entry.permit_joining),
                depth: entry.depth,
                lqi: entry.lqi,
            }
            .serialize(writer.tail())?;
            writer.skip(len)?;
            count = count.saturating_add(1);
        }
        *header = mgmt_list_header(neighbor_table.len(), req.start_index, count);
        Ok(writer.len().saturating_add(MGMT_LIST_HEADER_LEN))
    }

    /// `Mgmt_NWK_Update_req`: an energy scan, a channel change or a network
    /// manager change.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    async fn handle_mgmt_nwk_update_req(&mut self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        match MgmtNwkUpdateReq::parse(payload)? {
            MgmtNwkUpdateReq::EdScan { scan_channels, scan_duration, scan_count } => {
                log::info!(
                    "[ZDO] Mgmt_NWK_Update: ED scan channels=0x{scan_channels:08X} duration={scan_duration} count={scan_count}"
                );
                // Perform ED scan (use first scan_count iteration, repeat is
                // optional)
                let (status, energy_values) =
                    match self.nwk_mut().nlme_ed_scan(ChannelMask(scan_channels), scan_duration).await {
                        Ok(result) => (
                            ZdpStatus::Success,
                            result.energy_list.iter().map(|scan| scan.energy).take(MAX_ENERGY_VALUES).collect(),
                        ),
                        Err(error) => {
                            log::warn!("[ZDO] ED scan failed: {error:?}");
                            (ZdpStatus::NotSupported, Vec::new())
                        },
                    };
                MgmtNwkUpdateRsp {
                    status,
                    scanned_channels: scan_channels,
                    total_transmissions: 0,
                    transmission_failures: 0,
                    energy_values,
                }
                .serialize(rsp)
            },
            MgmtNwkUpdateReq::ChannelChange { scan_channels, nwk_update_id } => {
                let status = self.update_channel(scan_channels, nwk_update_id);
                write_status(rsp, status)
            },
            MgmtNwkUpdateReq::ManagerChange { nwk_update_id, nwk_manager_addr, scan_channels: _ } => {
                let status = self.update_network_manager(nwk_manager_addr, nwk_update_id);
                write_status(rsp, status)
            },
        }
    }

    /// `Mgmt_Permit_Joining_req`: open or close the network for joining,
    /// subject to the Trust Center policy.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    async fn handle_mgmt_permit_joining_req(&mut self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = MgmtPermitJoiningReq::parse(payload)?;
        let status = rsp.first_mut().ok_or(ZdoError::BufferTooSmall)?;

        // R21+ deprecates TC_Significance=0 and requires every received
        // Mgmt_Permit_Joining_req to be treated as policy-significant. Use
        // the APS Trust Center identity rather than logical device type: a
        // router/coordinator that is not the configured Trust Center still
        // performs the local NLME action required by BDB 3.0.1, while child
        // admission remains subject to the configured Trust Center through
        // the existing Update-Device path.
        let is_trust_center = self.aps().is_trust_center();
        if is_trust_center && (!self.trust_center_allow_remote_policy_change || self.trust_center_use_whitelist) {
            *status = ZDP_STATUS_NOT_AUTHORIZED;
            return Ok(1);
        }
        match self.nwk_mut().nlme_permit_joining(req.permit_duration).await {
            Ok(()) => {
                log::info!(
                    "[ZDO] Mgmt_Permit_Joining_req: duration={} tc_significance={}",
                    req.permit_duration,
                    req.tc_significance,
                );
                *status = ZdpStatus::Success.into();
                if is_trust_center {
                    self.pending_trust_center_allow_joins = Some(req.permit_duration != 0);
                }
            },
            Err(error) => {
                log::warn!("[ZDO] Mgmt_Permit_Joining_req failed: {error:?}");
                *status = ZdpStatus::NotSupported.into();
            },
        }
        Ok(1)
    }

    /// `Mgmt_Rtg_req`: as many 5-byte routing records as fit `rsp`.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn handle_mgmt_rtg_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = MgmtRtgReq::parse(payload)?;
        let (header, mut writer) = mgmt_list(rsp)?;
        let routing_table = self.nwk().routing_table();
        let mut count = 0_u8;
        for entry in routing_table.iter().skip(req.start_index.widen()) {
            if writer.tail().len() < RoutingTableRecord::WIRE_SIZE {
                break;
            }
            let status = match entry.status {
                RouteStatus::Active => 0,
                RouteStatus::DiscoveryUnderway => 1,
                RouteStatus::DiscoveryFailed => 2,
                RouteStatus::Inactive => 3,
                RouteStatus::ValidationUnderway => 4,
            };
            let len = RoutingTableRecord {
                dst_addr: entry.destination,
                status,
                memory_constrained: false,
                many_to_one: entry.many_to_one,
                route_record_required: entry.route_record_required,
                next_hop: entry.next_hop,
            }
            .serialize(writer.tail())?;
            writer.skip(len)?;
            count = count.saturating_add(1);
        }
        *header = mgmt_list_header(routing_table.len(), req.start_index, count);
        Ok(writer.len().saturating_add(MGMT_LIST_HEADER_LEN))
    }

    /// `Node_Desc_req`: the node descriptor of this node.
    fn handle_node_desc_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = NodeDescReq::parse(payload)?;
        let rsp_data = if req.nwk_addr_of_interest == self.local_short_address() {
            NodeDescRsp {
                node_descriptor:      Some(*self.node_descriptor()),
                nwk_addr_of_interest: self.local_short_address(),
                status:               ZdpStatus::Success,
            }
        } else {
            NodeDescRsp {
                node_descriptor:      None,
                nwk_addr_of_interest: req.nwk_addr_of_interest,
                status:               ZdpStatus::DeviceNotFound,
            }
        };
        rsp_data.serialize(rsp)
    }

    /// Accept or drop a `Parent_annce` or `Parent_annce_rsp` and process an
    /// accepted one.
    ///
    /// R22 §2.4.3.1.12 only lets a router act on a `Parent_annce` broadcast
    /// to all routers and on a unicast `Parent_annce_rsp`; on a secured
    /// network both must be secured, and neither may come from an end
    /// device.
    #[cfg(feature = "router")]
    async fn handle_parent_annce_frame(
        &mut self,
        ind: &ApsdeDataIndication<'_>,
        tsn: u8,
        payload: &[u8],
    ) -> Result<(), ZdoError> {
        let cluster = ind.cluster_id;
        let Some(source) = short_address(ind.src_address).filter(|&source| is_unicast_short(source)) else {
            return Ok(());
        };
        let announce = cluster == PARENT_ANNCE;
        let addressed = if announce {
            matches!(
                (ind.dst_addr_mode, ind.dst_address),
                (ApsAddressMode::Short, ApsAddress::Short(ShortAddress(BROADCAST_ROUTERS)))
            )
        } else {
            self.indication_is_unicast(ind)
        };
        if !addressed
            || (self.nwk().nib().security_enabled && !ind.security_status)
            || self
                .nwk()
                .neighbor_table()
                .find_by_short(source)
                .is_some_and(|entry| entry.device_type == NeighborDeviceType::EndDevice)
        {
            log_zdp_exception(
                cluster,
                if announce {
                    "non-normative or unauthenticated Parent_annce"
                } else {
                    "non-unicast, unauthenticated or end-device Parent_annce_rsp"
                },
            );
            return Ok(());
        }
        if announce {
            self.process_parent_annce(source, tsn, payload).await
        } else {
            self.process_parent_annce_rsp(tsn, payload);
            Ok(())
        }
    }

    /// `Power_Desc_req`: the power descriptor of this node.
    fn handle_power_desc_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = NodeDescReq::parse(payload)?; // same layout as PowerDescReq
        let rsp_data = if req.nwk_addr_of_interest == self.local_short_address() {
            PowerDescRsp {
                nwk_addr_of_interest: self.local_short_address(),
                power_descriptor:     Some(*self.power_descriptor()),
                status:               ZdpStatus::Success,
            }
        } else {
            PowerDescRsp {
                nwk_addr_of_interest: req.nwk_addr_of_interest,
                power_descriptor:     None,
                status:               ZdpStatus::DeviceNotFound,
            }
        };
        rsp_data.serialize(rsp)
    }

    /// `Simple_Desc_req`: the simple descriptor of one endpoint of this
    /// node.
    fn handle_simple_desc_req(&self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let req = SimpleDescReq::parse(payload)?;
        let rsp_data = if req.nwk_addr_of_interest != self.local_short_address() {
            SimpleDescRsp {
                nwk_addr_of_interest: req.nwk_addr_of_interest,
                simple_descriptor:    None,
                status:               ZdpStatus::DeviceNotFound,
            }
        } else if let Some(descriptor) = self.find_endpoint(req.endpoint) {
            SimpleDescRsp {
                nwk_addr_of_interest: self.local_short_address(),
                simple_descriptor:    Some(descriptor.clone()),
                status:               ZdpStatus::Success,
            }
        } else {
            let status =
                if req.endpoint == 0 || req.endpoint > 240 { ZdpStatus::InvalidEp } else { ZdpStatus::NotActive };
            SimpleDescRsp { nwk_addr_of_interest: self.local_short_address(), simple_descriptor: None, status }
        };
        rsp_data.serialize(rsp)
    }

    /// `Unbind_req`: remove the binding (R22 2.4.3.2.3).
    fn handle_unbind_req(&mut self, payload: &[u8], rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let status = match self.parse_binding_request(payload)? {
            Ok(req) => {
                let dst = bind_target_to_dst(&req.dst);
                if self.aps_mut().binding_table_mut().remove(&req.src_addr, req.src_endpoint, req.cluster_id, &dst) {
                    ZdpStatus::Success
                } else {
                    ZdpStatus::NoEntry
                }
            },
            Err(status) => status,
        };
        write_status(rsp, status)
    }

    /// Whether `ind` was delivered to this node individually.
    ///
    /// Decided from the indication's own destination address mode and address
    /// — the APS layer reports the NWK destination for unicast and broadcast
    /// alike — checked against this node's short/extended address. Group
    /// deliveries and the four NWK broadcast addresses are never unicast.
    fn indication_is_unicast(&self, ind: &ApsdeDataIndication<'_>) -> bool {
        if matches!(ind.dst_addr_mode, ApsAddressMode::Group) {
            return false;
        }
        match ind.dst_address {
            ApsAddress::Group(_) => false,
            ApsAddress::Extended(ieee) => ieee == self.local_ieee_addr(),
            ApsAddress::Short(dst) => {
                if is_broadcast_short(dst) || !is_unicast_short(dst) {
                    return false;
                }
                let local = self.local_short_address();
                // Before a short address is assigned there is nothing to
                // compare against, and the lower layers only deliver frames
                // addressed to this node, so treat it as an individual frame.
                !is_unicast_short(local) || dst == local
            },
        }
    }

    /// This node's short address, preferring the live NIB value.
    ///
    /// The ZDO copy is refreshed at join/restore; the NIB is authoritative and
    /// also tracks address changes, so it wins whenever it names a real device.
    fn local_short_address(&self) -> ShortAddress {
        let nib_addr = self.nwk().nib().network_address;
        if is_unicast_short(nib_addr) { nib_addr } else { self.local_nwk_addr() }
    }

    /// Validate a `Bind_req`/`Unbind_req` (R22 2.4.3.2.2-3).
    ///
    /// `Ok(Err(status))` is a well-formed request this node refuses with the
    /// given `Bind_rsp`/`Unbind_rsp` status:
    ///
    /// * a reserved `DstAddrMode` (only 0x01 group and 0x03 extended are
    ///   defined) — `NOT_SUPPORTED`;
    /// * a `SrcAddress` other than this node — this node only holds source
    ///   bindings for itself (no primary binding cache) — `NOT_SUPPORTED`;
    /// * a source or destination endpoint outside 0x01..=0xFE — `INVALID_EP`.
    fn parse_binding_request(&self, payload: &[u8]) -> Result<Result<BindReq, ZdpStatus>, ZdoError> {
        // `DstAddrMode` follows `SrcAddress(8) | SrcEndp(1) | ClusterId(2)`.
        if payload
            .get(11)
            .is_some_and(|&mode| mode != BindDstMode::Group.into() && mode != BindDstMode::Extended.into())
        {
            return Ok(Err(ZdpStatus::NotSupported));
        }
        let req = BindReq::parse(payload)?;
        if req.src_addr != self.local_ieee_addr() {
            return Ok(Err(ZdpStatus::NotSupported));
        }
        let valid_ep = |endpoint: u8| (0x01..=0xFE).contains(&endpoint);
        let dst_ep_valid = match req.dst {
            BindTarget::Group(_) => true,
            BindTarget::Unicast { dst_addr: _, dst_endpoint } => valid_ep(dst_endpoint),
        };
        if !valid_ep(req.src_endpoint) || !dst_ep_valid {
            return Ok(Err(ZdpStatus::InvalidEp));
        }
        Ok(Ok(req))
    }

    /// Apply a Bind/Unbind request without sending its response. Parsing,
    /// mutation and status selection are shared with the ordinary dispatcher.
    /// A malformed broadcast is dropped, as in `handle_indication`.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidData`] when `ind` is not a `Bind_req` or
    /// `Unbind_req` to the ZDO endpoint, [`ZdoError::InvalidLength`] or
    /// [`ZdoError::InvalidData`] for a malformed unicast request.
    #[inline]
    pub fn prepare_binding_response(
        &mut self,
        ind: &ApsdeDataIndication<'_>,
    ) -> Result<Option<PreparedBindingResponse>, ZdoError> {
        if ind.dst_endpoint != ZDO_ENDPOINT {
            return Err(ZdoError::InvalidData);
        }
        let (&tsn, payload) = ind.payload.split_first().ok_or(ZdoError::InvalidLength)?;
        let mut status = [0_u8; 1];
        let (cluster, result) = match ind.cluster_id {
            BIND_REQ => (BIND_RSP, self.handle_bind_req(payload, &mut status)),
            UNBIND_REQ => (UNBIND_RSP, self.handle_unbind_req(payload, &mut status)),
            _ => return Err(ZdoError::InvalidData),
        };
        self.diagnostics.indications = self.diagnostics.indications.wrapping_add(1);
        self.diagnostics.last_cluster = ind.cluster_id;
        match result {
            Ok(_) => {},
            Err(ZdoError::InvalidLength | ZdoError::InvalidData) if !self.indication_is_unicast(ind) => {
                log_zdp_exception(ind.cluster_id, "malformed broadcast - dropped");
                return Ok(None);
            },
            Err(error) => return Err(error),
        }
        let source = short_address(ind.src_address).unwrap_or(ShortAddress::COORDINATOR);
        let [status_code] = status;
        Ok(Some(PreparedBindingResponse { cluster, payload: [tsn, status_code], source }))
    }

    /// Send an accepted local `Mgmt_Leave` response after the caller has
    /// made the corresponding leave or rejoin intent durable.
    ///
    /// # Errors
    ///
    /// The APS layer's error when the response cannot be sent.
    #[inline]
    pub async fn send_deferred_mgmt_leave_response(
        &mut self,
        destination: ShortAddress,
        transaction_sequence: u8,
    ) -> Result<(), ZdoError> {
        let payload = [transaction_sequence, ZdpStatus::Success.into()];
        let result = self.send_zdp_unicast(destination, MGMT_LEAVE_RSP, &payload).await;
        self.count_response(MGMT_LEAVE_RSP, result.is_ok());
        result
    }

    /// Send an already-applied binding response without applying the request
    /// again. On failure the caller retains the response and may retry it.
    ///
    /// # Errors
    ///
    /// The APS layer's error when the response cannot be sent.
    #[inline]
    pub async fn send_prepared_binding_response(&mut self, response: &PreparedBindingResponse) -> Result<(), ZdoError> {
        self.send_response(response.source, response.cluster, &response.payload).await
    }

    /// Send a response frame (TSN included) to `src_short` and count the
    /// outcome.
    async fn send_response(
        &mut self,
        src_short: ShortAddress,
        rsp_cluster: u16,
        payload: &[u8],
    ) -> Result<(), ZdoError> {
        log::info!("[ZDO TX] rsp cluster=0x{:04X} to 0x{:04X} len={}", rsp_cluster, src_short.0, payload.len());
        let tx_result = self.send_zdp_unicast(src_short, rsp_cluster, payload).await;
        self.count_response(rsp_cluster, tx_result.is_ok());
        tx_result
    }

    /// R22 §3.4.12 channel change of `Mgmt_NWK_Update_req`: the status of
    /// the response.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn update_channel(&mut self, scan_channels: u32, nwk_update_id: u8) -> ZdpStatus {
        // The single channel bit set in scan_channels (the lowest one).
        let lowest = scan_channels.trailing_zeros();
        if lowest > MAX_CHANNEL {
            return ZdpStatus::InvRequestType;
        }
        let channel: u8 = lowest.truncate();

        // R22 §3.4.12 — the update ID orders network update state.
        // Validate *before* touching the NIB/PIB so a stale or
        // ambiguous request can never move the radio off-channel. A
        // change already accepted and waiting for its delivery timer
        // counts as in effect (retransmissions are idempotent).
        let current_channel = self.nwk().nib().logical_channel;
        let effective_channel = self.nwk().pending_channel_change().unwrap_or(current_channel);
        match nwk_update_id_adoption(self.nwk().nib().nwk_update_id(), nwk_update_id, channel == effective_channel) {
            UpdateIdAdoption::Reject => {
                log::warn!(
                    "[ZDO] Mgmt_NWK_Update: rejected channel change to {channel} (update_id={nwk_update_id}, local \
                     {:?}, current channel {current_channel})",
                    self.nwk().nib().nwk_update_id(),
                );
                ZdpStatus::InvRequestType
            },
            UpdateIdAdoption::AlreadyApplied => {
                // Same update state, already on (or moving to) the
                // requested channel: a retransmission. Confirm
                // without re-arming.
                log::debug!(
                    "[ZDO] Mgmt_NWK_Update: channel change to {channel} already applied (update_id={nwk_update_id})"
                );
                ZdpStatus::Success
            },
            UpdateIdAdoption::Adopt => {
                // R22 §2.4.3.3.9: the radio moves only after
                // nwkNetworkBroadcastDeliveryTime, so this broadcast
                // can still reach the rest of the network on the
                // current channel. The update ID is adopted at once
                // (as for a PAN identifier update, §3.6.1.13.3) and
                // the pending channel is what the next security
                // checkpoint persists.
                log::info!("[ZDO] Mgmt_NWK_Update: channel change to {channel} (update_id={nwk_update_id})");
                let nwk = self.nwk_mut();
                if channel == current_channel {
                    nwk.cancel_channel_change();
                } else {
                    nwk.arm_channel_change(channel);
                }
                nwk.nib_mut().set_nwk_update_id(nwk_update_id);
                ZdpStatus::Success
            },
        }
    }

    /// R22 §3.4.12 network manager change of `Mgmt_NWK_Update_req`: the
    /// status of the response.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn update_network_manager(&mut self, nwk_manager_addr: ShortAddress, nwk_update_id: u8) -> ZdpStatus {
        let current_manager = self.nwk().nib().nwk_manager_addr;
        match nwk_update_id_adoption(
            self.nwk().nib().nwk_update_id(),
            nwk_update_id,
            nwk_manager_addr == current_manager,
        ) {
            UpdateIdAdoption::Reject => {
                log::warn!(
                    "[ZDO] Mgmt_NWK_Update: rejected manager change to 0x{:04X} (update_id={nwk_update_id}, local \
                     {:?}, current manager 0x{:04X})",
                    nwk_manager_addr.0,
                    self.nwk().nib().nwk_update_id(),
                    current_manager.0,
                );
                ZdpStatus::InvRequestType
            },
            UpdateIdAdoption::AlreadyApplied => {
                log::debug!(
                    "[ZDO] Mgmt_NWK_Update: manager change to 0x{:04X} already applied (update_id={nwk_update_id})",
                    nwk_manager_addr.0,
                );
                ZdpStatus::Success
            },
            UpdateIdAdoption::Adopt => {
                log::info!(
                    "[ZDO] Mgmt_NWK_Update: manager change to 0x{:04X} (update_id={nwk_update_id})",
                    nwk_manager_addr.0,
                );
                let nib = self.nwk_mut().nib_mut();
                nib.nwk_manager_addr = nwk_manager_addr;
                nib.set_nwk_update_id(nwk_update_id);
                ZdpStatus::Success
            },
        }
    }

    /// Write `NumAssocDev | StartIndex | NWKAddrAssocDevList` (children of
    /// this router from `start_index`, as many as fit `rsp`) of an Extended
    /// address response, returning the bytes written. `NumAssocDev` counts
    /// the entries in this frame's list (R22 2.4.3.1.1), not every child; a
    /// router without children writes `NumAssocDev = 0` alone.
    #[cfg(feature = "router")]
    fn write_associated_devices(&self, start_index: u8, rsp: &mut [u8]) -> Result<usize, ZdoError> {
        let mut children =
            self.nwk().neighbor_table().iter().filter(|entry| entry.relationship == Relationship::Child).peekable();
        if children.peek().is_none() {
            let mut writer = Writer::new(rsp);
            writer.byte(0)?;
            return Ok(writer.len());
        }
        let (counts, list) = rsp.split_first_chunk_mut::<2>().ok_or(ZdoError::BufferTooSmall)?;
        let mut writer = Writer::new(list);
        let mut listed = 0_u8;
        for child in children.skip(start_index.widen()) {
            if writer.short_address(child.network_address).is_err() {
                break;
            }
            listed = listed.saturating_add(1);
        }
        *counts = [listed, start_index];
        Ok(writer.len().saturating_add(counts.len()))
    }

    /// Bytes available for a ZDP response after the echoed TSN.
    ///
    /// R22 2.4.4.3.2-4: list responses carry "as many entries as fit" in one
    /// frame; the budget is [`crate::ZDP_MAX_PAYLOAD`] minus the source-route
    /// subframe a concentrator may add to the unicast response.
    fn zdp_response_capacity(&self) -> usize {
        let reserve = if self.nwk().is_concentrator() { ZDP_SOURCE_ROUTE_RESERVE } else { 0 };
        ZDP_MAX_PAYLOAD.saturating_sub(reserve).saturating_sub(1)
    }
}

// ── Conversion helpers ──────────────────────────────────────────

/// Convert an APS [`BindingEntry`] into a ZDP [`BindingTableRecord`].
fn aps_binding_to_record(entry: &BindingEntry) -> BindingTableRecord {
    let (dst_addr_mode, dst) = match entry.dst {
        BindingDst::Group(group) => (BindDstMode::Group.into(), BindTarget::Group(group)),
        BindingDst::Unicast { dst_addr, dst_endpoint } => {
            (BindDstMode::Extended.into(), BindTarget::Unicast { dst_addr, dst_endpoint })
        },
    };
    BindingTableRecord {
        src_addr: entry.src_addr,
        src_endpoint: entry.src_endpoint,
        cluster_id: entry.cluster_id,
        dst_addr_mode,
        dst,
    }
}

/// Convert a ZDP [`BindReq`] into an APS [`BindingEntry`].
const fn bind_req_to_entry(req: &BindReq) -> BindingEntry {
    match req.dst {
        BindTarget::Group(group) => BindingEntry::group(req.src_addr, req.src_endpoint, req.cluster_id, group),
        BindTarget::Unicast { dst_addr, dst_endpoint } => {
            BindingEntry::unicast(req.src_addr, req.src_endpoint, req.cluster_id, dst_addr, dst_endpoint)
        },
    }
}

/// Convert a ZDP [`BindTarget`] to an APS [`BindingDst`].
const fn bind_target_to_dst(target: &BindTarget) -> BindingDst {
    match *target {
        BindTarget::Group(group) => BindingDst::Group(group),
        BindTarget::Unicast { dst_addr, dst_endpoint } => BindingDst::Unicast { dst_addr, dst_endpoint },
    }
}

/// Whether `addr` is one of the four NWK broadcast destinations.
///
/// Zigbee PRO R22 3.6.5 defines exactly `0xFFFF` (all devices), `0xFFFD`
/// (receiver on when idle), `0xFFFC` (routers and coordinator) and `0xFFFB`
/// (low-power routers). `0xFFF8..=0xFFFA` are reserved and `0xFFFE` is the
/// unassigned marker, so none of them name a real unicast destination either.
const fn is_broadcast_short(addr: ShortAddress) -> bool { matches!(addr.0, 0xFFFF | 0xFFFD | 0xFFFC | 0xFFFB) }

/// Whether `addr` can name an individual device (`0x0000..=0xFFF7`).
pub(crate) const fn is_unicast_short(addr: ShortAddress) -> bool { addr.0 < 0xFFF8 }

/// Single formatting site for every ZDP frame the dispatcher does not answer
/// normally. Kept out of line so all exceptional paths share one log site
/// instead of embedding a format-argument table each.
#[inline(never)]
fn log_zdp_exception(cluster: u16, reason: &str) {
    log::debug!("ZDP: cluster 0x{cluster:04X}: {reason}");
}

/// Split a Mgmt list response buffer into its
/// `Status | TotalEntries | StartIndex | ListCount` header and a writer of
/// the records after it.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when `rsp` cannot hold the header.
fn mgmt_list(rsp: &mut [u8]) -> Result<(&mut [u8; MGMT_LIST_HEADER_LEN], Writer<'_>), ZdoError> {
    let (header, records) = rsp.split_first_chunk_mut().ok_or(ZdoError::BufferTooSmall)?;
    Ok((header, Writer::new(records)))
}

/// The common `Status | TotalEntries | StartIndex | ListCount` header of a
/// Mgmt list response (R22 2.4.4.3.2-4); a table of more than 255 entries
/// reports 255.
fn mgmt_list_header(total: usize, start: u8, count: u8) -> [u8; MGMT_LIST_HEADER_LEN] {
    [ZdpStatus::Success.into(), u8::try_from(total).unwrap_or(u8::MAX), start, count]
}

/// R22 §3.4.12 `Mgmt_NWK_Update_req` update-state validation.
///
/// `local` is the locally held `nwkUpdateId` from
/// [`Nib::nwk_update_id`](zigbee_nwk::nib::Nib::nwk_update_id) — `None` when
/// this device holds no authoritative update state. `already_matches` says
/// whether the configuration the request asks for (channel, or NWK manager
/// address) is the one already in effect.
///
/// The rules, in order:
///
/// * unknown local state — nothing to order the request against and nothing to
///   protect, so the incoming ID is adopted;
/// * strictly newer (wrap-aware, [`nwk_update_id_is_newer`]) — adopted;
/// * equal and the requested configuration already matches — idempotent
///   retransmission, accepted without mutating anything;
/// * equal but demanding a *different* configuration — two different network
///   states claim the same update ID; the request is refused rather than
///   silently splitting the network;
/// * older or exactly half a window away (unorderable) — refused.
///
/// This never mutates anything, so the caller can validate before touching the
/// NIB or PIB.
#[cfg(any(not(feature = "end-device"), feature = "router", test))]
pub(crate) const fn nwk_update_id_adoption(local: Option<u8>, incoming: u8, already_matches: bool) -> UpdateIdAdoption {
    let Some(local_id) = local else {
        return UpdateIdAdoption::Adopt;
    };
    if nwk_update_id_is_newer(incoming, local_id) {
        return UpdateIdAdoption::Adopt;
    }
    if incoming == local_id && already_matches {
        return UpdateIdAdoption::AlreadyApplied;
    }
    UpdateIdAdoption::Reject
}

/// The outcome of a request handler as the dispatcher acts on it: the
/// response cluster `rsp_cluster` and payload length, or `None` for a
/// malformed broadcast `cluster` request, which is dropped.
///
/// # Errors
///
/// A malformed unicast request remains an explicit dispatcher error: most
/// ZDP responses require mandatory fields after the status byte, so a
/// status-only frame would itself be malformed. Any other handler error is
/// passed on.
fn reply(
    cluster: u16,
    unicast: bool,
    rsp_cluster: u16,
    result: Result<usize, ZdoError>,
) -> Result<Option<(u16, usize)>, ZdoError> {
    match result {
        Ok(len) => Ok(Some((rsp_cluster, len))),
        Err(ZdoError::InvalidLength | ZdoError::InvalidData) if !unicast => {
            log_zdp_exception(cluster, "malformed broadcast - dropped");
            Ok(None)
        },
        Err(error) => Err(error),
    }
}

/// The short address `address` names, if it is one.
const fn short_address(address: ApsAddress) -> Option<ShortAddress> {
    match address {
        ApsAddress::Short(short) => Some(short),
        ApsAddress::Extended(_) | ApsAddress::Group(_) => None,
    }
}

/// Write the status-only response `status` into `rsp`.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when `rsp` is empty.
fn write_status(rsp: &mut [u8], status: ZdpStatus) -> Result<usize, ZdoError> {
    let mut writer = Writer::new(rsp);
    writer.byte(status.into())?;
    Ok(writer.len())
}

/// Name of a ZDP cluster for the log.
const fn zdp_cluster_name(cluster: u16) -> &'static str {
    match cluster {
        NWK_ADDR_REQ => "NWK_ADDR_REQ",
        IEEE_ADDR_REQ => "IEEE_ADDR_REQ",
        NODE_DESC_REQ => "NODE_DESC_REQ",
        POWER_DESC_REQ => "POWER_DESC_REQ",
        SIMPLE_DESC_REQ => "SIMPLE_DESC_REQ",
        ACTIVE_EP_REQ => "ACTIVE_EP_REQ",
        MATCH_DESC_REQ => "MATCH_DESC_REQ",
        BIND_REQ => "BIND_REQ",
        UNBIND_REQ => "UNBIND_REQ",
        MGMT_LQI_REQ => "MGMT_LQI_REQ",
        MGMT_RTG_REQ => "MGMT_RTG_REQ",
        MGMT_BIND_REQ => "MGMT_BIND_REQ",
        MGMT_LEAVE_REQ => "MGMT_LEAVE_REQ",
        MGMT_PERMIT_JOINING_REQ => "MGMT_PERMIT_JOINING_REQ",
        MGMT_NWK_UPDATE_REQ => "MGMT_NWK_UPDATE_REQ",
        // Announcements are named too: an "unknown" one in the log read as
        // a frame that was not handled (or not forwarded to an NCP host).
        DEVICE_ANNCE => "DEVICE_ANNCE",
        PARENT_ANNCE => "PARENT_ANNCE",
        _ if cluster & ZDP_RESPONSE_BIT != 0 => "ZDP_RESPONSE",
        _ => "UNKNOWN_ZDP",
    }
}

// ── ZDP dispatcher tests ────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! The ZDP dispatcher end to end: indications in, frames on the mock MAC
    //! out.

    use super::*;
    #[cfg(feature = "router")]
    use crate::parent_annce::PARENT_ANNCE_RESPONSE_WINDOW_SECS;
    use crate::{
        MAX_PENDING_ZDP,
        ZDP_PROFILE_ID,
        descriptors::SimpleDescriptor,
        discovery::IeeeAddrRsp,
        network_mgmt::MgmtBindRsp,
    };
    use alloc::vec::Vec as StdVec;
    #[cfg(feature = "host-passthrough")]
    use core::iter;
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use zigbee_aps::{ApsLayer, frames::ApsHeader};
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    use zigbee_mac::PlatformServices as _;
    use zigbee_mac::mock::MockMac;
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    use zigbee_nwk::conflict::NETWORK_BROADCAST_DELIVERY_TIME_US;
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    use zigbee_nwk::neighbor::MAX_NEIGHBORS;
    #[cfg(feature = "router")]
    use zigbee_nwk::{ChildPollOutcome, frames::ED_TIMEOUT_ENUM_DEFAULT, routing::ConcentratorType};
    use zigbee_nwk::{NwkLayer, frames::NwkHeader};
    #[cfg(feature = "router")]
    use zigbee_types::MacAddress;
    use zigbee_types::PanId;

    const LOCAL_SHORT: ShortAddress = ShortAddress(0x1234);
    const LOCAL_IEEE: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const PARENT: ShortAddress = ShortAddress(0x0000);
    #[cfg(feature = "router")]
    const CHILD_SHORT: ShortAddress = ShortAddress(0x4567);
    #[cfg(feature = "router")]
    const CHILD_IEEE: [u8; 8] = [0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97];
    #[cfg(feature = "router")]
    const CHILD_2_SHORT: ShortAddress = ShortAddress(0x4568);
    #[cfg(feature = "router")]
    const CHILD_2_IEEE: [u8; 8] = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7];
    /// The channel the `Mgmt_NWK_Update` tests start on.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    const START_CHANNEL: u8 = 15;
    /// The channel the `Mgmt_NWK_Update` tests move to.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    const NEW_CHANNEL: u8 = 20;
    /// The network manager the `Mgmt_NWK_Update` tests appoint.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    const NEW_MANAGER: ShortAddress = ShortAddress(0x1A2B);
    /// Octets of an `NWK_addr_rsp`/`IEEE_addr_rsp` frame (TSN included)
    /// before the `NumAssocDev` field.
    const ADDR_RSP_FRAME_LEN: usize = 12;

    /// The status octet `status` puts on the wire.
    fn code(status: ZdpStatus) -> u8 { u8::from(status) }

    /// The little-endian octets of `address`.
    const fn short_bytes(address: ShortAddress) -> [u8; 2] { address.0.to_le_bytes() }

    /// The octet of `body` at `index`, if there is one.
    fn octet(body: &[u8], index: usize) -> Option<u8> { body.get(index).copied() }

    /// Drive `future` to completion with a waker that does nothing: the
    /// mock MAC never leaves a future pending on a real event.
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

    /// A joined end device with one Home Automation endpoint, so ZDP responses
    /// have a next hop (the parent) and `Match_Desc_req` has something to
    /// match.
    fn test_zdo() -> ZdoLayer<MockMac> { test_zdo_for(DeviceType::EndDevice) }

    /// A joined node of `device_type` with one Home Automation endpoint.
    fn test_zdo_for(device_type: DeviceType) -> ZdoLayer<MockMac> {
        let mac = MockMac::new(LOCAL_IEEE);
        let mut zdo = ZdoLayer::new(ApsLayer::new(NwkLayer::new(mac, device_type)));
        let nwk = zdo.nwk_mut();
        nwk.set_joined(true);
        let nib = nwk.nib_mut();
        nib.pan_id = PanId(0xABCD);
        nib.network_address = LOCAL_SHORT;
        nib.parent_address = PARENT;
        nib.ieee_address = LOCAL_IEEE;
        zdo.set_local_nwk_addr(LOCAL_SHORT);
        zdo.set_local_ieee_addr(LOCAL_IEEE);

        let desc = SimpleDescriptor {
            device_id:       0x0302,
            device_version:  1,
            endpoint:        1,
            // Basic, Temperature measurement
            input_clusters:  [0x0000_u16, 0x0402].into_iter().collect(),
            output_clusters: Vec::new(),
            profile_id:      0x0104,
        };
        assert_eq!(zdo.register_endpoint(desc), Ok(()));
        zdo
    }

    /// A ZDP indication from the parent with the given destination.
    fn indication(
        cluster: u16,
        dst_addr_mode: ApsAddressMode,
        dst_address: ApsAddress,
        payload: &[u8],
    ) -> ApsdeDataIndication<'_> {
        ApsdeDataIndication {
            dst_addr_mode,
            dst_address,
            dst_endpoint: ZDO_ENDPOINT,
            src_addr_mode: ApsAddressMode::Short,
            src_address: ApsAddress::Short(PARENT),
            src_endpoint: ZDO_ENDPOINT,
            profile_id: ZDP_PROFILE_ID,
            cluster_id: cluster,
            payload,
            aps_counter: 1,
            security_status: true,
            lqi: 200,
        }
    }

    /// A ZDP indication unicast to this node.
    fn unicast(cluster: u16, payload: &[u8]) -> ApsdeDataIndication<'_> {
        indication(cluster, ApsAddressMode::Short, ApsAddress::Short(LOCAL_SHORT), payload)
    }

    /// A ZDP indication broadcast to every receiver that is on when idle.
    fn broadcast(cluster: u16, payload: &[u8]) -> ApsdeDataIndication<'_> {
        indication(cluster, ApsAddressMode::Short, ApsAddress::Short(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE), payload)
    }

    /// A ZDP indication broadcast to all routers.
    #[cfg(feature = "router")]
    fn router_broadcast(cluster: u16, payload: &[u8]) -> ApsdeDataIndication<'_> {
        indication(cluster, ApsAddressMode::Short, ApsAddress::Short(ShortAddress(crate::BROADCAST_ROUTERS)), payload)
    }

    /// Hand `ind` to the dispatcher and assert that it was handled.
    fn handle(zdo: &mut ZdoLayer<MockMac>, ind: &ApsdeDataIndication<'_>) {
        assert_eq!(block_on(zdo.handle_indication(ind)), Ok(()), "cluster 0x{:04X}", ind.cluster_id);
    }

    /// Decode the ZDP cluster and payload of the last frame the MAC sent.
    fn last_zdp_tx(zdo: &ZdoLayer<MockMac>) -> Option<(u16, StdVec<u8>)> {
        let record = zdo.nwk().mac().tx_history().last()?;
        let frame = record.payload.as_slice();
        let (_nwk, nwk_len) = NwkHeader::parse(frame)?;
        let aps_frame = frame.get(nwk_len..)?;
        let (aps, aps_len) = ApsHeader::parse(aps_frame)?;
        Some((aps.cluster_id?, aps_frame.get(aps_len..)?.to_vec()))
    }

    /// Decode the APS header of the last frame the MAC sent.
    fn last_aps_header(zdo: &ZdoLayer<MockMac>) -> Option<ApsHeader> {
        let record = zdo.nwk().mac().tx_history().last()?;
        let frame = record.payload.as_slice();
        let (_nwk, nwk_len) = NwkHeader::parse(frame)?;
        let (aps, _) = ApsHeader::parse(frame.get(nwk_len..)?)?;
        Some(aps)
    }

    /// Frames the MAC sent.
    fn tx_count(zdo: &ZdoLayer<MockMac>) -> usize { zdo.nwk().mac().tx_history().len() }

    /// Restore `short`/`ieee` as a child that has polled once.
    #[cfg(feature = "router")]
    fn add_confirmed_child(zdo: &mut ZdoLayer<MockMac>, short: ShortAddress, ieee: IeeeAddress) {
        let nwk = zdo.nwk_mut();
        assert!(nwk.restore_child(ieee, short, false, true, false, 8));
        assert_eq!(
            block_on(nwk.service_child_data_request(MacAddress::Short(PanId(0xABCD), short))),
            Ok(ChildPollOutcome::NoData)
        );
    }

    /// A `Parent_annce` frame announcing `child`.
    #[cfg(feature = "router")]
    fn parent_annce(tsn: u8, child: IeeeAddress) -> StdVec<u8> { [[tsn, 1].as_slice(), &child].concat() }

    /// A `Parent_annce_rsp` frame naming `child`.
    #[cfg(feature = "router")]
    fn parent_annce_rsp(tsn: u8, status: u8, child: IeeeAddress) -> StdVec<u8> {
        [[tsn, status, 1].as_slice(), &child].concat()
    }

    /// Whether `ieee` is still in the neighbor table.
    #[cfg(feature = "router")]
    fn has_neighbor(zdo: &ZdoLayer<MockMac>, ieee: IeeeAddress) -> bool {
        zdo.nwk().neighbor_table().find_by_ieee(&ieee).is_some()
    }

    /// A `Mgmt_Leave_req` frame for `device` with the `flags` octet.
    fn mgmt_leave(tsn: u8, device: [u8; 8], flags: u8) -> StdVec<u8> { [[tsn].as_slice(), &device, &[flags]].concat() }

    /// A `Match_Desc_req` frame for one input cluster.
    fn match_desc_payload(tsn: u8, addr_of_interest: ShortAddress, profile: u16, cluster: u16) -> StdVec<u8> {
        // ... | input cluster count | input cluster | output cluster count
        [[tsn].as_slice(), &short_bytes(addr_of_interest), &profile.to_le_bytes(), &[1], &cluster.to_le_bytes(), &[0]]
            .concat()
    }

    /// A `Simple_Desc_req` frame for `endpoint` of this node.
    fn simple_desc_payload(tsn: u8, endpoint: u8) -> StdVec<u8> {
        [[tsn].as_slice(), &short_bytes(LOCAL_SHORT), &[endpoint]].concat()
    }

    /// An `IEEE_addr_req` frame for this node.
    fn ieee_addr_payload(tsn: u8, request_type: u8, start_index: u8) -> StdVec<u8> {
        [[tsn].as_slice(), &short_bytes(LOCAL_SHORT), &[request_type, start_index]].concat()
    }

    /// A commissioned device holding a known-good `nwkUpdateId`.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn test_zdo_on_channel(update_id: Option<u8>) -> ZdoLayer<MockMac> {
        let mut zdo = test_zdo();
        let nib = zdo.nwk_mut().nib_mut();
        nib.logical_channel = START_CHANNEL;
        nib.restore_nwk_update_id(update_id);
        zdo
    }

    /// A `Mgmt_NWK_Update_req` frame with the `scan_channels` mask and
    /// `ScanDuration` 0xFE: a channel change.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn channel_mask_change(tsn: u8, scan_channels: u32, nwk_update_id: u8) -> StdVec<u8> {
        [[tsn].as_slice(), &scan_channels.to_le_bytes(), &[0xFE, nwk_update_id]].concat()
    }

    /// A `Mgmt_NWK_Update_req` frame moving the network to `channel`.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn channel_change(tsn: u8, channel: u8, nwk_update_id: u8) -> StdVec<u8> {
        channel_mask_change(tsn, 1_u32.strict_shl(channel.into()), nwk_update_id)
    }

    /// An accepted channel change waits for nwkNetworkBroadcastDeliveryTime
    /// (R22 §2.4.3.3.9): still on the old channel just before it, on the new
    /// one right after.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn assert_switches_after_delivery_time(zdo: &mut ZdoLayer<MockMac>, from: u8, to: u8) {
        assert_eq!(zdo.nwk().pending_channel_change(), Some(to));
        let start = zdo.nwk().mac().monotonic_micros();
        let deadline = start.strict_add(NETWORK_BROADCAST_DELIVERY_TIME_US);
        zdo.nwk_mut().mac_mut().set_time_micros(deadline.strict_sub(1));
        block_on(zdo.nwk_mut().process_pending_end_device_lifecycle());
        assert_eq!(zdo.nwk().nib().logical_channel, from, "too early");
        zdo.nwk_mut().mac_mut().set_time_micros(deadline);
        block_on(zdo.nwk_mut().process_pending_end_device_lifecycle());
        assert_eq!(zdo.nwk().nib().logical_channel, to);
        assert_eq!(zdo.nwk().pending_channel_change(), None);
    }

    /// A `Mgmt_NWK_Update_req` frame appointing `manager`.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn manager_change(tsn: u8, manager: ShortAddress, nwk_update_id: u8) -> StdVec<u8> {
        [[tsn].as_slice(), &0_u32.to_le_bytes(), &[0xFF, nwk_update_id], &short_bytes(manager)].concat()
    }

    /// The status of the `Mgmt_NWK_Update_rsp` the MAC sent last.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn zdp_status(zdo: &ZdoLayer<MockMac>) -> Option<u8> {
        let (cluster, body) = last_zdp_tx(zdo)?;
        assert_eq!(cluster, MGMT_NWK_UPDATE_RSP);
        octet(&body, 1)
    }

    /// Deliver a unicast `Mgmt_NWK_Update_req` and return the response
    /// status.
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn nwk_update(zdo: &mut ZdoLayer<MockMac>, payload: &[u8]) -> Option<u8> {
        handle(zdo, &unicast(MGMT_NWK_UPDATE_REQ, payload));
        zdp_status(zdo)
    }

    /// The IEEE address of the neighbor or binding destination `index`.
    const fn neighbor_ieee(index: u8) -> [u8; 8] { [0xC0, index, 0, 0, 0, 0, 0, 0x01] }

    /// Deliver a unicast binding request and return the response status.
    fn bind_status(zdo: &mut ZdoLayer<MockMac>, cluster: u16, payload: &[u8]) -> Option<u8> {
        handle(zdo, &unicast(cluster, payload));
        let (rsp_cluster, body) = last_zdp_tx(zdo)?;
        assert_eq!(rsp_cluster, cluster | ZDP_RESPONSE_BIT);
        assert_eq!(body.len(), 2);
        octet(&body, 1)
    }

    /// A `Bind_req`/`Unbind_req` frame for cluster 0x0006.
    fn bind_payload(src: [u8; 8], src_ep: u8, dst: BindTarget) -> Option<StdVec<u8>> {
        let mut buf = [0_u8; 21];
        let request = BindReq { cluster_id: 0x0006, dst, src_addr: src, src_endpoint: src_ep };
        let len = request.serialize(&mut buf).ok()?;
        Some([[0x7C].as_slice(), buf.get(..len)?].concat())
    }

    /// A Bind/Unbind is applied at once; its response goes out only when the
    /// caller releases it, and a failed send can be retried unchanged.
    #[test]
    fn prepared_binding_response_defers_transmit_and_preserves_unbind_status_on_retry() {
        for dst in [BindTarget::Group(0x1234), BindTarget::Unicast { dst_addr: [0x42; 8], dst_endpoint: 1 }] {
            let mut zdo = test_zdo();
            let mut payload = [0_u8; 22];
            let request = BindReq { cluster_id: 0x0006, dst, src_addr: LOCAL_IEEE, src_endpoint: 1 };
            let (tsn, body) = assert_some!(payload.split_first_mut());
            *tsn = 0x79;
            let len = assert_ok!(request.serialize(body)).strict_add(1);
            let frame = assert_some!(payload.get(..len));
            let bound = assert_ok!(zdo.prepare_binding_response(&unicast(BIND_REQ, frame)));
            let bind_rsp = assert_some!(bound);
            assert_eq!(zdo.aps().binding_table().len(), 1);
            assert_eq!(tx_count(&zdo), 0);
            assert_eq!(block_on(zdo.send_prepared_binding_response(&bind_rsp)), Ok(()));
            let (cluster, response) = assert_some!(last_zdp_tx(&zdo));
            assert_eq!(cluster, BIND_RSP);
            assert_eq!(response.as_slice(), &[0x79, code(ZdpStatus::Success)]);

            let unbound = assert_ok!(zdo.prepare_binding_response(&unicast(UNBIND_REQ, frame)));
            let unbind_rsp = assert_some!(unbound);
            assert!(zdo.aps().binding_table().is_empty());
            assert_eq!(tx_count(&zdo), 1);
            zdo.nwk_mut().mac_mut().set_tx_failures(100);
            assert!(matches!(block_on(zdo.send_prepared_binding_response(&unbind_rsp)), Err(ZdoError::ApsError(_))));
            zdo.nwk_mut().mac_mut().set_tx_failures(0);
            assert_eq!(block_on(zdo.send_prepared_binding_response(&unbind_rsp)), Ok(()));
            let (retry_cluster, retry) = assert_some!(last_zdp_tx(&zdo));
            assert_eq!(retry_cluster, UNBIND_RSP);
            assert_eq!(retry.as_slice(), &[0x79, code(ZdpStatus::Success)]);
        }
    }

    /// A truncated binding request changes nothing and sends nothing.
    #[test]
    fn prepared_binding_rejects_truncation_without_mutation_or_transmit() {
        let mut zdo = test_zdo();
        for cluster in [BIND_REQ, UNBIND_REQ] {
            assert_eq!(zdo.prepare_binding_response(&unicast(cluster, &[0x79, 0])), Err(ZdoError::InvalidLength));
            assert_eq!(zdo.prepare_binding_response(&broadcast(cluster, &[0x79, 0])), Ok(None));
        }
        assert!(zdo.aps().binding_table().is_empty());
        assert_eq!(tx_count(&zdo), 0);
    }

    /// `Parent_annce_rsp` carries the TSN of the `Parent_annce` it answers.
    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_response_echoes_the_request_tsn() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);

        handle(&mut zdo, &router_broadcast(PARENT_ANNCE, &parent_annce(0xA5, CHILD_IEEE)));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "Parent_annce_rsp");
        assert_eq!(cluster, PARENT_ANNCE_RSP);
        assert_eq!(body, [[0xA5, code(ZdpStatus::Success), 1].as_slice(), &CHILD_IEEE].concat());
    }

    /// Only the secured all-routers broadcast of `Parent_annce` is acted on.
    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_requires_the_secured_all_routers_broadcast() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        assert!(zdo.nwk_mut().restore_child(CHILD_IEEE, CHILD_SHORT, false, true, false, ED_TIMEOUT_ENUM_DEFAULT));
        zdo.nwk_mut().nib_mut().security_enabled = true;
        let payload = parent_annce(0xA5, CHILD_IEEE);

        let mut unsecured = router_broadcast(PARENT_ANNCE, &payload);
        unsecured.security_status = false;
        handle(&mut zdo, &unsecured);
        assert!(has_neighbor(&zdo, CHILD_IEEE), "an unsecured frame cannot evict a restored child");

        handle(&mut zdo, &broadcast(PARENT_ANNCE, &payload));
        assert!(has_neighbor(&zdo, CHILD_IEEE), "0xFFFD is not the normative Parent_annce destination");

        handle(&mut zdo, &unicast(PARENT_ANNCE, &payload));
        assert!(has_neighbor(&zdo, CHILD_IEEE), "a unicast Parent_annce must be dropped");

        handle(&mut zdo, &router_broadcast(PARENT_ANNCE, &payload));
        assert!(
            !has_neighbor(&zdo, CHILD_IEEE),
            "the normative secured broadcast still reconciles an unconfirmed child"
        );
    }

    /// On a secured network an unsecured `Parent_annce_rsp` is dropped.
    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_rsp_requires_security_on_a_secured_network() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);
        assert_eq!(block_on(zdo.send_parent_annce()), Ok(()));
        let (_, announcement) = assert_some!(last_zdp_tx(&zdo), "Parent_annce");
        let tsn = assert_some!(octet(&announcement, 0));
        zdo.nwk_mut().nib_mut().security_enabled = true;

        let response = parent_annce_rsp(tsn, code(ZdpStatus::Success), CHILD_IEEE);
        let mut unsecured = unicast(PARENT_ANNCE_RSP, &response);
        unsecured.security_status = false;
        handle(&mut zdo, &unsecured);
        assert!(has_neighbor(&zdo, CHILD_IEEE), "an unsecured response cannot relinquish an active child");

        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &response));
        assert!(!has_neighbor(&zdo, CHILD_IEEE), "a secured correlated response still relinquishes the child");
    }

    /// Only a SUCCESS `Parent_annce_rsp` of an open transaction relinquishes
    /// a child.
    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_responses_require_success_and_an_open_transaction() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);
        add_confirmed_child(&mut zdo, CHILD_2_SHORT, CHILD_2_IEEE);

        let unsolicited = parent_annce_rsp(0xEE, code(ZdpStatus::Success), CHILD_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &unsolicited));
        assert!(has_neighbor(&zdo, CHILD_IEEE));

        assert_eq!(block_on(zdo.send_parent_annce()), Ok(()));
        let (_, announcement) = assert_some!(last_zdp_tx(&zdo), "Parent_annce");
        let tsn = assert_some!(octet(&announcement, 0));
        zdo.nwk_mut().mac_mut().clear_tx_history();

        let failed = parent_annce_rsp(tsn, code(ZdpStatus::NotSupported), CHILD_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &failed));
        assert!(has_neighbor(&zdo, CHILD_IEEE));

        let wrong_tsn = parent_annce_rsp(tsn.wrapping_add(1), code(ZdpStatus::Success), CHILD_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &wrong_tsn));
        assert!(has_neighbor(&zdo, CHILD_IEEE));

        let first = parent_annce_rsp(tsn, code(ZdpStatus::Success), CHILD_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &first));
        assert!(!has_neighbor(&zdo, CHILD_IEEE));

        let second = parent_annce_rsp(tsn, code(ZdpStatus::Success), CHILD_2_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &second));
        assert!(!has_neighbor(&zdo, CHILD_2_IEEE), "the transaction stays open for responses from multiple parents");
    }

    /// A `Parent_annce_rsp` after the response window is ignored.
    #[test]
    #[cfg(feature = "router")]
    fn expired_parent_annce_transactions_reject_late_responses() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);
        assert_eq!(block_on(zdo.send_parent_annce()), Ok(()));
        let (_, announcement) = assert_some!(last_zdp_tx(&zdo), "Parent_annce");
        let tsn = assert_some!(octet(&announcement, 0));

        zdo.tick_parent_annce_transactions(PARENT_ANNCE_RESPONSE_WINDOW_SECS);
        let late = parent_annce_rsp(tsn, code(ZdpStatus::Success), CHILD_IEEE);
        handle(&mut zdo, &unicast(PARENT_ANNCE_RSP, &late));

        assert!(has_neighbor(&zdo, CHILD_IEEE));
    }

    /// A `Mgmt_Leave_req` for this node with Remove Children set is
    /// accepted.
    #[test]
    fn mgmt_leave_self_target_accepts_remove_children() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(MGMT_LEAVE_REQ, &mgmt_leave(0x42, [0; 8], 0x40)));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Leave_rsp");
        assert_eq!(cluster, MGMT_LEAVE_RSP);
        assert_eq!(body.as_slice(), &[0x42, code(ZdpStatus::Success)]);
    }

    /// A PAN coordinator does not leave its own network on a remote
    /// `Mgmt_Leave_req` (with or without rejoin): it answers `NOT_SUPPORTED`
    /// and the runtime is not asked to act on it.
    #[test]
    #[cfg(feature = "router")]
    fn coordinator_refuses_mgmt_leave_of_itself() {
        let mut zdo = test_zdo_for(DeviceType::Coordinator);
        for (device, flags) in [([0_u8; 8], 0x80_u8), (LOCAL_IEEE, 0x00), (LOCAL_IEEE, 0xC0)] {
            let payload = mgmt_leave(0x42, device, flags);
            let request = assert_some!(payload.get(1..));
            assert!(matches!(zdo.classify_mgmt_leave_request(ShortAddress(0x1234), request), Ok(None)));
            handle(&mut zdo, &unicast(MGMT_LEAVE_REQ, &payload));
            let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Leave_rsp");
            assert_eq!(cluster, MGMT_LEAVE_RSP);
            assert_eq!(body.as_slice(), &[0x42, code(ZdpStatus::NotSupported)]);
        }
        let router = test_zdo_for(DeviceType::Router);
        let leave = [[0_u8; 8].as_slice(), &[0x80]].concat();
        assert!(matches!(router.classify_mgmt_leave_request(ShortAddress::COORDINATOR, &leave), Ok(Some(_))));
    }

    /// A Trust Center that does not allow remote policy changes refuses
    /// `Mgmt_Permit_Joining_req`.
    #[test]
    #[cfg(feature = "router")]
    fn trust_center_rejects_unauthorized_permit_joining_request() {
        let mut zdo = test_zdo_for(DeviceType::Coordinator);
        zdo.aps_mut().aib_mut().aps_trust_center_address = LOCAL_IEEE;
        zdo.set_trust_center_permit_joining_policy(false, false);

        // R21+ treats the deprecated zero value as policy-significant too.
        handle(&mut zdo, &unicast(MGMT_PERMIT_JOINING_REQ, &[0x42, 30, 0]));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(cluster, MGMT_PERMIT_JOINING_RSP);
        assert_eq!(body.as_slice(), &[0x42, ZDP_STATUS_NOT_AUTHORIZED]);
        assert!(!zdo.nwk().nib().permit_joining);
        assert_eq!(zdo.take_trust_center_allow_joins_update(), None);
    }

    /// A Trust Center that allows remote policy changes applies
    /// `Mgmt_Permit_Joining_req`.
    #[test]
    #[cfg(feature = "router")]
    fn trust_center_applies_authorized_permit_joining_request() {
        let mut zdo = test_zdo_for(DeviceType::Coordinator);
        zdo.aps_mut().aib_mut().aps_trust_center_address = LOCAL_IEEE;
        zdo.set_trust_center_permit_joining_policy(true, false);

        handle(&mut zdo, &unicast(MGMT_PERMIT_JOINING_REQ, &[0x43, 30, 1]));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(cluster, MGMT_PERMIT_JOINING_RSP);
        assert_eq!(body.as_slice(), &[0x43, code(ZdpStatus::Success)]);
        assert!(zdo.nwk().nib().permit_joining);
        assert_eq!(zdo.nwk().nib().permit_joining_duration, 30);
        assert_eq!(zdo.take_trust_center_allow_joins_update(), Some(true));
    }

    /// A parent that is not the Trust Center opens joining without applying
    /// the Trust Center policy.
    #[test]
    #[cfg(feature = "router")]
    fn non_trust_center_parent_does_not_apply_trust_center_policy() {
        const REMOTE_TRUST_CENTER: [u8; 8] = [0xA5; 8];

        for device_type in [DeviceType::Router, DeviceType::Coordinator] {
            let mut zdo = test_zdo_for(device_type);
            zdo.aps_mut().aib_mut().aps_trust_center_address = REMOTE_TRUST_CENTER;
            // These settings would deny the request if logical type were
            // incorrectly used as proof that this node owns TC policy.
            zdo.set_trust_center_permit_joining_policy(false, true);

            handle(&mut zdo, &unicast(MGMT_PERMIT_JOINING_REQ, &[0x44, 30, 1]));

            let (cluster, body) = assert_some!(last_zdp_tx(&zdo));
            assert_eq!(cluster, MGMT_PERMIT_JOINING_RSP);
            assert_eq!(body.as_slice(), &[0x44, code(ZdpStatus::Success)]);
            assert!(zdo.nwk().nib().permit_joining);
            assert_eq!(zdo.take_trust_center_allow_joins_update(), None);
        }
    }

    /// The policy denial goes out as a ZDP status, not as an APS one.
    #[test]
    #[cfg(feature = "router")]
    fn permit_joining_policy_denial_uses_valid_zdp_status_encoding() {
        let mut zdo = test_zdo_for(DeviceType::Coordinator);
        zdo.aps_mut().aib_mut().aps_trust_center_address = LOCAL_IEEE;
        zdo.set_trust_center_permit_joining_policy(true, true);

        handle(&mut zdo, &unicast(MGMT_PERMIT_JOINING_REQ, &[0x45, 30, 1]));

        let (_, body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(body.as_slice(), &[0x45, ZDP_STATUS_NOT_AUTHORIZED]);
        let status = assert_some!(octet(&body, 1));
        assert!(matches!(status, 0x00 | 0x80..=0x86 | 0x88..=0x8F));
        assert!(!matches!(status, 0xA3 | 0xAA));
        assert!(!zdo.nwk().nib().permit_joining);
        assert_eq!(zdo.take_trust_center_allow_joins_update(), None);
    }

    // ── Unsupported / undefined clusters ────────────────────────

    /// A unicast request of an undefined cluster is answered `NOT_SUPPORTED`.
    #[test]
    fn undefined_unicast_request_answers_not_supported() {
        let mut zdo = test_zdo();
        // 0x0037 is not a defined ZDP request in this stack.
        handle(&mut zdo, &unicast(0x0037, &[0x5A]));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, 0x8037);
        assert_eq!(body.as_slice(), &[0x5A, code(ZdpStatus::NotSupported)]);
        assert_eq!(zdo.diagnostics().last_response_cluster, 0x8037);
    }

    /// A broadcast request of an undefined cluster is dropped.
    #[test]
    fn undefined_broadcast_request_is_dropped() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &broadcast(0x0037, &[0x5A]));

        assert_eq!(tx_count(&zdo), 0);
        assert_eq!(zdo.diagnostics().response_attempts, 0);
    }

    /// An end device answers the router-only management requests
    /// `NOT_SUPPORTED`.
    #[test]
    #[cfg(all(feature = "end-device", not(feature = "router")))]
    fn end_device_optional_management_unicasts_answer_not_supported() {
        for cluster in [MGMT_LQI_REQ, MGMT_RTG_REQ, MGMT_PERMIT_JOINING_REQ, MGMT_NWK_UPDATE_REQ] {
            let mut zdo = test_zdo();
            handle(&mut zdo, &unicast(cluster, &[0x5E]));

            let (response_cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
            assert_eq!(response_cluster, cluster | ZDP_RESPONSE_BIT);
            assert_eq!(body.as_slice(), &[0x5E, code(ZdpStatus::NotSupported)]);
        }
    }

    /// An end device drops broadcasts of the router-only management
    /// requests.
    #[test]
    #[cfg(all(feature = "end-device", not(feature = "router")))]
    fn end_device_optional_management_broadcasts_are_dropped() {
        for cluster in [MGMT_LQI_REQ, MGMT_RTG_REQ, MGMT_PERMIT_JOINING_REQ, MGMT_NWK_UPDATE_REQ] {
            let mut zdo = test_zdo();
            handle(&mut zdo, &broadcast(cluster, &[0x5F]));

            assert_eq!(tx_count(&zdo), 0);
            assert_eq!(zdo.diagnostics().response_attempts, 0);
        }
    }

    /// The leaf fallback deliberately compiles out optional table and
    /// network-management *servers*, but it must not turn the mandatory
    /// binding-table query or full `Mgmt_Leave` processing into generic
    /// `NOT_SUPPORTED` replies.
    #[test]
    #[cfg(all(feature = "end-device", not(feature = "router")))]
    fn end_device_fallback_retains_mgmt_bind_and_mgmt_leave() {
        let mut zdo = test_zdo();

        // Mgmt_Bind_req: TSN followed by the first binding-table index. The
        // empty local table still has the four mandatory response fields.
        handle(&mut zdo, &unicast(MGMT_BIND_REQ, &[0x60, 0x00]));
        let (bind_cluster, bind_body) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Bind_rsp");
        assert_eq!(bind_cluster, MGMT_BIND_RSP);
        assert_eq!(bind_body.as_slice(), &[0x60, code(ZdpStatus::Success), 0x00, 0x00, 0x00]);

        zdo.nwk_mut().mac_mut().clear_tx_history();
        // Rejoin=0, removeChildren=0. The parent is the authorized source
        // in `unicast`, so this must reach the real Mgmt_Leave classifier.
        handle(&mut zdo, &unicast(MGMT_LEAVE_REQ, &mgmt_leave(0x61, LOCAL_IEEE, 0)));
        let (leave_cluster, leave_body) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Leave_rsp");
        assert_eq!(leave_cluster, MGMT_LEAVE_RSP);
        assert_eq!(leave_body.as_slice(), &[0x61, code(ZdpStatus::Success)]);
    }

    /// A group-addressed request of an undefined cluster is dropped.
    #[test]
    fn undefined_group_request_is_dropped() {
        let mut zdo = test_zdo();
        let payload = [0x5A_u8];
        handle(&mut zdo, &indication(0x0037, ApsAddressMode::Group, ApsAddress::Group(0x0007), &payload));

        assert_eq!(tx_count(&zdo), 0);
        assert_eq!(zdo.diagnostics().response_attempts, 0);
    }

    /// A broadcast `NWK_addr_req` for another device stays unanswered.
    #[test]
    fn broadcast_nwk_address_miss_stays_silent() {
        let mut zdo = test_zdo();
        let payload = [[0x5B_u8].as_slice(), &[0xAA; 8], &[0, 0]].concat();
        handle(&mut zdo, &broadcast(NWK_ADDR_REQ, &payload));

        assert_eq!(tx_count(&zdo), 0);
    }

    /// A broadcast `IEEE_addr_req` for another device stays unanswered.
    #[test]
    fn broadcast_ieee_address_miss_stays_silent() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &broadcast(IEEE_ADDR_REQ, &[0x5C, 0x21, 0x43, 0x00, 0x00]));

        assert_eq!(tx_count(&zdo), 0);
    }

    /// A broadcast `Mgmt_Permit_Joining_req` opens joining without an
    /// answer.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn broadcast_permit_joining_is_applied_without_a_response() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        handle(&mut zdo, &broadcast(MGMT_PERMIT_JOINING_REQ, &[0x5D, 60, 1]));

        assert!(zdo.nwk().nib().permit_joining);
        assert_eq!(zdo.nwk().nib().permit_joining_duration, 60);
        assert_eq!(tx_count(&zdo), 0);
    }

    /// A response nobody asked for is never answered.
    #[test]
    fn unsolicited_response_cluster_is_never_answered() {
        let mut zdo = test_zdo();
        // A Node_Desc_rsp nobody asked for, and an undefined response cluster.
        for cluster in [NODE_DESC_RSP, 0x80B7] {
            handle(&mut zdo, &unicast(cluster, &[0x11, 0x00]));
        }

        assert_eq!(tx_count(&zdo), 0);
        assert_eq!(zdo.diagnostics().response_attempts, 0);
    }

    // ── Match_Desc_req ──────────────────────────────────────────

    /// A broadcast `Match_Desc_req` this node does not match stays
    /// unanswered.
    #[test]
    fn broadcast_match_desc_without_match_stays_silent() {
        let mut zdo = test_zdo();
        // Profile matches, cluster does not.
        let payload = match_desc_payload(0x21, ShortAddress::BROADCAST, 0x0104, 0x0006);
        handle(&mut zdo, &broadcast(MATCH_DESC_REQ, &payload));

        assert_eq!(tx_count(&zdo), 0);
        assert_eq!(zdo.diagnostics().response_attempts, 0);
    }

    /// A broadcast `Match_Desc_req` this node matches is answered.
    #[test]
    fn broadcast_match_desc_with_match_responds() {
        let mut zdo = test_zdo();
        let payload = match_desc_payload(0x22, ShortAddress::BROADCAST, 0x0104, 0x0402);
        handle(&mut zdo, &broadcast(MATCH_DESC_REQ, &payload));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, MATCH_DESC_RSP);
        assert_eq!(body.get(..2), Some([0x22, code(ZdpStatus::Success)].as_slice()));
        assert_eq!(body.get(2..4), Some(short_bytes(LOCAL_SHORT).as_slice()), "response reports this node's address");
        assert_eq!(octet(&body, 4), Some(1), "one matching endpoint");
        assert_eq!(octet(&body, 5), Some(1), "endpoint 1 matched");
    }

    /// A unicast `Match_Desc_req` this node does not match is answered
    /// `NO_MATCH`.
    #[test]
    fn unicast_match_desc_without_match_answers_no_match() {
        let mut zdo = test_zdo();
        let payload = match_desc_payload(0x23, LOCAL_SHORT, 0x0104, 0x0006);
        handle(&mut zdo, &unicast(MATCH_DESC_REQ, &payload));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, MATCH_DESC_RSP);
        assert_eq!(body.get(..2), Some([0x23, code(ZdpStatus::NoMatch)].as_slice()));
    }

    /// A broadcast `Match_Desc_req` about another device stays unanswered.
    #[test]
    fn broadcast_match_desc_for_another_device_stays_silent() {
        let mut zdo = test_zdo();
        let payload = match_desc_payload(0x24, ShortAddress(0x4321), 0x0104, 0x0402);
        handle(&mut zdo, &broadcast(MATCH_DESC_REQ, &payload));

        assert_eq!(tx_count(&zdo), 0);
    }

    /// A unicast `Match_Desc_req` about another device is answered
    /// `DEVICE_NOT_FOUND`.
    #[test]
    fn unicast_match_desc_for_another_device_answers_device_not_found() {
        let mut zdo = test_zdo();
        let payload = match_desc_payload(0x25, ShortAddress(0x4321), 0x0104, 0x0402);
        handle(&mut zdo, &unicast(MATCH_DESC_REQ, &payload));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, MATCH_DESC_RSP);
        assert_eq!(octet(&body, 1), Some(code(ZdpStatus::DeviceNotFound)));
    }

    // ── Malformed known requests ────────────────────────────────

    /// A malformed unicast request is an error, not a malformed response.
    #[test]
    fn malformed_unicast_request_is_rejected_without_a_malformed_response() {
        let mut zdo = test_zdo();
        // Simple_Desc_req truncated: TSN only, no address or endpoint.
        let result = block_on(zdo.handle_indication(&unicast(SIMPLE_DESC_REQ, &[0x31])));

        assert_eq!(result, Err(ZdoError::InvalidLength));
        assert_eq!(tx_count(&zdo), 0);
    }

    /// A malformed broadcast request stays unanswered.
    #[test]
    fn malformed_broadcast_request_stays_silent() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &broadcast(MATCH_DESC_REQ, &[0x32]));

        assert_eq!(tx_count(&zdo), 0);
    }

    // ── Supported requests keep working ─────────────────────────

    /// Reproduction cover for the `ZiGate` interview stall (capture
    /// 2026-08-09, frame 1001): a unicast `Simple_Desc_req` addressed to
    /// this node for a registered endpoint must produce a `Simple_Desc_rsp`
    /// (0x8004) carrying the descriptor. z2m times out on cluster 32772 when
    /// this frame never reaches the coordinator.
    #[test]
    fn unicast_simple_desc_request_answers_with_the_descriptor() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(SIMPLE_DESC_REQ, &simple_desc_payload(0x51, 1)));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "Simple_Desc_rsp must be transmitted");
        assert_eq!(cluster, SIMPLE_DESC_RSP);
        assert_eq!(octet(&body, 0), Some(0x51), "the response echoes the request TSN");
        assert_eq!(octet(&body, 1), Some(code(ZdpStatus::Success)));
        assert_eq!(body.get(2..4), Some(short_bytes(LOCAL_SHORT).as_slice()));
        assert!(octet(&body, 4).is_some_and(|len| len > 0), "a descriptor length must be reported");
        assert_eq!(octet(&body, 5), Some(1), "endpoint 1");
        assert_eq!(body.get(6..8), Some(0x0104_u16.to_le_bytes().as_slice()));
    }

    /// A `Simple_Desc_req` for an endpoint this node does not have is still
    /// answered — with `NOT_ACTIVE`, never with silence.
    #[test]
    fn unicast_simple_desc_request_for_an_unknown_endpoint_still_answers() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(SIMPLE_DESC_REQ, &simple_desc_payload(0x52, 9)));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, SIMPLE_DESC_RSP);
        assert_eq!(octet(&body, 1), Some(code(ZdpStatus::NotActive)));
    }

    /// R22 §2.4.1.2: a unicast ZDP frame is transmitted with an APS
    /// acknowledgement requested. ZDP has no retry of its own, so the APS
    /// retry is what carries a descriptor response through a transient route
    /// failure — and the acknowledgement is what tells us it did not.
    #[test]
    fn a_unicast_zdp_response_requests_an_aps_acknowledgement() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(SIMPLE_DESC_REQ, &simple_desc_payload(0x53, 1)));

        let aps = assert_some!(last_aps_header(&zdo), "response frame");
        assert!(aps.frame_control.ack_request, "a unicast ZDP response must request an APS acknowledgement");
        assert_eq!(aps.cluster_id, Some(SIMPLE_DESC_RSP));
    }

    /// A broadcast ZDP frame must never request an acknowledgement: there is
    /// no single peer to answer, and every receiver answering would be a
    /// broadcast storm.
    #[test]
    fn a_broadcast_zdp_frame_never_requests_an_aps_acknowledgement() {
        let mut zdo = test_zdo();
        assert_eq!(block_on(zdo.device_annce(LOCAL_SHORT, LOCAL_IEEE)), Ok(()));

        let aps = assert_some!(last_aps_header(&zdo), "Device_annce frame");
        assert_eq!(aps.cluster_id, Some(DEVICE_ANNCE));
        assert!(!aps.frame_control.ack_request, "a broadcast must not request an APS acknowledgement");
    }

    /// A unicast `Active_EP_req` is answered.
    #[test]
    fn unicast_active_ep_request_still_answers() {
        let mut zdo = test_zdo();
        let payload = [[0x41].as_slice(), &short_bytes(LOCAL_SHORT)].concat();
        handle(&mut zdo, &unicast(ACTIVE_EP_REQ, &payload));

        let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "response frame");
        assert_eq!(cluster, ACTIVE_EP_RSP);
        assert_eq!(body.get(..2), Some([0x41, code(ZdpStatus::Success)].as_slice()));
    }

    // ── Mgmt_NWK_Update adoption (R22 §3.4.12) ──────────────

    /// The pure classification, independent of any NIB.
    #[test]
    fn update_id_adoption_classification_is_wrap_aware() {
        // Unknown local state accepts anything, and never reports "already
        // applied" — there is no known state to be idempotent against.
        assert_eq!(nwk_update_id_adoption(None, 0x00, false), UpdateIdAdoption::Adopt);
        assert_eq!(nwk_update_id_adoption(None, 0xF0, true), UpdateIdAdoption::Adopt);

        // Strictly newer, including across the wrap.
        assert_eq!(nwk_update_id_adoption(Some(5), 6, false), UpdateIdAdoption::Adopt);
        assert_eq!(nwk_update_id_adoption(Some(0xFF), 0x00, false), UpdateIdAdoption::Adopt);

        // Equal: idempotent only when the requested configuration is already
        // in effect; equal-but-different is a conflict.
        assert_eq!(nwk_update_id_adoption(Some(7), 7, true), UpdateIdAdoption::AlreadyApplied);
        assert_eq!(nwk_update_id_adoption(Some(7), 7, false), UpdateIdAdoption::Reject);

        // Older, and the unorderable half-window, are refused in both
        // directions even when the configuration happens to match.
        assert_eq!(nwk_update_id_adoption(Some(7), 6, true), UpdateIdAdoption::Reject);
        assert_eq!(nwk_update_id_adoption(Some(0x00), 0xFF, true), UpdateIdAdoption::Reject);
        assert_eq!(nwk_update_id_adoption(Some(0x00), 0x80, false), UpdateIdAdoption::Reject);
        assert_eq!(nwk_update_id_adoption(Some(0x80), 0x00, false), UpdateIdAdoption::Reject);
    }

    /// A newer channel change is adopted, and a retransmission of it is
    /// idempotent.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_adopts_a_newer_channel_change() {
        let mut zdo = test_zdo_on_channel(Some(4));
        let payload = channel_change(0x61, NEW_CHANNEL, 5);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::Success)));
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(5));
        // A retransmission while the change is pending is idempotent and
        // keeps the original deadline.
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::Success)));
        assert_switches_after_delivery_time(&mut zdo, START_CHANNEL, NEW_CHANNEL);
    }

    /// Wrap-aware: 0x00 is newer than 0xFF, not eight generations older.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_adopts_a_channel_change_across_the_wrap() {
        let mut zdo = test_zdo_on_channel(Some(0xFF));
        let payload = channel_change(0x62, NEW_CHANNEL, 0x00);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::Success)));
        assert_switches_after_delivery_time(&mut zdo, START_CHANNEL, NEW_CHANNEL);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(0x00));
    }

    /// A stale request must not move the radio off-channel: a device that
    /// followed it would be deaf on a channel the network has left behind.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_rejects_a_stale_channel_change_without_retuning() {
        let mut zdo = test_zdo_on_channel(Some(9));
        let payload = channel_change(0x63, NEW_CHANNEL, 8);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().logical_channel, START_CHANNEL);
        assert_eq!(zdo.nwk().pending_channel_change(), None);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(9));
    }

    /// The unorderable half-window distance is refused, not guessed at.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_rejects_an_ambiguous_channel_change() {
        let mut zdo = test_zdo_on_channel(Some(0x00));
        let payload = channel_change(0x64, NEW_CHANNEL, 0x80);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().logical_channel, START_CHANNEL);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(0x00));
    }

    /// Equal update ID, same channel: a retransmission. Confirm, change
    /// nothing.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_treats_an_equal_matching_channel_change_as_idempotent() {
        let mut zdo = test_zdo_on_channel(Some(3));
        let payload = channel_change(0x65, START_CHANNEL, 3);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::Success)));
        assert_eq!(zdo.nwk().nib().logical_channel, START_CHANNEL);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(3));
    }

    /// Equal update ID but a *different* channel: two network states claiming
    /// the same update ID. Refuse rather than split the network.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_rejects_an_equal_but_conflicting_channel_change() {
        let mut zdo = test_zdo_on_channel(Some(3));
        let payload = channel_change(0x66, NEW_CHANNEL, 3);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().logical_channel, START_CHANNEL);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(3));
    }

    /// Unknown local state has nothing to order the request against, so the
    /// incoming ID is adopted — and becomes known-good from then on.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_adopts_a_channel_change_when_local_state_is_unknown() {
        let mut zdo = test_zdo_on_channel(None);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), None);

        // An update ID that a fabricated local `0` would have called stale.
        let payload = channel_change(0x67, NEW_CHANNEL, 0xF0);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::Success)));
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(0xF0));
        assert_switches_after_delivery_time(&mut zdo, START_CHANNEL, NEW_CHANNEL);

        // Now that the state is known, the same request is a conflict-free
        // retransmission, and an older one is refused.
        let repeat = channel_change(0x68, NEW_CHANNEL, 0xF0);
        assert_eq!(nwk_update(&mut zdo, &repeat), Some(code(ZdpStatus::Success)));

        let stale = channel_change(0x69, START_CHANNEL, 0xEF);
        assert_eq!(nwk_update(&mut zdo, &stale), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().logical_channel, NEW_CHANNEL);
    }

    /// A channel-change request that names no channel is refused before the
    /// update state is even consulted.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_rejects_a_channel_change_without_a_channel() {
        let mut zdo = test_zdo_on_channel(Some(3));
        let payload = channel_mask_change(0x6A, 0, 9);
        assert_eq!(nwk_update(&mut zdo, &payload), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().logical_channel, START_CHANNEL);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(3));
    }

    /// A network manager change follows the update-ID rules of a channel
    /// change.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_nwk_update_manager_change_follows_the_same_rules() {
        // Newer: adopted.
        let mut zdo = test_zdo_on_channel(Some(4));
        let original_manager = zdo.nwk().nib().nwk_manager_addr;
        let newer = manager_change(0x71, NEW_MANAGER, 5);
        assert_eq!(nwk_update(&mut zdo, &newer), Some(code(ZdpStatus::Success)));
        assert_eq!(zdo.nwk().nib().nwk_manager_addr, NEW_MANAGER);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(5));

        // Stale: refused, manager untouched.
        let stale = manager_change(0x72, ShortAddress(0x4444), 4);
        assert_eq!(nwk_update(&mut zdo, &stale), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().nwk_manager_addr, NEW_MANAGER);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(5));

        // Equal and already applied: idempotent.
        let repeat = manager_change(0x73, NEW_MANAGER, 5);
        assert_eq!(nwk_update(&mut zdo, &repeat), Some(code(ZdpStatus::Success)));
        assert_eq!(zdo.nwk().nib().nwk_manager_addr, NEW_MANAGER);

        // Equal but naming a different manager: refused.
        let conflicting = manager_change(0x74, ShortAddress(0x5555), 5);
        assert_eq!(nwk_update(&mut zdo, &conflicting), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(zdo.nwk().nib().nwk_manager_addr, NEW_MANAGER);
        assert_eq!(zdo.nwk().nib().nwk_update_id(), Some(5));

        // Unknown local state adopts, from the original manager.
        let mut fresh = test_zdo_on_channel(None);
        assert_eq!(fresh.nwk().nib().nwk_manager_addr, original_manager);
        let adopted = manager_change(0x75, NEW_MANAGER, 0xC0);
        assert_eq!(nwk_update(&mut fresh, &adopted), Some(code(ZdpStatus::Success)));
        assert_eq!(fresh.nwk().nib().nwk_manager_addr, NEW_MANAGER);
        assert_eq!(fresh.nwk().nib().nwk_update_id(), Some(0xC0));
    }

    // ── Frame-size budget for Mgmt list responses (R22 2.4.4.3.2-4) ──

    /// `Mgmt_Lqi_rsp` lists only the neighbor records that fit one frame.
    #[test]
    #[cfg(any(not(feature = "end-device"), feature = "router"))]
    fn mgmt_lqi_response_carries_only_the_records_that_fit_one_frame() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        let neighbors = assert_ok!(u8::try_from(MAX_NEIGHBORS.min(16)));
        for index in 0..neighbors {
            let address = ShortAddress(0x2000_u16.strict_add(index.into()));
            zdo.nwk_mut().update_neighbor_address(address, neighbor_ieee(index));
        }
        let total = assert_ok!(u8::try_from(zdo.nwk().neighbor_table().len()));
        assert!(total >= 4, "need more neighbors than one frame holds");
        let per_frame = ZDP_MAX_PAYLOAD.strict_sub(1 + MGMT_LIST_HEADER_LEN).div_euclid(NeighborTableRecord::WIRE_SIZE);
        assert_eq!(per_frame, 3);

        for start in [0_u8, 3] {
            zdo.nwk_mut().mac_mut().clear_tx_history();
            handle(&mut zdo, &unicast(MGMT_LQI_REQ, &[0x70, start]));
            let (cluster, body) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Lqi_rsp");
            assert_eq!(cluster, MGMT_LQI_RSP);
            assert!(body.len() <= ZDP_MAX_PAYLOAD);
            assert_eq!(body.get(..4), Some([0x70, code(ZdpStatus::Success), total, start].as_slice()));
            assert_eq!(octet(&body, 4).map(usize::from), Some(per_frame));
            assert_eq!(body.len(), per_frame.strict_mul(NeighborTableRecord::WIRE_SIZE).strict_add(5));
            let first = assert_ok!(NeighborTableRecord::parse(assert_some!(body.get(5..))));
            let expected = assert_some!(zdo.nwk().neighbor_table().iter().nth(start.into()));
            assert_eq!(first.network_addr, expected.network_address);
        }

        // A start index past the end is an empty, well-formed list.
        handle(&mut zdo, &unicast(MGMT_LQI_REQ, &[0x71, 0xF0]));
        let (_, past_end) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(past_end.as_slice(), &[0x71, code(ZdpStatus::Success), total, 0xF0, 0]);
    }

    /// `Mgmt_Bind_rsp` lists only the binding records that fit one frame,
    /// and paging continues where the last frame stopped.
    #[test]
    fn mgmt_bind_response_carries_only_the_records_that_fit_one_frame() {
        let mut zdo = test_zdo();
        for index in 0..6_u8 {
            let entry = BindingEntry::unicast(LOCAL_IEEE, 1, 0x0006, neighbor_ieee(index), 1);
            assert_ok!(zdo.aps_mut().binding_table_mut().add(entry));
        }
        // Two short group records after the unicast ones.
        for group in [0x0101_u16, 0x0102] {
            assert_ok!(zdo.aps_mut().binding_table_mut().add(BindingEntry::group(LOCAL_IEEE, 1, 0x0006, group)));
        }

        handle(&mut zdo, &unicast(MGMT_BIND_REQ, &[0x72, 0]));
        let (cluster, first) = assert_some!(last_zdp_tx(&zdo), "Mgmt_Bind_rsp");
        assert_eq!(cluster, MGMT_BIND_RSP);
        assert!(first.len() <= ZDP_MAX_PAYLOAD);
        // 4 header bytes + 3 × 21-byte unicast records; a 4th would overflow.
        assert_eq!(first.get(..5), Some([0x72, code(ZdpStatus::Success), 8, 0, 3].as_slice()));
        assert_eq!(first.len(), 5 + 3 * 21);

        // Paging continues contiguously: three unicast records plus one
        // 14-byte group record exactly fill the 82-byte budget.
        handle(&mut zdo, &unicast(MGMT_BIND_REQ, &[0x73, 3]));
        let (_, second) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(second.get(..5), Some([0x73, code(ZdpStatus::Success), 8, 3, 4].as_slice()));
        assert_eq!(second.len(), ZDP_MAX_PAYLOAD);
        let rsp = assert_ok!(MgmtBindRsp::parse(assert_some!(second.get(1..))));
        assert_eq!(rsp.binding_table_list.len(), 4);
        handle(&mut zdo, &unicast(MGMT_BIND_REQ, &[0x74, 6]));
        let (_, third) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(third.get(..5), Some([0x74, code(ZdpStatus::Success), 8, 6, 2].as_slice()));
        assert_eq!(third.len(), 5 + 2 * 14);
    }

    // ── Address requests (R22 2.4.3.1.1-2 / 2.4.4.2.1-2) ──────────

    /// A unicast address request with a reserved `RequestType` is answered
    /// `INV_REQUESTTYPE`.
    #[test]
    fn unicast_address_request_with_reserved_request_type_answers_inv_requesttype() {
        let mut zdo = test_zdo();
        let nwk_req = [[0x75_u8].as_slice(), &LOCAL_IEEE, &[0x02, 0]].concat();
        handle(&mut zdo, &unicast(NWK_ADDR_REQ, &nwk_req));
        let (nwk_cluster, nwk_body) = assert_some!(last_zdp_tx(&zdo), "NWK_addr_rsp");
        assert_eq!(nwk_cluster, crate::NWK_ADDR_RSP);
        assert_eq!(octet(&nwk_body, 1), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(nwk_body.len(), ADDR_RSP_FRAME_LEN);

        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x76, 0x7F, 0)));
        let (ieee_cluster, ieee_body) = assert_some!(last_zdp_tx(&zdo), "IEEE_addr_rsp");
        assert_eq!(ieee_cluster, crate::IEEE_ADDR_RSP);
        assert_eq!(octet(&ieee_body, 1), Some(code(ZdpStatus::InvRequestType)));
        assert_eq!(ieee_body.get(2..10), Some(LOCAL_IEEE.as_slice()));

        // Reserved type for an address this node does not own: a broadcast
        // stays silent, a unicast still gets INV_REQUESTTYPE.
        zdo.nwk_mut().mac_mut().clear_tx_history();
        let other = [0x77, 0x21, 0x43, 0x02, 0];
        handle(&mut zdo, &broadcast(IEEE_ADDR_REQ, &other));
        assert_eq!(tx_count(&zdo), 0);
        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &other));
        let (_, other_body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(octet(&other_body, 1), Some(code(ZdpStatus::InvRequestType)));
    }

    /// An end device answers an Extended request with `NumAssocDev = 0`.
    #[test]
    fn extended_address_request_on_an_end_device_reports_zero_associated_devices() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x78, 0x01, 0)));
        let (_, body) = assert_some!(last_zdp_tx(&zdo));
        // NumAssocDev = 0 present; StartIndex and list omitted.
        assert_eq!(body.len(), ADDR_RSP_FRAME_LEN + 1);
        assert_eq!(octet(&body, 1), Some(code(ZdpStatus::Success)));
        assert_eq!(octet(&body, ADDR_RSP_FRAME_LEN), Some(0));
    }

    /// PROTO-01: every address response this node emits must be accepted by
    /// its own parser (R22 Table 2-92). The Extended/no-devices form is 12
    /// octets: `NumAssocDev = 0` without `StartIndex`.
    #[test]
    fn extended_address_responses_round_trip_through_the_parser() {
        let mut zdo = test_zdo();
        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x7D, 0x01, 0)));
        let (_, body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(body.len(), ADDR_RSP_FRAME_LEN + 1);
        let rsp = assert_ok!(IeeeAddrRsp::parse(assert_some!(body.get(1..))), "our own Extended response must parse");
        assert_eq!(rsp.status, ZdpStatus::Success);
        assert_eq!(rsp.nwk_addr, LOCAL_SHORT);
        assert_eq!(rsp.num_assoc_dev, 0);
        assert!(rsp.assoc_dev_list.is_empty());
    }

    /// R22 §2.4.3.1.1: `NumAssocDev` is "the number of entries in the
    /// `NWKAddrAssocDevList` field" of this frame, not the router's total
    /// child count — otherwise a `StartIndex` > 0 fragment is
    /// self-inconsistent.
    #[test]
    #[cfg(feature = "router")]
    fn router_extended_address_response_counts_only_the_listed_entries() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);
        add_confirmed_child(&mut zdo, CHILD_2_SHORT, CHILD_2_IEEE);
        let children = [CHILD_SHORT, CHILD_2_SHORT];
        for start in 0..=2_u8 {
            handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x7E, 0x01, start)));
            let (_, body) = assert_some!(last_zdp_tx(&zdo));
            let listed = body.len().saturating_sub(ADDR_RSP_FRAME_LEN + 2).div_euclid(2);
            assert_eq!(
                octet(&body, ADDR_RSP_FRAME_LEN).map(usize::from),
                Some(listed),
                "StartIndex={start}: NumAssocDev must equal the {listed} listed entries (frame {body:02X?})"
            );
            assert_eq!(octet(&body, ADDR_RSP_FRAME_LEN + 1), Some(start), "StartIndex echoes the requested offset");
            let rsp =
                assert_ok!(IeeeAddrRsp::parse(assert_some!(body.get(1..))), "our own Extended response must parse");
            assert_eq!(rsp.start_index, start);
            assert_eq!(Some(rsp.assoc_dev_list.as_slice()), children.get(usize::from(start)..));
        }
    }

    /// A concentrator reserves room for a source route, so a full child table
    /// does not fit: `NumAssocDev` must advertise only the serialized
    /// entries.
    #[test]
    #[cfg(feature = "router")]
    fn concentrator_extended_address_response_never_advertises_unserialized_children() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        let children = assert_ok!(u8::try_from(MAX_NEIGHBORS));
        zdo.nwk_mut().nib_mut().max_children = children;
        for index in 0..children {
            let mut ieee = CHILD_IEEE;
            if let Some(last) = ieee.last_mut() {
                *last = index;
            }
            // Restored children are already `Relationship::Child`; skipping the
            // keepalive poll keeps the mock MAC's 16-entry history in bounds.
            let short = ShortAddress(0x5000_u16.strict_add(index.into()));
            assert!(zdo.nwk_mut().restore_child(ieee, short, false, true, false, 8));
        }
        zdo.nwk_mut().start_concentrator(ConcentratorType::LowRam, 0, 0);
        let fits =
            ZDP_MAX_PAYLOAD.strict_sub(ZDP_SOURCE_ROUTE_RESERVE).strict_sub(ADDR_RSP_FRAME_LEN + 2).div_euclid(2);
        assert!(fits < usize::from(children), "the table must overflow one frame");

        let mut start = 0_u8;
        while start < children {
            handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x7F, 0x01, start)));
            let (_, body) = assert_some!(last_zdp_tx(&zdo));
            let rsp =
                assert_ok!(IeeeAddrRsp::parse(assert_some!(body.get(1..))), "our own Extended response must parse");
            let expected = fits.min(usize::from(children.strict_sub(start)));
            assert_eq!(usize::from(rsp.num_assoc_dev), expected);
            assert_eq!(rsp.assoc_dev_list.len(), expected);
            assert_eq!(body.len(), expected.strict_mul(2).strict_add(ADDR_RSP_FRAME_LEN + 2));
            assert_eq!(rsp.assoc_dev_list.first(), Some(&ShortAddress(0x5000_u16.strict_add(start.into()))));
            start = start.strict_add(assert_ok!(u8::try_from(expected)));
        }

        // Past the end of a non-empty table: NumAssocDev = 0, StartIndex kept.
        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x80, 0x01, children)));
        let (_, past_end) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(past_end.get(ADDR_RSP_FRAME_LEN..), Some([0, children].as_slice()));
        let rsp = assert_ok!(IeeeAddrRsp::parse(assert_some!(past_end.get(1..))));
        assert!(rsp.assoc_dev_list.is_empty());
    }

    /// Descriptor requests are answered for the NIB's address, not for the
    /// cached ZDO copy.
    #[test]
    fn descriptor_requests_follow_the_live_nib_address() {
        let mut zdo = test_zdo();
        // Address-conflict resolution changed the NIB address; the cached
        // ZDO copy is stale.
        zdo.nwk_mut().nib_mut().network_address = ShortAddress(0x2468);
        handle(&mut zdo, &unicast(NODE_DESC_REQ, &[0x79, 0x68, 0x24]));
        let (_, body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(body.get(..4), Some([0x79, code(ZdpStatus::Success), 0x68, 0x24].as_slice()));
    }

    /// A router answers address requests for its end-device children.
    #[test]
    #[cfg(feature = "router")]
    fn router_answers_address_requests_for_its_end_device_children() {
        let mut zdo = test_zdo_for(DeviceType::Router);
        add_confirmed_child(&mut zdo, CHILD_SHORT, CHILD_IEEE);
        add_confirmed_child(&mut zdo, CHILD_2_SHORT, CHILD_2_IEEE);

        let nwk_req = [[0x7A_u8].as_slice(), &CHILD_IEEE, &[0, 0]].concat();
        handle(&mut zdo, &broadcast(NWK_ADDR_REQ, &nwk_req));
        let (cluster, child) = assert_some!(last_zdp_tx(&zdo), "answered for the child");
        assert_eq!(cluster, crate::NWK_ADDR_RSP);
        assert_eq!(octet(&child, 1), Some(code(ZdpStatus::Success)));
        assert_eq!(child.get(2..10), Some(CHILD_IEEE.as_slice()));
        assert_eq!(child.get(10..12), Some(short_bytes(CHILD_SHORT).as_slice()));

        // Extended request for the router itself lists its children.
        handle(&mut zdo, &unicast(IEEE_ADDR_REQ, &ieee_addr_payload(0x7B, 0x01, 1)));
        let (_, own) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(octet(&own, 1), Some(code(ZdpStatus::Success)));
        assert_eq!(octet(&own, ADDR_RSP_FRAME_LEN), Some(1), "NumAssocDev counts the one listed entry");
        assert_eq!(octet(&own, ADDR_RSP_FRAME_LEN + 1), Some(1), "StartIndex");
        assert_eq!(own.len(), ADDR_RSP_FRAME_LEN + 2 + 2);
    }

    // ── Bind/Unbind validation (R22 2.4.3.2.2-3) ──────────────────

    /// A reserved `DstAddrMode` is answered `NOT_SUPPORTED`.
    #[test]
    fn bind_and_unbind_with_a_reserved_dst_addr_mode_answer_not_supported() {
        let mut zdo = test_zdo();
        // TSN | SrcAddress | SrcEndp | ClusterId | DstAddrMode (reserved) | ...
        let payload = [[0x7D_u8].as_slice(), &LOCAL_IEEE, &[1, 0, 0, 0x02], &[0; 9]].concat();
        for cluster in [BIND_REQ, UNBIND_REQ] {
            assert_eq!(bind_status(&mut zdo, cluster, &payload), Some(code(ZdpStatus::NotSupported)));
        }
        assert!(zdo.aps().binding_table().is_empty());
    }

    /// A binding request for another source, or with an invalid endpoint,
    /// is refused.
    #[test]
    fn bind_rejects_foreign_source_and_invalid_endpoints() {
        let mut zdo = test_zdo();
        let unicast_dst = |dst_endpoint| BindTarget::Unicast { dst_addr: [0x42; 8], dst_endpoint };
        for cluster in [BIND_REQ, UNBIND_REQ] {
            let foreign = assert_some!(bind_payload([0x99; 8], 1, unicast_dst(1)));
            assert_eq!(bind_status(&mut zdo, cluster, &foreign), Some(code(ZdpStatus::NotSupported)));
            for (src_ep, dst) in [
                (0x00, unicast_dst(1)),
                (0xFF, BindTarget::Group(0x0001)),
                (1, unicast_dst(0x00)),
                (1, unicast_dst(0xFF)),
            ] {
                let payload = assert_some!(bind_payload(LOCAL_IEEE, src_ep, dst));
                assert_eq!(bind_status(&mut zdo, cluster, &payload), Some(code(ZdpStatus::InvalidEp)));
            }
        }
        assert!(zdo.aps().binding_table().is_empty());
    }

    /// A full binding table is reported with the R22 `TABLE_FULL` status.
    #[test]
    fn bind_table_full_uses_the_r22_table_full_status() {
        assert_eq!(code(ZdpStatus::TableFull), 0x8C);
        assert_eq!(ZdpStatus::from_u8(0x8C), Some(ZdpStatus::TableFull));
        assert_eq!(ZdpStatus::from_u8(0x87), None);
        let mut zdo = test_zdo();
        let mut group = 0_u16;
        while zdo.aps_mut().binding_table_mut().add(BindingEntry::group(LOCAL_IEEE, 1, 0x0006, group)).is_ok() {
            group = group.strict_add(1);
        }
        let payload = assert_some!(bind_payload(LOCAL_IEEE, 1, BindTarget::Group(0xFFF0)));
        assert_eq!(bind_status(&mut zdo, BIND_REQ, &payload), Some(code(ZdpStatus::TableFull)));
    }

    /// A repeated `Bind_req` succeeds and keeps one entry.
    #[test]
    fn repeated_bind_req_succeeds_without_duplicating_the_entry() {
        let mut zdo = test_zdo();
        let target = BindTarget::Unicast { dst_addr: [0x42; 8], dst_endpoint: 1 };
        let payload = assert_some!(bind_payload(LOCAL_IEEE, 1, target));
        for _ in 0..2_u8 {
            assert_eq!(bind_status(&mut zdo, BIND_REQ, &payload), Some(code(ZdpStatus::Success)));
        }
        assert_eq!(zdo.aps().binding_table().len(), 1);
    }

    // ── Client request slots (finding: legacy requests leaked slots) ──

    /// The blocking client requests release their slot whatever the outcome.
    #[test]
    #[expect(deprecated, reason = "covers the deprecated blocking `Active_EP_req` and `Match_Desc_req` clients")]
    fn legacy_client_requests_never_leak_pending_slots() {
        let mut zdo = test_zdo();
        let entry = BindingEntry::unicast(LOCAL_IEEE, 1, 0x0006, [0x42; 8], 2);
        for _ in 0..MAX_PENDING_ZDP.strict_mul(2) {
            assert_eq!(block_on(zdo.bind_req(PARENT, &entry)), Ok(()));
            assert_eq!(block_on(zdo.unbind_req(PARENT, &entry)), Ok(()));
            assert_eq!(block_on(zdo.active_ep_req(PARENT)), Err(ZdpStatus::Timeout));
            assert_eq!(block_on(zdo.match_desc_req(PARENT, 0x0104, &[0x0006], &[])), Err(ZdpStatus::Timeout));
        }
        assert_eq!(zdo.pending_count(), 0);

        // A send failure also releases the slot.
        zdo.nwk_mut().mac_mut().set_tx_failures(100);
        assert_eq!(block_on(zdo.start_active_ep_req(PARENT)).ok(), None);
        zdo.nwk_mut().mac_mut().set_tx_failures(0);
        assert_eq!(zdo.pending_count(), 0);
    }

    /// `Bind_req` carries all R22 fields, and an `Unbind_rsp` reaches the
    /// waiting client.
    #[test]
    fn bind_req_sends_the_complete_r22_payload() {
        let mut zdo = test_zdo();
        let entry = BindingEntry::unicast(LOCAL_IEEE, 1, 0x0006, [0x42; 8], 2);
        assert_eq!(block_on(zdo.bind_req(PARENT, &entry)), Ok(()));
        let (bind_cluster, bind_body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(bind_cluster, BIND_REQ);
        assert_eq!(bind_body.len(), 1 + 21);
        let parsed = assert_ok!(BindReq::parse(assert_some!(bind_body.get(1..))));
        assert_eq!(parsed.src_addr, LOCAL_IEEE);
        assert_eq!(parsed.dst, BindTarget::Unicast { dst_addr: [0x42; 8], dst_endpoint: 2 });

        let (slot, tsn) = assert_ok!(block_on(zdo.start_unbind_req(PARENT, &parsed)));
        let (unbind_cluster, unbind_body) = assert_some!(last_zdp_tx(&zdo));
        assert_eq!(unbind_cluster, UNBIND_REQ);
        assert_eq!(octet(&unbind_body, 0), Some(tsn));
        handle(&mut zdo, &unicast(UNBIND_RSP, &[tsn, code(ZdpStatus::NoEntry)]));
        let response = assert_some!(zdo.take_response(slot));
        assert_eq!(response.as_slice(), &[code(ZdpStatus::NoEntry)]);
        assert_eq!(zdo.pending_count(), 0);
    }

    /// A unicast client request takes its response only from the device it
    /// asked.
    #[test]
    fn unicast_request_only_accepts_a_response_from_its_destination() {
        let mut zdo = test_zdo();
        let slot = assert_ok!(block_on(zdo.start_node_desc_req(PARENT)));
        let tsn = assert_some!(zdo.pending_tsn(slot));
        let payload = [tsn, 0x81, 0, 0];
        let mut spoofed = unicast(NODE_DESC_RSP, &payload);
        spoofed.src_address = ApsAddress::Short(ShortAddress(0x5555));
        handle(&mut zdo, &spoofed);
        assert!(zdo.take_response(slot).is_none());
        assert!(!zdo.deliver_client_response(&spoofed));

        let genuine = unicast(NODE_DESC_RSP, &payload);
        assert!(zdo.deliver_client_response(&genuine));
        assert!(zdo.take_response(slot).is_some());

        // Broadcast discovery accepts any responder; resets drop everything.
        let (broadcast_slot, _) = assert_ok!(block_on(zdo.start_ieee_addr_req(ShortAddress::BROADCAST)));
        assert_eq!(zdo.pending_count(), 1);
        zdo.cancel_all_pending();
        assert_eq!(zdo.pending_count(), 0);
        assert_eq!(zdo.pending_tsn(broadcast_slot), None);
    }

    /// The first TSN differs between devices.
    #[test]
    fn initial_transaction_sequence_number_is_seeded_per_device() {
        let seq_for = |ieee: [u8; 8]| {
            let nwk = NwkLayer::new(MockMac::new(ieee), DeviceType::EndDevice);
            let mut zdo = ZdoLayer::new(ApsLayer::new(nwk));
            zdo.nwk_mut().nib_mut().ieee_address = ieee;
            zdo.next_seq()
        };
        let seeds: StdVec<u8> = [[1_u8; 8], [2; 8], [3; 8], [4; 8]].into_iter().map(seq_for).collect();
        let first = assert_some!(seeds.first());
        assert!(seeds.iter().any(|seq| seq != first));
    }

    /// Host-registered endpoints (`host-passthrough`) are served like the
    /// compile-time ones: `Active_EP`, `Simple_Desc` and `Match_Desc` see an
    /// added endpoint, and no longer see a removed one.
    #[test]
    #[cfg(feature = "host-passthrough")]
    fn host_registered_endpoints_are_served_by_the_zdo_server() {
        let mut zdo = test_zdo();
        let host = SimpleDescriptor {
            device_id:       0x0005,
            device_version:  1,
            endpoint:        9,
            input_clusters:  iter::once(0x0006_u16).collect(),
            output_clusters: Vec::new(),
            profile_id:      0x0104,
        };
        assert_eq!(zdo.upsert_endpoint(host), Ok(None));

        let [low, high] = short_bytes(LOCAL_SHORT);
        handle(&mut zdo, &unicast(ACTIVE_EP_REQ, &[0x31, low, high]));
        let (active_cluster, active) = assert_some!(last_zdp_tx(&zdo), "Active_EP_rsp");
        assert_eq!(active_cluster, ACTIVE_EP_RSP);
        assert_eq!(active.as_slice(), &[0x31, 0, low, high, 2, 1, 9]);

        let payload = match_desc_payload(0x32, ShortAddress::BROADCAST, 0x0104, 0x0006);
        handle(&mut zdo, &broadcast(MATCH_DESC_REQ, &payload));
        let (match_cluster, matched) = assert_some!(last_zdp_tx(&zdo), "Match_Desc_rsp");
        assert_eq!(match_cluster, MATCH_DESC_RSP);
        assert_eq!((octet(&matched, 1), octet(&matched, 4), octet(&matched, 5)), (Some(0), Some(1), Some(9)));

        handle(&mut zdo, &unicast(SIMPLE_DESC_REQ, &[0x33, low, high, 9]));
        let (simple_cluster, simple) = assert_some!(last_zdp_tx(&zdo), "Simple_Desc_rsp");
        assert_eq!(simple_cluster, SIMPLE_DESC_RSP);
        assert_eq!((octet(&simple, 1), octet(&simple, 5)), (Some(code(ZdpStatus::Success)), Some(9)));

        assert!(zdo.unregister_endpoint(9).is_some());
        handle(&mut zdo, &unicast(SIMPLE_DESC_REQ, &[0x34, low, high, 9]));
        let (_, removed) = assert_some!(last_zdp_tx(&zdo), "Simple_Desc_rsp");
        assert_eq!(octet(&removed, 1), Some(code(ZdpStatus::NotActive)));
    }
}
