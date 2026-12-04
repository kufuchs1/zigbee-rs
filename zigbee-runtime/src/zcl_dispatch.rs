//! Synchronous, `MacDriver`-independent local ZCL command dispatch.
//!
//! `ZigbeeDevice::process_incoming` is generic over the `M: MacDriver` radio
//! backend and is an `async fn`, so every byte of code inlined into it is
//! monomorphised into a large per-backend async state machine. The local
//! application-endpoint ZCL work — ZCL frame parse, foundation command
//! dispatch (Read/Write/Configure Reporting/Discover/…), cluster-specific
//! command handling, reporting configuration, the Groups → APS bridge and the
//! Finding & Binding Identify Query collection — is entirely *synchronous*: it
//! only mutates cluster/runtime-local state and enqueues responses into the
//! shared pending-response queue that the async layer already drains in
//! `flush_pending_responses`.
//!
//! This module hoists that synchronous engine out of the async, generic
//! receive path into a plain function that borrows only runtime-local,
//! `M`-independent state ([`LocalZclCtx`]). The two side effects that *do*
//! touch `M`-generic layer state — APS group-table updates and the F&B
//! Identify response list, both owned by the APS/BDB layers reachable only
//! through `ZigbeeDevice<M, _>` — are returned as a small
//! [`LocalZclOutcome`] action set for the async caller to apply. Nothing here
//! awaits, allocates, or is generic over `M`, so the ZCL engine is compiled
//! once instead of once per radio backend.

use crate::{
    ClusterRef,
    EndpointConfig,
    EndpointIdentifyCluster,
    PENDING_ZCL_DATA_CAP,
    PendingZclResponse,
    event_loop::StackEvent,
    remote_reporting::{RecordOutcome, RemoteReportingState},
    zcl_wire,
};
#[cfg(any(feature = "groups", test))]
use zigbee_aps::group::GroupTable;
use zigbee_types::ShortAddress;
use zigbee_zcl::{
    ClusterDirection,
    ClusterId,
    CommandId,
    ZclStatus,
    clusters::{
        Cluster,
        basic::{BasicCluster, CMD_RESET_TO_FACTORY_DEFAULTS},
        identify::{CMD_IDENTIFY_QUERY, CMD_IDENTIFY_QUERY_RESPONSE},
    },
    data_types::is_data_type_enabled,
    foundation::{
        FoundationCommandId,
        discover::{self, DiscoverAttributesRequest, DiscoverCommandsRequest},
        read_attributes::{self, ReadAttributesRequest},
        reporting::{
            ReadReportingConfigRecord,
            ReadReportingConfigRequest,
            ReadReportingConfigResponse,
            ReadReportingConfigResponseRecord,
            ReportDirection,
            ReportingConfig,
            ReportingEngine,
        },
        write_attributes::{self, WriteAttributesRequest},
    },
    frame::{MAX_ZCL_PAYLOAD, ZclFrame, ZclFrameHeader, ZclFrameType},
};
#[cfg(any(feature = "groups", test))]
use zigbee_zcl::{
    clusters::{groups, identify::ATTR_IDENTIFY_TIME},
    data_types::ZclValue,
};

/// Capacity of a cluster-specific command response payload.
///
/// Fixed by the [`Cluster::handle_command`] return type
/// (`heapless::Vec<u8, 64>`); [`ClusterCommandResult`] reuses this const, and
/// `run_cluster_command` returns what the cluster handed back as that type,
/// so the two must stay equal (a wider `handle_command` return would fail to
/// type-check here, not silently grow).
const CLUSTER_RESPONSE_PAYLOAD_CAP: usize = 64;

/// Maximum ZCL header length of a cluster-specific response frame. Such frames
/// are built with [`ZclFrame::new_cluster_specific`], which never sets a
/// manufacturer code, so the header is frame-control + sequence + command = 3
/// bytes.
const CLUSTER_RESPONSE_HEADER_LEN: usize = 3;

// Proof that a cluster-specific response can never overflow a queued
// `PendingZclResponse`, so the drop-on-overflow branch of the shared
// `queue_frame` is unreachable for that path. Because the frame provably fits,
// no overflow ever occurs and the response is always queued whole. A future
// capacity bump on either side turns this into a compile error instead of
// silently changing behavior for larger cluster payloads. Locked at runtime by
// `cluster_specific_max_response_is_queued_whole`.
const _: () = assert!(
    CLUSTER_RESPONSE_HEADER_LEN + CLUSTER_RESPONSE_PAYLOAD_CAP <= PENDING_ZCL_DATA_CAP,
    "a cluster-specific response must fit a queued response"
);

/// Payload budget of a locally generated global response frame.
///
/// Responses are never manufacturer specific, so their header is
/// frame-control + sequence + command = 3 bytes. Record-structured responses
/// (Read Attributes, Read Reporting Configuration) are built against this
/// budget with whole records only, so they are never truncated mid-record
/// and never dropped for size (see [`crate::zcl_wire`]).
const GLOBAL_RESPONSE_PAYLOAD_CAP: usize = PENDING_ZCL_DATA_CAP - 3;

/// What a cluster-specific command handler hands back: the response payload,
/// or the status of a rejected command.
type ClusterCommandResult = Result<heapless::Vec<u8, CLUSTER_RESPONSE_PAYLOAD_CAP>, ZclStatus>;

/// Result of applying a validated Configure Reporting command.
struct ConfigureReportingOutcome {
    /// Every record was a Send-direction record.
    all_send:      bool,
    /// Every record was accepted.
    all_succeeded: bool,
    /// Length of the Configure Reporting Response payload in `zcl_scratch`.
    response_len:  usize,
}

/// An APS group-table mutation requested by a Groups cluster command.
///
/// The Groups cluster's own state is synced synchronously inside the
/// dispatcher (it lives in the `ClusterRef` slice), but the mirrored APS group
/// table is owned by the `M`-generic APS layer, so the concrete request is
/// bubbled up for the async caller to apply through `apsme_*`.
#[cfg(any(feature = "groups", test))]
pub enum GroupTableAction {
    /// Add the endpoint to the group.
    Add {
        /// The local endpoint.
        endpoint: u8,
        /// The group address.
        group:    u16,
    },
    /// Remove the endpoint from the group.
    Remove {
        /// The local endpoint.
        endpoint: u8,
        /// The group address.
        group:    u16,
    },
    /// Remove the endpoint from every group.
    RemoveAll {
        /// The local endpoint.
        endpoint: u8,
    },
}

/// The clusters a local ZCL command can be addressed to.
pub struct LocalClusters<'state, 'clusters> {
    /// The application's clusters, each on its endpoint.
    pub application: &'state mut [ClusterRef<'clusters>],
    /// The Basic cluster the runtime hosts for every endpoint.
    pub basic:       &'state mut BasicCluster,
    /// The Identify cluster the runtime hosts on each endpoint.
    pub identify:    &'state mut [EndpointIdentifyCluster],
}

/// Borrowed, `M`-independent runtime state needed to dispatch a local ZCL
/// command and enqueue its response.
///
/// Every field is a plain runtime-local resource (endpoint config, standard
/// clusters, application clusters, the reporting engine, the pending-response
/// queue and a serialization scratch buffer) — none of them mention the radio
/// backend, so the dispatcher built on top compiles once regardless of `M`.
pub struct LocalZclCtx<'state, 'clusters, const N: usize> {
    /// The standard and application clusters.
    clusters:          LocalClusters<'state, 'clusters>,
    /// The configured application endpoints.
    endpoints:         &'state [EndpointConfig],
    /// The APS group-table change a Groups command asked for.
    #[cfg(any(feature = "groups", test))]
    group_action:      Option<GroupTableAction>,
    /// APS group table: the group membership Scenes commands are checked
    /// against (ZCL r8 §3.7.2.4).
    #[cfg(any(feature = "groups", test))]
    group_table:       Option<&'state GroupTable>,
    /// The queue the responses go to.
    pending_responses: &'state mut heapless::Vec<PendingZclResponse, N>,
    /// Interview record of clusters a remote client configured in full.
    ///
    /// Held next to, and kept strictly distinct from, `reporting`: the engine
    /// also contains the product's own default configurations.
    remote_reporting:  &'state mut RemoteReportingState,
    /// The reporting engine the Configure Reporting commands configure.
    reporting:         &'state mut ReportingEngine,
    /// IEEE address of the sender when known: a Zone Enroll Response is only
    /// accepted from the zone's CIE (ZCL r8 §8.2.2.3.1).
    src_ieee:          Option<u64>,
    /// `false` when the frame arrived groupcast or broadcast (NWK broadcast
    /// address or APS group delivery). ZCL r8 §2.5.12.2 restricts Default
    /// Response to unicast commands, and the Groups cluster (§3.6.2.3)
    /// suppresses its responses to groupcast/broadcast requests.
    unicast:           bool,
    /// Serialization scratch for the response payloads.
    zcl_scratch:       &'state mut [u8; 253],
}

impl<'state, 'clusters, const N: usize> LocalZclCtx<'state, 'clusters, N> {
    /// The Groups → APS group-table change of an Add Group If Identifying
    /// command: the group is added only while the endpoint's Identify cluster
    /// identifies (`IdentifyTime` > 0).
    #[cfg(any(feature = "groups", test))]
    fn add_group_if_identifying(&mut self, endpoint: u8, group: u16) -> Option<GroupTableAction> {
        let identifying = self
            .with_cluster(endpoint, ClusterId::IDENTIFY, |cluster| {
                cluster
                    .attributes()
                    .get(ATTR_IDENTIFY_TIME)
                    .is_some_and(|value| matches!(*value, ZclValue::U16(time) if time > 0))
            })
            .unwrap_or(false);
        if !identifying {
            return None;
        }
        // Add to the GroupsCluster internal list via CMD_ADD_GROUP (the
        // cluster's handle_command for 0x05 is a no-op), and mirror it into
        // the APS group table only if the cluster took it.
        let add_payload = group.to_le_bytes();
        let added = self
            .with_cluster_mut(endpoint, ClusterId::GROUPS, |cluster| {
                cluster.handle_command(groups::CMD_ADD_GROUP, &add_payload)
            })
            .and_then(Result::ok)
            .and_then(|response| response.first().copied())
            .map(ZclStatus::from_u8);
        matches!(added, Some(ZclStatus::Success | ZclStatus::DuplicateExists))
            .then_some(GroupTableAction::Add { endpoint, group })
    }

    /// Answer a client-to-server cluster-specific command: with the cluster's
    /// response when it produced one, otherwise with a Default Response.
    fn answer_cluster_command(
        &mut self,
        rx: &Received,
        handled: bool,
        status: ZclStatus,
        response: Option<heapless::Vec<u8, CLUSTER_RESPONSE_PAYLOAD_CAP>>,
    ) {
        // Groups cluster commands received groupcast/broadcast are not
        // answered (ZCL r8 §3.6.2.3).
        if !self.unicast && rx.cluster_id == ClusterId::GROUPS.0 {
            return;
        }
        match response {
            Some(payload) => queue_cluster_response(self.pending_responses, rx, &payload),
            // Only send Default Response for clusters we handle in
            // ClusterRef. Unmatched clusters (e.g. OTA 0x0019) are
            // app-handled — don't send spurious Default Responses that
            // confuse the coordinator. An error status is reported even when
            // the sender set the Disable Default Response bit (ZCL r8
            // §2.5.12.2).
            None if handled => self.queue_default_response_for(rx, status),
            None => {},
        }
    }

    /// The application cluster `cluster_id` on `endpoint`.
    fn application_cluster(&self, endpoint: u8, cluster_id: ClusterId) -> Option<&dyn Cluster> {
        let cluster = self
            .clusters
            .application
            .iter()
            .find(|cluster| cluster.endpoint == endpoint && cluster.cluster.cluster_id() == cluster_id)?;
        Some(&*cluster.cluster)
    }

    /// Apply every record of an already validated Configure Reporting
    /// payload and write the Configure Reporting Response payload into
    /// `zcl_scratch`.
    ///
    /// The per-record rules are those of [`Self::configure_record_status`].
    #[inline(never)]
    fn apply_configure_reporting(&mut self, dst_ep: u8, cluster_id: u16, payload: &[u8]) -> ConfigureReportingOutcome {
        let mut outcome = ConfigureReportingOutcome { all_send: true, all_succeeded: true, response_len: 0 };
        let mut cursor = 0_usize;
        while cursor < payload.len() {
            let Some(cfg) = zcl_wire::parse_configure_reporting_record(payload, &mut cursor) else {
                // Unreachable: the caller validated the whole payload.
                outcome.all_succeeded = false;
                break;
            };
            if cfg.direction == ReportDirection::Receive {
                outcome.all_send = false;
            }
            let status = self.configure_record_status(dst_ep, cluster_id, &cfg);
            if status != ZclStatus::Success {
                outcome.all_succeeded = false;
                let [id_low, id_high] = cfg.attribute_id.0.to_le_bytes();
                let record = [u8::from(status), u8::from(cfg.direction), id_low, id_high];
                // A record is at least 5 bytes (Receive) and a ZCL payload at
                // most `MAX_ZCL_PAYLOAD`, so the failed-record list (4 bytes
                // each) always fits the 253-byte scratch; bound it anyway.
                if let Some(end) = outcome.response_len.checked_add(record.len())
                    && let Some(slot) = self.zcl_scratch.get_mut(outcome.response_len..end)
                {
                    slot.copy_from_slice(&record);
                    outcome.response_len = end;
                }
            }
        }
        if outcome.response_len == 0 {
            self.zcl_scratch[0] = u8::from(ZclStatus::Success);
            outcome.response_len = 1;
        }
        outcome
    }

    /// Apply one Configure Reporting record and return its status.
    ///
    /// Per-record rules (ZCL r8 §2.5.7.1 / §2.5.8.1):
    /// * unknown attribute → `UNSUPPORTED_ATTRIBUTE`;
    /// * disabled or mismatched data type → `INVALID_DATA_TYPE`;
    /// * attribute not reportable → `UNREPORTABLE_ATTRIBUTE`;
    /// * minimum interval above a finite maximum (`max` not 0x0000 and not
    ///   0xFFFF) → `INVALID_VALUE`;
    /// * maximum interval 0xFFFF stops reporting the attribute. An existing
    ///   configuration is replaced by the disabled one (the reporting engine
    ///   never reports it automatically); when none exists nothing is stored,
    ///   so a "stop reporting" request can never fail for table capacity.
    fn configure_record_status(&mut self, dst_ep: u8, cluster_id: u16, cfg: &ReportingConfig) -> ZclStatus {
        if !is_data_type_enabled(cfg.data_type) {
            return ZclStatus::InvalidDataType;
        }
        let Some((access, attribute_type)) = self
            .with_cluster(dst_ep, ClusterId(cluster_id), |cluster| {
                cluster.attributes().find(cfg.attribute_id).map(|definition| (definition.access, definition.data_type))
            })
            .flatten()
        else {
            return ZclStatus::UnsupportedAttribute;
        };
        if cfg.direction == ReportDirection::Send {
            if cfg.data_type != attribute_type {
                return ZclStatus::InvalidDataType;
            }
            if !access.is_reportable() {
                return ZclStatus::UnreportableAttribute;
            }
            let finite_max = cfg.max_interval != 0x0000 && cfg.max_interval != 0xFFFF;
            if finite_max && cfg.min_interval > cfg.max_interval {
                return ZclStatus::InvalidValue;
            }
            if cfg.max_interval == 0xFFFF
                && self.reporting.get_config(dst_ep, cluster_id, cfg.direction, cfg.attribute_id).is_none()
            {
                return ZclStatus::Success;
            }
        }
        match self.reporting.configure_for_cluster(dst_ep, cluster_id, cfg.clone()) {
            Ok(()) => ZclStatus::Success,
            Err(status) => status,
        }
    }

    /// Run the synchronous local ZCL engine and package its outcome.
    ///
    /// `#[inline(never)]`: keeping this out of `process_incoming`'s async
    /// state machine is the whole point of the split. Inlined back, the ZCL
    /// engine bloats the ~40 KB receive future and is optimised as one
    /// oversized function; as a standalone, non-generic function it is compiled
    /// and optimised once regardless of the `MacDriver` backend, and the async
    /// receive future shrinks substantially (measured −15 KB on TLSR8258).
    #[inline(never)]
    pub(crate) fn dispatch(
        mut self,
        dst_ep: u8,
        src_endpoint: u8,
        cluster_id: u16,
        src_addr: u16,
        payload: &[u8],
    ) -> LocalZclOutcome {
        let event = self.dispatch_frame(dst_ep, src_endpoint, cluster_id, src_addr, payload);
        LocalZclOutcome {
            event,
            #[cfg(any(feature = "groups", test))]
            group_action: self.group_action,
        }
    }

    /// Run a cluster-specific command on the addressed cluster and answer it.
    fn dispatch_cluster_command(&mut self, rx: &Received) -> StackEvent {
        if rx.frame.header.direction() == ClusterDirection::ServerToClient {
            return rx.event(ZclFrameType::ClusterSpecific);
        }
        let result = self.run_cluster_command(rx);
        // Groups cluster → APS group table bridge.
        #[cfg(any(feature = "groups", test))]
        if rx.cluster_id == ClusterId::GROUPS.0
            && let Some(outcome) = result.as_ref()
        {
            self.group_action = self.group_table_action(rx, outcome);
        }
        let handled = result.is_some();
        let (status, response) = match result {
            Some(Ok(payload)) => (ZclStatus::Success, (!payload.is_empty()).then_some(payload)),
            Some(Err(status)) => (status, None),
            None => (ZclStatus::Success, None),
        };
        self.answer_cluster_command(rx, handled, status, response);

        // Basic cluster factory reset → distinct event
        if rx.cluster_id == ClusterId::BASIC.0
            && rx.frame.header.command_id == CMD_RESET_TO_FACTORY_DEFAULTS
            && handled
            && status == ZclStatus::Success
        {
            self.reset_zcl_to_factory_defaults();
            return StackEvent::BasicResetToFactoryDefaults;
        }
        rx.event(ZclFrameType::ClusterSpecific)
    }

    /// Parse the ZCL frame addressed to `dst_ep` and dispatch it.
    ///
    /// `None` when the frame does not parse, or is a manufacturer-specific
    /// frame, which carries no standard meaning.
    fn dispatch_frame(
        &mut self,
        dst_ep: u8,
        src_endpoint: u8,
        cluster_id: u16,
        src_addr: u16,
        payload: &[u8],
    ) -> Option<StackEvent> {
        // Application endpoint — parse ZCL frame
        log::info!(
            "[Runtime] ZCL frame: ep={} cluster=0x{:04X} from 0x{:04X} len={}",
            dst_ep,
            cluster_id,
            src_addr,
            payload.len()
        );
        let Ok(frame) = ZclFrame::parse(payload) else {
            log::warn!("[Runtime] Failed to parse ZCL frame on ep {dst_ep}");
            return None;
        };
        let rx = Received { cluster_id, dst_ep, frame, src_addr, src_endpoint };

        // Manufacturer-specific commands (ZCL r8 §2.4.1.1.3). No manufacturer
        // extension is registered with the runtime, so such a frame must not
        // be interpreted as the standard command sharing its id (its payload
        // and attribute space belong to the manufacturer). Answer with the
        // dedicated UNSUP_MANUF_* status — always, since it is an error — and
        // change no state. No event is raised: the frame carries no standard
        // meaning an application could act on.
        if let Some(status) = rx.frame.header.manufacturer_specific_unsupported_status() {
            self.queue_default_response_for(&rx, status);
            return None;
        }
        Some(if rx.frame.header.frame_type() == ZclFrameType::ClusterSpecific {
            self.dispatch_cluster_command(&rx)
        } else {
            self.dispatch_global(&rx)
        })
    }

    /// Dispatch a foundation (global) command.
    fn dispatch_global(&mut self, rx: &Received) -> StackEvent {
        let client_to_server = rx.frame.header.direction() == ClusterDirection::ClientToServer;
        match FoundationCommandId::from_u8(rx.cmd_id()) {
            // An incoming report from a remote.
            Some(FoundationCommandId::ReportAttributes) => StackEvent::AttributeReport {
                src_addr:   rx.src_addr,
                endpoint:   rx.dst_ep,
                cluster_id: rx.cluster_id,
                attr_id:    rx.frame.payload.first_chunk().map_or(0, |id| u16::from_le_bytes(*id)),
            },
            // A Default Response received from a remote.
            Some(FoundationCommandId::DefaultResponse) => {
                let [command_id, status] = rx.frame.payload.first_chunk::<2>().copied().unwrap_or_default();
                log::debug!(
                    "[Runtime] Default Response for cmd 0x{command_id:02X} status=0x{status:02X} from 0x{:04X}",
                    rx.src_addr
                );
                StackEvent::DefaultResponse {
                    src_addr: rx.src_addr,
                    endpoint: rx.dst_ep,
                    cluster_id: rx.cluster_id,
                    command_id,
                    status,
                }
            },
            Some(FoundationCommandId::ConfigureReporting) if client_to_server => self.handle_configure_reporting(rx),
            command => {
                self.handle_foundation_request(rx, command, client_to_server);
                rx.event(ZclFrameType::Global)
            },
        }
    }

    /// Whether `endpoint` is configured with the client cluster `cluster_id`.
    fn endpoint_has_client_cluster(&self, endpoint: u8, cluster_id: ClusterId) -> bool {
        self.endpoints
            .iter()
            .any(|configured| configured.endpoint == endpoint && configured.client_clusters.contains(&cluster_id))
    }

    /// Whether `endpoint` is configured with the server cluster `cluster_id`.
    fn endpoint_has_server_cluster(&self, endpoint: u8, cluster_id: ClusterId) -> bool {
        self.endpoints
            .iter()
            .any(|configured| configured.endpoint == endpoint && configured.server_clusters.contains(&cluster_id))
    }

    /// The Groups → APS group-table change a Groups command asks for.
    ///
    /// The APS group table mirrors the Groups cluster's membership, so it
    /// changes only when the cluster actually holds (Add: `SUCCESS`, or
    /// `DUPLICATE_EXISTS` for an already-present group) or no longer holds
    /// (Remove: `SUCCESS`, or `NOT_FOUND`) the group. A rejected command —
    /// malformed, or `INSUFFICIENT_SPACE` because the cluster table is full —
    /// must not make APS deliver a group the cluster does not have.
    ///
    /// `GroupsCluster::take_action()` cannot be reached through the trait
    /// object, so the action is inferred from the ZCL command directly.
    #[cfg(any(feature = "groups", test))]
    fn group_table_action(&mut self, rx: &Received, result: &ClusterCommandResult) -> Option<GroupTableAction> {
        let cluster_ok = match result.as_ref() {
            Ok(_) => true,
            Err(status) => *status == ZclStatus::Success,
        };
        // Status carried by a Groups Add/Remove response (byte 0).
        let response_status =
            result.as_ref().ok().and_then(|response| response.first().copied()).map(ZclStatus::from_u8);
        let member = cluster_ok && matches!(response_status, Some(ZclStatus::Success | ZclStatus::DuplicateExists));
        let not_member = cluster_ok && matches!(response_status, Some(ZclStatus::Success | ZclStatus::NotFound));
        // The group id is the first 2 bytes of the payload.
        let group_id = rx.frame.payload.first_chunk().map(|id| u16::from_le_bytes(*id));
        let command = rx.frame.header.command_id;
        let endpoint = rx.dst_ep;
        match group_id {
            Some(group) if command == groups::CMD_ADD_GROUP && member => {
                Some(GroupTableAction::Add { endpoint, group })
            },
            Some(group) if command == groups::CMD_REMOVE_GROUP && not_member => {
                Some(GroupTableAction::Remove { endpoint, group })
            },
            _ if command == groups::CMD_REMOVE_ALL_GROUPS && cluster_ok => {
                Some(GroupTableAction::RemoveAll { endpoint })
            },
            Some(group) if command == groups::CMD_ADD_GROUP_IF_IDENTIFYING && cluster_ok => {
                self.add_group_if_identifying(endpoint, group)
            },
            _ => None,
        }
    }

    /// Configure Reporting (0x06) — a remote ZCL client (typically the
    /// coordinator, during its interview) configuring the reports this
    /// device should send.
    ///
    /// Two independent results come out of this command. The per-record
    /// status list drives the standards-mandated Configure Reporting Response
    /// (0x07; ZCL r8 §2.5.8: a single SUCCESS status when every record
    /// succeeded, otherwise one status record per *failed* attribute). A
    /// malformed command is rejected whole with a `MALFORMED_COMMAND` Default
    /// Response before any record is applied. Separately, the cluster is
    /// added to the runtime's remote-reporting record *only* when the whole
    /// command was well formed and every record succeeded — see
    /// [`crate::remote_reporting`]. Anything less (empty or malformed payload,
    /// unsupported attribute, unreportable attribute, invalid/disabled data
    /// type, reporting-table capacity failure) is reported to the client but
    /// never counts towards interview completion.
    fn handle_configure_reporting(&mut self, rx: &Received) -> StackEvent {
        let payload = rx.frame.payload.as_slice();
        // Parse the *whole* command before touching any state: a malformed
        // tail must not leave earlier records applied with no response
        // explaining it.
        let Some(records) = zcl_wire::count_configure_reporting_records(payload) else {
            self.queue_default_response_for(rx, ZclStatus::MalformedCommand);
            return rx.event(ZclFrameType::Global);
        };
        let applied = self.apply_configure_reporting(rx.dst_ep, rx.cluster_id, payload);
        self.queue_scratch_response(rx, FoundationCommandId::ConfigureReportingResponse, applied.response_len);
        let (dst_ep, cluster_id) = (rx.dst_ep, rx.cluster_id);
        log::info!("[Runtime] Configure Reporting: ep={dst_ep} cluster=0x{cluster_id:04X} ({records} attrs)");

        // Interview accounting: only a well-formed, non-empty command made
        // entirely of Send-direction records whose statuses were all
        // `Success` advances outbound reporting progress. A partially
        // rejected command (the client did not get what it asked for) or a
        // receive-only/mixed command (which does not configure what this
        // device *sends*) is answered but never counts.
        if !(applied.all_succeeded && applied.all_send) {
            return rx.event(ZclFrameType::Global);
        }
        match self.remote_reporting.record(dst_ep, cluster_id) {
            RecordOutcome::Added | RecordOutcome::AlreadyRecorded => {},
            RecordOutcome::Full => {
                // Never a silent success: the cluster genuinely is not
                // tracked, so say so rather than let an application wait on
                // a count that can no longer grow.
                log::warn!(
                    "[Runtime] Remote reporting record full; ep={dst_ep} cluster=0x{cluster_id:04X} not tracked"
                );
            },
        }
        StackEvent::ReportingConfigured {
            src_addr: rx.src_addr,
            source_endpoint: rx.src_endpoint,
            endpoint: dst_ep,
            cluster_id,
            configured_clusters: self.remote_reporting.cluster_count(dst_ep),
        }
    }

    /// Discover Attributes (0x0C), answered with a Discover Attributes
    /// Response (0x0D).
    fn handle_discover_attributes(&mut self, rx: &Received) {
        if let Some(request) = DiscoverAttributesRequest::parse(rx.frame.payload.as_slice())
            && let Some(response) = self.with_cluster(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
                discover::process_discover_dyn(cluster.attributes(), &request)
            })
        {
            let len = response.serialize(self.zcl_scratch);
            self.queue_scratch_response(rx, FoundationCommandId::DiscoverAttributesResponse, len);
        }
    }

    /// Discover Attributes Extended (0x15), answered with a Discover
    /// Attributes Extended Response (0x16).
    fn handle_discover_attributes_extended(&mut self, rx: &Received) {
        if let Some(request) = DiscoverAttributesRequest::parse(rx.frame.payload.as_slice())
            && let Some(response) = self.with_cluster(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
                discover::process_discover_extended_dyn(cluster.attributes(), &request)
            })
        {
            let len = response.serialize(self.zcl_scratch);
            self.queue_scratch_response(rx, FoundationCommandId::DiscoverAttributesExtendedResponse, len);
        }
    }

    /// Discover Commands Received (0x11) / Generated (0x13).
    ///
    /// Identical apart from the command list source and the response command
    /// id, so they share one handler to avoid emitting the parse → collect →
    /// serialize → queue scaffolding (and the `with_cluster` closure) twice.
    fn handle_discover_commands(&mut self, rx: &Received, generated: bool) {
        if let Some(request) = DiscoverCommandsRequest::parse(rx.frame.payload.as_slice())
            && let Some(all) = self.with_cluster(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
                if generated { cluster.generated_commands() } else { cluster.received_commands() }
            })
        {
            let response = discover::process_discover_commands(&all, request.start_command_id, request.max_results);
            let len = response.serialize(self.zcl_scratch);
            let response_command = if generated {
                FoundationCommandId::DiscoverCommandsGeneratedResponse
            } else {
                FoundationCommandId::DiscoverCommandsReceivedResponse
            };
            self.queue_scratch_response(rx, response_command, len);
        }
    }

    /// The foundation requests other than Configure Reporting, and the
    /// foundation commands this endpoint does not serve.
    fn handle_foundation_request(
        &mut self,
        rx: &Received,
        command: Option<FoundationCommandId>,
        client_to_server: bool,
    ) {
        match command {
            Some(FoundationCommandId::ReadAttributes) => self.handle_read_attributes(rx),
            Some(FoundationCommandId::ReadReportingConfig) if client_to_server => {
                self.handle_read_reporting_config(rx);
            },
            Some(FoundationCommandId::WriteAttributes) if client_to_server => self.handle_write_attributes(rx, false),
            // All-or-nothing: if any attribute fails, none are written.
            Some(FoundationCommandId::WriteAttributesUndivided) if client_to_server => {
                self.handle_write_attributes(rx, true);
            },
            Some(FoundationCommandId::WriteAttributesNoResponse) if client_to_server => {
                self.handle_write_attributes_no_response(rx);
            },
            Some(FoundationCommandId::DiscoverAttributes) if client_to_server => self.handle_discover_attributes(rx),
            Some(FoundationCommandId::DiscoverCommandsReceived) if client_to_server => {
                self.handle_discover_commands(rx, false);
            },
            Some(FoundationCommandId::DiscoverCommandsGenerated) if client_to_server => {
                self.handle_discover_commands(rx, true);
            },
            Some(FoundationCommandId::DiscoverAttributesExtended) if client_to_server => {
                self.handle_discover_attributes_extended(rx);
            },
            // Other global commands. Foundation *responses* (to requests an
            // application sent) are passed through to the application, which
            // consumes them, so they are acknowledged as handled — only when
            // the sender asked for it. Every other foundation command is not
            // supported here: UNSUP_GENERAL_COMMAND is an error and is
            // reported regardless of the Disable Default Response bit (ZCL r8
            // §2.5.12.2).
            _ => {
                let status = if is_foundation_response(rx.cmd_id()) {
                    ZclStatus::Success
                } else {
                    ZclStatus::UnsupGeneralCommand
                };
                self.queue_default_response_for(rx, status);
            },
        }
    }

    /// Read Attributes (0x00), answered with a Read Attributes Response (0x01)
    /// in the opposite direction.
    fn handle_read_attributes(&mut self, rx: &Received) {
        let request_direction = rx.frame.header.direction();
        let Some(request) = ReadAttributesRequest::parse(rx.frame.payload.as_slice()) else {
            return;
        };
        let (dst_ep, cluster_id, src_addr) = (rx.dst_ep, rx.cluster_id, rx.src_addr);
        log::info!(
            "[ZCL] ReadAttr ep={dst_ep} cluster=0x{cluster_id:04X} attrs={} from 0x{src_addr:04X}",
            request.attributes.len(),
        );
        // Find the cluster's attribute store
        let Some(response) =
            self.with_cluster_for_direction(dst_ep, ClusterId(cluster_id), request_direction, |cluster| {
                read_attributes::process_read_dyn(cluster.attributes(), &request)
            })
        else {
            log::warn!(
                "[ZCL] ReadAttr: no cluster found for ep={dst_ep} cluster=0x{cluster_id:04X} (have {} clusters)",
                self.clusters.application.len(),
            );
            return;
        };
        // Whole records only, sized to the queued-frame budget: a record that
        // does not fit is left for the client's follow-up read instead of
        // truncating the frame.
        let Some(payload_buf) = self.zcl_scratch.get_mut(..GLOBAL_RESPONSE_PAYLOAD_CAP) else {
            return;
        };
        let (payload_len, records) = zcl_wire::serialize_read_attributes_response(&response, payload_buf);
        log::info!("[ZCL] ReadAttr response: {payload_len} bytes, {records} records queued");
        if let Some(payload) = payload_buf.get(..payload_len) {
            queue_global_response_for_direction_inner(
                self.pending_responses,
                rx.reply_route(),
                rx.seq(),
                foundation_command(FoundationCommandId::ReadAttributesResponse),
                reversed(request_direction),
                payload,
            );
        }
    }

    /// Read Reporting Configuration (0x08), answered with a Read Reporting
    /// Configuration Response (0x09).
    fn handle_read_reporting_config(&mut self, rx: &Received) {
        let Some(request) = ReadReportingConfigRequest::parse(rx.frame.payload.as_slice()) else {
            return;
        };
        let mut response = ReadReportingConfigResponse { records: heapless::Vec::new() };
        for record in &request.records {
            if response.records.push(self.reporting_config_record(rx.dst_ep, rx.cluster_id, record)).is_err() {
                break;
            }
        }
        queue_read_reporting_response(self.pending_responses, rx.reply_route(), rx.seq(), &response);
    }

    /// Run a Scenes command against the endpoint's scene table with the
    /// endpoint's scene-capable clusters and group membership, so Store
    /// Scene captures and Recall Scene restores their state (ZCL r8 §3.7).
    ///
    /// `None` when the endpoint has no Scenes server.
    #[cfg(any(feature = "groups", test))]
    fn handle_scenes_command(
        &mut self,
        endpoint: u8,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Option<ClusterCommandResult> {
        use zigbee_zcl::clusters::{ClusterRole, scenes::SceneCapable};

        if !self.endpoint_has_server_cluster(endpoint, ClusterId::SCENES) {
            return None;
        }
        let mut scene_table = None;
        // OnOff, Level Control and Color Control.
        let mut state = heapless::Vec::<&mut dyn SceneCapable, 4>::new();
        for cluster in &mut *self.clusters.application {
            if cluster.endpoint != endpoint {
                continue;
            }
            match cluster.cluster.cluster_role() {
                ClusterRole::SceneTable(scenes) => scene_table = Some(scenes),
                ClusterRole::SceneState(capable) => {
                    if state.push(capable).is_err() {
                        log::warn!("[Runtime] Scenes: extra scene cluster on ep {endpoint} ignored");
                    }
                },
                ClusterRole::None => {},
            }
        }
        let groups = self.group_table;
        let is_member = |group: u16| groups.is_some_and(|table| table.is_member(group, endpoint));
        Some(scene_table?.handle_endpoint_command(cmd_id, payload, &mut state, &is_member))
    }

    /// Write Attributes (0x02) and Write Attributes Undivided (0x03), answered
    /// with a Write Attributes Response (0x04).
    fn handle_write_attributes(&mut self, rx: &Received, undivided: bool) {
        let Ok(outcome) = WriteAttributesRequest::parse_checked(rx.frame.payload.as_slice()) else {
            return;
        };
        let has_invalid_data_types = !outcome.invalid_data_types.is_empty();
        let Some(applied) = self.with_cluster_mut(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
            match (undivided, has_invalid_data_types) {
                (false, _) => write_attributes::process_write_dyn(cluster.attributes_mut(), &outcome.request),
                // A disabled data type makes the whole undivided write fail
                // atomically: validate only.
                (true, true) => {
                    write_attributes::validate_write_undivided_dyn(cluster.attributes_mut(), &outcome.request)
                },
                (true, false) => {
                    write_attributes::process_write_undivided_dyn(cluster.attributes_mut(), &outcome.request)
                },
            }
        }) else {
            return;
        };
        // Splice the disabled-data-type failures back among the applied
        // statuses in exact request order.
        let response = outcome.merge_in_request_order(&applied);
        let len = response.serialize(self.zcl_scratch);
        self.queue_scratch_response(rx, FoundationCommandId::WriteAttributesResponse, len);
    }

    /// Write Attributes No Response (0x05): applied, never answered.
    fn handle_write_attributes_no_response(&mut self, rx: &Received) {
        if let Ok(outcome) = WriteAttributesRequest::parse_checked(rx.frame.payload.as_slice()) {
            self.with_cluster_mut(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
                write_attributes::process_write_no_response_dyn(cluster.attributes_mut(), &outcome.request);
            });
        }
    }

    /// A dispatcher over `endpoints`, the clusters, the reporting state, the
    /// response queue and the serialization scratch, for a unicast frame
    /// from an unknown sender.
    pub(crate) const fn new(
        endpoints: &'state [EndpointConfig],
        clusters: LocalClusters<'state, 'clusters>,
        reporting: &'state mut ReportingEngine,
        remote_reporting: &'state mut RemoteReportingState,
        pending_responses: &'state mut heapless::Vec<PendingZclResponse, N>,
        zcl_scratch: &'state mut [u8; 253],
    ) -> Self {
        Self {
            clusters,
            endpoints,
            #[cfg(any(feature = "groups", test))]
            group_action: None,
            #[cfg(any(feature = "groups", test))]
            group_table: None,
            pending_responses,
            remote_reporting,
            reporting,
            src_ieee: None,
            unicast: true,
            zcl_scratch,
        }
    }

    /// Queue a Default Response for the received command when ZCL r8
    /// §2.5.12.2 requires one.
    ///
    /// * Only unicast commands are answered.
    /// * A Default Response is never answered with another one.
    /// * The Disable Default Response bit suppresses *success* only: an error
    ///   status is always reported.
    fn queue_default_response_for(&mut self, rx: &Received, status: ZclStatus) {
        if !self.unicast || !rx.frame.header.default_response_required(status) {
            return;
        }
        queue_default_response(self.pending_responses, rx.reply_route(), &rx.frame.header, status);
    }

    /// Queue the first `len` bytes of `zcl_scratch` as the payload of the
    /// global response `command` to `rx`.
    fn queue_scratch_response(&mut self, rx: &Received, command: FoundationCommandId, len: usize) {
        if let Some(payload) = self.zcl_scratch.get(..len) {
            queue_global_response_inner(
                self.pending_responses,
                rx.reply_route(),
                rx.seq(),
                foundation_command(command),
                payload,
            );
        }
    }

    /// The Read Reporting Configuration Response record for `record`.
    fn reporting_config_record(
        &self,
        dst_ep: u8,
        cluster_id: u16,
        record: &ReadReportingConfigRecord,
    ) -> ReadReportingConfigResponseRecord {
        let configured = self.reporting.get_config(dst_ep, cluster_id, record.direction, record.attribute_id);
        let (status, config, timeout) = match configured {
            Some(cfg) if record.direction == ReportDirection::Send => (ZclStatus::Success, Some(cfg.clone()), None),
            // Receive direction: return timeout only
            Some(cfg) => (ZclStatus::Success, None, Some(cfg.max_interval)),
            None => (ZclStatus::UnsupportedAttribute, None, None),
        };
        ReadReportingConfigResponseRecord {
            status,
            direction: record.direction,
            attribute_id: record.attribute_id,
            config,
            timeout,
        }
    }

    /// Reset the Basic, Identify and application clusters to their factory
    /// defaults (Basic Reset to Factory Defaults).
    fn reset_zcl_to_factory_defaults(&mut self) {
        self.clusters.basic.reset_to_factory_defaults();
        for entry in &mut *self.clusters.identify {
            entry.cluster.reset_to_factory_defaults();
        }
        for cluster in &mut *self.clusters.application {
            cluster.cluster.reset_to_factory_defaults();
        }
    }

    /// Resolve a server cluster on `endpoint` to a shared trait object.
    ///
    /// `#[inline(never)]` and deliberately non-generic: the endpoint/cluster
    /// scan is identical for every foundation handler, so compiling it once and
    /// letting the generic [`Self::with_cluster`] shell contribute only the
    /// per-callsite closure keeps the lookup out of each monomorphisation.
    #[inline(never)]
    fn resolve_cluster(&self, endpoint: u8, cluster_id: ClusterId) -> Option<&dyn Cluster> {
        if !self.endpoint_has_server_cluster(endpoint, cluster_id) {
            return None;
        }
        match cluster_id {
            ClusterId::BASIC => Some(&*self.clusters.basic),
            ClusterId::IDENTIFY => {
                let entry = self.clusters.identify.iter().find(|entry| entry.endpoint == endpoint)?;
                Some(&entry.cluster)
            },
            _ => self.application_cluster(endpoint, cluster_id),
        }
    }

    /// Resolve the cluster a command travelling in `direction` is addressed
    /// to: a server cluster for client-to-server commands, an application
    /// client cluster for server-to-client ones.
    fn resolve_cluster_for_direction(
        &self,
        endpoint: u8,
        cluster_id: ClusterId,
        direction: ClusterDirection,
    ) -> Option<&dyn Cluster> {
        match direction {
            ClusterDirection::ClientToServer => self.resolve_cluster(endpoint, cluster_id),
            ClusterDirection::ServerToClient => {
                if !self.endpoint_has_client_cluster(endpoint, cluster_id) {
                    return None;
                }
                self.application_cluster(endpoint, cluster_id)
            },
        }
    }

    /// Mutable counterpart of [`Self::resolve_cluster`], shared by the write /
    /// cluster-specific handlers for the same monomorphisation reason.
    #[inline(never)]
    fn resolve_cluster_mut(&mut self, endpoint: u8, cluster_id: ClusterId) -> Option<&mut dyn Cluster> {
        if !self.endpoint_has_server_cluster(endpoint, cluster_id) {
            return None;
        }
        match cluster_id {
            ClusterId::BASIC => Some(&mut *self.clusters.basic),
            ClusterId::IDENTIFY => {
                let entry = self.clusters.identify.iter_mut().find(|entry| entry.endpoint == endpoint)?;
                Some(&mut entry.cluster)
            },
            _ => {
                let cluster = self
                    .clusters
                    .application
                    .iter_mut()
                    .find(|cluster| cluster.endpoint == endpoint && cluster.cluster.cluster_id() == cluster_id)?;
                Some(&mut *cluster.cluster)
            },
        }
    }

    /// Run a client-to-server cluster-specific command on the addressed
    /// cluster: the Scenes table for a Scenes command, the hosted cluster
    /// otherwise. `None` when no cluster on the endpoint handles it.
    fn run_cluster_command(&mut self, rx: &Received) -> Option<ClusterCommandResult> {
        let command = rx.frame.header.command_id;
        let payload = rx.frame.payload.as_slice();
        #[cfg(any(feature = "groups", test))]
        if rx.cluster_id == ClusterId::SCENES.0
            && let Some(result) = self.handle_scenes_command(rx.dst_ep, command, payload)
        {
            return Some(result);
        }
        let src_ieee = self.src_ieee;
        self.with_cluster_mut(rx.dst_ep, ClusterId(rx.cluster_id), |cluster| {
            cluster.handle_command_from(src_ieee, command, payload)
        })
    }

    /// Run `access` on the server cluster `cluster_id` of `endpoint`.
    fn with_cluster<T>(
        &self,
        endpoint: u8,
        cluster_id: ClusterId,
        access: impl FnOnce(&dyn Cluster) -> T,
    ) -> Option<T> {
        self.resolve_cluster(endpoint, cluster_id).map(access)
    }

    /// Run `access` on the cluster a command travelling in `direction` is
    /// addressed to.
    fn with_cluster_for_direction<T>(
        &self,
        endpoint: u8,
        cluster_id: ClusterId,
        direction: ClusterDirection,
        access: impl FnOnce(&dyn Cluster) -> T,
    ) -> Option<T> {
        self.resolve_cluster_for_direction(endpoint, cluster_id, direction).map(access)
    }

    /// Run `access` on the server cluster `cluster_id` of `endpoint`, mutably.
    fn with_cluster_mut<T>(
        &mut self,
        endpoint: u8,
        cluster_id: ClusterId,
        access: impl FnOnce(&mut dyn Cluster) -> T,
    ) -> Option<T> {
        self.resolve_cluster_mut(endpoint, cluster_id).map(access)
    }

    /// Check Scenes group arguments against the APS group table.
    #[cfg(any(feature = "groups", test))]
    pub(crate) const fn with_group_table(mut self, table: &'state GroupTable) -> Self {
        self.group_table = Some(table);
        self
    }

    /// The sender's IEEE address, when the caller could resolve it.
    pub(crate) const fn with_source_ieee(mut self, src_ieee: Option<u64>) -> Self {
        self.src_ieee = src_ieee;
        self
    }

    /// Mark the frame as groupcast/broadcast (`unicast == false`) so no
    /// Default Response and no Groups cluster response is generated for it.
    pub(crate) const fn with_unicast(mut self, unicast: bool) -> Self {
        self.unicast = unicast;
        self
    }
}

/// Result of one synchronous local ZCL dispatch.
///
/// `event` is what `process_incoming` should return (`None` only when the ZCL
/// frame failed to parse). `group_action` is the `M`-generic side effect the
/// async caller must apply against the APS layer after the borrow of
/// runtime-local state is released.
pub struct LocalZclOutcome {
    /// What `process_incoming` returns.
    pub event:        Option<StackEvent>,
    /// The APS group-table change a Groups command asked for.
    #[cfg(any(feature = "groups", test))]
    pub group_action: Option<GroupTableAction>,
}

/// A received ZCL frame and the APS addressing it arrived with.
struct Received {
    /// Cluster the frame is addressed to.
    cluster_id:   u16,
    /// Local endpoint the frame is addressed to.
    dst_ep:       u8,
    /// The parsed frame.
    frame:        ZclFrame,
    /// Short address of the sender.
    src_addr:     u16,
    /// Endpoint of the sender.
    src_endpoint: u8,
}

impl Received {
    /// The command id of the frame.
    const fn cmd_id(&self) -> u8 { self.frame.header.command_id.0 }

    /// The `CommandReceived` pass-through event for the frame.
    ///
    /// `#[inline(never)]`: keeps the bounded payload copy and event
    /// construction out of each dispatch arm.
    #[inline(never)]
    fn event(&self, frame_type: ZclFrameType) -> StackEvent {
        StackEvent::CommandReceived {
            src_addr: self.src_addr,
            source_endpoint: self.src_endpoint,
            endpoint: self.dst_ep,
            cluster_id: self.cluster_id,
            frame_type,
            command_id: self.cmd_id(),
            seq_number: self.seq(),
            payload: heapless::Vec::from_slice(self.frame.payload.as_slice()).unwrap_or_default(),
        }
    }

    /// Where a response to the frame goes: back to the sender, from the
    /// endpoint it addressed.
    const fn reply_route(&self) -> ResponseRoute {
        ResponseRoute {
            cluster_id:   self.cluster_id,
            dst_addr:     ShortAddress::new(self.src_addr),
            dst_endpoint: self.src_endpoint,
            src_endpoint: self.dst_ep,
        }
    }

    /// The transaction sequence number of the frame.
    const fn seq(&self) -> u8 { self.frame.header.seq_number }
}

/// Where a locally generated ZCL response goes.
#[derive(Clone, Copy)]
pub struct ResponseRoute {
    /// Cluster the response belongs to.
    pub cluster_id:   u16,
    /// Short address of the requester.
    pub dst_addr:     ShortAddress,
    /// Endpoint of the requester.
    pub dst_endpoint: u8,
    /// Local endpoint that answers.
    pub src_endpoint: u8,
}

/// Append as much of `bytes` to `payload` as fits.
fn append_bytes(payload: &mut heapless::Vec<u8, MAX_ZCL_PAYLOAD>, bytes: &[u8]) {
    for &byte in bytes {
        if payload.push(byte).is_err() {
            break;
        }
    }
}

/// Local endpoints an application APS indication is delivered to
/// (R22 §2.2.4.1.1).
///
/// * Group addressing (`group_members` is `Some`): the APS group table's member
///   endpoints for the group ([`zigbee_aps::ApsLayer::group_member_endpoints`],
///   the single source of group membership), restricted to configured endpoints
///   (possibly none — the frame is then dropped).
/// * Broadcast endpoint `0xFF`: every configured application endpoint.
/// * Otherwise: the addressed endpoint, unchanged (an unknown endpoint is still
///   handed to the dispatcher, which reports it as before).
#[inline(never)]
pub fn delivery_endpoints(
    endpoints: &[EndpointConfig],
    dst_ep: u8,
    group_members: Option<&[u8]>,
) -> heapless::Vec<u8, { crate::MAX_ENDPOINTS }> {
    let mut targets = heapless::Vec::new();
    let mut deliver = |endpoint: u8| targets.push(endpoint).is_ok();
    match group_members {
        Some(members) => {
            for &member in members {
                if endpoints.iter().any(|configured| configured.endpoint == member) && !deliver(member) {
                    break;
                }
            }
        },
        None if dst_ep == 0xFF => {
            for configured in endpoints {
                if !deliver(configured.endpoint) {
                    break;
                }
            }
        },
        None => {
            deliver(dst_ep);
        },
    }
    targets
}

/// The command id of the foundation command `command`.
const fn foundation_command(command: FoundationCommandId) -> CommandId { CommandId(u8::from(command)) }

/// Foundation response commands a client-side application consumes from the
/// pass-through event (Read Attributes / Write Attributes / Configure
/// Reporting / Read Reporting Configuration / Discover responses).
const fn is_foundation_response(cmd_id: u8) -> bool {
    matches!(cmd_id, 0x01 | 0x04 | 0x07 | 0x09 | 0x0D | 0x12 | 0x14 | 0x16)
}

/// Queue the cluster's response `payload` to the cluster-specific command
/// `rx`.
fn queue_cluster_response<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    rx: &Received,
    payload: &[u8],
) {
    // For most clusters, the response uses the same command id. Exception per
    // the ZCL spec: Identify Query (0x01) → Identify Query Response (0x00).
    let command = rx.frame.header.command_id;
    let response_command = if rx.cluster_id == ClusterId::IDENTIFY.0 && command == CMD_IDENTIFY_QUERY {
        CMD_IDENTIFY_QUERY_RESPONSE
    } else {
        command
    };
    let mut frame = ZclFrame::new_cluster_specific(rx.seq(), response_command, ClusterDirection::ServerToClient, true);
    append_bytes(&mut frame.payload, payload);
    // Provably never overflows (see the module-level `const _` bound), so it
    // is always queued whole.
    queue_frame(pending_responses, rx.reply_route(), &frame);
}

/// Queue a ZCL Default Response to the received command `header`, to be sent
/// in the next `tick()`.
pub fn queue_default_response<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    route: ResponseRoute,
    header: &ZclFrameHeader,
    status: ZclStatus,
) {
    let response_direction = reversed(header.direction());
    let mut frame = ZclFrame::new_global(
        header.seq_number,
        foundation_command(FoundationCommandId::DefaultResponse),
        response_direction,
        true,
    );
    // The response to a manufacturer-specific command carries the same
    // manufacturer code (ZCL r8 §2.4.1.1.3: frame control bit 2), so the
    // sender can correlate it.
    if let Some(code) = header.manufacturer_code {
        frame.header.frame_control =
            ZclFrameHeader::build_frame_control(ZclFrameType::Global, true, response_direction, true);
        frame.header.manufacturer_code = Some(code);
    }
    append_bytes(&mut frame.payload, &[header.command_id.0, u8::from(status)]);
    queue_frame(pending_responses, route, &frame);
}

/// Serialize a built ZCL response frame and enqueue it for the next tick.
///
/// The foundation queue helpers below differ only in how they build the
/// outgoing [`ZclFrame`]; the serialize → bounded copy → `pending_responses`
/// push tail is identical, so it lives here exactly once (generic only over the
/// queue depth `N`).
///
/// If the serialized frame does not fit the [`PENDING_ZCL_DATA_CAP`]-byte
/// `PendingZclResponse` buffer, the whole frame is dropped (`return`). A
/// truncated frame would be a malformed ZCL response, so it is dropped rather
/// than sent corrupt. This matches every reachable historical foundation
/// helper:
///
/// * The Read Attributes and Read Reporting Configuration responses are
///   serialized with the bounded `zcl_wire` serializers into at most
///   [`GLOBAL_RESPONSE_PAYLOAD_CAP`] bytes, keeping only whole records, so the
///   framed response always fits (regression:
///   `read_reporting_max_response_keeps_whole_records`).
/// * The default / configure-reporting / cluster-specific paths build frames
///   that are provably small enough that the drop branch never runs (see the
///   module-level `const _` assertion for the cluster-specific bound).
#[inline(never)]
fn queue_frame<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    route: ResponseRoute,
    frame: &ZclFrame,
) {
    let mut zcl_buf = [0_u8; 256];
    let Ok(len) = frame.serialize(&mut zcl_buf) else {
        return;
    };
    let Some(Ok(zcl_data)) = zcl_buf.get(..len).map(heapless::Vec::from_slice) else {
        return;
    };
    let response = PendingZclResponse {
        cluster_id: route.cluster_id,
        dst_addr: route.dst_addr,
        dst_endpoint: route.dst_endpoint,
        src_endpoint: route.src_endpoint,
        zcl_data,
    };
    if pending_responses.push(response).is_err() {
        log::warn!("[ZCL] Response queue full");
    }
}

/// Queue a ZCL global command response travelling in `direction`.
fn queue_global_response_for_direction_inner<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    route: ResponseRoute,
    seq: u8,
    response_cmd: CommandId,
    direction: ClusterDirection,
    payload: &[u8],
) {
    let mut frame = ZclFrame::new_global(seq, response_cmd, direction, true);
    append_bytes(&mut frame.payload, payload);
    queue_frame(pending_responses, route, &frame);
}

/// Queue a ZCL global command response for sending in the next tick.
///
/// Used for Read Attributes (0x00→0x01), Write Attributes (0x02→0x04),
/// Discover (0x0C→0x0D) and friends.
pub fn queue_global_response_inner<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    route: ResponseRoute,
    seq: u8,
    response_cmd: CommandId,
    payload: &[u8],
) {
    queue_global_response_for_direction_inner(
        pending_responses,
        route,
        seq,
        response_cmd,
        ClusterDirection::ServerToClient,
        payload,
    );
}

/// Queue a Read Reporting Configuration Response (0x09).
pub fn queue_read_reporting_response<const N: usize>(
    pending_responses: &mut heapless::Vec<PendingZclResponse, N>,
    route: ResponseRoute,
    seq: u8,
    response: &ReadReportingConfigResponse,
) {
    let mut payload_buf = [0_u8; GLOBAL_RESPONSE_PAYLOAD_CAP];
    // Whole records only, sized to the queued-frame budget: the response is
    // never truncated mid-record and never dropped for size (regression:
    // `read_reporting_max_response_keeps_whole_records`).
    let (payload_len, _) = zcl_wire::serialize_read_reporting_response(response, &mut payload_buf);
    let payload = payload_buf.get(..payload_len).unwrap_or_default();
    queue_global_response_inner(
        pending_responses,
        route,
        seq,
        foundation_command(FoundationCommandId::ReadReportingConfigResponse),
        payload,
    );
}

/// The direction of the response to a command travelling in `direction`.
const fn reversed(direction: ClusterDirection) -> ClusterDirection {
    match direction {
        ClusterDirection::ClientToServer => ClusterDirection::ServerToClient,
        ClusterDirection::ServerToClient => ClusterDirection::ClientToServer,
    }
}

#[cfg(test)]
mod tests {
    use super::{GroupTableAction, LocalClusters, LocalZclCtx, ResponseRoute, queue_read_reporting_response};
    use crate::{
        ClusterRef,
        EndpointConfig,
        EndpointIdentifyCluster,
        PendingZclResponse,
        event_loop::StackEvent,
        remote_reporting::RemoteReportingState,
    };
    use zigbee_types::ShortAddress;
    use zigbee_zcl::{
        AttributeId,
        ClusterDirection,
        ClusterId,
        CommandId,
        DeviceId,
        ZclStatus,
        attribute,
        clusters::{
            self,
            Cluster,
            ClusterRole,
            basic::{ATTR_LOCATION_DESCRIPTION, BasicCluster, CMD_RESET_TO_FACTORY_DEFAULTS, PowerSource},
            groups::GroupsCluster,
            identify::IdentifyCluster,
            on_off::{ATTR_START_UP_ON_OFF, CMD_ON, OnOffCluster},
            temperature::TemperatureCluster,
        },
        data_types::{self, ZclValue},
        foundation::{
            self,
            reporting::{ReportDirection, ReportingConfig, ReportingEngine},
        },
        frame::ZclFrame,
    };

    const EP: u8 = 1;
    const EP2: u8 = 2;
    const SRC_ADDR: u16 = 0x1234;
    const SRC_EP: u8 = 3;
    const SEQ: u8 = 0x42;

    /// Owns the runtime-local state a `LocalZclCtx` borrows. Deliberately built
    /// with **no** `MacDriver`/`ZigbeeDevice` in sight — the whole point of the
    /// split is that local ZCL dispatch needs none.
    struct Fixture {
        /// The Basic cluster.
        basic:            BasicCluster,
        /// The configured endpoints.
        endpoints:        heapless::Vec<EndpointConfig, { crate::MAX_ENDPOINTS }>,
        /// The Identify cluster of each endpoint.
        identify:         heapless::Vec<EndpointIdentifyCluster, { crate::MAX_ENDPOINTS }>,
        /// The queued responses.
        pending:          heapless::Vec<PendingZclResponse, 4>,
        /// The remote-reporting interview record.
        remote_reporting: RemoteReportingState,
        /// The reporting engine.
        reporting:        ReportingEngine,
        /// The serialization scratch.
        scratch:          [u8; 253],
    }

    impl Fixture {
        /// Dispatch a request against the fixture's local state, with the given
        /// application clusters wired into the `ClusterRef` slice.
        fn dispatch(
            &mut self,
            clusters: &mut [ClusterRef<'_>],
            cluster_id: u16,
            frame: &[u8],
        ) -> super::LocalZclOutcome {
            self.dispatch_to_endpoint(EP, clusters, cluster_id, frame)
        }

        /// Dispatch to `endpoint`, unicast or not.
        fn dispatch_addressed(
            &mut self,
            endpoint: u8,
            clusters: &mut [ClusterRef<'_>],
            cluster_id: u16,
            frame: &[u8],
            unicast: bool,
        ) -> super::LocalZclOutcome {
            LocalZclCtx::new(
                &self.endpoints,
                LocalClusters { application: clusters, basic: &mut self.basic, identify: &mut self.identify },
                &mut self.reporting,
                &mut self.remote_reporting,
                &mut self.pending,
                &mut self.scratch,
            )
            .with_unicast(unicast)
            .dispatch(endpoint, SRC_EP, cluster_id, SRC_ADDR, frame)
        }

        /// Dispatch as if received via groupcast/broadcast (`unicast = false`).
        fn dispatch_groupcast(
            &mut self,
            clusters: &mut [ClusterRef<'_>],
            cluster_id: u16,
            frame: &[u8],
        ) -> super::LocalZclOutcome {
            self.dispatch_addressed(EP, clusters, cluster_id, frame, false)
        }

        /// Dispatch against an explicit local endpoint, so endpoint
        /// separation of the remote-reporting record can be exercised.
        fn dispatch_to_endpoint(
            &mut self,
            endpoint: u8,
            clusters: &mut [ClusterRef<'_>],
            cluster_id: u16,
            frame: &[u8],
        ) -> super::LocalZclOutcome {
            self.dispatch_addressed(endpoint, clusters, cluster_id, frame, true)
        }

        /// A fixture with `server_clusters` on endpoint [`EP`].
        fn new(server_clusters: &[ClusterId]) -> Option<Self> { Self::with_clusters(server_clusters, &[]) }

        /// A fixture with `server_clusters` and `client_clusters` on endpoint
        /// [`EP`].
        fn with_clusters(server_clusters: &[ClusterId], client_clusters: &[ClusterId]) -> Option<Self> {
            let mut endpoints = heapless::Vec::new();
            endpoints
                .push(EndpointConfig {
                    endpoint:        EP,
                    profile_id:      0x0104,
                    device_id:       DeviceId::TEMPERATURE_SENSOR,
                    device_version:  1,
                    server_clusters: heapless::Vec::from_slice(server_clusters).ok()?,
                    client_clusters: heapless::Vec::from_slice(client_clusters).ok()?,
                })
                .ok()?;
            let mut identify = heapless::Vec::new();
            identify.push(EndpointIdentifyCluster { endpoint: EP, cluster: IdentifyCluster::new() }).ok()?;
            Some(Self {
                basic: BasicCluster::new("TestCo", "M1", "20240101", "1.0", PowerSource::Battery),
                endpoints,
                identify,
                pending: heapless::Vec::new(),
                remote_reporting: RemoteReportingState::new(),
                reporting: ReportingEngine::new(),
                scratch: [0_u8; 253],
            })
        }

        /// Same as [`Self::new`], but the server clusters are configured on a
        /// second local endpoint as well, so per-endpoint behavior can be
        /// exercised.
        fn with_second_endpoint(server_clusters: &[ClusterId]) -> Option<Self> {
            let mut fx = Self::new(server_clusters)?;
            fx.endpoints
                .push(EndpointConfig {
                    endpoint:        EP2,
                    profile_id:      0x0104,
                    device_id:       DeviceId::TEMPERATURE_SENSOR,
                    device_version:  1,
                    server_clusters: heapless::Vec::from_slice(server_clusters).ok()?,
                    client_clusters: heapless::Vec::new(),
                })
                .ok()?;
            fx.identify.push(EndpointIdentifyCluster { endpoint: EP2, cluster: IdentifyCluster::new() }).ok()?;
            Some(fx)
        }
    }

    /// Minimal application cluster whose `handle_command` returns the maximum
    /// (`CLUSTER_RESPONSE_PAYLOAD_CAP`) response payload — the largest a
    /// cluster can produce. Used to prove a cluster-specific response is queued
    /// whole (never dropped, never truncated) through the shared `queue_frame`.
    struct MaxRespCluster {
        /// The (empty) attribute store.
        store: attribute::AttributeStore<1>,
    }

    impl MaxRespCluster {
        /// The manufacturer-specific cluster id it uses.
        const CID: ClusterId = ClusterId(0xFC00);

        /// The cluster.
        fn new() -> Self { Self { store: attribute::AttributeStore::new() } }
    }

    impl Cluster for MaxRespCluster {
        fn attributes(&self) -> &dyn clusters::AttributeStoreAccess { &self.store }

        fn attributes_mut(&mut self) -> &mut dyn clusters::AttributeStoreMutAccess { &mut self.store }

        fn cluster_id(&self) -> ClusterId { Self::CID }

        fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

        fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

        fn handle_command(&mut self, _cmd: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
            let mut response = heapless::Vec::new();
            response.resize(super::CLUSTER_RESPONSE_PAYLOAD_CAP, 0).map_err(|_full| ZclStatus::InsufficientSpace)?;
            for (byte, value) in response.iter_mut().zip(0_u8..) {
                *byte = value;
            }
            Ok(response)
        }

        fn handle_command_from(
            &mut self,
            _src_ieee: Option<u64>,
            cmd_id: CommandId,
            payload: &[u8],
        ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
            self.handle_command(cmd_id, payload)
        }

        fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

        fn reset_to_factory_defaults(&mut self) {}
    }

    /// Minimal application cluster with a single **write-only** attribute —
    /// i.e. one that exists but can never be reported. Used to exercise the
    /// `UnreportableAttribute` branch of Configure Reporting; every attribute
    /// of the standard measurement clusters is reportable.
    struct WriteOnlyCluster {
        /// The store with the write-only attribute.
        store: attribute::AttributeStore<1>,
    }

    impl WriteOnlyCluster {
        /// The write-only attribute.
        const ATTR: AttributeId = AttributeId(0x0000);
        /// The manufacturer-specific cluster id it uses.
        const CID: ClusterId = ClusterId(0xFC01);

        /// The cluster.
        fn new() -> Option<Self> {
            let mut store = attribute::AttributeStore::new();
            store
                .register(
                    attribute::AttributeDefinition {
                        id:        Self::ATTR,
                        data_type: data_types::ZclDataType::I16,
                        access:    attribute::AttributeAccess::WriteOnly,
                        name:      "WriteOnly",
                    },
                    ZclValue::I16(0),
                )
                .ok()?;
            Some(Self { store })
        }
    }

    impl Cluster for WriteOnlyCluster {
        fn attributes(&self) -> &dyn clusters::AttributeStoreAccess { &self.store }

        fn attributes_mut(&mut self) -> &mut dyn clusters::AttributeStoreMutAccess { &mut self.store }

        fn cluster_id(&self) -> ClusterId { Self::CID }

        fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

        fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

        fn handle_command(&mut self, _cmd: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
            Err(ZclStatus::UnsupClusterCommand)
        }

        fn handle_command_from(
            &mut self,
            _src_ieee: Option<u64>,
            cmd_id: CommandId,
            payload: &[u8],
        ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
            self.handle_command(cmd_id, payload)
        }

        fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

        fn reset_to_factory_defaults(&mut self) {}
    }

    /// The serialized client-to-server cluster-specific request `cmd`.
    fn cluster_request(cmd: u8, ddr: bool, payload: &[u8]) -> Option<heapless::Vec<u8, 64>> {
        let mut frame = ZclFrame::new_cluster_specific(SEQ, CommandId(cmd), ClusterDirection::ClientToServer, ddr);
        frame.payload.extend_from_slice(payload).ok()?;
        serialized(&frame)
    }

    /// Build the exact ZCL bytes a queued response *should* contain, using the
    /// same header builder the stack uses, so equality is a real byte-for-byte
    /// oracle over command id, direction, sequence and payload.
    fn expected_global_response(cmd: u8, payload: &[u8]) -> Option<heapless::Vec<u8, 128>> {
        let mut frame = ZclFrame::new_global(SEQ, CommandId(cmd), ClusterDirection::ServerToClient, true);
        frame.payload.extend_from_slice(payload).ok()?;
        serialized(&frame)
    }

    /// The serialized client-to-server global request `cmd`.
    fn global_request(cmd: u8, ddr: bool, payload: &[u8]) -> Option<heapless::Vec<u8, 64>> {
        let mut frame = ZclFrame::new_global(SEQ, CommandId(cmd), ClusterDirection::ClientToServer, ddr);
        frame.payload.extend_from_slice(payload).ok()?;
        serialized(&frame)
    }

    /// The bytes of `frame`, when they fit `N`.
    fn serialized<const N: usize>(frame: &ZclFrame) -> Option<heapless::Vec<u8, N>> {
        let mut buf = [0_u8; N];
        let len = frame.serialize(&mut buf).ok()?;
        heapless::Vec::from_slice(buf.get(..len)?).ok()
    }

    #[test]
    fn basic_reset_resets_all_mounted_cluster_attributes() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::BASIC, ClusterId::IDENTIFY, ClusterId::ON_OFF]));
        let location = assert_ok!(heapless::Vec::from_slice(b"Kitchen"));
        assert_ok!(fx.basic.attributes_mut().set(ATTR_LOCATION_DESCRIPTION, ZclValue::CharString(location)));
        assert_ok!(
            assert_some!(fx.identify.first_mut())
                .cluster
                .handle_command(clusters::identify::CMD_IDENTIFY, &30_u16.to_le_bytes())
        );
        assert_ok!(
            assert_some!(fx.identify.first_mut())
                .cluster
                .handle_command(clusters::identify::CMD_TRIGGER_EFFECT, &[0x00, 0x00])
        );
        let mut on_off = OnOffCluster::new();
        assert_ok!(on_off.handle_command(CMD_ON, &[]));
        assert_ok!(on_off.attributes_mut().set(ATTR_START_UP_ON_OFF, ZclValue::Enum8(0x01)));
        let request = assert_some!(cluster_request(CMD_RESET_TO_FACTORY_DEFAULTS.0, true, &[]));
        let outcome = {
            let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut on_off }];
            fx.dispatch(&mut clusters, ClusterId::BASIC.0, &request)
        };

        assert!(matches!(outcome.event, Some(StackEvent::BasicResetToFactoryDefaults)));
        assert_eq!(fx.basic.manufacturer_name(), "TestCo");
        assert_eq!(
            fx.basic.attributes().get(ATTR_LOCATION_DESCRIPTION),
            Some(&ZclValue::CharString(heapless::Vec::new())),
            "unexpected LocationDescription after reset"
        );
        assert!(!assert_some!(fx.identify.first()).cluster.is_identifying());
        assert!(!assert_some!(fx.identify.first()).cluster.has_pending_effect());
        assert!(!on_off.is_on());
        assert_eq!(on_off.attributes().get(ATTR_START_UP_ON_OFF), Some(&ZclValue::Enum8(0xFF)));
    }

    /// Queue-policy lock (non-blocking finding): a maximal cluster-specific
    /// response must be queued *whole*. The module-level `const _` assertion
    /// proves a cluster-specific frame can never exceed the queue buffer, so
    /// the shared `queue_frame`'s drop branch is unreachable and the response
    /// is always queued whole. This test exercises the largest possible payload
    /// to keep that proof honest.
    #[test]
    fn cluster_specific_max_response_is_queued_whole() {
        let mut fx = assert_some!(Fixture::new(&[MaxRespCluster::CID]));
        let mut cluster = MaxRespCluster::new();
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut cluster }];
        // Any client→server cluster-specific command; the test cluster ignores
        // the id and always returns the maximal payload.
        let req = assert_some!(cluster_request(0x00, true, &[]));
        let outcome = fx.dispatch(&mut clusters, MaxRespCluster::CID.0, &req);

        assert!(outcome.event.is_some());
        // Not dropped: exactly one response is queued.
        assert_eq!(fx.pending.len(), 1);

        // The maximal payload arrives whole behind the 3-byte cluster-specific
        // header — neither truncated to the buffer nor dropped.
        let mut expected = ZclFrame::new_cluster_specific(SEQ, CommandId(0x00), ClusterDirection::ServerToClient, true);
        for value in (0_u8..).take(super::CLUSTER_RESPONSE_PAYLOAD_CAP) {
            assert_ok!(expected.payload.push(value));
        }
        let mut buf = [0_u8; 128];
        let len = assert_ok!(expected.serialize(&mut buf));
        assert_eq!(len, super::CLUSTER_RESPONSE_HEADER_LEN + super::CLUSTER_RESPONSE_PAYLOAD_CAP);
        assert_eq!(assert_some!(fx.pending.first()).zcl_data.as_slice(), assert_some!(buf.get(..len)));
    }

    /// Regression lock for the Read Reporting Configuration response overflow
    /// policy: a maximum-size response always produces a response frame that
    /// fits `PENDING_ZCL_DATA_CAP`, carrying the longest prefix of *whole*
    /// records. A record is never truncated mid-way.
    #[test]
    fn read_reporting_max_response_keeps_whole_records() {
        use zigbee_zcl::{
            data_types::{ZclDataType, ZclValue},
            foundation::reporting::{
                ReadReportingConfigResponse,
                ReadReportingConfigResponseRecord,
                ReportDirection,
                ReportingConfig,
            },
        };

        // Each Send record here is 1+1+2+1+2+2+8 = 17 bytes.
        const RECORD: usize = 17;

        // Build the largest response permitted by the active reporting
        // capacity. Every record is a Send record carrying a config with an
        // 8-byte reportable change.
        let mut response = ReadReportingConfigResponse { records: heapless::Vec::new() };
        for n in 0..assert_ok!(u16::try_from(response.records.capacity())) {
            assert_ok!(response.records.push(ReadReportingConfigResponseRecord {
                status:       ZclStatus::Success,
                direction:    ReportDirection::Send,
                attribute_id: AttributeId(n),
                config:       Some(ReportingConfig {
                    direction:         ReportDirection::Send,
                    attribute_id:      AttributeId(n),
                    data_type:         ZclDataType::U64,
                    min_interval:      0x1111,
                    max_interval:      0x2222,
                    reportable_change: Some(ZclValue::U64(0x0102_0304_0506_0708)),
                }),
                timeout:      None,
            }));
        }

        let mut pending: heapless::Vec<PendingZclResponse, 4> = heapless::Vec::new();
        let route = ResponseRoute {
            cluster_id:   ClusterId::TEMPERATURE.0,
            dst_addr:     ShortAddress::new(SRC_ADDR),
            dst_endpoint: SRC_EP,
            src_endpoint: EP,
        };
        queue_read_reporting_response(&mut pending, route, SEQ, &response);

        let fits = super::GLOBAL_RESPONSE_PAYLOAD_CAP.div_euclid(RECORD).min(response.records.len());
        assert_eq!(pending.len(), 1);
        assert!(assert_some!(pending.first()).zcl_data.len() <= crate::PENDING_ZCL_DATA_CAP);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x09);
        assert_eq!(resp.payload.len(), fits * RECORD);
        for (n, rec) in (0_u16..).zip(resp.payload.chunks(RECORD)) {
            assert_eq!(rec.first().copied(), Some(u8::from(ZclStatus::Success)));
            assert_eq!(rec.get(2..4), Some(n.to_le_bytes().as_slice()));
            assert_eq!(rec.get(4).copied(), Some(u8::from(ZclDataType::U64)));
            assert_eq!(rec.get(9..), Some(0x0102_0304_0506_0708_u64.to_le_bytes().as_slice()));
        }
    }

    #[test]
    fn read_attributes_queues_byte_identical_read_response() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        // Read Basic ManufacturerName (0x0004).
        let req = assert_some!(global_request(0x00, true, &[0x04, 0x00]));
        let outcome = fx.dispatch(&mut [], ClusterId::BASIC.0, &req);

        assert!(outcome.event.is_some());
        assert!(outcome.group_action.is_none());
        assert_eq!(fx.pending.len(), 1);

        // Read Attributes Response record: attr(04 00) status(00) type(0x42
        // char string) len(06) "TestCo".
        let expected = assert_some!(expected_global_response(0x01, &[
            0x04, 0x00, 0x00, 0x42, 0x06, b'T', b'e', b's', b't', b'C', b'o'
        ]));
        assert_eq!(assert_some!(fx.pending.first()).zcl_data.as_slice(), expected.as_slice());
        assert_eq!(assert_some!(fx.pending.first()).dst_addr.get(), SRC_ADDR);
        assert_eq!(assert_some!(fx.pending.first()).dst_endpoint, SRC_EP);
        assert_eq!(assert_some!(fx.pending.first()).src_endpoint, EP);
    }

    #[test]
    fn dispatch_is_deterministic_across_runs() {
        let req = assert_some!(global_request(0x00, true, &[0x04, 0x00]));
        let mut first = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        let mut second = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        first.dispatch(&mut [], ClusterId::BASIC.0, &req);
        second.dispatch(&mut [], ClusterId::BASIC.0, &req);
        assert_eq!(assert_some!(first.pending.first()).zcl_data, assert_some!(second.pending.first()).zcl_data);
    }

    #[test]
    fn write_attributes_queues_write_response() {
        // Temperature MeasuredValue (0x0000) is read-only, so the write fails
        // with a status record but still produces a 0x04 Write Attributes
        // Response — exercising parse_checked + process_write_dyn + queue.
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut temp }];
        // attr 0x0000, type I16 (0x29), value 0x0064.
        let req = assert_some!(global_request(0x02, true, &[0x00, 0x00, 0x29, 0x64, 0x00]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::TEMPERATURE.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x04);
        assert_eq!(resp.header.direction(), ClusterDirection::ServerToClient);
        // Read-only attribute → non-success status in the record.
        assert_ne!(assert_some!(resp.payload.first().copied()), u8::from(ZclStatus::Success));
    }

    #[test]
    fn configure_reporting_configures_engine_and_queues_response() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut temp }];
        // Configure Reporting (0x06): dir=Send(0), attr 0x0000, type I16(0x29),
        // min 10, max 60, reportable change I16 = 5.
        let req =
            assert_some!(global_request(0x06, true, &[0x00, 0x00, 0x00, 0x29, 0x0A, 0x00, 0x3C, 0x00, 0x05, 0x00]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::TEMPERATURE.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07); // Configure Reporting Response
        // A Success record for a reportable attribute must have registered a
        // config in the reporting engine.
        assert!(
            fx.reporting
                .get_config(
                    EP,
                    ClusterId::TEMPERATURE.0,
                    foundation::reporting::ReportDirection::Send,
                    AttributeId(0x0000),
                )
                .is_some()
        );
    }

    // ── Remote (client-configured) reporting interview state ──
    //
    // These lock the rule in `crate::remote_reporting`: a cluster is recorded
    // only after a non-empty, well-formed Configure Reporting command made
    // entirely of Send-direction records in which *every* record succeeded.
    // Each test also checks that the standards-mandated Configure Reporting
    // Response (0x07) behavior is unchanged, so the interview accounting can
    // never be "fixed" by weakening the response.

    /// One Send record for a reportable attribute: `[dir, attr_lo, attr_hi,
    /// type, min_lo, min_hi, max_lo, max_hi, change_lo, change_hi]`.
    fn configure_reporting_record(attr_id: u16, data_type: u8) -> [u8; 10] {
        let attr = attr_id.to_le_bytes();
        [0x00, attr[0], attr[1], data_type, 0x0A, 0x00, 0x3C, 0x00, 0x05, 0x00]
    }

    fn temperature_clusters(cluster: &mut TemperatureCluster) -> [ClusterRef<'_>; 1] {
        [ClusterRef { endpoint: EP, cluster }]
    }

    /// Every record succeeded → exactly one distinct cluster is recorded and
    /// the dedicated event carries the running count.
    #[test]
    fn successful_remote_configure_reporting_records_one_cluster() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        assert!(matches!(
            outcome.event,
            Some(StackEvent::ReportingConfigured {
                src_addr:            SRC_ADDR,
                source_endpoint:     SRC_EP,
                endpoint:            EP,
                cluster_id:          0x0402,
                configured_clusters: 1,
            })
        ));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 1);
        assert!(fx.remote_reporting.contains(EP, ClusterId::TEMPERATURE.0));

        // Standards behavior unchanged: an all-Success command still answers
        // with a 0x07 response.
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
    }

    /// Re-configuring the same cluster (ZHA re-runs the interview after a
    /// rejoin, and coordinators retry) must not inflate the count.
    #[test]
    fn repeated_remote_configure_reporting_does_not_double_count() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        for _ in 0_u8..3 {
            fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);
        }
        assert_eq!(fx.remote_reporting.cluster_count(EP), 1);

        // A second attribute on the same cluster is still one cluster.
        let second_attribute = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &second_attribute);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::ReportingConfigured {
                configured_clusters: 1,
                src_addr:            _,
                source_endpoint:     _,
                endpoint:            _,
                cluster_id:          _,
            })
        ));
        assert_eq!(fx.remote_reporting.total_cluster_count(), 1);
    }

    /// Locally configured defaults populate the reporting engine but are not
    /// a remote interview — the historical bug this state exists to fix.
    #[test]
    fn local_default_reporting_does_not_affect_the_remote_count() {
        use zigbee_zcl::foundation::reporting::{ReportDirection, ReportingConfig};

        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        assert_ok!(fx.reporting.configure_for_cluster(EP, ClusterId::TEMPERATURE.0, ReportingConfig {
            direction:         ReportDirection::Send,
            attribute_id:      AttributeId(0x0000),
            data_type:         data_types::ZclDataType::I16,
            min_interval:      10,
            max_interval:      60,
            reportable_change: None,
        }));

        assert_eq!(fx.reporting.configured_cluster_count(EP), 1);
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(fx.remote_reporting.is_empty());
    }

    /// An unsupported attribute is answered per-record but never counted.
    #[test]
    fn unsupported_attribute_is_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x00FF, 0x29)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::UnsupportedAttribute)));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                command_id:      0x06,
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// A known but unreportable (write-only) attribute is likewise not an
    /// interview step.
    #[test]
    fn unreportable_attribute_is_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[WriteOnlyCluster::CID]));
        let mut cluster = assert_some!(WriteOnlyCluster::new());
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(WriteOnlyCluster::ATTR.0, 0x29)));
        let outcome =
            fx.dispatch(&mut [ClusterRef { endpoint: EP, cluster: &mut cluster }], WriteOnlyCluster::CID.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::UnreportableAttribute)));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// A known, enabled ZCL type still has to match the attribute's declared
    /// type. Temperature `MeasuredValue` is `I16`; presenting it as `U16` is an
    /// `InvalidDataType` rejection, not interview progress.
    #[test]
    fn mismatched_attribute_data_type_is_not_counted() {
        use zigbee_zcl::foundation::reporting::ReportDirection;

        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x21)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::InvalidDataType)));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(
            fx.reporting
                .get_config(EP, ClusterId::TEMPERATURE.0, ReportDirection::Send, AttributeId(0x0000),)
                .is_none()
        );
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// A data type this build does not support yields `InvalidDataType`;
    /// the record is answered but the cluster is not counted. Only runs where
    /// a type is genuinely disabled (`cargo test -p zigbee-runtime
    /// --no-default-features`) — with both float features on, no standard
    /// type is disabled.
    #[test]
    fn disabled_data_type_is_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        // Float32 (0x39) with a 4-byte reportable change.
        let req = assert_some!(global_request(0x06, true, &[
            0x00, 0x00, 0x00, 0x39, 0x0A, 0x00, 0x3C, 0x00, 0x00, 0x00, 0x00, 0x00
        ]));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::InvalidDataType)));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// An unknown data-type byte fails the parse: the command is malformed,
    /// so a `MALFORMED_COMMAND` Default Response is queued (even with the
    /// Disable Default Response bit set) and nothing is counted.
    #[test]
    fn unknown_data_type_is_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0xFE)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        assert_malformed_default_response(&fx, 0x06);
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// Assert the only queued response is a Default Response carrying
    /// `MALFORMED_COMMAND` for `cmd`.
    fn assert_malformed_default_response(fx: &Fixture, cmd: u8) {
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x0B);
        assert_eq!(resp.payload.as_slice(), &[cmd, u8::from(ZclStatus::MalformedCommand)]);
    }

    /// A truncated record and an empty payload are both malformed/empty
    /// commands, not completed interview steps.
    #[test]
    fn malformed_and_empty_commands_are_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);

        // Truncated: direction + attribute + type, then nothing.
        let truncated = assert_some!(global_request(0x06, true, &[0x00, 0x00, 0x00, 0x29, 0x0A]));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &truncated);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert_malformed_default_response(&fx, 0x06);
        fx.pending.clear();

        // Empty payload: zero records.
        let empty = assert_some!(global_request(0x06, true, &[]));
        let empty_outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &empty);
        assert!(matches!(
            empty_outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert_malformed_default_response(&fx, 0x06);
    }

    /// A command that configures one attribute successfully and is rejected
    /// for another did not give the client what it asked for. The successful
    /// record still lands in the reporting engine (per-record semantics), but
    /// the cluster is *not* recorded as remotely configured.
    #[test]
    fn partially_rejected_command_configures_engine_but_is_not_counted() {
        use zigbee_zcl::foundation::reporting::ReportDirection;

        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut payload = heapless::Vec::<u8, 32>::new();
        assert_ok!(payload.extend_from_slice(&configure_reporting_record(0x0000, 0x29)));
        assert_ok!(payload.extend_from_slice(&configure_reporting_record(0x00FF, 0x29)));
        let req = assert_some!(global_request(0x06, true, &payload));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        // ZCL r8 §2.5.8.1: status records are only included for attributes
        // whose configuration failed — exactly one record, for 0x00FF.
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.as_slice(), &[u8::from(ZclStatus::UnsupportedAttribute), 0x00, 0xFF, 0x00]);
        assert!(
            fx.reporting
                .get_config(EP, ClusterId::TEMPERATURE.0, ReportDirection::Send, AttributeId(0x0000),)
                .is_some()
        );
        // …but the interview step is not complete.
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// A reporting-table capacity failure is a rejection, not a completed
    /// configuration.
    #[test]
    fn reporting_capacity_failure_is_not_counted() {
        use zigbee_zcl::foundation::reporting::{MAX_REPORT_CONFIGS, ReportDirection, ReportingConfig};

        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        // Fill the engine with unrelated configurations.
        for n in 0..assert_ok!(u16::try_from(MAX_REPORT_CONFIGS)) {
            assert_ok!(fx.reporting.configure_for_cluster(EP, 0x1000 + n, ReportingConfig {
                direction:         ReportDirection::Send,
                attribute_id:      AttributeId(n),
                data_type:         data_types::ZclDataType::I16,
                min_interval:      10,
                max_interval:      60,
                reportable_change: None,
            }));
        }

        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::InsufficientSpace)));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// The same cluster on two endpoints is two distinct interview steps.
    #[test]
    fn remote_reporting_separates_endpoints() {
        let mut fx = assert_some!(Fixture::with_second_endpoint(&[ClusterId::TEMPERATURE]));
        let mut temp1 = TemperatureCluster::new(-4000, 12500);
        let mut temp2 = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));

        fx.dispatch_to_endpoint(
            EP,
            &mut [ClusterRef { endpoint: EP, cluster: &mut temp1 }],
            ClusterId::TEMPERATURE.0,
            &req,
        );
        let outcome = fx.dispatch_to_endpoint(
            EP2,
            &mut [ClusterRef { endpoint: EP2, cluster: &mut temp2 }],
            ClusterId::TEMPERATURE.0,
            &req,
        );

        assert!(matches!(
            outcome.event,
            Some(StackEvent::ReportingConfigured {
                endpoint:            EP2,
                configured_clusters: 1,
                src_addr:            _,
                source_endpoint:     _,
                cluster_id:          _,
            })
        ));
        assert_eq!(fx.remote_reporting.cluster_count(EP), 1);
        assert_eq!(fx.remote_reporting.cluster_count(EP2), 1);
        assert_eq!(fx.remote_reporting.total_cluster_count(), 2);
    }

    /// A new commissioning/rejoin lifecycle starts from an empty record.
    #[test]
    fn resetting_clears_the_remote_interview_record() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);
        assert_eq!(fx.remote_reporting.cluster_count(EP), 1);

        fx.remote_reporting.clear();
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(!fx.remote_reporting.contains(EP, ClusterId::TEMPERATURE.0));

        // …and a later command re-populates it.
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);
        assert_eq!(fx.remote_reporting.cluster_count(EP), 1);
    }

    /// A single Receive-direction record: `[dir=Receive, attr_lo, attr_hi,
    /// timeout_lo, timeout_hi]`.
    fn receive_reporting_record(attr_id: u16, timeout: u16) -> [u8; 5] {
        let attr = attr_id.to_le_bytes();
        let to = timeout.to_le_bytes();
        [0x01, attr[0], attr[1], to[0], to[1]]
    }

    /// A receive-only Configure Reporting command configures how this device
    /// *consumes* a client's reports, not what it *sends*. Even though the
    /// record is individually accepted (the attribute exists and reporting is
    /// registered, so the 0x07 status is Success), it must not advance
    /// outbound interview progress. This is the historical bug: a Receive
    /// record on a valid attribute returns Success and would otherwise be
    /// counted as a completed send-reporting step.
    #[test]
    fn receive_only_configure_reporting_is_not_counted() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(global_request(0x06, true, &receive_reporting_record(0x0000, 0x003C)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        // Standards behavior unchanged: the per-record status is Success and a
        // 0x07 response is still queued …
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::Success)));
        // … but outbound reporting progress is untouched, and this is not the
        // dedicated ReportingConfigured event.
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                command_id:      0x06,
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// A command mixing a successful Send record and a Receive record is not
    /// a pure send-reporting configuration, so it too must not advance
    /// outbound interview progress even though every record is accepted.
    #[test]
    fn mixed_send_and_receive_configure_reporting_is_not_counted() {
        use zigbee_zcl::foundation::reporting::ReportDirection;

        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut payload = heapless::Vec::<u8, 32>::new();
        assert_ok!(payload.extend_from_slice(&configure_reporting_record(0x0000, 0x29)));
        assert_ok!(payload.extend_from_slice(&receive_reporting_record(0x0000, 0x003C)));
        let req = assert_some!(global_request(0x06, true, &payload));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        // Both records are individually accepted …
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::Success)));
        // … and the Send record still lands in the engine (per-record
        // semantics) …
        assert!(
            fx.reporting
                .get_config(EP, ClusterId::TEMPERATURE.0, ReportDirection::Send, AttributeId(0x0000),)
                .is_some()
        );
        // … but the mixed command does not count as a completed send-reporting
        // interview step.
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    #[test]
    fn unsupported_global_command_queues_default_response() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        // Unknown global command 0xFF, default response NOT disabled.
        let req = assert_some!(global_request(0xFF, false, &[]));
        let outcome = fx.dispatch(&mut [], ClusterId::BASIC.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let expected = assert_some!(expected_global_response(0x0B, &[0xFF, u8::from(ZclStatus::UnsupGeneralCommand)]));
        assert_eq!(assert_some!(fx.pending.first()).zcl_data.as_slice(), expected.as_slice());
    }

    #[test]
    fn handled_cluster_command_without_response_queues_default_response() {
        // Identify (0x00) sets IdentifyTime and returns no payload → a Success
        // Default Response is queued because default responses are enabled.
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let req = assert_some!(cluster_request(0x00, false, &[0x05, 0x00]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x0B);
        assert_eq!(resp.payload.first().copied(), Some(0x00)); // triggering command
        assert_eq!(resp.payload.get(1).copied(), Some(u8::from(ZclStatus::Success)));
    }

    #[test]
    fn unknown_command_of_a_hosted_cluster_is_unsup_cluster_command() {
        // ZCL r8 2.5.12.2: an unsupported cluster-specific command is
        // answered UNSUP_CLUSTER_COMMAND, even with the DDR bit set.
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let req = assert_some!(cluster_request(0x77, true, &[]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x0B);
        assert_eq!(resp.payload.first().copied(), Some(0x77));
        assert_eq!(resp.payload.get(1).copied(), Some(u8::from(ZclStatus::UnsupClusterCommand)));
    }

    #[test]
    fn identify_query_queues_cluster_specific_response_with_remapped_command() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        // Make the endpoint identifying so the query yields a response payload.
        assert_ok!(assert_some!(fx.identify.first_mut()).cluster.handle_command(CommandId(0x00), &[0x0A, 0x00]));
        // Identify Query (0x01).
        let req = assert_some!(cluster_request(0x01, true, &[]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        // Identify Query (0x01) response command is remapped to 0x00.
        assert_eq!(resp.header.command_id.0, 0x00);
        assert_eq!(resp.header.direction(), ClusterDirection::ServerToClient);
        assert_eq!(resp.payload.as_slice(), &[0x0A, 0x00]); // IdentifyTime echo
    }

    #[test]
    fn add_group_returns_group_table_action_and_syncs_cluster() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::GROUPS]));
        let mut groups = GroupsCluster::new();
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut groups }];
        // Add Group 0x0007 with empty name.
        let req = assert_some!(cluster_request(0x00, true, &[0x07, 0x00, 0x00]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::GROUPS.0, &req);

        // The M-generic APS group-table mutation must bubble up as an action.
        assert!(
            matches!(outcome.group_action, Some(GroupTableAction::Add { endpoint: EP, group: 0x0007 })),
            "expected Add group action"
        );
        // Add Group Response (cmd 0x00) is queued with success + group id.
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x00);
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::Success)));
        assert_eq!(resp.payload.get(1..3), Some([0x07, 0x00].as_slice()));
    }

    // ── Configure Reporting validation (F3) ────────────────────────────

    fn send_config(fx: &Fixture, attr: u16) -> Option<ReportingConfig> {
        fx.reporting.get_config(EP, ClusterId::TEMPERATURE.0, ReportDirection::Send, AttributeId(attr)).cloned()
    }

    /// A valid first record followed by a truncated tail is a malformed
    /// command: nothing is applied (all-or-nothing parse) and a
    /// `MALFORMED_COMMAND` Default Response is sent.
    #[test]
    fn configure_reporting_malformed_tail_applies_nothing() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut payload = heapless::Vec::<u8, 32>::new();
        assert_ok!(payload.extend_from_slice(&configure_reporting_record(0x0000, 0x29)));
        assert_ok!(payload.extend_from_slice(&[0x00, 0x01, 0x00, 0x29, 0x0A]));
        let req = assert_some!(global_request(0x06, false, &payload));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        assert!(send_config(&fx, 0x0000).is_none());
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
        assert_malformed_default_response(&fx, 0x06);
        assert!(matches!(
            outcome.event,
            Some(StackEvent::CommandReceived {
                src_addr:        _,
                source_endpoint: _,
                endpoint:        _,
                cluster_id:      _,
                frame_type:      _,
                command_id:      _,
                seq_number:      _,
                payload:         _,
            })
        ));
    }

    /// min > finite max is `INVALID_VALUE` for that record and is not stored.
    #[test]
    fn configure_reporting_min_above_max_is_invalid_value() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        // min 60 s, max 10 s.
        let req =
            assert_some!(global_request(0x06, true, &[0x00, 0x00, 0x00, 0x29, 0x3C, 0x00, 0x0A, 0x00, 0x05, 0x00]));
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x07);
        assert_eq!(resp.payload.as_slice(), &[u8::from(ZclStatus::InvalidValue), 0x00, 0x00, 0x00]);
        assert!(send_config(&fx, 0x0000).is_none());
        assert_eq!(fx.remote_reporting.cluster_count(EP), 0);
    }

    /// Max interval 0xFFFF stops reporting (§2.5.7.1.6): with no existing
    /// configuration nothing is stored; with one, it is disabled in place.
    #[test]
    fn configure_reporting_max_ffff_disables_reporting() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let disable = [0x00, 0x00, 0x00, 0x29, 0x0A, 0x00, 0xFF, 0xFF, 0x05, 0x00];

        let req = assert_some!(global_request(0x06, true, &disable));
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.payload.as_slice(), &[u8::from(ZclStatus::Success)]);
        assert!(send_config(&fx, 0x0000).is_none());
        fx.pending.clear();

        let enable = assert_some!(global_request(0x06, true, &configure_reporting_record(0x0000, 0x29)));
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &enable);
        assert_eq!(assert_some!(send_config(&fx, 0x0000)).max_interval, 0x003C);
        fx.pending.clear();

        let disable_again = assert_some!(global_request(0x06, true, &disable));
        fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &disable_again);
        let disabled_resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(disabled_resp.payload.as_slice(), &[u8::from(ZclStatus::Success)]);
        assert_eq!(assert_some!(send_config(&fx, 0x0000)).max_interval, 0xFFFF);
    }

    // ── Manufacturer-specific / Default Response rules (F6) ────────────

    fn manufacturer_frame(cluster_specific: bool, cmd: u8, payload: &[u8]) -> Option<heapless::Vec<u8, 64>> {
        // FC: frame type, manufacturer-specific (bit 2), DDR (bit 4).
        let fc = u8::from(cluster_specific) | 0x04 | 0x10;
        let mut frame = heapless::Vec::new();
        frame.extend_from_slice(&[fc, 0x34, 0x12, SEQ, cmd]).ok()?;
        frame.extend_from_slice(payload).ok()?;
        Some(frame)
    }

    /// A manufacturer-specific foundation command is not processed as the
    /// standard command of the same id: Configure Reporting is not applied
    /// and `UNSUP_MANUF_GENERAL_COMMAND` is returned despite the DDR bit.
    #[test]
    fn manufacturer_specific_global_command_is_rejected() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let req = assert_some!(manufacturer_frame(false, 0x06, &configure_reporting_record(0x0000, 0x29)));
        let outcome = fx.dispatch(&mut temperature_clusters(&mut temp), ClusterId::TEMPERATURE.0, &req);

        assert!(outcome.event.is_none());
        assert!(send_config(&fx, 0x0000).is_none());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x0B);
        assert_eq!(resp.header.manufacturer_code, Some(0x1234));
        assert_eq!(resp.payload.as_slice(), &[0x06, u8::from(ZclStatus::UnsupManufacturerGeneralCommand)]);
    }

    /// A manufacturer-specific cluster command (here: Identify) is not run
    /// as the standard command: `UNSUP_MANUF_CLUSTER_COMMAND` is returned.
    #[test]
    fn manufacturer_specific_cluster_command_is_rejected() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let req = assert_some!(manufacturer_frame(true, 0x00, &[0x05, 0x00]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);

        assert!(outcome.event.is_none());
        assert_eq!(
            assert_some!(fx.identify.first()).cluster.attributes().get(AttributeId(0x0000)),
            Some(&data_types::ZclValue::U16(0))
        );
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.payload.as_slice(), &[0x00, u8::from(ZclStatus::UnsupManufacturerClusterCommand)]);
    }

    /// A reserved ZCL frame type (0b10/0b11) is not a frame this device can
    /// interpret: it is dropped without a response and without an event.
    #[test]
    fn reserved_frame_type_is_dropped_without_a_response() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        for frame_type in [0x02, 0x03] {
            let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &[frame_type, 0x01, 0x00]);
            assert!(outcome.event.is_none());
        }
        assert!(fx.pending.is_empty());
    }

    /// The Disable Default Response bit only suppresses a *successful*
    /// Default Response; errors are always reported (ZCL r8 §2.5.12.2).
    #[test]
    fn disable_default_response_does_not_suppress_errors() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        let req = assert_some!(global_request(0xFF, true, &[]));
        fx.dispatch(&mut [], ClusterId::BASIC.0, &req);
        let expected = assert_some!(expected_global_response(0x0B, &[0xFF, u8::from(ZclStatus::UnsupGeneralCommand)]));
        assert_eq!(fx.pending.len(), 1);
        assert_eq!(assert_some!(fx.pending.first()).zcl_data.as_slice(), expected.as_slice());

        // A successful cluster command with DDR set still gets no response.
        let mut identify_fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let identify_req = assert_some!(cluster_request(0x00, true, &[0x05, 0x00]));
        identify_fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &identify_req);
        assert!(identify_fx.pending.is_empty());
    }

    /// Groupcast/broadcast frames never elicit a Default Response, and the
    /// Groups cluster does not answer groupcast commands (§3.6.2.3).
    #[test]
    fn groupcast_frames_get_no_response() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::BASIC]));
        let req = assert_some!(global_request(0xFF, false, &[]));
        fx.dispatch_groupcast(&mut [], ClusterId::BASIC.0, &req);
        assert!(fx.pending.is_empty());

        let mut groups_fx = assert_some!(Fixture::new(&[ClusterId::GROUPS]));
        let mut groups = GroupsCluster::new();
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut groups }];
        let add_group = assert_some!(cluster_request(0x00, false, &[0x07, 0x00, 0x00]));
        let outcome = groups_fx.dispatch_groupcast(&mut clusters, ClusterId::GROUPS.0, &add_group);
        assert!(groups_fx.pending.is_empty());
        // The membership change itself is still applied.
        assert!(matches!(outcome.group_action, Some(GroupTableAction::Add { group: 0x0007, endpoint: _ })));
    }

    // ── Groups → APS bridge only on success (F8) ───────────────────────

    #[test]
    fn add_group_failure_does_not_touch_aps_group_table() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::GROUPS]));
        let mut groups = GroupsCluster::new();
        for group in 0..assert_ok!(u16::try_from(clusters::groups::MAX_GROUPS)) {
            let [lo, hi] = (0x0100 + group).to_le_bytes();
            assert_ok!(groups.handle_command(CommandId(0x00), &[lo, hi, 0x00]));
        }
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut groups }];
        let req = assert_some!(cluster_request(0x00, true, &[0x07, 0x00, 0x00]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::GROUPS.0, &req);

        assert!(outcome.group_action.is_none());
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.payload.first().copied(), Some(u8::from(ZclStatus::InsufficientSpace)));
    }

    #[test]
    fn remove_unknown_group_still_syncs_but_malformed_add_does_not() {
        let mut fx = assert_some!(Fixture::new(&[ClusterId::GROUPS]));
        let mut groups = GroupsCluster::new();
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut groups }];
        // Malformed Add Group (no group id) → no action.
        let req = assert_some!(cluster_request(0x00, true, &[0x07]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::GROUPS.0, &req);
        assert!(outcome.group_action.is_none());
        // Remove of an absent group (NOT_FOUND) keeps the APS table in sync.
        let remove_group = assert_some!(cluster_request(0x03, true, &[0x09, 0x00]));
        let remove_outcome = fx.dispatch(&mut clusters, ClusterId::GROUPS.0, &remove_group);
        assert!(matches!(remove_outcome.group_action, Some(GroupTableAction::Remove { group: 0x0009, endpoint: _ })));
    }

    #[test]
    fn delivery_endpoints_follow_group_membership_and_broadcast_endpoint() {
        let fx = assert_some!(Fixture::with_second_endpoint(&[ClusterId::IDENTIFY]));
        // 0x63 is an APS group member that is not a configured endpoint.
        let members = super::delivery_endpoints(&fx.endpoints, 0xFF, Some(&[EP2, 0x63]));
        assert_eq!(members.as_slice(), &[EP2]);
        let none = super::delivery_endpoints(&fx.endpoints, 0xFF, Some(&[]));
        assert!(none.is_empty());
        let all = super::delivery_endpoints(&fx.endpoints, 0xFF, None);
        assert_eq!(all.as_slice(), &[EP, EP2]);
        let one = super::delivery_endpoints(&fx.endpoints, EP2, None);
        assert_eq!(one.as_slice(), &[EP2]);
    }

    #[test]
    fn discover_commands_received_and_generated_use_distinct_response_commands() {
        // The 0x11/0x13 handlers were merged into one; this locks in that each
        // input command still maps to its own response command id.
        // Discover Commands Received (0x11) → Received Response (0x12).
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let req = assert_some!(global_request(0x11, true, &[0x00, 0xFF]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);
        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x12);
        assert_eq!(resp.header.direction(), ClusterDirection::ServerToClient);

        // Discover Commands Generated (0x13) → Generated Response (0x14).
        let mut fx2 = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        let req2 = assert_some!(global_request(0x13, true, &[0x00, 0xFF]));
        fx2.dispatch(&mut [], ClusterId::IDENTIFY.0, &req2);
        assert_eq!(fx2.pending.len(), 1);
        let resp2 = assert_ok!(ZclFrame::parse(assert_some!(fx2.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp2.header.command_id.0, 0x14);
        assert_eq!(resp2.header.direction(), ClusterDirection::ServerToClient);
    }

    #[test]
    fn write_no_response_applies_write_without_queuing_a_response() {
        // Write Attributes No Response (0x05) to IdentifyTime (RW U16) must
        // apply the value through the shared write engine and queue *no*
        // response.
        let mut fx = assert_some!(Fixture::new(&[ClusterId::IDENTIFY]));
        // attr 0x0000, type U16 (0x21), value 0x000A.
        let req = assert_some!(global_request(0x05, true, &[0x00, 0x00, 0x21, 0x0A, 0x00]));
        let outcome = fx.dispatch(&mut [], ClusterId::IDENTIFY.0, &req);

        assert!(outcome.event.is_some());
        // 0x05 never emits a response.
        assert_eq!(fx.pending.len(), 0);
        // The write was applied to the cluster's attribute store.
        assert_eq!(
            assert_some!(fx.identify.first()).cluster.attributes().get(AttributeId(0x0000)),
            Some(&data_types::ZclValue::U16(0x000A))
        );
    }

    #[test]
    fn write_undivided_read_only_attribute_applies_nothing() {
        // Undivided (0x03) all-or-nothing: a read-only target must leave the
        // store untouched and still queue a 0x04 response with a failure
        // record.
        let mut fx = assert_some!(Fixture::new(&[ClusterId::TEMPERATURE]));
        let mut temp = TemperatureCluster::new(-4000, 12500);
        let mut clusters = [ClusterRef { endpoint: EP, cluster: &mut temp }];
        // MeasuredValue (0x0000) is read-only; type I16 (0x29), value 0x0064.
        let req = assert_some!(global_request(0x03, true, &[0x00, 0x00, 0x29, 0x64, 0x00]));
        let outcome = fx.dispatch(&mut clusters, ClusterId::TEMPERATURE.0, &req);

        assert!(outcome.event.is_some());
        assert_eq!(fx.pending.len(), 1);
        let resp = assert_ok!(ZclFrame::parse(assert_some!(fx.pending.first()).zcl_data.as_slice()));
        assert_eq!(resp.header.command_id.0, 0x04);
        // Read-only attribute → non-success status, nothing applied.
        assert_ne!(assert_some!(resp.payload.first().copied()), u8::from(ZclStatus::Success));
    }
}
