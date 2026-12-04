//! Zigbee PRO R22 ZDO (Zigbee Device Object) / ZDP (Zigbee Device Profile).
//!
//! This crate implements the ZDO layer sitting on top of APS endpoint 0.
//! It handles device and service discovery, binding management, network
//! management, and the `Device_annce` broadcast.
//!
//! # Architecture
//! ```text
//! ┌─────────────────────────────────────────┐
//! │  Application / ZCL / BDB                │
//! └───────────────┬─────────────────────────┘
//! ┌───────────────┴─────────────────────────┐
//! │  ZDO Layer (this crate)                 │
//! │  ├── descriptors   — node/power/simple  │
//! │  ├── discovery     — addr/desc/EP/match │
//! │  ├── binding_mgmt  — bind/unbind        │
//! │  ├── network_mgmt  — mgmt LQI/RTG/…    │
//! │  ├── device_announce                    │
//! │  └── handler       — ZDP dispatcher     │
//! └───────────────┬─────────────────────────┘
//!                 │  APS endpoint 0
//! ┌───────────────┴─────────────────────────┐
//! │  APS Layer (zigbee-aps)                 │
//! └─────────────────────────────────────────┘
//! ```

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Option and Result with const closures,
// `From`, `Ord` and slice ranges like the rest of the code: the ZDP reader and
// writer and the request and response codecs are const functions. The wire
// codes of the ZDP enums (`From<_> for u8`) and `==` on the ZDP status in const
// functions (`derive_const`). Integer conversions that cannot lose bits
// (`widen`) or keep the low bits on purpose (`truncate`), also in constant
// contexts (`integer_widen_truncate`).
#![feature(
    const_closures,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_result_trait_fn,
    const_trait_impl,
    const_try,
    derive_const,
    integer_widen_truncate
)]

#[cfg(test)] extern crate alloc;
#[cfg(test)] extern crate std;

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;

pub mod binding_mgmt;
mod codec;
pub mod descriptors;
pub mod device_announce;
pub mod discovery;
pub mod handler;
pub mod network_mgmt;
pub mod parent_annce;

use crate::{
    binding_mgmt::{BindReq, BindTarget},
    codec::Writer,
    descriptors::{NodeDescriptor, PowerDescriptor, SimpleDescriptor},
    device_announce::DeviceAnnounce,
    discovery::RequestType,
    handler::{is_unicast_short, short_address},
};
use core::{array, mem, mem::offset_of};
use zigbee_aps::{ApsAddress, ApsAddressMode, ApsLayer, ApsStatus, ApsTxOptions, apsde, binding};
use zigbee_mac::MacDriver;
use zigbee_nwk::{
    DeviceType,
    NwkLayer,
    NwkStatus,
    nlme::{JoinMethod, NetworkDescriptor},
    routing::MAX_SOURCE_ROUTE_RELAYS,
    security::{NWK_AUX_HEADER_LEN, NwkReplayCounter},
};
use zigbee_types::{ChannelMask, IeeeAddress, ShortAddress};

// ── Well-known ZDP constants ────────────────────────────────────

/// ZDO endpoint — all ZDP traffic is carried on APS endpoint 0.
pub const ZDO_ENDPOINT: u8 = 0x00;

/// Zigbee Device Profile identifier.
pub const ZDP_PROFILE_ID: u16 = 0x0000;

/// Broadcast address for `RxOnWhenIdle` devices (used for `Device_annce`).
pub const BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;

/// Broadcast address for all routers and the coordinator.
///
/// R22 §2.4.3.1.12 requires `Parent_annce` to use this address: only devices
/// with a child table act on it, and an end device that receives one drops it.
pub const BROADCAST_ROUTERS: u16 = 0xFFFC;

// ── ZDP cluster identifiers ────────────────────────────────────

// Device and service discovery
/// `NWK_addr_req`.
pub const NWK_ADDR_REQ: u16 = 0x0000;
/// `NWK_addr_rsp`.
pub const NWK_ADDR_RSP: u16 = 0x8000;
/// `IEEE_addr_req`.
pub const IEEE_ADDR_REQ: u16 = 0x0001;
/// `IEEE_addr_rsp`.
pub const IEEE_ADDR_RSP: u16 = 0x8001;
/// `Node_Desc_req`.
pub const NODE_DESC_REQ: u16 = 0x0002;
/// `Node_Desc_rsp`.
pub const NODE_DESC_RSP: u16 = 0x8002;
/// `Power_Desc_req`.
pub const POWER_DESC_REQ: u16 = 0x0003;
/// `Power_Desc_rsp`.
pub const POWER_DESC_RSP: u16 = 0x8003;
/// `Simple_Desc_req`.
pub const SIMPLE_DESC_REQ: u16 = 0x0004;
/// `Simple_Desc_rsp`.
pub const SIMPLE_DESC_RSP: u16 = 0x8004;
/// `Active_EP_req`.
pub const ACTIVE_EP_REQ: u16 = 0x0005;
/// `Active_EP_rsp`.
pub const ACTIVE_EP_RSP: u16 = 0x8005;
/// `Match_Desc_req`.
pub const MATCH_DESC_REQ: u16 = 0x0006;
/// `Match_Desc_rsp`.
pub const MATCH_DESC_RSP: u16 = 0x8006;
/// `Device_annce`.
pub const DEVICE_ANNCE: u16 = 0x0013;

// Binding management
/// `Bind_req`.
pub const BIND_REQ: u16 = 0x0021;
/// `Bind_rsp`.
pub const BIND_RSP: u16 = 0x8021;
/// `Unbind_req`.
pub const UNBIND_REQ: u16 = 0x0022;
/// `Unbind_rsp`.
pub const UNBIND_RSP: u16 = 0x8022;

// Network management
/// `Mgmt_Lqi_req`.
pub const MGMT_LQI_REQ: u16 = 0x0031;
/// `Mgmt_Lqi_rsp`.
pub const MGMT_LQI_RSP: u16 = 0x8031;
/// `Mgmt_Rtg_req`.
pub const MGMT_RTG_REQ: u16 = 0x0032;
/// `Mgmt_Rtg_rsp`.
pub const MGMT_RTG_RSP: u16 = 0x8032;
/// `Mgmt_Bind_req`.
pub const MGMT_BIND_REQ: u16 = 0x0033;
/// `Mgmt_Bind_rsp`.
pub const MGMT_BIND_RSP: u16 = 0x8033;
/// `Mgmt_Leave_req`.
pub const MGMT_LEAVE_REQ: u16 = 0x0034;
/// `Mgmt_Leave_rsp`.
pub const MGMT_LEAVE_RSP: u16 = 0x8034;
/// `Mgmt_Permit_Joining_req`.
pub const MGMT_PERMIT_JOINING_REQ: u16 = 0x0036;
/// `Mgmt_Permit_Joining_rsp`.
pub const MGMT_PERMIT_JOINING_RSP: u16 = 0x8036;
/// `Mgmt_NWK_Update_req`.
pub const MGMT_NWK_UPDATE_REQ: u16 = 0x0038;
/// `Mgmt_NWK_Update_notify`.
pub const MGMT_NWK_UPDATE_RSP: u16 = 0x8038;

/// R22 Parent Announce (a router announces the children it parents).
pub const PARENT_ANNCE: u16 = 0x001F;
/// R22 Parent Announce Response (children the responder is keeping).
pub const PARENT_ANNCE_RSP: u16 = 0x801F;

// ── The ZDO layer ───────────────────────────────────────────────

/// Most application endpoints the registry holds.
pub const MAX_LOCAL_ENDPOINTS: usize = 32;

/// Maximum concurrent pending ZDP requests.
const MAX_PENDING_ZDP: usize = 4;

/// Largest response payload a pending request keeps.
const PENDING_PAYLOAD_LEN: usize = 128;

// ── ZDP frame budget ────────────────────────────────────────────

/// IEEE 802.15.4 `aMaxPhyPacketSize`.
const PHY_MAX_PACKET_SIZE: usize = 127;
/// Intra-PAN MAC data frame with short source and destination addresses:
/// frame control (2) + sequence (1) + PAN ID (2) + dst (2) + src (2) + FCS (2).
const MAC_SHORT_DATA_OVERHEAD: usize = 11;
/// NWK data header without optional fields (R22 3.3.1): frame control (2) +
/// dst (2) + src (2) + radius (1) + sequence (1).
const NWK_DATA_HEADER_LEN: usize = 8;
/// NWK MIC at the mandatory security level 5 (MIC-32).
const NWK_MIC_LEN: usize = 4;
/// APS unicast data header (R22 2.2.5.1): frame control (1) + dst endpoint
/// (1) + cluster (2) + profile (2) + src endpoint (1) + APS counter (1).
const APS_UNICAST_DATA_HEADER_LEN: usize = 8;

/// Largest ZDP ASDU (transaction sequence number included) that fits one
/// unfragmented NWK-secured APS unicast without NWK source routing.
///
/// ZDP never uses APS security or APS fragmentation, so the budget is the PHY
/// packet minus the MAC, NWK (header, auxiliary security header, MIC) and APS
/// unicast data overhead: `127 - 11 - 8 - 14 - 4 - 8 = 82`.
pub const ZDP_MAX_PAYLOAD: usize = PHY_MAX_PACKET_SIZE
    - MAC_SHORT_DATA_OVERHEAD
    - NWK_DATA_HEADER_LEN
    - NWK_AUX_HEADER_LEN
    - NWK_MIC_LEN
    - APS_UNICAST_DATA_HEADER_LEN;

/// Worst-case NWK source-route subframe (relay count + relay index + relay
/// list) a concentrator adds to a unicast data frame.
pub const ZDP_SOURCE_ROUTE_RESERVE: usize = 2 + 2 * MAX_SOURCE_ROUTE_RELAYS;

const _: () = assert!(ZDP_MAX_PAYLOAD == 82, "the ZDP budget of a secured unicast is 82 octets");

/// Largest ZDP ASDU (transaction sequence number included) any single
/// unfragmented frame this stack can receive may carry.
///
/// An unsecured NWK frame (`nwkSecurityLevel = 0` networks are supported) has
/// no auxiliary header or MIC, so `127 - 11 - 8 - 8 = 100`. Every secured
/// frame, and every response this node transmits ([`ZDP_MAX_PAYLOAD`]), is
/// smaller.
pub const ZDP_MAX_RX_PAYLOAD: usize =
    PHY_MAX_PACKET_SIZE - MAC_SHORT_DATA_OVERHEAD - NWK_DATA_HEADER_LEN - APS_UNICAST_DATA_HEADER_LEN;

const _: () = assert!(ZDP_MAX_RX_PAYLOAD == 100, "the ZDP budget of an unsecured frame is 100 octets");

// ── ZDP response status codes (Zigbee spec Table 2-138) ────────

/// ZDP status returned in every ZDP response frame.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ZdpStatus {
    /// The request succeeded.
    Success        = 0x00,
    /// `INV_REQUESTTYPE`: the request type is invalid.
    InvRequestType = 0x80,
    /// `DEVICE_NOT_FOUND`: the addressed device is not known.
    DeviceNotFound = 0x81,
    /// `INVALID_EP`: the endpoint is outside 0x01..=0xF0.
    InvalidEp      = 0x82,
    /// `NOT_ACTIVE`: the endpoint has no simple descriptor.
    NotActive      = 0x83,
    /// `NOT_SUPPORTED`: the request is not supported.
    NotSupported   = 0x84,
    /// `TIMEOUT`: the request timed out.
    Timeout        = 0x85,
    /// `NO_MATCH`: no descriptor matched.
    NoMatch        = 0x86,
    /// R22 Table 2-138 `TABLE_FULL` (0x8C). `0x87` is reserved.
    TableFull      = 0x8C,
    /// `NO_ENTRY`: the table entry does not exist.
    NoEntry        = 0x88,
    /// `NO_DESCRIPTOR`: the descriptor is not available.
    NoDescriptor   = 0x89,
    /// APS status returned when remote Trust Center policy changes are
    /// disabled.
    IllegalRequest = 0xA3,
    /// R22 §4.7.3.2 status for a TC-significant request while whitelist mode is
    /// active.
    TrustCenterPolicyNotSupported = 0xAA,
}

impl ZdpStatus {
    /// Parse a ZDP status byte.  Returns `None` for unknown codes.
    #[must_use = "the status is only decoded"]
    #[inline]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x00 => Some(Self::Success),
            0x80 => Some(Self::InvRequestType),
            0x81 => Some(Self::DeviceNotFound),
            0x82 => Some(Self::InvalidEp),
            0x83 => Some(Self::NotActive),
            0x84 => Some(Self::NotSupported),
            0x85 => Some(Self::Timeout),
            0x86 => Some(Self::NoMatch),
            0x88 => Some(Self::NoEntry),
            0x89 => Some(Self::NoDescriptor),
            0x8C => Some(Self::TableFull),
            0xA3 => Some(Self::IllegalRequest),
            0xAA => Some(Self::TrustCenterPolicyNotSupported),
            _ => None,
        }
    }
}

const impl From<ZdpStatus> for u8 {
    /// The status code on the wire.
    #[inline]
    fn from(status: ZdpStatus) -> Self {
        match status {
            ZdpStatus::Success => 0x00,
            ZdpStatus::InvRequestType => 0x80,
            ZdpStatus::DeviceNotFound => 0x81,
            ZdpStatus::InvalidEp => 0x82,
            ZdpStatus::NotActive => 0x83,
            ZdpStatus::NotSupported => 0x84,
            ZdpStatus::Timeout => 0x85,
            ZdpStatus::NoMatch => 0x86,
            ZdpStatus::TableFull => 0x8C,
            ZdpStatus::NoEntry => 0x88,
            ZdpStatus::NoDescriptor => 0x89,
            ZdpStatus::IllegalRequest => 0xA3,
            ZdpStatus::TrustCenterPolicyNotSupported => 0xAA,
        }
    }
}

/// Backwards-compatible alias.
pub type ZdoStatus = ZdpStatus;

impl From<NwkStatus> for ZdpStatus {
    /// The ZDP status a failed (or successful) NWK primitive reports.
    #[inline]
    fn from(status: NwkStatus) -> Self {
        match status {
            NwkStatus::Success => Self::Success,
            NwkStatus::NoNetworks => Self::DeviceNotFound,
            NwkStatus::NotPermitted => Self::NotSupported,
            NwkStatus::InvalidRequest => Self::InvRequestType,
            NwkStatus::NeighborTableFull => Self::TableFull,
            NwkStatus::InvalidParameter
            | NwkStatus::StartupFailure
            | NwkStatus::AlreadyPresent
            | NwkStatus::SyncFailure
            | NwkStatus::UnknownDevice
            | NwkStatus::UnsupportedAttribute
            | NwkStatus::MaxFrmCounterReached
            | NwkStatus::NoKey
            | NwkStatus::BadCcmOutput
            | NwkStatus::RouteDiscoveryFailed
            | NwkStatus::RouteError
            | NwkStatus::BtTableFull
            | NwkStatus::FrameNotBuffered
            | NwkStatus::FrameTooLong => Self::NotActive,
            // A failure of a later NWK revision has no closer ZDP status.
            _unknown => Self::NotActive,
        }
    }
}

/// Runtime counters for ZDO request handling and response transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct ZdoDiagnostics {
    /// `Active_EP_req`s handled.
    pub active_ep_requests:    u32,
    /// ZDP indications received.
    pub indications:           u32,
    /// Cluster of the last indication.
    pub last_cluster:          u16,
    /// Cluster of the last response sent.
    pub last_response_cluster: u16,
    /// `Node_Desc_req`s handled.
    pub node_desc_requests:    u32,
    /// Responses this node tried to send.
    pub response_attempts:     u32,
    /// Responses the APS layer refused.
    pub response_failures:     u32,
    /// Responses the APS layer accepted.
    pub response_successes:    u32,
    /// `Simple_Desc_req`s handled.
    pub simple_desc_requests:  u32,
}

// ── ZDO error type ──────────────────────────────────────────────

/// Errors originating from the ZDO layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ZdoError {
    /// The underlying APS layer returned an error.
    ApsError(ApsStatus),
    /// Serialization buffer is too small for the frame.
    BufferTooSmall,
    /// A parsed field contains an invalid / reserved value.
    InvalidData,
    /// Input data is shorter than required by the frame format.
    InvalidLength,
    /// An internal fixed-capacity table is full.
    TableFull,
}

/// Zigbee Device Object layer, generic over the MAC driver.
///
/// Owns the APS layer and all ZDO-local state (descriptors, endpoint
/// registry, address caches, etc.).
// `multiple_inherent_impl` is checked at the type, and each `impl` block
// after the first expects it: the lint has to run here under the default
// lint set as well, or those expectations go unfulfilled.
#[warn(clippy::multiple_inherent_impl)]
pub struct ZdoLayer<M: MacDriver> {
    /// Underlying APS layer.
    aps: ApsLayer<M>,
    /// Request and response counters.
    diagnostics: ZdoDiagnostics,
    /// Registered application endpoints with their simple descriptors.
    endpoints: heapless::Vec<SimpleDescriptor, MAX_LOCAL_ENDPOINTS>,
    /// Cached local IEEE (extended) address.
    local_ieee_addr: IeeeAddress,
    /// Cached local NWK (short) address.
    local_nwk_addr: ShortAddress,
    /// This node's node descriptor.
    node_descriptor: NodeDescriptor,
    /// Whether the current timer belongs to an already-constructed,
    /// potentially multi-frame Parent Announce sequence.
    #[cfg(feature = "router")]
    parent_annce_sequence_active: bool,
    /// `apsParentAnnounceTimer` (R22 Table 2-24, AIB id 0xCE): seconds left
    /// before the next `Parent_annce` broadcast, `0` when not running.
    ///
    /// Only a router/coordinator ever runs this timer, so it is gated on the
    /// `router` feature and a leaf build's `ZdoLayer` keeps its previous size.
    #[cfg(feature = "router")]
    parent_annce_timer_secs: u16,
    /// Pending ZDP request-response table for TSN correlation.
    pending_responses: [PendingZdpResponse; MAX_PENDING_ZDP],
    /// Accepted TC policy update for the owning BDB layer to consume.
    pending_trust_center_allow_joins: Option<bool>,
    /// This node's power descriptor.
    power_descriptor: PowerDescriptor,
    /// ZDP transaction-sequence-number counter.
    seq: u8,
    /// Whether `seq` has been seeded from per-device entropy.
    seq_seeded: bool,
    /// The Trust Center policy incoming `Mgmt_Permit_Joining_req`s are
    /// checked against.
    trust_center_policy: TrustCenterPolicy,
}

/// The Trust Center policy for remote permit-joining changes.
#[derive(Clone, Copy, Default)]
struct TrustCenterPolicy {
    /// Whether this Trust Center accepts remote TC-significant permit-join
    /// changes.
    allow_remote_change: bool,
    /// Whether the Trust Center currently restricts admission to its whitelist.
    use_whitelist:       bool,
}

impl TrustCenterPolicy {
    /// Whether a Trust Center with this policy refuses a remote permit-joining
    /// change.
    const fn refuses_remote_change(self) -> bool { !self.allow_remote_change || self.use_whitelist }
}

/// A pending ZDP request awaiting its response.
#[derive(Clone)]
struct PendingZdpResponse {
    /// Whether the slot is allocated.
    active:         bool,
    /// Whether the response has been received.
    completed:      bool,
    /// Response payload (copied when received).
    payload:        heapless::Vec<u8, PENDING_PAYLOAD_LEN>,
    /// Destination the request was sent to. A unicast request only accepts
    /// a response from that node; a broadcast request accepts any responder.
    peer:           ShortAddress,
    /// Collection window for one-to-many responses such as Parent Announce.
    ///
    /// Zero for the ordinary single-response requests managed by their caller.
    remaining_secs: u16,
    /// Expected response cluster ID.
    rsp_cluster:    u16,
    /// Transaction sequence number of the request.
    tsn:            u8,
}

impl PendingZdpResponse {
    /// Free the slot (its payload stays until the slot is reused).
    const fn release(&mut self) {
        self.active = false;
        self.completed = false;
        self.remaining_secs = 0;
    }
}

impl Default for PendingZdpResponse {
    fn default() -> Self {
        Self {
            active:         false,
            completed:      false,
            payload:        heapless::Vec::new(),
            peer:           ShortAddress::BROADCAST,
            remaining_secs: 0,
            rsp_cluster:    0,
            tsn:            0,
        }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the ZDO layer's services live in one module each (`Device_annce`, ZDP dispatcher, `Parent_annce`, host endpoints)"
)]
impl<M: MacDriver> ZdoLayer<M> {
    /// Request active endpoints from a remote node.
    ///
    /// **Legacy**: the response arrives asynchronously and cannot complete
    /// inside this one-shot call, so the request is sent, its pending slot is
    /// released and `Timeout` is returned. Use [`Self::start_active_ep_req`]
    /// plus [`Self::take_response`] instead.
    ///
    /// # Errors
    ///
    /// The error of [`Self::start_active_ep_req`], otherwise
    /// [`ZdpStatus::Timeout`].
    #[deprecated(since = "0.1.0", note = "use start_active_ep_req plus take_response")]
    #[inline]
    pub async fn active_ep_req(&mut self, dst: ShortAddress) -> Result<heapless::Vec<u8, 32>, ZdpStatus> {
        let (slot, _) = self.start_active_ep_req(dst).await?;
        self.cancel_pending(slot);
        Err(ZdpStatus::Timeout)
    }

    /// Immutable reference to the underlying APS layer.
    #[inline]
    pub const fn aps(&self) -> &ApsLayer<M> { &self.aps }

    /// Mutable reference to the underlying APS layer.
    #[inline]
    pub const fn aps_mut(&mut self) -> &mut ApsLayer<M> { &mut self.aps }

    /// Create a binding on a remote device via `Bind_req` (0x0021).
    ///
    /// Fire-and-forget: the request carries the complete R22 2.4.3.2.2
    /// payload (including `DstAddrMode`, `DstAddress` and `DstEndp`) but no
    /// response slot is held, because this signature cannot hand one back.
    /// Use [`Self::start_bind_req`] to observe the `Bind_rsp` status.
    ///
    /// # Errors
    ///
    /// The error of [`Self::start_bind_req`].
    #[inline]
    pub async fn bind_req(&mut self, dst: ShortAddress, entry: &binding::Entry) -> Result<(), ZdpStatus> {
        let (slot, _) = self.start_bind_req(dst, &bind_req_from_entry(entry)?).await?;
        self.cancel_pending(slot);
        Ok(())
    }

    /// Release every pending request slot.
    ///
    /// Used by commissioning resets (factory reset, leave, steering restart):
    /// responses to requests issued on a previous network must never be
    /// matched against new requests, and an abandoned request must not keep
    /// one of the few slots allocated forever.
    #[inline]
    pub fn cancel_all_pending(&mut self) {
        for slot in &mut self.pending_responses {
            slot.release();
        }
    }

    /// Cancel a pending request slot.
    #[inline]
    pub const fn cancel_pending(&mut self, slot: usize) {
        if let Some(pending) = self.pending_responses.get_mut(slot) {
            pending.release();
        }
    }

    /// Route an incoming ZDP response into the pending client-request table.
    #[inline]
    pub fn deliver_client_response(&mut self, indication: &apsde::DataIndication<'_>) -> bool {
        if indication.dst_endpoint != ZDO_ENDPOINT || indication.profile_id != ZDP_PROFILE_ID {
            return false;
        }
        let Some((&tsn, payload)) = indication.payload.split_first() else {
            return false;
        };
        self.deliver_response_from(short_address(indication.src_address), indication.cluster_id, tsn, payload)
    }

    /// Try to deliver an incoming ZDP response to a pending request.
    /// Returns true if the response was consumed.
    ///
    /// This legacy entry point correlates on cluster and TSN only; frames
    /// received from the network must use [`Self::deliver_response_from`] so
    /// a third node cannot complete a unicast request by guessing its TSN.
    #[inline]
    pub fn deliver_response(&mut self, cluster: u16, tsn: u8, payload: &[u8]) -> bool {
        self.deliver_response_from(None, cluster, tsn, payload)
    }

    /// Deliver a ZDP response received from `source` (when known).
    ///
    /// A request that was unicast to a node only accepts a response whose NWK
    /// source is that node; a broadcast request accepts any responder.
    #[inline]
    pub fn deliver_response_from(
        &mut self,
        source: Option<ShortAddress>,
        cluster: u16,
        tsn: u8,
        payload: &[u8],
    ) -> bool {
        for slot in &mut self.pending_responses {
            let peer_matches = source.is_none_or(|responder| !is_unicast_short(slot.peer) || slot.peer == responder);
            if slot.active && !slot.completed && slot.rsp_cluster == cluster && slot.tsn == tsn && peer_matches {
                slot.payload = payload.iter().copied().take(PENDING_PAYLOAD_LEN).collect();
                slot.completed = true;
                return true;
            }
        }
        false
    }

    /// Broadcast `Device_annce` (ZDP cluster 0x0013) after joining.
    ///
    /// Provided for backwards compatibility — prefer
    /// [`Self::send_device_annce`] for the full implementation.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::NotActive`] when the broadcast cannot be sent.
    #[inline]
    pub async fn device_annce(&mut self, nwk_addr: ShortAddress, ieee_addr: IeeeAddress) -> Result<(), ZdpStatus> {
        let annce = DeviceAnnounce { capability: self.node_descriptor.mac_capabilities, ieee_addr, nwk_addr };
        log::debug!("[ZDO] Device_annce nwk=0x{:04X} ieee={:02X?}", nwk_addr.get(), ieee_addr);
        let frame = device_annce_frame(self.next_seq(), &annce).map_err(|_error| ZdpStatus::NotActive)?;
        self.send_zdp_broadcast(DEVICE_ANNCE, &frame).await.map_err(|_error| ZdpStatus::NotActive)
    }

    /// A copy of the request and response counters.
    #[inline]
    pub const fn diagnostics(&self) -> ZdoDiagnostics { self.diagnostics }

    /// Return the list of registered simple descriptors.
    #[inline]
    pub fn endpoints(&self) -> &[SimpleDescriptor] { &self.endpoints }

    /// Find a registered simple descriptor by endpoint number.
    #[inline]
    pub fn find_endpoint(&self, ep: u8) -> Option<&SimpleDescriptor> {
        self.endpoints.iter().find(|desc| desc.endpoint == ep)
    }

    /// Backwards-compatible alias for [`Self::find_endpoint`].
    #[inline]
    pub fn get_local_descriptor(&self, endpoint: u8) -> Option<&SimpleDescriptor> { self.find_endpoint(endpoint) }

    /// Backwards-compatible alias for [`Self::endpoints`].
    #[inline]
    pub fn local_descriptors(&self) -> &[SimpleDescriptor] { &self.endpoints }

    /// The cached local IEEE address.
    #[inline]
    pub const fn local_ieee_addr(&self) -> IeeeAddress { self.local_ieee_addr }

    /// The cached local short address.
    #[inline]
    pub const fn local_nwk_addr(&self) -> ShortAddress { self.local_nwk_addr }

    /// Send `Match_Desc_req` to discover endpoints with matching clusters.
    ///
    /// **Legacy**: like [`Self::active_ep_req`], this releases its pending
    /// slot and returns `Timeout`. Use [`Self::start_match_desc_req`] instead.
    ///
    /// # Errors
    ///
    /// The error of [`Self::start_match_desc_req`], otherwise
    /// [`ZdpStatus::Timeout`].
    #[deprecated(since = "0.1.0", note = "use start_match_desc_req plus take_response")]
    #[inline]
    pub async fn match_desc_req(
        &mut self,
        dst: ShortAddress,
        profile_id: u16,
        input_clusters: &[u16],
        output_clusters: &[u16],
    ) -> Result<heapless::Vec<u8, 32>, ZdpStatus> {
        let (slot, _) = self.start_match_desc_req(dst, profile_id, input_clusters, output_clusters).await?;
        self.cancel_pending(slot);
        Err(ZdpStatus::Timeout)
    }

    /// Send `Mgmt_Permit_Joining_req` (ZDP cluster 0x0036).
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn mgmt_permit_joining_req(
        &mut self,
        dst: ShortAddress,
        duration: u8,
        tc_significance: bool,
    ) -> Result<(), ZdpStatus> {
        // TSN(1) + duration(1) + tc_significance(1)
        let frame = [self.next_seq(), duration, u8::from(tc_significance)];
        log::debug!("[ZDO] Mgmt_Permit_Joining_req dst=0x{:04X} dur={} tc={}", dst.get(), duration, tc_significance);
        self.send_zdp_unicast(dst, MGMT_PERMIT_JOINING_REQ, &frame).await.map_err(|_error| ZdpStatus::NotActive)
    }

    /// Create a new ZDO layer wrapping the given APS layer.
    #[inline(never)]
    pub fn new(aps: ApsLayer<M>) -> Self {
        Self {
            aps,
            diagnostics: ZdoDiagnostics::default(),
            endpoints: heapless::Vec::new(),
            local_ieee_addr: [0_u8; 8],
            local_nwk_addr: ShortAddress::UNASSIGNED,
            node_descriptor: NodeDescriptor::default(),
            #[cfg(feature = "router")]
            parent_annce_sequence_active: false,
            #[cfg(feature = "router")]
            parent_annce_timer_secs: 0,
            pending_responses: array::from_fn(|_| PendingZdpResponse::default()),
            pending_trust_center_allow_joins: None,
            power_descriptor: PowerDescriptor::default(),
            seq: 0,
            seq_seeded: false,
            trust_center_policy: TrustCenterPolicy::default(),
        }
    }

    /// Allocate the next ZDP transaction-sequence number (wrapping).
    ///
    /// The first number is seeded from the IEEE address and the monotonic
    /// clock so that a rebooted node does not replay the transaction numbers
    /// of its previous run, which a peer could otherwise correlate with a
    /// stale outstanding request.
    #[inline]
    pub fn next_seq(&mut self) -> u8 {
        if !self.seq_seeded {
            self.seq_seeded = true;
            let micros = self.aps.nwk().mac().monotonic_micros();
            // Little-endian EUI-64: the low bytes are the device-specific
            // serial, the high bytes the (shared) OUI.
            let [serial_low, serial_next, ..] = self.aps.nwk().nib().ieee_address;
            // The low byte of the folded clock.
            let clock: u8 = (micros ^ (micros >> 8_u32) ^ (micros >> 16_u32)).truncate();
            self.seq ^= clock ^ serial_low ^ serial_next.rotate_left(4);
        }
        let seq = self.seq;
        self.seq = seq.wrapping_add(1);
        seq
    }

    /// Join a network (wraps NLME-JOIN with association method).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_join(&mut self, network: &NetworkDescriptor) -> Result<ShortAddress, ZdpStatus> {
        self.nwk_mut().nlme_join_association(network).await.map_err(ZdpStatus::from)
    }

    /// Leave the current network (wraps NLME-LEAVE).
    ///
    /// Sends a secured NWK Leave command and disassociates. `rejoin` selects
    /// whether the device intends to rejoin, which decides how much of the NIB
    /// survives the leave.
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_leave(&mut self, rejoin: bool) -> Result<(), ZdpStatus> {
        self.nwk_mut().nlme_leave(rejoin).await.map_err(ZdpStatus::from)
    }

    /// Discover available networks (wraps NLME-NETWORK-DISCOVERY).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_network_discovery(
        &mut self,
        channel_mask: ChannelMask,
        scan_duration: u8,
    ) -> Result<heapless::Vec<NetworkDescriptor, 16>, ZdpStatus> {
        self.nwk_mut().nlme_network_discovery(channel_mask, scan_duration).await.map_err(ZdpStatus::from)
    }

    /// Form a new network — coordinator only (wraps NLME-NETWORK-FORMATION).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_network_formation(
        &mut self,
        channel_mask: ChannelMask,
        scan_duration: u8,
    ) -> Result<(), ZdpStatus> {
        self.nwk_mut().nlme_network_formation(channel_mask, scan_duration).await.map_err(ZdpStatus::from)
    }

    /// Open or close permit joining (wraps NLME-PERMIT-JOINING).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_permit_joining(&mut self, duration: u8) -> Result<(), ZdpStatus> {
        self.nwk_mut().nlme_permit_joining(duration).await.map_err(ZdpStatus::from)
    }

    /// Rejoin an existing network using the stored NWK key (wraps NLME-JOIN
    /// with Rejoin method).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_rejoin(&mut self, network: &NetworkDescriptor) -> Result<ShortAddress, ZdpStatus> {
        self.nwk_mut().nlme_join(network, JoinMethod::Rejoin).await.map_err(ZdpStatus::from)
    }

    /// Rejoin with a durable incoming NWK replay commit hook.
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_rejoin_with_replay_commit<F>(
        &mut self,
        network: &NetworkDescriptor,
        replay_commit: &mut F,
    ) -> Result<ShortAddress, ZdpStatus>
    where
        F: FnMut(NwkReplayCounter) -> bool,
    {
        self.nwk_mut()
            .nlme_join_with_replay_commit(network, JoinMethod::Rejoin, replay_commit)
            .await
            .map_err(ZdpStatus::from)
    }

    /// Reset the stack (wraps NLME-RESET).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub fn nlme_reset(&mut self, warm_start: bool) -> Result<(), ZdpStatus> {
        self.nwk_mut().nlme_reset(warm_start).map_err(ZdpStatus::from)
    }

    /// Start router operation (wraps NLME-START-ROUTER).
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_start_router(&mut self) -> Result<(), ZdpStatus> {
        self.nwk_mut().nlme_start_router().await.map_err(ZdpStatus::from)
    }

    /// Rejoin a centralized network without NWK security so the Trust Center
    /// can authorize the node and transport the current network key.
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_trust_center_rejoin(&mut self, network: &NetworkDescriptor) -> Result<ShortAddress, ZdpStatus> {
        let mut volatile_commit = |_| true;
        self.nlme_trust_center_rejoin_with_replay_commit(network, &mut volatile_commit).await
    }

    /// Trust Center rejoin with a durable incoming NWK replay commit hook.
    ///
    /// Takes the same commit hook as [`Self::nlme_rejoin_with_replay_commit`]
    /// so both rejoin flavours resolve to one `join_via_rejoin`
    /// monomorphization instead of two, and so a Rejoin Response that does
    /// arrive NWK-secured commits its counter durably on this path too.
    ///
    /// # Errors
    ///
    /// The NWK layer's failure as a [`ZdpStatus`].
    #[inline]
    pub async fn nlme_trust_center_rejoin_with_replay_commit<F>(
        &mut self,
        network: &NetworkDescriptor,
        replay_commit: &mut F,
    ) -> Result<ShortAddress, ZdpStatus>
    where
        F: FnMut(NwkReplayCounter) -> bool,
    {
        self.nwk_mut()
            .nlme_join_with_replay_commit(network, JoinMethod::TrustCenterRejoin, replay_commit)
            .await
            .map_err(ZdpStatus::from)
    }

    /// This node's node descriptor.
    #[inline]
    pub const fn node_descriptor(&self) -> &NodeDescriptor { &self.node_descriptor }

    /// Shortcut: immutable reference to the NWK layer.
    #[inline]
    pub const fn nwk(&self) -> &NwkLayer<M> { self.aps.nwk() }

    /// Shortcut: mutable reference to the NWK layer.
    #[inline]
    pub const fn nwk_mut(&mut self) -> &mut NwkLayer<M> { self.aps.nwk_mut() }

    /// Number of currently allocated pending request slots.
    #[inline]
    pub fn pending_count(&self) -> usize { self.pending_responses.iter().filter(|slot| slot.active).count() }

    /// Return the transaction-sequence number registered for a pending
    /// request slot, if any. Primarily useful for tests that need to build a
    /// matching response frame for an event-driven request.
    #[inline]
    pub fn pending_tsn(&self, slot: usize) -> Option<u8> {
        self.pending_responses.get(slot).filter(|pending| pending.active).map(|pending| pending.tsn)
    }

    /// This node's power descriptor.
    #[inline]
    pub const fn power_descriptor(&self) -> &PowerDescriptor { &self.power_descriptor }

    /// Register an application endpoint with its simple descriptor.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when [`MAX_LOCAL_ENDPOINTS`] endpoints are
    /// registered already.
    #[inline]
    pub fn register_endpoint(&mut self, desc: SimpleDescriptor) -> Result<(), ZdpStatus> {
        self.endpoints.push(desc).map_err(|_rejected| ZdpStatus::TableFull)
    }

    /// Register a pending request sent to `peer`, returns the slot index.
    fn register_pending(&mut self, tsn: u8, rsp_cluster: u16, peer: ShortAddress) -> Option<usize> {
        let (index, slot) = self.pending_responses.iter_mut().enumerate().find(|candidate| !candidate.1.active)?;
        slot.active = true;
        slot.tsn = tsn;
        slot.rsp_cluster = rsp_cluster;
        slot.peer = peer;
        slot.payload.clear();
        slot.completed = false;
        slot.remaining_secs = 0;
        Some(index)
    }

    /// Send a ZDP broadcast frame (to 0xFFFD — `RxOnWhenIdle` devices).
    async fn send_zdp_broadcast(&mut self, cluster_id: u16, payload: &[u8]) -> Result<(), ZdoError> {
        self.send_zdp_broadcast_to(BROADCAST_RX_ON_IDLE, cluster_id, payload).await
    }

    /// Send a ZDP broadcast frame to an explicit broadcast address.
    ///
    /// Each ZDP broadcast has a *normative* destination — `Device_annce` uses
    /// 0xFFFD while `Parent_annce` must use 0xFFFC (R22 §2.4.3.1.12) — so the
    /// address is a parameter rather than a single stack-wide default.
    async fn send_zdp_broadcast_to(
        &mut self,
        destination: u16,
        cluster_id: u16,
        payload: &[u8],
    ) -> Result<(), ZdoError> {
        self.send_zdp_unicast(ShortAddress::new(destination), cluster_id, payload).await
    }

    /// Send a ZDP frame (unicast to `dst`).
    ///
    /// A unicast ZDP frame — request *and* response alike — is transmitted
    /// with an APS acknowledgement requested (R22 §2.4.1.2): ZDP has no
    /// application-level retry of its own, so the APS retry is what carries a
    /// descriptor or management response through a transient route failure.
    /// Broadcasts are never acknowledged; `send_zdp_broadcast` routes through
    /// here with a broadcast address and must not set the bit.
    async fn send_zdp_unicast(&mut self, dst: ShortAddress, cluster_id: u16, payload: &[u8]) -> Result<(), ZdoError> {
        let req = apsde::DataRequest::new(
            ApsAddressMode::Short,
            ApsAddress::Short(dst),
            ZDO_ENDPOINT,
            ZDP_PROFILE_ID,
            cluster_id,
            ZDO_ENDPOINT,
            payload,
        )
        .with_tx_options(ApsTxOptions::new().with_use_nwk_key(true).with_ack_request(is_unicast_short(dst)));
        self.aps.apsde_data_request(&req).await.map(drop).map_err(ZdoError::ApsError)
    }

    /// Set the cached local IEEE address.
    #[inline]
    pub const fn set_local_ieee_addr(&mut self, addr: IeeeAddress) { self.local_ieee_addr = addr; }

    /// Set the cached local short address.
    #[inline]
    pub const fn set_local_nwk_addr(&mut self, addr: ShortAddress) { self.local_nwk_addr = addr; }

    /// Set this node's node descriptor.
    #[inline]
    pub const fn set_node_descriptor(&mut self, desc: NodeDescriptor) { self.node_descriptor = desc; }

    /// Set this node's power descriptor.
    #[inline]
    pub const fn set_power_descriptor(&mut self, desc: PowerDescriptor) { self.power_descriptor = desc; }

    /// Synchronize the Trust Center policy used by incoming
    /// `Mgmt_Permit_Joining` requests.
    #[inline]
    pub const fn set_trust_center_permit_joining_policy(
        &mut self,
        allow_remote_policy_change: bool,
        use_whitelist: bool,
    ) {
        self.trust_center_policy = TrustCenterPolicy { allow_remote_change: allow_remote_policy_change, use_whitelist };
    }

    /// Request a `Simple_Desc` from a remote node.
    ///
    /// **Legacy**: asynchronous ZDO response delivery cannot complete inside
    /// this one-shot call, so it returns `Timeout`. New callers must use
    /// [`Self::start_simple_desc_req`] plus [`Self::take_response`] instead.
    ///
    /// # Errors
    ///
    /// The error of [`Self::start_simple_desc_req`], otherwise
    /// [`ZdpStatus::Timeout`].
    #[deprecated(since = "0.1.0", note = "use start_simple_desc_req plus take_response")]
    #[inline]
    pub async fn simple_desc_req(&mut self, dst: ShortAddress, endpoint: u8) -> Result<SimpleDescriptor, ZdpStatus> {
        let (slot, _) = self.start_simple_desc_req(dst, endpoint).await?;
        self.cancel_pending(slot);
        Err(ZdpStatus::Timeout)
    }

    /// Start an event-driven `Active_EP_req` and return its pending-response
    /// slot and transaction-sequence number.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_active_ep_req(&mut self, dst: ShortAddress) -> Result<(usize, u8), ZdpStatus> {
        // NWK_addr_of_interest(2)
        self.start_request(dst, ACTIVE_EP_REQ, ACTIVE_EP_RSP, &dst.get().to_le_bytes()).await
    }

    /// Start an event-driven `Bind_req` (0x0021) and return its
    /// pending-response slot and transaction-sequence number. The `Bind_rsp`
    /// status byte is returned by [`Self::take_response`].
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::InvRequestType`] when the request cannot be serialized,
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_bind_req(&mut self, dst: ShortAddress, request: &BindReq) -> Result<(usize, u8), ZdpStatus> {
        self.start_binding_req(dst, BIND_REQ, BIND_RSP, request).await
    }

    /// Start an event-driven `Bind_req` or `Unbind_req` for `request`.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::InvRequestType`] when the request cannot be serialized,
    /// otherwise the error of `start_request`.
    async fn start_binding_req(
        &mut self,
        dst: ShortAddress,
        request_cluster: u16,
        response_cluster: u16,
        request: &BindReq,
    ) -> Result<(usize, u8), ZdpStatus> {
        // The largest Bind_req payload.
        let mut buf = [0_u8; 21];
        let len = request.serialize(&mut buf).map_err(|_error| ZdpStatus::InvRequestType)?;
        let body = buf.get(..len).ok_or(ZdpStatus::InvRequestType)?;
        self.start_request(dst, request_cluster, response_cluster, body).await
    }

    /// Start an event-driven `IEEE_addr_req` (resolve NWK address → IEEE
    /// address) and return its pending-response slot and transaction-sequence
    /// number.
    ///
    /// Always requests [`crate::discovery::RequestType::Single`] — Finding &
    /// Binding and other callers only need the address of the single queried
    /// device, never its associated-device list.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_ieee_addr_req(&mut self, dst: ShortAddress) -> Result<(usize, u8), ZdpStatus> {
        let [addr_low, addr_high] = dst.get().to_le_bytes();
        // NWK_addr_of_interest(2) + request_type(1) + start_index(1, unused
        // for a Single request)
        let body = [addr_low, addr_high, RequestType::Single.into(), 0];
        self.start_request(dst, IEEE_ADDR_REQ, IEEE_ADDR_RSP, &body).await
    }

    /// Start an event-driven `Match_Desc_req` and return its pending-response
    /// slot and transaction-sequence number.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::InvRequestType`] when the cluster lists cannot fit one
    /// ZDP frame ([`ZDP_MAX_PAYLOAD`]), [`ZdpStatus::TableFull`] when every
    /// pending slot is taken, [`ZdpStatus::NotActive`] when the request
    /// cannot be sent.
    #[inline]
    pub async fn start_match_desc_req(
        &mut self,
        dst: ShortAddress,
        profile_id: u16,
        input_clusters: &[u16],
        output_clusters: &[u16],
    ) -> Result<(usize, u8), ZdpStatus> {
        // addr(2) + profile(2) + in count(1) + out count(1) + lists, after
        // the TSN.
        let mut buf = [0_u8; ZDP_MAX_PAYLOAD - 1];
        let len = match_desc_req_body(&mut buf, dst, profile_id, input_clusters, output_clusters)
            .map_err(|_too_long| ZdpStatus::InvRequestType)?;
        let body = buf.get(..len).ok_or(ZdpStatus::InvRequestType)?;
        self.start_request(dst, MATCH_DESC_REQ, MATCH_DESC_RSP, body).await
    }

    /// Start a `Node_Desc` request and return its pending-response slot.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_node_desc_req(&mut self, dst: ShortAddress) -> Result<usize, ZdpStatus> {
        // NWK_addr_of_interest(2)
        self.start_request(dst, NODE_DESC_REQ, NODE_DESC_RSP, &dst.get().to_le_bytes()).await.map(|(slot, _)| slot)
    }

    /// Send the unicast ZDP request `TSN | body` and register it for
    /// response correlation.
    ///
    /// The pending slot is released again if the request cannot be sent, so a
    /// failed transmission never leaks one of the [`MAX_PENDING_ZDP`] slots.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::InvRequestType`] when the request does not fit one ZDP
    /// frame, [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    async fn start_request(
        &mut self,
        dst: ShortAddress,
        request_cluster: u16,
        response_cluster: u16,
        body: &[u8],
    ) -> Result<(usize, u8), ZdpStatus> {
        let tsn = self.next_seq();
        let mut buf = [0_u8; ZDP_MAX_PAYLOAD];
        let frame = zdp_frame(&mut buf, tsn, body).map_err(|_too_long| ZdpStatus::InvRequestType)?;
        let slot = self.register_pending(tsn, response_cluster, dst).ok_or(ZdpStatus::TableFull)?;
        log::debug!("[ZDO] request cluster=0x{:04X} dst=0x{:04X} tsn={}", request_cluster, dst.get(), tsn);
        if self.send_zdp_unicast(dst, request_cluster, frame).await.is_err() {
            self.cancel_pending(slot);
            return Err(ZdpStatus::NotActive);
        }
        Ok((slot, tsn))
    }

    /// Start an event-driven `Simple_Desc_req` and return its
    /// pending-response slot and transaction-sequence number.
    ///
    /// Unlike [`Self::simple_desc_req`], this does not block waiting for the
    /// response: the caller polls [`Self::take_response`] on the returned slot
    /// (and must [`Self::cancel_pending`] it on timeout) from its own bounded
    /// tick/poll step, so normal ZDO/ZCL traffic keeps flowing while the
    /// asynchronous `Simple_Desc_rsp` is in flight.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_simple_desc_req(&mut self, dst: ShortAddress, endpoint: u8) -> Result<(usize, u8), ZdpStatus> {
        let [addr_low, addr_high] = dst.get().to_le_bytes();
        // NWK_addr(2) + endpoint(1)
        self.start_request(dst, SIMPLE_DESC_REQ, SIMPLE_DESC_RSP, &[addr_low, addr_high, endpoint]).await
    }

    /// Start an event-driven `Unbind_req` (0x0022) and return its
    /// pending-response slot and transaction-sequence number.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::InvRequestType`] when the request cannot be serialized,
    /// [`ZdpStatus::TableFull`] when every pending slot is taken,
    /// [`ZdpStatus::NotActive`] when the request cannot be sent.
    #[inline]
    pub async fn start_unbind_req(&mut self, dst: ShortAddress, request: &BindReq) -> Result<(usize, u8), ZdpStatus> {
        self.start_binding_req(dst, UNBIND_REQ, UNBIND_RSP, request).await
    }

    /// Check if a pending request at the given slot has completed and take the
    /// result.
    #[inline]
    pub fn take_response(&mut self, slot: usize) -> Option<heapless::Vec<u8, 128>> {
        let pending = self.pending_responses.get_mut(slot).filter(|pending| pending.completed)?;
        pending.release();
        Some(mem::take(&mut pending.payload))
    }

    /// Take an accepted remote update to `trust_center_allow_joins`.
    #[inline]
    pub const fn take_trust_center_allow_joins_update(&mut self) -> Option<bool> {
        self.pending_trust_center_allow_joins.take()
    }

    /// Remove a binding on a remote device via `Unbind_req` (0x0022).
    ///
    /// Fire-and-forget like [`Self::bind_req`]; use
    /// [`Self::start_unbind_req`] to observe the `Unbind_rsp` status.
    ///
    /// # Errors
    ///
    /// The error of [`Self::start_unbind_req`].
    #[inline]
    pub async fn unbind_req(&mut self, dst: ShortAddress, entry: &binding::Entry) -> Result<(), ZdpStatus> {
        let (slot, _) = self.start_unbind_req(dst, &bind_req_from_entry(entry)?).await?;
        self.cancel_pending(slot);
        Ok(())
    }

    /// Construct a ZDO layer directly into caller-provided storage.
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

        let aps = field_ptr(slot, offset_of!(Self, aps), |layer: &Self| &layer.aps);
        // SAFETY: `slot` is valid, aligned storage for `Self` (the caller's
        // contract), so `aps` is valid, aligned storage for the APS layer.
        unsafe { ApsLayer::write_into(aps, mac, device_type) }
        write_field!(diagnostics, ZdoDiagnostics::default());
        write_field!(endpoints, heapless::Vec::new());
        write_field!(local_ieee_addr, [0_u8; 8]);
        write_field!(local_nwk_addr, ShortAddress::UNASSIGNED);
        write_field!(node_descriptor, NodeDescriptor::default());
        #[cfg(feature = "router")]
        write_field!(parent_annce_sequence_active, false);
        #[cfg(feature = "router")]
        write_field!(parent_annce_timer_secs, 0);
        write_field!(pending_responses, array::from_fn(|_| PendingZdpResponse::default()));
        write_field!(pending_trust_center_allow_joins, None);
        write_field!(power_descriptor, PowerDescriptor::default());
        write_field!(seq, 0);
        write_field!(seq_seeded, false);
        write_field!(trust_center_policy, TrustCenterPolicy::default());
    }
}

/// Endpoints registered at run time by a network co-processor host
/// (`host-passthrough`). They share the registry of the compile-time
/// endpoints, so the ZDO server answers `Active_EP_req`, `Simple_Desc_req`
/// and `Match_Desc_req` over both.
#[cfg(feature = "host-passthrough")]
#[expect(
    clippy::multiple_inherent_impl,
    reason = "the ZDO layer's services live in one module each (`Device_annce`, ZDP dispatcher, `Parent_annce`, host endpoints)"
)]
impl<M: MacDriver> ZdoLayer<M> {
    /// Remove endpoint `endpoint` from the registry; returns its descriptor.
    #[inline]
    pub fn unregister_endpoint(&mut self, endpoint: u8) -> Option<SimpleDescriptor> {
        let index = self.endpoints.iter().position(|registered| registered.endpoint == endpoint)?;
        Some(self.endpoints.remove(index))
    }

    /// Register `desc`, replacing the endpoint with the same number in place
    /// (its position in `Active_EP_rsp` is kept). Returns the replaced
    /// descriptor.
    ///
    /// # Errors
    ///
    /// [`ZdpStatus::TableFull`] when a new endpoint does not fit.
    #[inline]
    pub fn upsert_endpoint(&mut self, desc: SimpleDescriptor) -> Result<Option<SimpleDescriptor>, ZdpStatus> {
        match self.endpoints.iter_mut().find(|registered| registered.endpoint == desc.endpoint) {
            Some(registered) => Ok(Some(mem::replace(registered, desc))),
            None => self.register_endpoint(desc).map(|()| None),
        }
    }
}

/// Convert an APS binding entry into the ZDP `Bind_req`/`Unbind_req` payload;
/// [`ZdpStatus::NotSupported`] for a destination kind ZDP cannot carry.
const fn bind_req_from_entry(entry: &binding::Entry) -> Result<BindReq, ZdpStatus> {
    let dst = match entry.dst {
        binding::Destination::Group(group) => BindTarget::Group(group),
        binding::Destination::Unicast { dst_addr, dst_endpoint } => BindTarget::Unicast { dst_addr, dst_endpoint },
        _unknown => return Err(ZdpStatus::NotSupported),
    };
    Ok(BindReq { cluster_id: entry.cluster_id, dst, src_addr: entry.src_addr, src_endpoint: entry.src_endpoint })
}

/// `TSN | Device_annce` announcing `annce`.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] if the announcement outgrew its frame.
const fn device_annce_frame(tsn: u8, annce: &DeviceAnnounce) -> Result<[u8; 1 + DeviceAnnounce::WIRE_SIZE], ZdoError> {
    let mut frame = [0_u8; 1 + DeviceAnnounce::WIRE_SIZE];
    let mut writer = Writer::new(&mut frame);
    writer.byte(tsn)?;
    let len = annce.serialize(writer.tail())?;
    writer.skip(len)?;
    Ok(frame)
}

/// The address of a field of the `S` storage at `slot`: `offset` bytes in,
/// typed by `_field`, which names the field `offset` measures. Only the
/// address is computed (no access), so the storage need not be initialized.
const fn field_ptr<S, T>(slot: *mut S, offset: usize, _field: fn(&S) -> &T) -> *mut T {
    slot.wrapping_byte_add(offset).cast()
}

/// Write the `Match_Desc_req` payload after the TSN into `body`:
/// `NWKAddrOfInterest | ProfileID | NumInClusters | InClusterList |
/// NumOutClusters | OutClusterList`, returning its length.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when the lists do not fit `body` (or a list
/// has more than 255 clusters).
fn match_desc_req_body(
    body: &mut [u8],
    nwk_addr_of_interest: ShortAddress,
    profile_id: u16,
    input_clusters: &[u16],
    output_clusters: &[u16],
) -> Result<usize, ZdoError> {
    let mut writer = Writer::new(body);
    writer.short_address(nwk_addr_of_interest)?;
    writer.u16(profile_id)?;
    for list in [input_clusters, output_clusters] {
        writer.byte(u8::try_from(list.len()).map_err(|_overflow| ZdoError::BufferTooSmall)?)?;
        for &cluster in list {
            writer.u16(cluster)?;
        }
    }
    Ok(writer.len())
}

/// Write the ZDP frame `TSN | body` into `frame`, returning the written part.
///
/// # Errors
///
/// [`ZdoError::BufferTooSmall`] when the frame does not fit `frame`.
const fn zdp_frame<'frame>(frame: &'frame mut [u8], tsn: u8, body: &[u8]) -> Result<&'frame [u8], ZdoError> {
    let mut writer = Writer::new(frame);
    writer.byte(tsn)?;
    writer.put(body)?;
    Ok(writer.into_written())
}

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use zigbee_mac::mock;

    fn descriptor(endpoint: u8) -> SimpleDescriptor {
        SimpleDescriptor {
            device_id: 0x0302,
            device_version: 1,
            endpoint,
            input_clusters: heapless::Vec::new(),
            output_clusters: heapless::Vec::new(),
            profile_id: 0x0104,
        }
    }

    fn zdo() -> ZdoLayer<mock::Mac> {
        let nwk = NwkLayer::new(mock::Mac::new([0x11; 8]), DeviceType::EndDevice);
        ZdoLayer::new(ApsLayer::new(nwk))
    }

    #[test]
    fn capacity_features_select_the_smallest_requested_table() {
        assert_eq!(MAX_LOCAL_ENDPOINTS, 32);
    }

    #[test]
    fn local_endpoint_overflow_is_explicit() {
        let mut zdo = zdo();
        let last = assert_ok!(u8::try_from(MAX_LOCAL_ENDPOINTS));
        for endpoint in 1..=last {
            assert_eq!(zdo.register_endpoint(descriptor(endpoint)), Ok(()));
        }
        assert_eq!(zdo.register_endpoint(descriptor(240)), Err(ZdpStatus::TableFull));
    }

    #[test]
    #[cfg(feature = "host-passthrough")]
    fn host_endpoints_replace_in_place_and_unregister() {
        let mut zdo = zdo();
        assert_eq!(zdo.register_endpoint(descriptor(1)), Ok(()));
        assert_eq!(zdo.upsert_endpoint(descriptor(2)), Ok(None));
        let mut replacement = descriptor(1);
        replacement.device_id = 0x0005;
        assert_ok!(replacement.input_clusters.push(0x0006));
        let replaced = assert_ok!(zdo.upsert_endpoint(replacement.clone()));
        assert_eq!(replaced.map(|desc| desc.device_id), Some(0x0302));
        let order: heapless::Vec<u8, 4> = zdo.endpoints().iter().map(|desc| desc.endpoint).collect();
        assert_eq!(order.as_slice(), &[1, 2], "replaced in place");
        assert_eq!(zdo.find_endpoint(1), Some(&replacement));
        assert_eq!(zdo.unregister_endpoint(1).map(|desc| desc.endpoint), Some(1));
        assert_eq!(zdo.unregister_endpoint(1), None);
        assert_eq!(zdo.endpoints().len(), 1);
    }
}
