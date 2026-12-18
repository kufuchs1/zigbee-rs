//! Zigbee PRO R22 Network (NWK) Layer.
//!
//! This crate implements the NWK layer of the Zigbee stack, providing:
//! - Network discovery, formation, join, and leave
//! - NWK frame construction and parsing
//! - Neighbor and routing tables
//! - NWK data service (NLDE-DATA)
//! - NWK security (encryption/decryption of NWK frames)
//!
//! # Architecture
//! ```text
//! ┌──────────────────────────────────────┐
//! │  APS Layer (zigbee-aps)              │
//! └──────────────┬───────────────────────┘
//!                │ NLDE-DATA / NLME-*
//! ┌──────────────┴───────────────────────┐
//! │  NWK Layer (this crate)              │
//! │  ├── nlme: management primitives     │
//! │  ├── nlde: data service              │
//! │  ├── nib: network information base   │
//! │  ├── frames: NWK frame codec         │
//! │  ├── neighbor: neighbor table        │
//! │  ├── routing: tree + AODV routing    │
//! │  └── security: NWK encryption        │
//! └──────────────┬───────────────────────┘
//!                │ MacDriver trait
//! ┌──────────────┴───────────────────────┐
//! │  MAC Layer (zigbee-mac)              │
//! └──────────────────────────────────────┘
//! ```

#![no_std]
// Const trait implementations of the standard library, so that const
// functions use `?`, the methods of Option, Result and bool with const
// closures, `From`, `Ord`, slice ranges and `RangeInclusive::contains` like
// the rest of the code: the frame readers and writers, the route, neighbor
// and indirect table predicates and the network selection checks are const
// functions. `==` on the device types, the replay counter, the NIB's address
// assignment method, the route status and the lifecycle persistence in const
// functions (`derive_const`). Integer
// conversions that cannot lose bits (`widen`) or keep the low bits on purpose
// (`truncate`), also in constant contexts (`integer_widen_truncate`).
#![feature(
    const_bool,
    const_closures,
    const_cmp,
    const_convert,
    const_index,
    const_option_ops,
    const_range,
    const_trait_impl,
    const_try,
    derive_const,
    integer_widen_truncate
)]
// Saturating integer conversions (`saturating_cast`), used by the routing code.
#![cfg_attr(feature = "router", feature(integer_casts))]

#[cfg(test)] extern crate alloc;
#[cfg(test)] extern crate std;

/// The assertions of the tests that hand back the value they check.
#[cfg(test)]
#[macro_use]
mod test_assert;
// First, because its `host_event!` hook serves the modules after it.
#[macro_use]
pub mod host_events;
#[cfg(feature = "adaptive-policy")]
pub mod adaptive;
pub mod address_map;
pub mod conflict;
pub mod frames;
pub mod indirect;
pub mod neighbor;
pub mod nib;
pub mod nlde;
pub mod nlme;
pub mod nwk_commands;
#[cfg(feature = "adaptive-indirect")]
pub mod poll_estimate;
pub mod replay_drops;
#[cfg(feature = "router")] pub mod retry;
#[cfg(feature = "router")] pub mod route_wait;
pub mod routing;
pub mod security;
#[cfg(feature = "router")] mod sleepy_broadcast;
#[cfg(feature = "router")] pub mod stray_poll;

use core::mem::offset_of;
use neighbor::Relationship;
use zigbee_mac::{AddressMode, CapabilityInfo, MacDriver, MacError, McpsDataRequest, TxOptions, pib};
use zigbee_types::{IeeeAddress, MacAddress, ShortAddress, init_field};

/// Seconds a provisionally admitted (unauthenticated) child has to prove the
/// network key before it is dropped.
const UNAUTHENTICATED_CHILD_TIMEOUT_SECS: u16 = 10;

/// Seconds a stale router child must also have been completely silent before
/// it is aged out.
///
/// A router child is stale when it sent no Link Status for more than
/// `nwkRouterAgeLimit` periods. The silence is
/// `(nwkRouterAgeLimit + 1) × nwkLinkStatusPeriod`, so a router
/// child that is still transmitting is never removed, and a freshly admitted
/// one always gets its full Link Status allowance first.
pub const ROUTER_CHILD_SILENCE_SECS: u16 =
    neighbor::ROUTER_AGE_LIMIT.widen::<u16>().saturating_add(1).saturating_mul(neighbor::LINK_STATUS_PERIOD_SECS);

/// NWK layer status codes (Zigbee spec Table 3-70).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum NwkStatus {
    /// The request succeeded.
    Success              = 0x00,
    /// A parameter was out of range or otherwise invalid.
    InvalidParameter     = 0xC1,
    /// The request is not valid in the current state.
    InvalidRequest       = 0xC2,
    /// The request is not permitted (e.g. joining is closed).
    NotPermitted         = 0xC3,
    /// Network formation or startup failed.
    StartupFailure       = 0xC4,
    /// The device or address is already present.
    AlreadyPresent       = 0xC5,
    /// Synchronisation with the parent was lost.
    SyncFailure          = 0xC6,
    /// The neighbor table has no room.
    NeighborTableFull    = 0xC7,
    /// The device is not known.
    UnknownDevice        = 0xC8,
    /// The NIB attribute is not supported.
    UnsupportedAttribute = 0xC9,
    /// No network was found.
    NoNetworks           = 0xCA,
    /// The outgoing frame counter reached its maximum.
    MaxFrmCounterReached = 0xCC,
    /// No key is available to secure the frame.
    NoKey                = 0xCD,
    /// CCM* authentication of the frame failed.
    BadCcmOutput         = 0xCE,
    /// Route discovery failed.
    RouteDiscoveryFailed = 0xD0,
    /// The route failed (Network Status received).
    RouteError           = 0xD1,
    /// The broadcast transaction table has no room.
    BtTableFull          = 0xD2,
    /// The frame could not be buffered.
    FrameNotBuffered     = 0xD3,
    /// The frame is too long.
    FrameTooLong         = 0xD4,
}

impl ChildCapacity {
    /// Whether a router (`ffd`) or end-device child may join.
    #[inline]
    #[must_use = "the capacity is only queried"]
    pub const fn admits(self, ffd: bool) -> bool { if ffd { self.router } else { self.end_device } }
}

impl From<NwkStatus> for u8 {
    /// The status code on the wire (R22 Table 3-70).
    #[inline]
    fn from(status: NwkStatus) -> Self {
        match status {
            NwkStatus::Success => 0x00,
            NwkStatus::InvalidParameter => 0xC1,
            NwkStatus::InvalidRequest => 0xC2,
            NwkStatus::NotPermitted => 0xC3,
            NwkStatus::StartupFailure => 0xC4,
            NwkStatus::AlreadyPresent => 0xC5,
            NwkStatus::SyncFailure => 0xC6,
            NwkStatus::NeighborTableFull => 0xC7,
            NwkStatus::UnknownDevice => 0xC8,
            NwkStatus::UnsupportedAttribute => 0xC9,
            NwkStatus::NoNetworks => 0xCA,
            NwkStatus::MaxFrmCounterReached => 0xCC,
            NwkStatus::NoKey => 0xCD,
            NwkStatus::BadCcmOutput => 0xCE,
            NwkStatus::RouteDiscoveryFailed => 0xD0,
            NwkStatus::RouteError => 0xD1,
            NwkStatus::BtTableFull => 0xD2,
            NwkStatus::FrameNotBuffered => 0xD3,
            NwkStatus::FrameTooLong => 0xD4,
        }
    }
}

/// Device type in the Zigbee network.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum DeviceType {
    /// The Zigbee coordinator that formed the network.
    Coordinator,
    /// A Zigbee end device (routes nothing; sleepy or not).
    EndDevice,
    /// A Zigbee router.
    Router,
}

/// Available child slots advertised in Zigbee beacon capacity bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChildCapacity {
    /// An end-device child may join.
    pub end_device: bool,
    /// A router child may join.
    pub router:     bool,
}

/// Result of applying an incoming R22 Parent Announce to the child table.
///
/// `kept` names confirmed children this device keeps and reports back in a
/// Parent Announce Response; `dropped` names unconfirmed children this device
/// evicted because the announcer's live claim won.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParentAnnceOutcome {
    /// Short addresses of children this device evicted (they moved away).
    pub dropped: heapless::Vec<ShortAddress, { neighbor::MAX_NEIGHBORS }>,
    /// Authenticated children this device is actively parenting and keeps.
    pub kept:    heapless::Vec<IeeeAddress, { neighbor::MAX_NEIGHBORS }>,
}

/// One physical MAC Data Request from a possible child, as the MAC reported
/// it ([`zigbee_mac::MlmeDataRequestIndication`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ChildPoll {
    /// Frame Pending of the ACK to this poll where the MAC knows it exactly
    /// ([`zigbee_mac::MlmeDataRequestIndication::ack_frame_pending`]).
    pub ack_frame_pending: Option<bool>,
    /// The ACK to this poll carried Frame Pending = 0: the child turned its
    /// receiver off, so the poll is not answered with data (the frame stays
    /// queued, Frame Pending armed, for the next poll).
    pub acked_without_frame_pending: bool,
    /// The MAC source address of the poll.
    pub source: MacAddress,
}

/// A poll whose ACK did not say "no data" (or whose MAC does not report it).
impl From<MacAddress> for ChildPoll {
    #[inline]
    fn from(source: MacAddress) -> Self { Self { ack_frame_pending: None, acked_without_frame_pending: false, source } }
}

impl From<&zigbee_mac::MlmeDataRequestIndication> for ChildPoll {
    #[inline]
    fn from(indication: &zigbee_mac::MlmeDataRequestIndication) -> Self {
        Self {
            ack_frame_pending: indication.ack_frame_pending,
            acked_without_frame_pending: indication.acked_without_frame_pending,
            source: indication.source_address,
        }
    }
}

/// Result of servicing one MAC Data Request from a possible child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildPollOutcome {
    /// Extended-address polls are reserved for the MAC-owned Association
    /// Response transaction and are intentionally not drained here.
    AssociationResponsePoll,
    /// One queued transaction was delivered.
    Delivered {
        /// The child it was delivered to.
        child:        ShortAddress,
        /// What the delivered transaction was.
        kind:         IndirectFrameKind,
        /// More transactions stay queued for the child.
        more_pending: bool,
    },
    /// Nothing was delivered: nothing is queued, or the child's ACK said its
    /// receiver is off.
    NoData,
    /// The poll came from a device that is not a child of this node.
    UnknownChild,
}

/// Runtime meaning attached to one volatile indirect transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndirectFrameKind {
    /// A Rejoin Response or address update the parent owes the child.
    ChildUpdate,
    /// Application data.
    Data,
    /// A NWK Leave for the child.
    Leave,
    /// A network key (with this sequence number) forwarded to the child.
    #[cfg(feature = "router")]
    NetworkKeyUpdate(u8),
    /// A NWK Rejoin Response delivered only after the child polls.
    RejoinResponse,
}

/// How a Rejoin Response was delivered to the requesting child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RejoinResponseDelivery {
    /// Sent at once (the child's receiver is on).
    Direct,
    /// Queued until the child polls.
    Indirect,
}

/// How a Leave request was delivered to a child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaveRequestDelivery {
    /// Sent at once (the child's receiver is on).
    Direct,
    /// Queued until the child polls.
    Indirect,
}

/// Receive-side NWK security counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NwkRxSecurityStats {
    /// Frames that failed authentication or decryption.
    pub decrypt_failures:               u32,
    /// Frames that authenticated and decrypted.
    pub decrypt_successes:              u32,
    /// Frames refused as exact duplicates: the frame counter equals the
    /// floor, the counter of the last frame accepted from the source (a
    /// neighbour's broadcast retransmission, a sender the MAC's duplicate
    /// filter no longer remembers). Benign; not counted as replays.
    pub duplicate_rejections:           u32,
    /// Frames for whose key sequence number no key is held.
    pub missing_keys:                   u32,
    /// Frames refused as replays: the frame counter below the floor (a
    /// device whose counter went backwards, or a replay attack).
    pub replay_rejections:              u32,
    /// New sources refused because the RAM replay table had no room (not a
    /// replay): see `docs/book/src/advanced/nv-storage.md`.
    pub replay_table_full:              u32,
    /// Secured frames received.
    pub secured_frames:                 u32,
    /// Secured frames whose auxiliary security header did not parse.
    pub security_header_parse_failures: u32,
}

/// NWK events counted since the layer was built, each count wrapping: the
/// NWK side of `EmberZNet`'s counters, for a host's diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct NwkCounters {
    /// Address conflicts this device announced (Network Status 0x0D).
    pub address_conflicts_sent: u32,
    /// New broadcasts dropped because the broadcast transaction table was
    /// full.
    pub broadcast_table_full:   u32,
    /// Children removed: aged out (End Device Timeout, a router child's
    /// missing Link Status, an unauthenticated child's join window) or
    /// evicted.
    pub children_removed:       u32,
    /// Neighbours entered into the neighbour table
    /// ([`neighbor::Counts::added`]).
    pub neighbors_added:        u32,
    /// Neighbours removed from it ([`neighbor::Counts::removed`]).
    pub neighbors_removed:      u32,
    /// Router neighbours that turned stale ([`neighbor::Counts::stale`]).
    pub neighbors_stale:        u32,
    /// Unicast frames of other devices relayed onwards.
    pub relayed_unicasts:       u32,
    /// Unicasts the full NWK retry queue could not keep for a
    /// retransmission (`EmberZNet`'s `NWK_RETRY_OVERFLOW`; module `retry`).
    pub retry_overflows:        u32,
    /// Route discoveries this device started (Route Requests originated).
    pub route_discoveries:      u32,
    /// Unicasts that waited for a route discovery and were dropped without
    /// a route (module `route_wait`).
    pub route_wait_failures:    u32,
    /// NWK Leaves (rejoin) queued for devices that polled this node but are
    /// no children of it (module `stray_poll`).
    pub stray_poll_leaves:      u32,
}

/// Progress counters of the last rejoin attempt, for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct RejoinDiagnostics {
    /// Candidate parents tried.
    pub candidate_attempts:      u8,
    /// Transmissions that failed for a busy channel.
    pub channel_access_failures: u8,
    /// The short address of the last parent tried.
    pub last_parent:             u16,
    /// The last status reported.
    pub last_status:             u8,
    /// Transmissions that were not acknowledged.
    pub no_ack_failures:         u8,
    /// Transmissions that failed otherwise.
    pub other_tx_failures:       u8,
    /// Data polls sent while waiting for the Rejoin Response.
    pub poll_attempts:           u8,
    /// Frames received while waiting for the Rejoin Response.
    pub rx_frames:               u8,
    /// The stage the attempt reached.
    pub stage:                   u8,
    /// Rejoin Requests sent.
    pub tx_attempts:             u8,
}

/// NLME-NWK-STATUS.indication (R22 §3.2.2.30): a network-layer status
/// reported to the next higher layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NlmeNwkStatusIndication {
    /// The network address the status refers to.
    pub network_addr: ShortAddress,
    /// Status code from R22 Table 3-51 (the Network Status command codes).
    pub status:       u8,
}

/// A deferred route reply or route-reply-forward to be sent asynchronously.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PendingRouteReply {
    /// Short address to send the RREP toward.
    pub next_hop:         ShortAddress,
    /// Originator of the original RREQ.
    pub originator:       ShortAddress,
    /// Accumulated path cost.
    pub path_cost:        u8,
    /// Responder (the node that can reach the destination).
    pub responder:        ShortAddress,
    /// Route request ID from the original RREQ.
    pub route_request_id: u8,
}

/// A deferred RREQ rebroadcast (queued from sync handler, sent async).
///
/// Retained for API compatibility. Route Request propagation no longer
/// *rebroadcasts* a locally originated copy: it forwards the originator's
/// frame, which needs the original NWK header as well, so the queue holds a
/// crate-private `QueuedRreqForward` instead.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PendingRreqRebroadcast {
    /// RREQ command options.
    pub command_options:  u8,
    /// RREQ destination.
    pub dst_addr:         ShortAddress,
    /// Accumulated path cost.
    pub path_cost:        u8,
    /// Route request ID.
    pub route_request_id: u8,
}

/// A Route Request this device has accepted for propagation, queued from the
/// synchronous command handler and forwarded on the next maintenance pass.
///
/// A forwarded RREQ is the *originator's* broadcast carried one hop further,
/// not a new one of ours. Everything that identifies the broadcast — the NWK
/// source address, the NWK sequence number and the end-device-initiator bit —
/// is preserved, only the radius (decremented) and the RREQ path cost change,
/// and the frame is re-secured hop by hop with this device's own IEEE address
/// and durable frame counter. Re-originating it instead would defeat every
/// receiver's broadcast transaction record and let two routers pass the same
/// discovery back and forth forever.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "router"), expect(dead_code, reason = "only a router forwards Route Requests"))]
pub(crate) struct QueuedRreqForward {
    /// RREQ command options (many-to-one bits, destination IEEE flag).
    pub command_options:  u8,
    /// Broadcast address the originator used (0xFFFC, 0xFFFD, 0xFFFF...).
    pub dst_addr:         ShortAddress,
    /// Frame control of the received frame — protocol version, discover-route
    /// bits, security flag and the end-device-initiator bit are preserved.
    pub frame_control:    frames::NwkFrameControl,
    /// NWK source address of the originator — never this device.
    pub originator:       ShortAddress,
    /// Accumulated path cost including our link from the previous hop.
    pub path_cost:        u8,
    /// Radius to send with — already decremented from the received radius.
    pub radius:           u8,
    /// RREQ route request ID.
    pub route_request_id: u8,
    /// RREQ destination (the concentrator for a many-to-one request).
    pub rreq_dst:         ShortAddress,
    /// IEEE address of the RREQ destination, when the RREQ carried it.
    pub rreq_dst_ieee:    Option<IeeeAddress>,
    /// The originator's NWK sequence number, preserved for BTR suppression.
    pub seq_number:       u8,
    /// Originator's IEEE address, when the received header carried one.
    pub src_ieee:         Option<IeeeAddress>,
}

/// A deferred Network Status (route error) to be sent asynchronously.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PendingNetworkStatus {
    /// Destination address in the Network Status NWK header.
    pub destination:        ShortAddress,
    /// Destination-address field in the Network Status command payload.
    pub failed_destination: ShortAddress,
    /// Explicit MAC next hop. Many-to-one failures are injected through a
    /// random router neighbor rather than resolved through the failed route.
    pub next_hop:           Option<ShortAddress>,
    /// Status code (e.g., 0x00 = no route available).
    pub status_code:        u8,
}

/// An address-conflict broadcast waiting out its R22 §3.6.1.9.3 jitter.
///
/// The broadcast is cancelled if an identical Network Status (same status code
/// and same offending address) is received during the delay, so a conflict
/// observed by several routers produces one broadcast rather than a storm.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingAddressConflict {
    /// Offending 16-bit address carried in the command payload.
    pub address:       ShortAddress,
    /// Monotonic microsecond timestamp at which the broadcast may go out.
    pub send_after_us: u32,
}

/// A channel change accepted from the network manager, waiting out
/// `nwkNetworkBroadcastDeliveryTime` before the radio is retuned
/// (R22 §2.4.3.3.9).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingChannelChange {
    /// Monotonic microsecond timestamp at which the channel changes.
    pub apply_at_us: u32,
    /// The new channel.
    pub channel:     u8,
}

/// A PAN identifier update accepted from the network manager, waiting out
/// `nwkNetworkBroadcastDeliveryTime` before it is applied (R22 §3.6.1.13.3).
#[derive(Debug, Clone, Copy)]
pub(crate) struct PendingPanIdUpdate {
    /// Monotonic microsecond timestamp at which the new PAN ID takes effect.
    pub apply_at_us: u32,
    /// The new PAN identifier.
    pub new_pan_id:  zigbee_types::PanId,
}

/// The NWK layer — owns all NWK state and the MAC driver.
///
/// Generic over the MAC driver `M` (the EFR32 Series 2 soft MAC, the mock).
///
/// # Usage
///
/// ```rust,ignore
/// # async fn example<M: zigbee_mac::MacDriver>(
/// #     nwk: &mut NwkLayer<M>,
/// # ) -> Result<(), zigbee_nwk::NwkStatus> {
/// // Discover networks
/// let networks = nwk.nlme_network_discovery(ChannelMask::ALL_2_4GHZ, 3).await?;
///
/// // Join best network
/// nwk.nlme_join(&networks[0]).await?;
/// # Ok(())
/// # }
/// ```
// `multiple_inherent_impl` is checked at the type, and each `impl` block
// after the first expects it: the lint has to run here under the default
// lint set as well, or those expectations go unfulfilled.
#[warn(clippy::multiple_inherent_impl)]
pub struct NwkLayer<M: MacDriver> {
    /// `nwkAddressMap`: IEEE ↔ short pairs for devices anywhere in the
    /// network. Never consulted as evidence that a device is one hop away.
    address_map: address_map::AddressMap,
    /// Relayed and own broadcasts waiting for their jitter, passive
    /// acknowledgement or retry deadline (R22 §3.6.5, §3.6.3.5.2).
    #[cfg(feature = "router")]
    broadcast_tx: routing::BroadcastTxTable,
    /// The broadcast transaction table (R22 §3.6.5).
    btr: routing::BtrTable,
    /// MAC clock (µs) at or after which every armed End Device Timeout
    /// countdown was last brought up to date: the last aging pass that
    /// charged elapsed time, or the last (re)arm of any child's countdown.
    /// The time since it is a lower bound of what no countdown has been
    /// charged yet (see [`Self::child_is_live`]).
    #[cfg(feature = "router")]
    child_countdown_mark_us: u32,
    /// Many-to-one routing state.
    concentrator: Concentrator,
    /// NWK events counted for diagnostics.
    counters: NwkCounters,
    /// The role this device has in the network.
    device_type: DeviceType,
    /// The last broadcast to all devices, held for the sleepy children
    /// (module `sleepy_broadcast`).
    #[cfg(feature = "router")]
    held_broadcast: Option<sleepy_broadcast::HeldBroadcast>,
    /// The broadcasts the host originated, and their threshold.
    #[cfg(feature = "adaptive-policy")]
    host_broadcasts: adaptive::HostBroadcasts,
    /// Departures and child polls for a network co-processor host.
    host_events: host_events::HostNwkEvents,
    /// Indirect frame queue for sleeping end device children.
    indirect: indirect::Queue,
    /// Whether this device is a member of a network.
    joined: bool,
    /// Enable side-effect-first replay ordering for durable lifecycle frames.
    lifecycle_persistence_enabled: bool,
    /// The Link Status timers of a router or coordinator.
    link_status: LinkStatusTimer,
    /// The MAC driver.
    mac: M,
    /// When the next early many-to-one Route Request is due.
    #[cfg(feature = "adaptive-policy")]
    mtorr: adaptive::MtorrPacer,
    /// The neighbor table.
    neighbors: neighbor::Table,
    /// Counter for stochastic child address assignment.
    next_child_addr_offset: u16,
    /// The network information base.
    nib: nib::Nib,
    /// The network manager's count of PAN identifier conflict reports.
    pan_id_conflict_reports: conflict::PanIdConflictReports,
    /// Channel change accepted from the network manager's
    /// `Mgmt_NWK_Update_req` and waiting out `nwkNetworkBroadcastDeliveryTime`
    /// (R22 §2.4.3.3.9).
    pending_channel_change: Option<PendingChannelChange>,
    /// Address-conflict broadcasts waiting out their R22 §3.6.1.9.3 jitter.
    ///
    /// A router/coordinator can queue foreign conflicts, while every device
    /// including an end device queues a conflict on its own address. A leaf
    /// needs room for exactly its one mandatory announcement.
    #[cfg(feature = "router")]
    pending_conflicts: heapless::Vec<PendingAddressConflict, 4>,
    /// The one mandatory announcement of a conflict on this leaf's address.
    #[cfg(not(feature = "router"))]
    pending_conflicts: heapless::Vec<PendingAddressConflict, 1>,
    /// Broadcast transaction record entry held with the replay floor.
    pending_lifecycle_btr: Option<(ShortAddress, u8)>,
    /// One broadcast/unicast relay held until lifecycle and replay durability.
    #[cfg(feature = "router")]
    pending_lifecycle_relay: Option<nlde::PendingLifecycleRelay>,
    /// Verified replay floor held until the owning journal is durable.
    pending_lifecycle_replay: Option<(security::NwkReplayCounter, nlde::NwkLifecyclePersistence)>,
    /// NLME-NWK-STATUS.indication waiting for the next higher layer.
    #[cfg(feature = "router")]
    pending_nwk_status: Option<NlmeNwkStatusIndication>,
    /// A Network Update the network manager owes the network after accepting a
    /// PAN identifier conflict report, broadcast on the next async pass.
    pending_pan_id_broadcast: Option<frames::PanIdUpdate>,
    /// PAN identifier update accepted from the network manager and waiting out
    /// `nwkNetworkBroadcastDeliveryTime` (R22 §3.6.1.13.3).
    pending_pan_id_update: Option<PendingPanIdUpdate>,
    /// Pending Network Status (route error) notifications.
    #[cfg(feature = "router")]
    pending_route_errors: heapless::Vec<PendingNetworkStatus, 4>,
    /// No room: a non-routing build reports no route errors.
    #[cfg(not(feature = "router"))]
    pending_route_errors: heapless::Vec<PendingNetworkStatus, 0>,
    /// Pending route replies to be sent asynchronously.
    #[cfg(feature = "router")]
    pending_route_replies: heapless::Vec<PendingRouteReply, 4>,
    /// No room: a non-routing build answers no Route Request.
    #[cfg(not(feature = "router"))]
    pending_route_replies: heapless::Vec<PendingRouteReply, 0>,
    /// Route Requests accepted for propagation (queued from the sync handler,
    /// forwarded async by [`NwkLayer::process_pending_routing`]).
    #[cfg(feature = "router")]
    pending_rreq_forwards: heapless::Vec<QueuedRreqForward, 4>,
    /// No room: a non-routing build forwards no Route Request.
    #[cfg(not(feature = "router"))]
    pending_rreq_forwards: heapless::Vec<QueuedRreqForward, 0>,
    /// Observed poll intervals of sleepy children (indirect hold).
    #[cfg(feature = "adaptive-indirect")]
    poll_estimates: poll_estimate::PollEstimates,
    /// Progress counters of the last rejoin attempt.
    rejoin_diagnostics: RejoinDiagnostics,
    /// Sources whose secured frames were recently dropped as replays.
    replay_drops: replay_drops::RecentDrops,
    /// Unicasts waiting for a retransmission to the next hop that did not
    /// acknowledge them ([`retry`]).
    #[cfg(feature = "router")]
    retries: retry::RetryQueue,
    /// Unicasts waiting for their route discovery ([`route_wait`]).
    #[cfg(feature = "router")]
    route_waits: route_wait::RouteWaits,
    /// The routing table.
    routing: routing::Table,
    /// Route requests already acted upon, keyed by originator and request ID.
    #[cfg(feature = "router")]
    rreq_records: routing::RreqRecordTable,
    /// The frame currently being received.
    rx_frame: RxFrame,
    /// Whether this device listens when idle: `true` for a non-sleepy device
    /// (RFD/FFD that stays awake), `false` for a sleepy end device (polls its
    /// parent for data).
    rx_on_when_idle: bool,
    /// Receive-side NWK security counters.
    rx_security_stats: NwkRxSecurityStats,
    /// The NWK security material and replay floors.
    security: security::Context,
    /// Source route table — stores full relay paths from Route Records.
    source_route_table: routing::SourceRouteTable,
    /// Devices whose polls as a non-child were answered with a Leave
    /// ([`stray_poll`]).
    #[cfg(feature = "router")]
    stray_pollers: stray_poll::StrayPollers,
    /// Links source route failures reported broken once.
    #[cfg(feature = "adaptive-policy")]
    suspect_links: adaptive::LinkSuspicion,
    /// One-shot Green Power alias (GP 1.1 A.3.6.3.3) applied to the next
    /// `nlde_data_request` only: NWK source address and sequence number are
    /// replaced, while NIB address, sequence and NWK security frame counter
    /// stay those of this device.
    #[cfg(feature = "green-power")]
    tx_alias: Option<(ShortAddress, u8)>,
}

/// Concentrator (many-to-one routing) state of a router or coordinator.
#[derive(Debug, Clone, Copy)]
struct Concentrator {
    /// Whether this device is operating as a concentrator (many-to-one).
    active:   bool,
    /// Seconds since the last many-to-one Route Request.
    counter:  u16,
    /// Seconds between many-to-one Route Requests (default 60); 0 sends
    /// them only at startup or on request.
    interval: u16,
    /// Concentrator type (`LowRam` or `HighRam`).
    kind:     routing::ConcentratorType,
    /// `nwkConcentratorRadius` — hop limit for MTOR RREQ (default 5).
    radius:   u8,
    /// A many-to-one Route Request is due in the next async context.
    rreq_due: bool,
}

impl Concentrator {
    /// Not a concentrator; a low-RAM one every 60 s within 5 hops once
    /// started.
    const fn new() -> Self {
        Self {
            active:   false,
            counter:  0,
            interval: 60,
            kind:     routing::ConcentratorType::LowRam,
            radius:   5,
            rreq_due: false,
        }
    }
}

/// The Link Status timers of a router or coordinator.
#[derive(Debug, Clone, Copy)]
struct LinkStatusTimer {
    /// Seconds elapsed in the current `nwkLinkStatusPeriod` interval, used to
    /// age router neighbors (R22 §3.6.3.4.3).
    age_counter: u16,
    /// Seconds since the last periodic Link Status.
    counter:     u16,
    /// A Link Status broadcast is due in the next async context.
    due:         bool,
}

impl LinkStatusTimer {
    /// Nothing elapsed, nothing due.
    const fn new() -> Self { Self { age_counter: 0, counter: 0, due: false } }
}

/// What the layers above learn about the frame currently being received;
/// reset at the start of every `process_incoming_nwk_frame` call.
#[derive(Debug, Clone, Copy)]
struct RxFrame {
    /// Whether the frame carried a verified identity — it passed NWK CCM*, or
    /// the network runs without NWK security at all.
    ///
    /// Read by the layers above (ZDO `Device_annce`) inside the same receive
    /// pass, so an unauthenticated frame can never be treated as evidence of
    /// an address conflict.
    authenticated:   bool,
    /// Lifecycle outcome of the NWK command in the frame, collected with
    /// [`take_command_outcome`](NwkLayer::take_command_outcome).
    command_outcome: Option<nlde::NwkCommandOutcome>,
    /// The originator of the frame, if it was NWK-secured under the active
    /// network key, collected with
    /// [`take_secured_origin`](NwkLayer::take_secured_origin).
    #[cfg(feature = "router")]
    secured_origin:  Option<nlde::SecuredOrigin>,
}

impl RxFrame {
    /// No frame received yet.
    const fn new() -> Self {
        Self {
            authenticated: false,
            command_outcome: None,
            #[cfg(feature = "router")]
            secured_origin: None,
        }
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Receive-side key adoption keeps the active key and NIB sequence paired.
    /// Call only after admission, MIC verification and replay checking.
    fn activate_received_network_key(&mut self, sequence: u8) {
        if self.security.activate_received_key(sequence) {
            self.nib.active_key_seq_number = sequence;
            if self.lifecycle_persistence_enabled {
                self.security.set_activation_pending(true);
            }
        }
    }

    /// Read-only access to the NWK address map (`nwkAddressMap`).
    #[inline]
    pub const fn address_map(&self) -> &address_map::AddressMap { &self.address_map }

    /// Age directly-attached authenticated end-device children by the R22 End
    /// Device Timeout and evict any whose deadline has elapsed.
    ///
    /// Returns the short addresses of evicted children so the caller can drop
    /// coupled state it owns (for example a deferred Update-Device). Aging uses
    /// saturating subtraction on a `u32` second counter, so a multi-day
    /// enumeration can neither overflow nor wrap. Eviction cleans the coupled
    /// indirect queue, routing entry, replay counters and MAC Frame Pending
    /// state consistently, mirroring the provisional-child expiry path.
    ///
    /// Router children are aged out here too: one that has missed more than
    /// `nwkRouterAgeLimit` Link Status periods (R22 §3.6.3.4.3) and has not
    /// been heard at all for [`ROUTER_CHILD_SILENCE_SECS`] is removed with
    /// every route to or through it. Its replay counters are kept: unlike an
    /// end device it may still be routing elsewhere in the network.
    #[inline]
    pub fn age_end_device_children(
        &mut self,
        elapsed_secs: u16,
    ) -> heapless::Vec<ShortAddress, { neighbor::MAX_NEIGHBORS }> {
        let mut evicted = heapless::Vec::new();
        if !self.can_route() || elapsed_secs == 0 {
            return evicted;
        }
        #[cfg(feature = "router")]
        {
            for entry in self.neighbors.iter() {
                if entry.is_stale_router_child() && entry.age >= ROUTER_CHILD_SILENCE_SECS {
                    evicted.push(entry.network_address).unwrap_or_else(drop);
                }
            }
            for &short in &evicted {
                self.counters.children_removed = self.counters.children_removed.wrapping_add(1);
                self.neighbors.remove(short);
                self.routing.remove_through(short);
                self.source_route_table.remove(short);
                log::warn!("[NWK] Router child 0x{:04X} aged out (no Link Status, R22 §3.6.3.4.3)", short.get());
            }
        }
        let elapsed = u32::from(elapsed_secs);
        // Every countdown is charged up to now (the caller's whole seconds
        // never exceed the time that actually elapsed).
        #[cfg(feature = "router")]
        self.mark_child_countdowns();
        let mut expired: heapless::Vec<(ShortAddress, IeeeAddress), { neighbor::MAX_NEIGHBORS }> = heapless::Vec::new();
        for entry in self.neighbors.iter_mut_all() {
            if entry.relationship != Relationship::Child || entry.device_type != neighbor::DeviceType::EndDevice {
                continue;
            }
            entry.keepalive_remaining_secs = entry.keepalive_remaining_secs.saturating_sub(elapsed);
            if entry.keepalive_remaining_secs == 0 {
                expired.push((entry.network_address, entry.ieee_address)).unwrap_or_else(drop);
            }
        }
        for (short, ieee) in expired {
            self.evict_child(short, ieee);
            evicted.push(short).unwrap_or_else(drop);
            log::warn!("[NWK] End-device child 0x{:04X} aged out (R22 End Device Timeout)", short.get());
        }
        host_event!(self.host_note_aged(&evicted));
        evicted
    }

    /// A fresh address for a new child: a stochastic draw that is neither
    /// this device's address nor a neighbor's.
    fn allocate_child_address(&mut self, child_ieee: IeeeAddress) -> Result<ShortAddress, NwkStatus> {
        for _ in 0..=neighbor::MAX_NEIGHBORS {
            let candidate = self.assign_child_address(&child_ieee);
            if candidate != self.nib.network_address && self.neighbors.find_by_short(candidate).is_none() {
                return Ok(candidate);
            }
        }
        Err(NwkStatus::NeighborTableFull)
    }

    /// Apply an incoming R22 Parent Announce to this parent's child table.
    ///
    /// R22 §2.4.4.2.22 "Effect on Receipt": each announced Extended Address is
    /// looked up in the neighbour table and only an entry whose Device Type is
    /// Zigbee End Device (0x02) is processed. A router child is never
    /// reconciled this way, so a Parent Announce can never dislodge a router
    /// child.
    ///
    /// For each matching end-device child:
    /// - Keepalive Received TRUE — this device is actively parenting the child,
    ///   so the relationship is kept unmodified and the child is returned in
    ///   `kept` for the `Parent_annce_rsp` that makes the announcer prune its
    ///   stale copy;
    /// - Keepalive Received FALSE — the entry is removed (with all coupled
    ///   state) and returned in `dropped`.
    ///
    /// [`keepalive_confirmed`](neighbor::Entry::keepalive_confirmed) is
    /// this stack's Keepalive Received: a child restored from flash starts
    /// FALSE, so it yields to whichever parent actually keeps it alive, while
    /// neither router drops a child it is genuinely serving after a
    /// simultaneous reboot.
    #[inline]
    pub fn apply_parent_annce(&mut self, announced: &[IeeeAddress]) -> ParentAnnceOutcome {
        let mut outcome = ParentAnnceOutcome::default();
        if !self.can_route() {
            return outcome;
        }
        for ieee in announced {
            let (short, confirmed) = match self.neighbors.find_by_ieee(ieee) {
                Some(entry)
                    if entry.relationship == Relationship::Child
                        && entry.device_type == neighbor::DeviceType::EndDevice =>
                {
                    (entry.network_address, entry.keepalive_confirmed)
                },
                _ => continue,
            };
            if confirmed {
                outcome.kept.push(*ieee).unwrap_or_else(drop);
            } else {
                self.evict_child(short, *ieee);
                outcome.dropped.push(short).unwrap_or_else(drop);
                log::info!("[NWK] Parent Announce: yielding unconfirmed child 0x{:04X}", short.get());
            }
        }
        outcome
    }

    /// Assign a short address to a new child device using stochastic
    /// addressing (R22 §3.6.1.7): a random value in `0x0001..=0xFFF7`.
    ///
    /// The draw uses the NWK timing mixer
    /// ([`routing::random_sample`]) seeded with the microsecond
    /// arrival time of the request, the child's IEEE address and a draw
    /// counter. Stochastic addressing needs addresses that do not repeat or
    /// run sequentially across rejoins and reboots, not secrecy — collisions
    /// are still detected and resolved by R22 §3.6.1.9 — so, as for routing
    /// jitter, this avoids linking a platform entropy harvester and DRBG
    /// (software AES on TLSR8258) into router images.
    ///
    /// Draws that collide with an address this device already knows to be in
    /// use — its own, its parent's, any neighbor's, an address-map entry for
    /// another device, or a routed destination — are rejected. After a
    /// bounded number of draws the last candidate is returned and the
    /// caller's own neighbor-table check decides.
    #[inline]
    pub fn assign_child_address(&mut self, child_ieee: &IeeeAddress) -> ShortAddress {
        let ieee_mix =
            child_ieee.iter().fold(0_u32, |acc, &byte| acc.rotate_left(5) ^ u32::from(byte).wrapping_mul(0x9E37_79B9));
        let mut candidate = ShortAddress::new(0x0001);
        for _ in 0..16_u8 {
            let mixed = routing::random_sample(
                self.mac.monotonic_micros()
                    ^ ieee_mix
                    ^ u32::from(self.next_child_addr_offset).wrapping_mul(0x85EB_CA6B),
            );
            let sample: u16 = (mixed ^ (mixed >> 16_u32)).truncate();
            self.next_child_addr_offset = self.next_child_addr_offset.wrapping_add(1);
            candidate = ShortAddress::new(sample.rem_euclid(0xFFF7).wrapping_add(1));
            if !self.child_address_in_use(candidate, *child_ieee) {
                break;
            }
        }
        candidate
    }

    /// Collect the IEEE addresses of every authenticated **end-device** child
    /// of this parent.
    ///
    /// R22 §2.4.3.1.12 builds the Parent Announce from neighbour table entries
    /// whose Device Type is Zigbee End Device (0x02) only: a router child has
    /// its own child table and is never reconciled this way. Empty on a
    /// non-routing device.
    #[inline]
    pub fn authenticated_child_ieees<const N: usize>(&self) -> heapless::Vec<IeeeAddress, N> {
        let mut out = heapless::Vec::new();
        if !self.can_route() {
            return out;
        }
        for entry in self.neighbors.iter() {
            if entry.relationship == Relationship::Child
                && entry.device_type == neighbor::DeviceType::EndDevice
                && out.push(entry.ieee_address).is_err()
            {
                break;
            }
        }
        out
    }

    /// Mark a provisionally admitted child as authorized after it proves
    /// possession of the active network key.
    #[inline]
    pub fn authorize_child(&mut self, address: ShortAddress) -> bool {
        let Some(entry) = self.neighbors.find_by_short_mut(address) else {
            return false;
        };
        if entry.relationship != Relationship::UnauthenticatedChild {
            return false;
        }
        entry.relationship = Relationship::Child;
        entry.age = 0;
        // A key-proving frame is live evidence of the child, so it counts as
        // confirmed for Parent Announce ownership decisions.
        entry.keepalive_confirmed = true;
        // An end-device child now counts against the R22 End Device Timeout:
        // arm its deadline so it is aged out unless it keeps alive.
        if entry.device_type == neighbor::DeviceType::EndDevice {
            entry.refresh_end_device_timeout();
            #[cfg(feature = "router")]
            self.mark_child_countdowns();
        }
        true
    }

    /// Whether this build and device type may forward traffic for other nodes.
    ///
    /// Routing needs the `router` feature: without it the routing, broadcast
    /// transaction (BTR), source-route and indirect tables are compiled to
    /// zero capacity, so a device could neither suppress broadcast duplicates
    /// nor remember a next hop. Relaying in that configuration would produce
    /// unbounded rebroadcast storms, so forwarding is refused outright instead
    /// of being attempted with tables that cannot hold state.
    ///
    /// Routing also requires membership of the network. A device that has not
    /// joined yet — or that was told to leave — has no PAN ID, no network
    /// address and no key material it may legitimately act under, so relaying,
    /// rebroadcasting and route discovery are all refused. Otherwise a
    /// commissioning or orphaned router would transmit on behalf of a network
    /// it is not part of and burn durably reserved outgoing frame counters
    /// doing it.
    #[inline]
    pub const fn can_route(&self) -> bool {
        cfg!(feature = "router") && self.device_type != DeviceType::EndDevice && self.joined
    }

    /// Cancel queued indirect Rejoin Responses for one child.
    ///
    /// Other indirect transaction kinds remain queued.
    ///
    /// # Errors
    ///
    /// The MAC's error when the Frame Pending state could not be cleared.
    #[inline]
    pub fn cancel_indirect_rejoin_response(&mut self, child: ShortAddress) -> Result<bool, MacError> {
        self.cancel_pending_indirect_kind(child, IndirectFrameKind::RejoinResponse)
    }

    /// Cancel only one class of queued transaction for a child.
    ///
    /// The queue entry is removed before synchronizing the MAC pending bit, so
    /// a failed backend update can cause only a harmless empty poll, never
    /// delivery of an obsolete lifecycle command.
    ///
    /// # Errors
    ///
    /// The MAC's error when the Frame Pending state could not be cleared.
    #[inline]
    pub fn cancel_pending_indirect_kind(
        &mut self,
        child: ShortAddress,
        kind: IndirectFrameKind,
    ) -> Result<bool, MacError> {
        if !self.indirect.remove_kind(child, kind) {
            return Ok(false);
        }
        let more_pending = self.indirect.has_pending(child);
        if !more_pending {
            self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, child), false)?;
        }
        Ok(true)
    }

    /// Whether `address` is known to belong to a device other than `ieee`.
    fn child_address_in_use(&self, address: ShortAddress, ieee: IeeeAddress) -> bool {
        address == self.nib.network_address
            || address == self.nib.parent_address
            || self.neighbors.find_by_short(address).is_some()
            || self.address_map.ieee_of(address).is_some_and(|owner| owner != ieee)
            || self.routing.next_hop(address).is_some()
    }

    /// Return whether router and end-device child slots remain.
    #[inline]
    pub fn child_capacity(&self) -> ChildCapacity {
        if !self.can_route() || !self.neighbors.has_child_slot() {
            return ChildCapacity { end_device: false, router: false };
        }
        self.child_capacity_without(None)
    }

    /// The child slots that remain when the child at `except` (a rejoining
    /// one) is not counted.
    fn child_capacity_without(&self, except: Option<ShortAddress>) -> ChildCapacity {
        let mut routers = 0_usize;
        let mut end_devices = 0_usize;
        for child in self.neighbors.children().filter(|child| Some(child.network_address) != except) {
            match child.device_type {
                neighbor::DeviceType::Router => routers = routers.saturating_add(1),
                neighbor::DeviceType::EndDevice => end_devices = end_devices.saturating_add(1),
                neighbor::DeviceType::Coordinator | neighbor::DeviceType::Unknown => {},
            }
        }
        let total_capacity = routers.saturating_add(end_devices) < usize::from(self.nib.max_children);
        ChildCapacity {
            end_device: total_capacity,
            router:     total_capacity
                && self.nib.depth < self.nib.max_depth
                && routers < usize::from(self.nib.max_routers),
        }
    }

    #[inline]
    pub fn child_is_authorized(&self, ieee: &IeeeAddress) -> bool {
        self.neighbors.find_by_ieee(ieee).is_some_and(|entry| entry.relationship == Relationship::Child)
    }

    /// Whether this parent may vouch for `entry` as its child outside the
    /// running stack — in a backup export, `TBL_READ` or the durable child
    /// table — even before the next aging pass has run.
    ///
    /// Only an authenticated [`Child`] qualifies; a provisional
    /// (unauthenticated) child has not proved the network key. An end-device
    /// child is live while its End Device Timeout countdown exceeds the time
    /// not yet charged to it ([`Self::age_end_device_children`] would evict
    /// it otherwise); a router child until it is stale and silent, the
    /// condition router-child aging evicts it on. Never a reason to evict:
    /// the aging pass remains the only removal path (with its coupled-state
    /// cleanup and host departure event).
    ///
    /// [`Child`]: Relationship::Child
    #[inline]
    #[cfg_attr(
        not(feature = "router"),
        expect(clippy::missing_const_for_fn, reason = "a routing build reads the MAC's clock, through a trait method")
    )]
    pub fn child_is_live(&self, entry: &neighbor::Entry) -> bool {
        if !entry.active || entry.relationship != Relationship::Child {
            return false;
        }
        // A non-routing build has no children to age.
        #[cfg(feature = "router")]
        let uncharged_secs = self.uncharged_child_countdown_secs();
        #[cfg(not(feature = "router"))]
        let uncharged_secs = 0;
        match entry.device_type {
            neighbor::DeviceType::EndDevice => entry.keepalive_remaining_secs > uncharged_secs,
            #[cfg(feature = "router")]
            _ if entry.is_stale_router_child() => entry.age < ROUTER_CHILD_SILENCE_SECS,
            _ => true,
        }
    }

    #[inline]
    pub fn child_is_unauthenticated(&self, address: ShortAddress) -> bool {
        self.neighbors
            .find_by_short(address)
            .is_some_and(|entry| entry.relationship == Relationship::UnauthenticatedChild)
    }

    #[inline]
    pub fn child_rx_on_when_idle(&self, ieee: &IeeeAddress) -> Option<bool> {
        self.neighbors.find_by_ieee(ieee).map(|entry| entry.rx_on_when_idle)
    }

    #[inline]
    pub fn child_security_capable(&self, ieee: &IeeeAddress) -> Option<bool> {
        self.neighbors.find_by_ieee(ieee).map(|entry| entry.security_capable)
    }

    /// Order-independent fingerprint of this device's authenticated child
    /// table, covering exactly the fields the durable child store persists.
    ///
    /// The runtime compares this against the fingerprint of the last committed
    /// snapshot to decide whether a save is needed, which cannot miss a
    /// mutation the way instrumenting every admission/eviction/address-change
    /// call site could. `0` on a device with no children (and on any
    /// non-routing device), which is also the fingerprint of a stored empty
    /// table.
    #[inline]
    pub fn child_table_fingerprint(&self) -> u32 {
        let mut accumulator = 0_u32;
        if !self.can_route() {
            return accumulator;
        }
        for entry in self.neighbors.iter() {
            if entry.relationship != Relationship::Child {
                continue;
            }
            // FNV-1a over the persisted fields, summed so the result does not
            // depend on neighbour table slot order.
            let mut hash = 0x811C_9DC5_u32;
            let mut mix = |byte: u8| {
                hash ^= u32::from(byte);
                hash = hash.wrapping_mul(0x0100_0193);
            };
            for byte in entry.ieee_address {
                mix(byte);
            }
            for byte in entry.network_address.get().to_le_bytes() {
                mix(byte);
            }
            mix(u8::from(entry.rx_on_when_idle));
            mix(u8::from(entry.security_capable));
            mix(u8::from(entry.is_router()));
            mix(entry.end_device_timeout);
            accumulator = accumulator.wrapping_add(hash);
        }
        accumulator
    }

    /// Remove every child relationship and its coupled runtime state.
    ///
    /// Used when the current network membership is abandoned. This does not
    /// depend on `can_route()`: Leave/factory reset may already have cleared
    /// the joined flag before the product invalidates its durable child table.
    #[inline]
    pub fn clear_child_table(&mut self) {
        let mut children: heapless::Vec<(ShortAddress, IeeeAddress), { neighbor::MAX_NEIGHBORS }> =
            heapless::Vec::new();
        for entry in self.neighbors.iter() {
            if matches!(
                entry.relationship,
                Relationship::Child | Relationship::UnauthenticatedChild | Relationship::PreviousChild
            ) {
                children.push((entry.network_address, entry.ieee_address)).unwrap_or_else(drop);
            }
        }
        for (short, ieee) in children {
            self.evict_child(short, ieee);
        }
    }

    /// Clear [`Self::counters`].
    #[inline]
    pub fn clear_counters(&mut self) {
        self.counters = NwkCounters::default();
        self.neighbors.clear_counts();
    }

    /// Clear the MAC Frame Pending state for `child`. A failed update only
    /// costs the child one empty poll, so it is not reported.
    fn clear_frame_pending(&mut self, child: ShortAddress) {
        self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, child), false).unwrap_or_else(drop);
    }

    /// Clear the link status due flag after sending.
    #[inline]
    pub const fn clear_link_status_due(&mut self) { self.link_status.due = false; }

    /// Drop every outstanding Parent Announce obligation.
    ///
    /// Used when the announcement sequence is abandoned (leave, factory reset,
    /// or a fresh construction superseding an unfinished one).
    #[cfg(feature = "router")]
    #[inline]
    pub fn clear_parent_annce_pending(&mut self) {
        for entry in self.neighbors.iter_mut_all() {
            entry.parent_annce_pending = false;
        }
    }

    /// A non-routing build never has an outstanding Parent Announce.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub const fn clear_parent_annce_pending(&mut self) {}

    /// The NWK events counted since the layer was built (or the counts
    /// last cleared, [`Self::clear_counters`]).
    #[inline]
    pub const fn counters(&self) -> NwkCounters {
        let neighbors = self.neighbors.counts();
        NwkCounters {
            neighbors_added: neighbors.added,
            neighbors_removed: neighbors.removed,
            neighbors_stale: neighbors.stale,
            ..self.counters
        }
    }

    /// Decrypt/verify a NWK frame with this layer's platform AES provider
    /// (the owned MAC), keyed by the caller-supplied network `key`.
    ///
    /// Front-ends that perform NWK receive processing directly (e.g. BDB
    /// steering re-decrypting a captured frame) use this instead of
    /// `security().decrypt(...)` so CCM* runs on the platform's AES backend
    /// — hardware where available — while keeping the exclusive engine
    /// ownership inside the MAC. Internally this is a disjoint-field borrow
    /// of `security` and `mac`. Returns `None` on a MIC mismatch or a
    /// hardware AES failure (no software fall-back).
    #[inline]
    pub fn decrypt_nwk_frame(
        &mut self,
        nwk_header: &[u8],
        ciphertext: &[u8],
        key: &security::AesKey,
        security_header: &security::NwkSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        self.security.decrypt_with(&mut self.mac, nwk_header, ciphertext, key, security_header)
    }

    /// Get the device type.
    #[inline]
    pub const fn device_type(&self) -> DeviceType { self.device_type }

    /// Queue one already-built NWK frame for a sleepy child and arm the MAC
    /// Frame Pending state atomically from the caller's perspective.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::UnknownDevice`] when `child` is not a sleepy child of this
    /// parent, and [`NwkStatus::FrameNotBuffered`] when the queue is full or
    /// the MAC could not arm Frame Pending.
    #[inline]
    pub fn enqueue_indirect_for_child(&mut self, child: ShortAddress, frame: &[u8]) -> Result<(), NwkStatus> {
        self.enqueue_tagged_indirect_for_child(child, frame, IndirectFrameKind::Data)
    }

    /// Queue `frame` for the sleepy `child` as a transaction of `kind`, as
    /// [`Self::enqueue_indirect_for_child`] does for data.
    pub(crate) fn enqueue_tagged_indirect_for_child(
        &mut self,
        child: ShortAddress,
        frame: &[u8],
        kind: IndirectFrameKind,
    ) -> Result<(), NwkStatus> {
        let is_sleepy_child = self.neighbors.find_by_short(child).is_some_and(|entry| {
            !entry.rx_on_when_idle
                && matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        });
        if !is_sleepy_child {
            return Err(NwkStatus::UnknownDevice);
        }
        // Data waits its turn behind a fair share (`adaptive-policy`); what the
        // parent owes the child itself (key, leave, rejoin, address) never
        // does.
        #[cfg(feature = "adaptive-policy")]
        if kind == IndirectFrameKind::Data
            && !adaptive::indirect_fair_share(
                self.indirect.pending_count(child),
                self.indirect.free_slots(),
                self.neighbors.children().any(|entry| !entry.rx_on_when_idle && entry.network_address != child),
            )
        {
            log::debug!("[NWK] Indirect fair share of 0x{:04X} taken; frame not buffered", child.get());
            return Err(NwkStatus::FrameNotBuffered);
        }
        let now_us = self.mac.monotonic_micros();
        let Some(slot) = self.indirect.enqueue_tagged_with_slot(child, frame, kind, now_us) else {
            return Err(NwkStatus::FrameNotBuffered);
        };
        #[cfg(feature = "adaptive-indirect")]
        if let Some(hold_ms) = self.sleepy_child_hold_ms(child) {
            self.indirect.set_hold(slot, hold_ms);
        }
        if self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, child), true).is_err() {
            self.indirect.remove_slot(slot);
            return Err(NwkStatus::FrameNotBuffered);
        }
        Ok(())
    }

    /// Remove a child and every piece of coupled per-child state consistently.
    ///
    /// Cleans the indirect queue, routing entry, replay counters and MAC Frame
    /// Pending flag before dropping the neighbour, so no stale transaction,
    /// route or counter can outlive the child. Shared by End Device Timeout
    /// aging and Parent Announce pruning.
    fn evict_child(&mut self, short: ShortAddress, ieee: IeeeAddress) {
        self.counters.children_removed = self.counters.children_removed.wrapping_add(1);
        self.indirect.remove_all(short);
        #[cfg(feature = "adaptive-indirect")]
        self.poll_estimates.forget(short);
        self.routing.remove(short);
        self.security.clear_frame_counters_for_source(&ieee);
        self.clear_frame_pending(short);
        self.neighbors.remove(short);
    }

    /// Look up an IEEE address by short address: one-hop neighbors first, then
    /// the network-wide address map. An IEEE address that is not known yet
    /// (all zeros or all ones, as an entry added before its extended address
    /// was learned holds) is no answer: the address map is asked instead.
    #[inline]
    pub fn find_ieee_by_short(&self, short: ShortAddress) -> Option<IeeeAddress> {
        self.neighbors
            .find_by_short(short)
            .map(|entry| entry.ieee_address)
            .filter(|ieee| is_known_ieee(*ieee))
            .or_else(|| self.address_map.ieee_of(short).filter(|ieee| is_known_ieee(*ieee)))
    }

    /// Look up a short address by IEEE address: one-hop neighbors first, then
    /// the network-wide address map.
    #[inline]
    pub fn find_short_by_ieee(&self, ieee: &IeeeAddress) -> Option<ShortAddress> {
        self.neighbors.find_by_ieee(ieee).map(|entry| entry.network_address).or_else(|| self.address_map.short_of(ieee))
    }

    /// Drop every normal route to or through `address` and its source route
    /// (R22 §3.6.1.10: a device that has left no longer owns its address).
    #[cfg(feature = "router")]
    pub(crate) fn forget_routes_for(&mut self, address: ShortAddress) {
        self.routing.remove_through(address);
        self.source_route_table.remove(address);
    }

    /// Handle a child association request (called by the runtime when MAC
    /// delivers an association indication from a joining device).
    ///
    /// Returns the assigned short address on success.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when this device is not a joined router
    /// or coordinator, [`NwkStatus::NotPermitted`] when joining is closed or
    /// the capability is not admissible, and [`NwkStatus::NeighborTableFull`]
    /// when no neighbor slot or child address is left.
    #[inline]
    pub fn handle_child_association(
        &mut self,
        child_ieee: IeeeAddress,
        capability_info: u8,
    ) -> Result<ShortAddress, NwkStatus> {
        if !self.joined || self.device_type == DeviceType::EndDevice {
            return Err(NwkStatus::InvalidRequest);
        }
        if !self.nib.permit_joining {
            return Err(NwkStatus::NotPermitted);
        }

        let capability = CapabilityInfo::from_byte(capability_info);
        if !capability.allocate_address() || (capability.device_type_ffd() && !capability.rx_on_when_idle()) {
            return Err(NwkStatus::NotPermitted);
        }

        let existing_neighbor =
            self.neighbors.find_by_ieee(&child_ieee).map(|entry| (entry.network_address, entry.relationship));
        if existing_neighbor.is_some_and(|(_, relationship)| relationship == Relationship::Parent) {
            return Err(NwkStatus::NotPermitted);
        }

        let capacity = match existing_neighbor {
            Some((address, _)) => self.child_capacity_without(Some(address)),
            None => self.child_capacity(),
        };
        if !capacity.admits(capability.device_type_ffd()) {
            return Err(NwkStatus::NeighborTableFull);
        }

        let assigned_addr = match existing_neighbor {
            Some((address, _)) if self.is_assignable_child_address(address) => address,
            Some(_) | None => self.allocate_child_address(child_ieee)?,
        };

        // Add to neighbor table as a provisional child. A fresh associating
        // child starts at the R22 default timeout and is aged by the
        // provisional-child timer until it authenticates; the End Device
        // Timeout deadline is armed at authorization.
        let dev_type = child_device_type(capability);
        let mut entry = neighbor::Entry::admitted_child(
            child_ieee,
            assigned_addr,
            dev_type,
            Relationship::UnauthenticatedChild,
            self.nib.depth.saturating_add(1),
            self.nib.extended_pan_id,
        );
        entry.rx_on_when_idle = capability.rx_on_when_idle();
        entry.security_capable = capability.security_capable();

        self.neighbors.add_or_update(entry).or(Err(NwkStatus::NeighborTableFull))?;
        self.security.clear_frame_counters_for_source(&child_ieee);
        self.source_route_table.remove(assigned_addr);
        if let Some((previous_address, _)) = existing_neighbor {
            self.indirect.remove_all(previous_address);
            self.routing.remove(previous_address);
            self.clear_frame_pending(previous_address);
        }

        log::info!(
            "[NWK] Child associated: IEEE={:02X?} → addr=0x{:04X} type={:?}",
            child_ieee,
            assigned_addr.get(),
            dev_type,
        );

        Ok(assigned_addr)
    }

    /// Admit a device that sent a NWK Rejoin Request.
    ///
    /// A secured rejoin is authorized by successful NWK authentication.
    /// An unsecured Trust Center rejoin remains provisional until the child
    /// receives the current network key and sends a secured frame.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when this device does not route,
    /// [`NwkStatus::NotPermitted`] when the device may not (re)join here
    /// (inconsistent capabilities, not a child and joining closed), and
    /// [`NwkStatus::NeighborTableFull`] when no child slot or address is left.
    #[inline]
    pub fn handle_child_rejoin(
        &mut self,
        requested_address: ShortAddress,
        child_ieee: IeeeAddress,
        capability_info: u8,
        secured: bool,
    ) -> Result<ShortAddress, NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }

        let capability = CapabilityInfo::from_byte(capability_info);
        if capability.device_type_ffd() && !capability.rx_on_when_idle() {
            return Err(NwkStatus::NotPermitted);
        }

        if self.neighbors.find_by_ieee(&child_ieee).is_some() {
            let rejoined = self.rejoin_known_neighbor(child_ieee, capability, secured);
            if let Ok(address) = rejoined {
                self.source_route_table.remove(address);
            }
            return rejoined;
        }

        // A known child may perform a Trust Center rejoin while joining is
        // closed. A new unsecured device is admitted only while permit joining
        // is active; the Trust Center still makes the authorization decision.
        if !secured && !self.nib.permit_joining {
            return Err(NwkStatus::NotPermitted);
        }

        if !self.child_capacity().admits(capability.device_type_ffd()) {
            return Err(NwkStatus::NeighborTableFull);
        }

        let assigned_address = if self.is_assignable_child_address(requested_address)
            && self.neighbors.find_by_short(requested_address).is_none()
        {
            requested_address
        } else {
            self.allocate_child_address(child_ieee)?
        };

        let requested_type = child_device_type(capability);
        let mut entry = neighbor::Entry::admitted_child(
            child_ieee,
            assigned_address,
            requested_type,
            if secured { Relationship::Child } else { Relationship::UnauthenticatedChild },
            self.nib.depth.saturating_add(1),
            self.nib.extended_pan_id,
        );
        entry.rx_on_when_idle = capability.rx_on_when_idle();
        entry.security_capable = capability.security_capable();
        // A secured rejoin is a live admission; a provisional (unsecured)
        // one is not confirmed until it proves the network key.
        entry.keepalive_confirmed = secured;
        // A secured rejoin authenticates the child immediately, so arm its R22
        // End Device Timeout deadline now. An unsecured rejoin stays
        // provisional and is armed only once it proves the network key.
        if secured && requested_type == neighbor::DeviceType::EndDevice {
            entry.refresh_end_device_timeout();
            #[cfg(feature = "router")]
            self.mark_child_countdowns();
        }
        self.neighbors.add_or_update(entry).or(Err(NwkStatus::NeighborTableFull))?;
        if !secured {
            self.security.clear_frame_counters_for_source(&child_ieee);
        }
        // A path recorded before the device became this node's child would
        // send its frames past the indirect queue to its old parent.
        self.source_route_table.remove(assigned_address);
        Ok(assigned_address)
    }

    /// Whether any end-device child still has to be named in a Parent Announce.
    #[cfg(feature = "router")]
    #[inline]
    pub fn has_parent_annce_pending(&self) -> bool { self.neighbors.iter().any(|entry| entry.parent_annce_pending) }

    /// A non-routing build never has an outstanding Parent Announce.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub const fn has_parent_annce_pending(&self) -> bool { false }

    /// Whether one child currently has a queued indirect transaction of the
    /// given kind.
    ///
    /// Delivered, cancelled, and expired transactions are not reported.
    #[must_use = "the queue is only queried"]
    #[inline]
    pub fn has_pending_indirect_kind(&self, child: ShortAddress, kind: IndirectFrameKind) -> bool {
        self.indirect.has_pending_kind(child, kind)
    }

    /// Whether a frame for `destination` waits for its route discovery
    /// (module `route_wait`); never in an image without one.
    #[cfg(not(feature = "router"))]
    #[inline]
    #[must_use = "the queue is only queried"]
    pub const fn holds_frame_for_route(&self, destination: ShortAddress) -> bool {
        let _: ShortAddress = destination;
        false
    }

    /// Read-only access to the indirect frame queue.
    #[inline]
    pub const fn indirect_queue(&self) -> &indirect::Queue { &self.indirect }

    /// The shortest time a frame for a sleepy child waits for the child's
    /// poll, ms (`EmberZNet`'s `INDIRECT_TRANSMISSION_TIMEOUT`): the indirect
    /// queue's base lifetime. A child that polls slower has its frames held
    /// longer (`adaptive-indirect`, `sleepy_child_hold_ms`).
    #[inline]
    #[must_use = "the timeout is only read"]
    pub const fn indirect_transmission_timeout_ms(&self) -> u16 { self.indirect.hold_ms() }

    /// Whether `address` is a unicast device address other than this
    /// device's own, so a child may hold it.
    const fn is_assignable_child_address(&self, address: ShortAddress) -> bool {
        (0x0001..=0xFFF7).contains(&address.get()) && address != self.nib.network_address
    }

    /// Whether this device is operating as a concentrator.
    #[inline]
    pub const fn is_concentrator(&self) -> bool { self.concentrator.active }

    /// Whether this device has joined a network.
    #[inline]
    pub const fn is_joined(&self) -> bool { self.joined }

    /// Resolve an IEEE address to a child admitted through this parent.
    #[inline]
    pub fn known_child_by_ieee(&self, ieee: &IeeeAddress) -> Option<ShortAddress> {
        let entry = self.neighbors.find_by_ieee(ieee)?;
        matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
            .then_some(entry.network_address)
    }

    /// Resolve a MAC short source to a child admitted through this parent.
    #[inline]
    pub fn known_child_short(&self, source: &MacAddress) -> Option<ShortAddress> {
        let &MacAddress::Short(pan_id, address) = source else {
            return None;
        };
        if pan_id != self.nib.pan_id || address.get() >= 0xFFF8 {
            return None;
        }
        let entry = self.neighbors.find_by_short(address)?;
        matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild).then_some(address)
    }

    /// Whether a link status broadcast is due (set by tick, cleared after
    /// send).
    #[inline]
    pub const fn link_status_due(&self) -> bool { self.link_status.due }

    /// The children [`Self::child_is_live`] vouches for, in table order.
    #[inline]
    pub fn live_children(&self) -> impl Iterator<Item = &neighbor::Entry> {
        self.neighbors.iter().filter(move |entry| self.child_is_live(entry))
    }

    /// Get reference to the MAC driver.
    #[inline]
    pub const fn mac(&self) -> &M { &self.mac }

    /// Get mutable reference to the MAC driver.
    #[inline]
    pub const fn mac_mut(&mut self) -> &mut M { &mut self.mac }

    /// Record that every armed End Device Timeout countdown is up to date
    /// as of now (an aging pass charged the elapsed time, or a countdown
    /// was just (re)armed). Moving the mark forward only ever lowers
    /// [`Self::child_is_live`]'s estimate, so a spurious call is harmless.
    #[cfg(feature = "router")]
    fn mark_child_countdowns(&mut self) { self.child_countdown_mark_us = self.mac.monotonic_micros(); }

    /// "Construct the message" step of R22 §2.4.3.1.12: mark every
    /// authenticated end-device child as still to be announced.
    ///
    /// The spec is explicit that Keepalive Received is *not* considered at
    /// construction time, so every end-device child is marked regardless of
    /// whether it has been heard from. Returns how many children were marked;
    /// `0` means the constructed message would have `NumberOfChildren == 0`
    /// and must be discarded rather than sent.
    #[cfg(feature = "router")]
    #[inline]
    pub fn mark_parent_annce_pending(&mut self) -> usize {
        if !self.can_route() {
            return 0;
        }
        let mut marked = 0_usize;
        for entry in self.neighbors.iter_mut_all() {
            let announceable =
                entry.relationship == Relationship::Child && entry.device_type == neighbor::DeviceType::EndDevice;
            entry.parent_annce_pending = announceable;
            if announceable {
                marked = marked.saturating_add(1);
            }
        }
        marked
    }

    /// A non-routing build has no child table to announce.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub const fn mark_parent_annce_pending(&mut self) -> usize { 0 }

    /// Read-only access to the neighbor table.
    #[inline]
    pub const fn neighbor_table(&self) -> &neighbor::Table { &self.neighbors }

    /// Create a new NWK layer with the given MAC driver.
    ///
    /// Every device starts with its receiver on when idle (non-sleepy).
    #[inline(never)]
    pub fn new(mac: M, device_type: DeviceType) -> Self {
        Self {
            address_map: address_map::AddressMap::new(),
            #[cfg(feature = "router")]
            broadcast_tx: routing::BroadcastTxTable::new(),
            btr: routing::BtrTable::new(),
            #[cfg(feature = "router")]
            child_countdown_mark_us: 0,
            concentrator: Concentrator::new(),
            counters: NwkCounters::default(),
            device_type,
            #[cfg(feature = "router")]
            held_broadcast: None,
            #[cfg(feature = "adaptive-policy")]
            host_broadcasts: adaptive::HostBroadcasts::new(),
            host_events: host_events::HostNwkEvents::new(),
            indirect: indirect::Queue::new(),
            joined: false,
            lifecycle_persistence_enabled: false,
            link_status: LinkStatusTimer::new(),
            mac,
            #[cfg(feature = "adaptive-policy")]
            mtorr: adaptive::MtorrPacer::new(),
            neighbors: neighbor::Table::new(),
            next_child_addr_offset: 1,
            nib: nib::Nib::new(),
            pan_id_conflict_reports: conflict::PanIdConflictReports::new(),
            pending_channel_change: None,
            pending_conflicts: heapless::Vec::new(),
            pending_lifecycle_btr: None,
            #[cfg(feature = "router")]
            pending_lifecycle_relay: None,
            pending_lifecycle_replay: None,
            #[cfg(feature = "router")]
            pending_nwk_status: None,
            pending_pan_id_broadcast: None,
            pending_pan_id_update: None,
            pending_route_errors: heapless::Vec::new(),
            pending_route_replies: heapless::Vec::new(),
            pending_rreq_forwards: heapless::Vec::new(),
            #[cfg(feature = "adaptive-indirect")]
            poll_estimates: poll_estimate::PollEstimates::new(),
            rejoin_diagnostics: RejoinDiagnostics::default(),
            replay_drops: replay_drops::RecentDrops::new(),
            #[cfg(feature = "router")]
            retries: retry::RetryQueue::new(),
            #[cfg(feature = "router")]
            route_waits: route_wait::RouteWaits::new(),
            routing: routing::Table::new(),
            #[cfg(feature = "router")]
            rreq_records: routing::RreqRecordTable::new(),
            rx_frame: RxFrame::new(),
            rx_on_when_idle: true,
            rx_security_stats: NwkRxSecurityStats::default(),
            security: security::Context::new(),
            source_route_table: routing::SourceRouteTable::new(),
            #[cfg(feature = "router")]
            stray_pollers: stray_poll::StrayPollers::new(),
            #[cfg(feature = "adaptive-policy")]
            suspect_links: adaptive::LinkSuspicion::new(),
            #[cfg(feature = "green-power")]
            tx_alias: None,
        }
    }

    /// Get reference to the NIB.
    #[inline]
    pub const fn nib(&self) -> &nib::Nib { &self.nib }

    /// Get mutable reference to the NIB.
    #[inline]
    pub const fn nib_mut(&mut self) -> &mut nib::Nib { &mut self.nib }

    /// Record a `Device_annce`-style statement of identity and act on any
    /// address conflict it reveals.
    ///
    /// R22 §2.4.4.1.? has every device update its address map from a
    /// `Device_annce`, and §3.6.1.9.2 makes the same announcement one of the
    /// places an address conflict becomes visible. A conflicting announcement
    /// does *not* overwrite the mapping this device already holds: the conflict
    /// is announced instead, and whichever device has to move announces its new
    /// address afterwards.
    ///
    /// The resulting lifecycle outcome is parked for the layer above, which
    /// collects it with [`take_command_outcome`](Self::take_command_outcome)
    /// exactly as it does for a NWK command.
    ///
    /// The announcement only ever updates the address map: a device that
    /// announces itself may be any number of hops away, so on a routing build
    /// it never becomes a neighbor table entry, and it never rewrites a
    /// parent or child mapping (see [`Self::update_address_map`]).
    ///
    /// On a secured network an announcement that arrived unauthenticated is
    /// ignored entirely: an unsecured unicast is accepted so pre-key
    /// commissioning traffic can arrive, and a device with no keys must be
    /// able neither to poison the address map nor to make anybody change
    /// address or rejoin. The private `rx_frame.authenticated` flag describes
    /// the frame this announcement was carried in — ZDO processing runs inside
    /// the same receive pass that set it.
    #[inline]
    pub fn note_announced_address(&mut self, address: ShortAddress, ieee: IeeeAddress) {
        if self.nib.security_enabled && !self.rx_frame.authenticated {
            return;
        }
        if let conflict::AddressCheck::Conflict { outcome } = self.note_address_information(address, ieee) {
            if let Some(command_outcome) = outcome {
                self.record_command_outcome(command_outcome);
            }
            return;
        }
        if nlde::is_unicast_address(address) {
            self.update_address_map(address, ieee);
        }
    }

    /// Record that `device` (`device_ieee`) has just joined or rejoined
    /// through the router `parent`, as that parent's authenticated
    /// Update-Device tells the Trust Center (R22 §4.6.3.2.1, §4.6.3.2.2),
    /// and route to it through that parent.
    ///
    /// The Trust Center already reaches a new device through its parent:
    /// the network key is tunnelled there. A Route Request for the new
    /// address cannot be answered yet. Until the child proves the network
    /// key (relationship 0x05, "unauthenticated child") its parent "shall
    /// not forward messages to a child device, or respond to ZDO requests or
    /// NWK command requests on that child's behalf" (§4.6.3.2.1), and a
    /// parent that already relayed that discovery does not answer it later.
    /// A host that interviews the device at the join decision would
    /// otherwise lose its first unicasts to a discovery nobody answers (field
    /// capture: a SONOFF SNZB-01 behind Tuya and other routers).
    ///
    /// The identity is recorded in the address map (so a later Route Request
    /// can carry the destination IEEE address). The route is installed only
    /// when `parent` is a router neighbour with a confirmed two-way link
    /// ([`neighbor::Entry::is_confirmed_direct_hop`]): the parent then delivers
    /// to its own child (§3.6.3.3) as soon as it may. A parent further away
    /// is left to route discovery, because a relay without a route of its
    /// own would not discover one for a frame it did not originate
    /// (§3.6.3.5.1). An existing many-to-one route is never replaced, and a
    /// device this node holds as its own child is left alone.
    ///
    /// The route is an ordinary routing-table entry: a MAC failure toward
    /// the parent, a Network Status from it, a Route Reply or a later
    /// Update-Device replace it, and it ages out like a discovered one.
    ///
    /// Returns whether a route through `parent` was installed.
    ///
    /// [`neighbor::Entry::is_confirmed_direct_hop`]: neighbor::Entry::is_confirmed_direct_hop
    #[cfg(feature = "router")]
    #[inline]
    pub fn note_device_joined_through(
        &mut self,
        device: ShortAddress,
        device_ieee: IeeeAddress,
        parent: ShortAddress,
    ) -> bool {
        let own = self.nib.network_address;
        if !self.can_route()
            || !nlde::is_unicast_address(device)
            || !nlde::is_unicast_address(parent)
            || device == own
            || parent == own
            || device == parent
            || device_ieee == [0; 8]
            || device_ieee == [0xFF; 8]
        {
            return false;
        }
        self.update_address_map(device, device_ieee);
        // A source route whose last relay is not the reporting parent is the
        // path the device had before it moved: drop it, so the next frame
        // does not keep going to the old parent until a Network Status
        // reports it broken.
        if self.source_route_table.lookup(device).is_some_and(|relays| relays.first() != Some(&parent)) {
            self.source_route_table.remove(device);
            log::info!(
                "[NWK] 0x{:04X} joined through 0x{:04X}: its old source route dropped",
                device.get(),
                parent.get()
            );
        }
        if self
            .neighbors
            .find_by_short(device)
            .is_some_and(|entry| matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild))
        {
            return false;
        }
        let Some(link_cost) = self
            .neighbors
            .find_by_short(parent)
            .filter(|entry| entry.is_router() && entry.is_confirmed_direct_hop())
            .map(|entry| entry.incoming_cost.max(entry.outgoing_cost))
        else {
            return false;
        };
        if self.routing.get_entry(device).is_some_and(|route| route.many_to_one) {
            return false;
        }
        // The parent's link plus its own one hop to the child, whose cost
        // this device cannot measure.
        let installed = self.routing.update_route(device, parent, link_cost.saturating_add(1)).is_ok();
        if installed {
            log::info!("[NWK] 0x{:04X} joined through 0x{:04X}: routed through its parent", device.get(), parent.get());
        }
        installed
    }

    /// `parent` reported that `device` left (Update-Device "device left"):
    /// drop a normal route to it through that parent, and a source route
    /// whose last relay is that parent. Returns whether a route was dropped.
    #[cfg(feature = "router")]
    #[inline]
    pub fn note_device_left_parent(&mut self, device: ShortAddress, parent: ShortAddress) -> bool {
        let through_parent =
            self.routing.get_entry(device).is_some_and(|route| route.next_hop == parent && !route.many_to_one);
        if through_parent {
            self.routing.remove(device);
        }
        let source_routed =
            self.source_route_table.lookup(device).is_some_and(|relays| relays.first() == Some(&parent));
        if source_routed {
            self.source_route_table.remove(device);
        }
        through_parent || source_routed
    }

    /// R22 §3.6.1.4.3.2 parent orphan procedure — resolve an orphan's extended
    /// address to the network address this device already holds for it.
    ///
    /// "The NLME shall first determine whether the orphaned device is its
    /// child. This is accomplished by comparing the extended address of the
    /// orphaned device with the addresses of its children, as recorded in its
    /// neighbor table. If a match is found … the NLME shall obtain the
    /// corresponding 16-bit network address and include it in its subsequent
    /// orphan response … If an address match is not found … the procedure
    /// shall be terminated without indication to the higher layer."
    ///
    /// The match is deliberately narrow:
    /// - only a joined router/coordinator answers at all;
    /// - only an **authenticated** [`Child`](Relationship::Child) is a child —
    ///   a provisional
    ///   [`UnauthenticatedChild`](Relationship::UnauthenticatedChild) has not
    ///   proven network-key possession and must complete association instead of
    ///   being realigned;
    /// - the stored short address must still be a usable unicast address that
    ///   is not this device's own.
    ///
    /// Everything else — including a child table entry restored from corrupt
    /// or foreign persistence, which never reaches the neighbour table — yields
    /// `None` and therefore no coordinator realignment.
    #[inline]
    pub fn orphan_child_short(&self, orphan: &IeeeAddress) -> Option<ShortAddress> {
        if !self.can_route() || !self.joined {
            return None;
        }
        let entry = self.neighbors.find_by_ieee(orphan)?;
        if entry.relationship != Relationship::Child {
            return None;
        }
        let short = entry.network_address;
        if !(0x0001..=0xFFF7).contains(&short.get()) || short == self.nib.network_address {
            return None;
        }
        Some(short)
    }

    /// What this parent learned of the sleepy child `child`'s polling
    /// (`adaptive-indirect`), for a host's diagnostics: `None` for a child
    /// it does not track.
    #[cfg(feature = "adaptive-indirect")]
    #[inline]
    #[must_use = "the estimate is only read"]
    pub fn poll_estimate(&self, child: ShortAddress) -> Option<poll_estimate::PollEstimate> {
        self.poll_estimates.estimate(child)
    }

    /// Commit a parent-selected replacement address while preserving the
    /// child's authenticated relationship and timeout state.
    #[inline]
    pub fn reassign_child_address(
        &mut self,
        old_address: ShortAddress,
        new_address: ShortAddress,
        ieee_address: IeeeAddress,
    ) -> bool {
        let Some(entry) = self.neighbors.find_by_short_mut(old_address) else {
            return false;
        };
        if entry.ieee_address != ieee_address
            || !matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        {
            return false;
        }
        entry.network_address = new_address;
        self.routing.remove(old_address);
        self.address_map.update(new_address, ieee_address);
        true
    }

    /// Refresh the R22 End Device Timeout deadline of a directly-attached
    /// authenticated end-device child, keyed by short address.
    ///
    /// No-op unless this device can route and `address` is one of its
    /// authenticated end-device children. Used by the MAC Data Poll keepalive
    /// and the End Device Timeout Request keepalive.
    pub(crate) fn refresh_child_keepalive_by_short(&mut self, address: ShortAddress) {
        if !self.can_route() {
            return;
        }
        if let Some(entry) = self.neighbors.find_by_short_mut(address)
            && entry.relationship == Relationship::Child
            && entry.device_type == neighbor::DeviceType::EndDevice
        {
            entry.refresh_end_device_timeout();
            entry.age = 0;
            entry.keepalive_confirmed = true;
            // R22 §2.4.3.1.12: a keepalive received before an outstanding
            // Parent_annce message has been sent excludes this child from it.
            #[cfg(feature = "router")]
            {
                entry.parent_annce_pending = false;
            };
            #[cfg(feature = "router")]
            self.mark_child_countdowns();
        }
    }

    /// R22 secured-traffic keepalive.
    ///
    /// A NWK frame that passes CCM* authentication and whose auxiliary-header
    /// source IEEE matches a directly-attached authenticated end-device child
    /// (by **both** IEEE and short address) proves that child is alive, so its
    /// End Device Timeout deadline is refreshed. Keyed on the authenticated
    /// identity, so an unsecured or wrongly-sourced frame can never refresh a
    /// child it does not actually originate from. Covers relayed child data
    /// and secured child NWK commands as well as frames addressed to us.
    #[cfg(feature = "router")]
    fn refresh_child_keepalive_secured(&mut self, src: ShortAddress, security_source: IeeeAddress) {
        if !self.can_route() {
            return;
        }
        if let Some(entry) = self.neighbors.find_by_short_mut(src)
            && entry.relationship == Relationship::Child
            && entry.device_type == neighbor::DeviceType::EndDevice
            && entry.ieee_address == security_source
        {
            entry.refresh_end_device_timeout();
            entry.age = 0;
            entry.keepalive_confirmed = true;
            // R22 §2.4.3.1.12 keepalive exclusion (see the poll path above).
            #[cfg(feature = "router")]
            {
                entry.parent_annce_pending = false;
            };
            #[cfg(feature = "router")]
            self.mark_child_countdowns();
        }
    }

    #[inline]
    pub const fn rejoin_diagnostics(&self) -> RejoinDiagnostics { self.rejoin_diagnostics }

    /// The NWK Rejoin Request of `child_ieee`, already in the neighbor table:
    /// a (previous) child or a sibling keeps its address.
    fn rejoin_known_neighbor(
        &mut self,
        child_ieee: IeeeAddress,
        capability: CapabilityInfo,
        secured: bool,
    ) -> Result<ShortAddress, NwkStatus> {
        let requested_type = child_device_type(capability);
        let Some(existing) = self.neighbors.find_by_ieee(&child_ieee) else {
            return Err(NwkStatus::UnknownDevice);
        };
        let existing_address = existing.network_address;
        let was_child = matches!(
            existing.relationship,
            Relationship::Child | Relationship::UnauthenticatedChild | Relationship::PreviousChild
        );
        if !was_child && existing.relationship != Relationship::Sibling {
            return Err(NwkStatus::NotPermitted);
        }
        if (!was_child || existing.device_type != requested_type) && !secured && !self.nib.permit_joining {
            return Err(NwkStatus::NotPermitted);
        }
        if !self.child_capacity_without(Some(existing_address)).admits(capability.device_type_ffd()) {
            return Err(NwkStatus::NeighborTableFull);
        }

        let Some(entry) = self.neighbors.find_by_ieee_mut(&child_ieee) else {
            return Err(NwkStatus::UnknownDevice);
        };
        entry.device_type = requested_type;
        entry.rx_on_when_idle = capability.rx_on_when_idle();
        entry.security_capable = capability.security_capable();
        entry.relationship = if secured { Relationship::Child } else { Relationship::UnauthenticatedChild };
        entry.age = 0;
        // A secured rejoin re-authenticates the child, so its R22 End Device
        // Timeout deadline is armed afresh here. A provisional (unsecured)
        // rejoin waits for network-key proof, exactly like a first
        // association.
        if secured && requested_type == neighbor::DeviceType::EndDevice {
            entry.refresh_end_device_timeout();
        }
        entry.keepalive_confirmed = secured;
        #[cfg(feature = "router")]
        self.mark_child_countdowns();
        if !secured {
            self.security.clear_frame_counters_for_source(&child_ieee);
            self.indirect.remove_all(existing_address);
            self.routing.remove(existing_address);
            self.clear_frame_pending(existing_address);
        }
        Ok(existing_address)
    }

    /// Remove one current child and all coupled runtime state.
    ///
    /// Used after a parent has completed the Trust Center's Remove-Device
    /// transaction. Returns the child's short address when a live relationship
    /// was evicted.
    #[inline]
    pub fn remove_child_by_ieee(&mut self, ieee: &IeeeAddress) -> Option<ShortAddress> {
        let short = self.neighbors.find_by_ieee(ieee).and_then(|entry| {
            matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
                .then_some(entry.network_address)
        })?;
        self.evict_child(short, *ieee);
        Some(short)
    }

    /// Remove one current child after its indirect Leave transaction was
    /// acknowledged by the MAC.
    #[inline]
    pub fn remove_child_by_short(&mut self, short: ShortAddress) -> Option<IeeeAddress> {
        let ieee = self.neighbors.find_by_short(short).and_then(|entry| {
            matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
                .then_some(entry.ieee_address)
        })?;
        self.evict_child(short, ieee);
        Some(ieee)
    }

    /// Drop children named in a Parent Announce Response.
    ///
    /// R22 §2.4.4.2.22 "Effect on Receipt" of `Parent_annce_rsp`: delete the
    /// neighbour table entry for each named Extended Address whose Device Type
    /// is Zigbee End Device (0x02); any other entry is left untouched. The
    /// responder is actively parenting these children, so this device (which
    /// announced them) relinquishes its stale records. Returns the evicted
    /// short addresses so the caller can drop coupled runtime state.
    #[inline]
    pub fn remove_children_by_ieee(
        &mut self,
        ieees: &[IeeeAddress],
    ) -> heapless::Vec<ShortAddress, { neighbor::MAX_NEIGHBORS }> {
        let mut dropped = heapless::Vec::new();
        if !self.can_route() {
            return dropped;
        }
        for ieee in ieees {
            let short = match self.neighbors.find_by_ieee(ieee) {
                Some(entry)
                    if entry.relationship == Relationship::Child
                        && entry.device_type == neighbor::DeviceType::EndDevice =>
                {
                    entry.network_address
                },
                _ => continue,
            };
            self.evict_child(short, *ieee);
            dropped.push(short).unwrap_or_else(drop);
        }
        dropped
    }

    /// Remove a device that sent a NWK Leave indication.
    ///
    /// Every route to or through the departed address goes with it: once the
    /// address map entry is gone, a later `Device_annce` reusing the address
    /// can no longer be matched to these routes and purge them.
    #[inline]
    pub fn remove_neighbor(&mut self, address: ShortAddress) {
        self.neighbors.remove(address);
        self.address_map.remove(address);
        #[cfg(feature = "router")]
        self.forget_routes_for(address);
    }

    /// Remove a child only while it is still awaiting network-key proof.
    #[inline]
    pub fn remove_unauthenticated_child(&mut self, ieee: &IeeeAddress, address: ShortAddress) -> bool {
        let removable = self.neighbors.find_by_ieee(ieee).is_some_and(|entry| {
            entry.network_address == address && entry.relationship == Relationship::UnauthenticatedChild
        });
        if !removable {
            return false;
        }
        self.indirect.remove_all(address);
        self.routing.remove(address);
        self.clear_frame_pending(address);
        self.neighbors.remove(address);
        true
    }

    /// The sources whose secured frames were recently dropped as replays
    /// (NWK frame counter not above their floor), most recent first.
    #[inline]
    #[must_use = "the records are only read"]
    pub const fn replay_drops(&self) -> &replay_drops::RecentDrops { &self.replay_drops }

    /// Send one many-to-one Route Request of `concentrator_type` within
    /// `radius` hops in the next maintenance step (R22 §3.6.3.5.1), on
    /// request rather than on the concentrator's period; a `radius` of 0
    /// means twice `nwkMaxDepth`, as for any broadcast. The concentrator
    /// adopts the type and radius for the requests that follow, so that its
    /// periodic requests do not contradict the one just sent.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] on a device that does not route or is
    /// not joined.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn request_many_to_one_route(
        &mut self,
        concentrator_type: routing::ConcentratorType,
        radius: u8,
    ) -> Result<(), NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        self.concentrator.kind = concentrator_type;
        self.concentrator.radius = if radius == 0 { self.nib.max_depth.saturating_mul(2) } else { radius };
        self.concentrator.rreq_due = true;
        Ok(())
    }

    #[inline]
    pub fn reset_rejoin_diagnostics(&mut self) { self.rejoin_diagnostics = RejoinDiagnostics::default(); }

    /// Re-install an authenticated child from durable persistence (reboot).
    ///
    /// Restores the neighbour entry as an authenticated [`Child`] with the
    /// persisted identity, capability and accepted End Device Timeout
    /// enumeration, and re-arms an end-device child's deadline to the full
    /// window of that enumeration (the live countdown is deliberately not
    /// persisted, so a restored child is granted a fresh full window to prove
    /// liveness). Returns whether the child was installed.
    ///
    /// [`Child`]: Relationship::Child
    ///
    /// Out of line with `adaptive-indirect` (the NCP): its network
    /// activation runs it once per restored child beside a deeper journal
    /// path, so the inlined poll-estimate seed would deepen that frame.
    #[cfg_attr(feature = "adaptive-indirect", inline(never))]
    #[cfg_attr(not(feature = "adaptive-indirect"), inline)]
    pub fn restore_child(
        &mut self,
        ieee: IeeeAddress,
        short: ShortAddress,
        rx_on_when_idle: bool,
        security_capable: bool,
        is_router: bool,
        end_device_timeout: u8,
    ) -> bool {
        if !self.can_route()
            || end_device_timeout > frames::ED_TIMEOUT_ENUM_MAX
            || !(0x0001..=0xFFF7).contains(&short.get())
            || short == self.nib.network_address
            || ieee == [0_u8; 8]
        {
            return false;
        }
        let device_type = if is_router { neighbor::DeviceType::Router } else { neighbor::DeviceType::EndDevice };
        let mut entry = neighbor::Entry::admitted_child(
            ieee,
            short,
            device_type,
            Relationship::Child,
            self.nib.depth.saturating_add(1),
            self.nib.extended_pan_id,
        );
        entry.rx_on_when_idle = rx_on_when_idle;
        entry.security_capable = security_capable;
        entry.end_device_timeout = end_device_timeout;
        // Restored from flash — not yet heard from this power cycle, so
        // `keepalive_confirmed` stays clear.
        if device_type == neighbor::DeviceType::EndDevice {
            entry.refresh_end_device_timeout();
        }
        let installed = self.neighbors.add_or_update(entry).is_ok();
        // Its window starts now (not heard yet this power cycle).
        #[cfg(feature = "router")]
        self.mark_child_countdowns();
        // Nothing is known of a restored sleepy child's polling this power
        // cycle: hold its frames up to its End Device Timeout until a long
        // poll is measured again (see `poll_estimate`).
        #[cfg(feature = "adaptive-indirect")]
        if installed && !rx_on_when_idle && !is_router {
            self.seed_restored_child_poll(short);
        }
        installed
    }

    /// Install a route to `destination` through the neighbour `next_hop` at
    /// `path_cost`, as a host restores one from a backup of the routing
    /// table: an active route, as a route discovery leaves one, in place of
    /// the one the table holds for `destination`. It is aged and replaced
    /// like a discovered route; a route to `destination` a later discovery
    /// finds replaces it.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] on a device that does not route;
    /// [`NwkStatus::InvalidParameter`] for a destination or next hop that is
    /// not another device's unicast address;
    /// [`NwkStatus::RouteError`] when the routing table is full (no entry is
    /// free or may be reclaimed).
    #[cfg(feature = "router")]
    #[inline]
    pub fn restore_route(
        &mut self,
        destination: ShortAddress,
        next_hop: ShortAddress,
        path_cost: u8,
    ) -> Result<(), NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        let own = self.nib.network_address;
        let valid = |address: ShortAddress| nlde::is_unicast_address(address) && address != own;
        if !valid(destination) || !valid(next_hop) {
            return Err(NwkStatus::InvalidParameter);
        }
        self.routing.update_route(destination, next_hop, path_cost).map_err(|_full| NwkStatus::RouteError)
    }

    /// Whether a route discovery for `destination` is underway.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn route_discovery_active(&self, destination: ShortAddress) -> bool {
        self.routing.has_active_discovery(destination)
    }

    /// Read-only access to the routing table.
    #[inline]
    pub const fn routing_table(&self) -> &routing::Table { &self.routing }

    /// Get the `rx_on_when_idle` setting.
    #[inline]
    pub const fn rx_on_when_idle(&self) -> bool { self.rx_on_when_idle }

    #[inline]
    pub const fn rx_security_stats(&self) -> NwkRxSecurityStats { self.rx_security_stats }

    /// Mutable security telemetry for stack front-ends that perform NWK
    /// receive processing directly.
    #[inline]
    pub const fn rx_security_stats_mut(&mut self) -> &mut NwkRxSecurityStats { &mut self.rx_security_stats }

    /// Get reference to the NWK security context.
    #[inline]
    pub const fn security(&self) -> &security::Context { &self.security }

    /// Get mutable reference to the NWK security context.
    #[inline]
    pub const fn security_mut(&mut self) -> &mut security::Context { &mut self.security }

    /// Out of line so the restore loop's frame does not grow.
    #[cfg(feature = "adaptive-indirect")]
    #[inline(never)]
    fn seed_restored_child_poll(&mut self, short: ShortAddress) {
        let now_us = self.mac.monotonic_micros();
        self.poll_estimates.seed(short, now_us);
    }

    /// Service at most one queued transaction for one physical child poll.
    ///
    /// Extended-source Data Requests are left to the MAC's retained
    /// Association Response transaction. A failed data transmission leaves
    /// the NWK entry queued and Frame Pending armed for a fresh poll.
    /// Secured frames are refreshed under the active key and a fresh reserved
    /// counter on every attempt, including retries after a key switch.
    /// Security/persistence failures return `SecurityError` without dequeuing
    /// or transmitting; only ciphertext for this attempt survives the await.
    /// A poll acknowledged with Frame Pending = 0
    /// ([`ChildPoll::acked_without_frame_pending`]) gets no frame.
    ///
    /// # Errors
    ///
    /// The MAC's error when the transmission or a Frame Pending update
    /// failed, and [`MacError::SecurityError`] when the queued frame could not
    /// be secured afresh.
    #[inline]
    pub async fn service_child_data_request<P>(&mut self, request: P) -> Result<ChildPollOutcome, MacError>
    where
        P: Into<ChildPoll>,
    {
        let poll: ChildPoll = request.into();
        let source = poll.source;
        if matches!(source, MacAddress::Extended(_, _)) {
            return Ok(ChildPollOutcome::AssociationResponsePoll);
        }
        let MacAddress::Short(pan_id, child) = source else {
            return Ok(ChildPollOutcome::AssociationResponsePoll);
        };
        if pan_id != self.nib.pan_id {
            return Ok(ChildPollOutcome::UnknownChild);
        }
        if self.known_child_short(&source).is_none() && !self.indirect.has_pending(child) {
            #[cfg(feature = "router")]
            let _: bool = self.answer_stray_poll(child);
            return Ok(ChildPollOutcome::UnknownChild);
        }
        // R22 MAC Data Poll keepalive: a poll from a directly-attached
        // authenticated end-device child refreshes its End Device Timeout
        // deadline, whether or not any indirect data is waiting. Advertised to
        // the child through `PARENT_INFO_MAC_DATA_POLL_KEEPALIVE`.
        self.refresh_child_keepalive_by_short(child);
        #[cfg(feature = "adaptive-indirect")]
        self.poll_estimates.note_poll(child, self.mac.monotonic_micros());
        host_event!(self.host_note_poll(&source, poll.ack_frame_pending));
        // The ACK to this poll said "no data" (the frame was queued after the
        // hardware acknowledged it), so the child has turned its receiver
        // off: a frame sent now is acknowledged by its radio and dropped by
        // its stack. It stays queued, Frame Pending armed, for the next poll.
        if poll.acked_without_frame_pending {
            return Ok(ChildPollOutcome::NoData);
        }
        let mut refreshed = [0_u8; nlde::MAX_NWK_FRAME];
        // The broadcast to all devices held for a sleepy child goes first
        // (module `sleepy_broadcast`), then its own queued frames.
        #[cfg(feature = "router")]
        let broadcast = self.held_broadcast_for(child, &mut refreshed).map_err(|error| {
            log::warn!("[NWK] Cannot refresh the held broadcast's security: {error:?}");
            MacError::SecurityError
        })?;
        #[cfg(not(feature = "router"))]
        let broadcast: Option<usize> = None;
        let (kind, len) = if let Some(len) = broadcast {
            (IndirectFrameKind::Data, len)
        } else {
            let Some(frame) = self.indirect.peek(child) else {
                self.mac.set_indirect_data_pending(source, false)?;
                return Ok(ChildPollOutcome::NoData);
            };
            let len = self.refresh_indirect_frame(frame.as_slice(), &mut refreshed).map_err(|error| {
                log::warn!("[NWK] Cannot refresh indirect security: {error:?}");
                MacError::SecurityError
            })?;
            (frame.kind(), len)
        };
        let queued = self.indirect.pending_count(child);
        let more_pending = if broadcast.is_some() { queued > 0 } else { queued > 1 };
        let payload = refreshed.get(..len).ok_or(MacError::FrameTooLong)?;

        let result = self
            .mac
            .mcps_indirect_data(McpsDataRequest::new(
                source,
                self.nib.next_seq(),
                payload,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true).with_frame_pending(more_pending).with_indirect(true),
            ))
            .await;
        if let Err(error) = result {
            self.mac.set_indirect_data_pending(source, true).unwrap_or_else(drop);
            return Err(error);
        }

        #[cfg(feature = "router")]
        if broadcast.is_some() {
            self.note_held_broadcast_delivered(child);
            self.mac.set_indirect_data_pending(source, more_pending)?;
            return Ok(ChildPollOutcome::Delivered { child, more_pending, kind });
        }
        let remaining_pending = self.indirect.complete_one(child).unwrap_or(false);
        debug_assert_eq!(remaining_pending, more_pending, "the queue changed during the transmission");
        self.mac.set_indirect_data_pending(source, remaining_pending)?;
        Ok(ChildPollOutcome::Delivered { child, more_pending: remaining_pending, kind })
    }

    /// Set [`Self::indirect_transmission_timeout_ms`] for the frames queued
    /// from now on, and the MAC's `macTransactionPersistenceTime` (the hold
    /// of the indirect transactions the MAC queues itself, an Association
    /// Response) to the fewest unit periods that last as long: as in
    /// `EmberZNet`, the timeout covers every indirect message. A reset of
    /// the MAC's PIB ([`Self::nlme_reset`] without a warm start) keeps it.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidParameter`] for 0 or more than
    /// [`indirect::MAX_HOLD_MS`] (30 s, `EmberZNet`'s bound), or when the
    /// MAC refuses the persistence time (a MAC without indirect
    /// transactions); nothing changes.
    #[inline]
    pub fn set_indirect_transmission_timeout_ms(&mut self, timeout_ms: u16) -> Result<(), NwkStatus> {
        if !indirect::is_hold_ms(timeout_ms) {
            return Err(NwkStatus::InvalidParameter);
        }
        self.mac
            .set_transaction_persistence_time(pib::transaction_persistence_units(timeout_ms))
            .map_err(|error| nwk_commands::mac_refused(error, NwkStatus::InvalidParameter))?;
        if self.indirect.set_hold_ms(timeout_ms) { Ok(()) } else { Err(NwkStatus::InvalidParameter) }
    }

    /// Set the joined flag (used during silent resume after NV restore).
    #[inline]
    pub const fn set_joined(&mut self, joined: bool) { self.joined = joined; }

    /// Set `rx_on_when_idle` (call before joining).
    /// false = sleepy end device (must poll parent for indirect frames).
    /// true = device listens continuously (default for Efekta sensor).
    #[inline]
    pub const fn set_rx_on_when_idle(&mut self, rx_on: bool) { self.rx_on_when_idle = rx_on; }

    /// Install `relays` as the source route to `destination` (R22 §3.6.3.3),
    /// as a Route Record from it would: in Route Record order, the relay
    /// closest to `destination` first and the one closest to this device
    /// last; no relays for a neighbour. The route to `destination` goes
    /// through that last relay. A later Route Record replaces it. Like a
    /// recorded route, it is used while this device is a concentrator.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] on a device that does not route;
    /// [`NwkStatus::InvalidParameter`] for more than
    /// [`routing::MAX_SOURCE_ROUTE_RELAYS`] relays, or a destination or relay
    /// that is not another device's unicast address;
    /// [`NwkStatus::RouteError`] when the routing table is full.
    #[cfg(feature = "router")]
    #[inline]
    pub fn set_source_route(&mut self, destination: ShortAddress, relays: &[ShortAddress]) -> Result<(), NwkStatus> {
        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        let own = self.nib.network_address;
        let valid = |address: ShortAddress| nlde::is_unicast_address(address) && address != own;
        let Ok(cost) = u8::try_from(relays.len()) else {
            return Err(NwkStatus::InvalidParameter);
        };
        if relays.len() > routing::MAX_SOURCE_ROUTE_RELAYS || !valid(destination) || !relays.iter().copied().all(valid)
        {
            return Err(NwkStatus::InvalidParameter);
        }
        let first_hop = relays.last().copied().unwrap_or(destination);
        self.routing.update_route(destination, first_hop, cost).map_err(|_full| NwkStatus::RouteError)?;
        self.source_route_table.insert(destination, relays);
        Ok(())
    }

    /// Arm a one-shot Green Power alias for the next NLDE-DATA.request
    /// (GP 1.1 A.3.6.3.3): that frame carries `alias_addr`/`alias_seq` as its
    /// NWK source address and sequence number. The alias is consumed by the
    /// next request whatever its outcome; the NIB is not modified.
    #[cfg(feature = "green-power")]
    #[inline]
    pub const fn set_tx_alias(&mut self, alias_addr: ShortAddress, alias_seq: u8) {
        self.tx_alias = Some((alias_addr, alias_seq));
    }

    /// Milliseconds a data frame for `child` stays queued
    /// (`adaptive-indirect`): up to the child's next expected poll, bounded
    /// by its End Device Timeout, never shorter than the indirect queue's
    /// base lifetime ([`Self::indirect_transmission_timeout_ms`]). `None`
    /// when `child` is not a sleepy child of this parent (its frames are
    /// sent directly).
    #[cfg(feature = "adaptive-indirect")]
    #[inline]
    pub fn sleepy_child_hold_ms(&self, child: ShortAddress) -> Option<u32> {
        let entry = self.neighbors.find_by_short(child).filter(|entry| {
            !entry.rx_on_when_idle
                && matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        })?;
        let timeout_secs = frames::ed_timeout_enum_to_seconds(entry.end_device_timeout).unwrap_or(10);
        Some(self.poll_estimates.hold_ms(child, timeout_secs, self.indirect.hold_ms()))
    }

    /// Read-only access to the source route table (the relay paths learned
    /// from Route Records and set by the host).
    #[inline]
    pub const fn source_route_table(&self) -> &routing::SourceRouteTable { &self.source_route_table }

    /// Enable concentrator mode (periodic many-to-one RREQ broadcasts).
    ///
    /// Only valid for coordinators and routers. The interval is in seconds
    /// (default 60s per Zigbee spec recommendation).
    #[inline]
    pub fn start_concentrator(&mut self, concentrator_type: routing::ConcentratorType, interval_secs: u16, radius: u8) {
        if self.device_type == DeviceType::EndDevice {
            log::warn!("[NWK] Cannot start concentrator on end device");
            return;
        }
        self.concentrator.active = true;
        self.concentrator.kind = concentrator_type;
        self.concentrator.interval = interval_secs;
        self.concentrator.counter = 0;
        // `nwkConcentratorDiscoveryTime == 0` means startup/explicit
        // discovery only, not "send on every maintenance tick".
        self.concentrator.rreq_due = true;
        self.concentrator.radius = radius;
        log::info!(
            "[NWK] Concentrator mode enabled ({concentrator_type:?}, interval={interval_secs}s, radius={radius})",
        );
    }

    /// Disable concentrator mode.
    #[inline]
    pub fn stop_concentrator(&mut self) {
        self.concentrator.active = false;
        self.concentrator.rreq_due = false;
        // Paths recorded for this concentrator are not maintained while it is
        // off (no many-to-one Route Requests, so no Route Records): a later
        // start learns them afresh.
        self.source_route_table.clear();
        #[cfg(feature = "adaptive-policy")]
        {
            self.mtorr.set_policy(None);
            self.mtorr.forget_history();
        };
        log::info!("[NWK] Concentrator mode disabled");
    }

    /// Activate a staged, strictly newer key and update the NIB sequence used
    /// in outgoing auxiliary security headers as one operation.
    /// Repeating the active sequence succeeds; retained previous keys cannot
    /// roll back either the active key or the NIB sequence.
    #[inline]
    pub fn switch_active_network_key(&mut self, sequence: u8) -> bool {
        if !self.security.activate_network_key(sequence) {
            return false;
        }
        self.nib.active_key_seq_number = sequence;
        true
    }

    /// Take the lifecycle outcome of the NWK command just processed.
    ///
    /// Call this immediately after [`process_incoming_nwk_frame`] — that call
    /// clears the slot on entry and sets it only for the frame it processed,
    /// so a stale Leave can never be attributed to a later frame.
    ///
    /// Routing and neighbour maintenance commands (RREQ, RREP, Route Record,
    /// Link Status, Network Status) are handled entirely inside the NWK layer
    /// and never produce an outcome here. Only commands that change this
    /// device's network lifecycle do, and the NWK layer has already applied
    /// the network-level effect (including dropping the joined flag) after
    /// validating security and parent authorization.
    ///
    /// [`process_incoming_nwk_frame`]: Self::process_incoming_nwk_frame
    #[inline]
    pub const fn take_command_outcome(&mut self) -> Option<nlde::NwkCommandOutcome> {
        self.rx_frame.command_outcome.take()
    }

    /// Collect the pending NLME-NWK-STATUS.indication, if any.
    ///
    /// Currently raised with status
    /// [`frames::NetworkStatusCommand::NETWORK_ADDRESS_UPDATE`] when
    /// [`Self::assign_new_local_address`] resolved a conflict on this
    /// router's own address (R22 §3.6.1.9.3); the next higher layer answers
    /// it by announcing the new address with a `Device_annce`.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn take_nwk_status_indication(&mut self) -> Option<NlmeNwkStatusIndication> {
        self.pending_nwk_status.take()
    }

    /// Take up to `N` children still awaiting announcement, clearing their
    /// pending flags.
    ///
    /// Each call yields the payload of exactly one `Parent_annce` broadcast;
    /// R22 requires a fresh jittered `apsParentAnnounceTimer` before each
    /// additional message, which the caller enforces.
    #[cfg(feature = "router")]
    #[inline]
    pub fn take_parent_annce_chunk<const N: usize>(&mut self) -> heapless::Vec<IeeeAddress, N> {
        let mut chunk = heapless::Vec::new();
        if !self.can_route() {
            return chunk;
        }
        for entry in self.neighbors.iter_mut_all() {
            if !entry.parent_annce_pending {
                continue;
            }
            if chunk.push(entry.ieee_address).is_err() {
                break;
            }
            entry.parent_annce_pending = false;
        }
        chunk
    }

    /// A non-routing build never announces a child.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub const fn take_parent_annce_chunk<const N: usize>(&mut self) -> heapless::Vec<IeeeAddress, N> {
        heapless::Vec::new()
    }

    /// The next destination whose frames waiting for a route were dropped
    /// (module `route_wait`); never in an image without one.
    #[cfg(not(feature = "router"))]
    #[inline]
    pub const fn take_route_wait_failure(&mut self) -> Option<ShortAddress> { None }

    /// Collect the originator of the frame the last
    /// [`process_incoming_nwk_frame`] call authenticated under the active
    /// network key ([`nlde::SecuredOrigin`]), if it was so secured: a frame
    /// for this device, a broadcast or one this router relays.
    ///
    /// Call it after that call, as [`Self::take_command_outcome`]: the call
    /// clears the slot on entry, so an earlier frame's originator never
    /// passes for a later frame's.
    ///
    /// [`process_incoming_nwk_frame`]: Self::process_incoming_nwk_frame
    #[cfg(feature = "router")]
    #[inline]
    pub const fn take_secured_origin(&mut self) -> Option<nlde::SecuredOrigin> { self.rx_frame.secured_origin.take() }

    /// Age the neighbour cache on a non-routing end device.
    ///
    /// A router ages the same table inside [`tick_router_maintenance`]; a
    /// sleepy end device runs no router maintenance, so this preserves the LRU
    /// eviction ordering of its small neighbour cache without linking the
    /// routing / BTR / indirect / link-status subgraph. Aging is applied once
    /// per elapsed second to match the router path exactly.
    ///
    /// [`tick_router_maintenance`]: Self::tick_router_maintenance
    #[inline]
    pub fn tick_end_device_maintenance(&mut self, elapsed_secs: u16) {
        for _ in 0..elapsed_secs {
            self.neighbors.age_tick();
        }
        #[cfg(feature = "router")]
        self.security.age_replay_floors(elapsed_secs);
    }

    /// Periodic router maintenance — call every second from the runtime tick.
    ///
    /// Ages BTR and indirect queues, triggers periodic link status broadcasts,
    /// expires stale routing entries, and schedules concentrator RREQs.
    #[inline]
    pub fn tick_router_maintenance(&mut self, elapsed_secs: u16) {
        // Age BTR entries, route-request forwarding records and the indirect
        // queue. A forwarding record must outlive its BTR entry, so both are
        // aged on the same tick.
        for _ in 0..elapsed_secs {
            self.btr.age();
            #[cfg(feature = "router")]
            self.rreq_records.age();
            self.neighbors.age_tick();
            let expired_children = self.indirect.age(self.mac.monotonic_micros());
            for child in expired_children {
                #[cfg(feature = "router")]
                if self.child_awaits_broadcast(child) {
                    continue;
                }
                if !self.indirect.has_pending(child) {
                    self.clear_frame_pending(child);
                }
            }
            #[cfg(feature = "router")]
            self.expire_held_broadcast();
            let unauthorized = self.neighbors.expire_unauthenticated(UNAUTHENTICATED_CHILD_TIMEOUT_SECS);
            for child in unauthorized {
                self.counters.children_removed = self.counters.children_removed.wrapping_add(1);
                self.indirect.remove_all(child);
                self.routing.remove(child);
                self.clear_frame_pending(child);
                log::warn!("[NWK] Unauthenticated child 0x{:04X} expired", child.get());
            }
        }

        // Replay-floor silence feeds stale-floor eviction (router only).
        #[cfg(feature = "router")]
        self.security.age_replay_floors(elapsed_secs);

        // Route ages are wall-clock seconds, not maintenance-call counts.
        self.routing.age_by(elapsed_secs);
        // Where routes expire (`routing::ROUTE_IDLE_EXPIRY_SECS`), unused ones
        // are retired so destinations that left or moved stop occupying the
        // table; routes in use are refreshed on every acknowledged hop
        // (`routing::Table::note_used`). Source routes follow the same
        // policy, refreshed by each Route Record and each frame they carry
        // (`SourceRouteTable::note_used`). Without an expiry the ages only
        // choose the entry a full table gives up.
        match routing::ROUTE_IDLE_EXPIRY_SECS {
            Some(max_idle) if cfg!(feature = "router") => {
                self.routing.expire_stale(max_idle);
                self.source_route_table.age_and_expire(elapsed_secs, max_idle);
            },
            _ => self.source_route_table.age_by(elapsed_secs),
        }

        // Fail route discoveries that never produced a Route Reply so a later
        // data request may retry instead of being suppressed forever.
        if self.can_route() {
            let now = self.mac.monotonic_micros();
            self.routing.expire_discoveries(routing::ROUTE_DISCOVERY_TIMEOUT_US, now);
        }

        // Periodic link status for routers/coordinators
        if self.device_type != DeviceType::EndDevice && self.joined {
            self.link_status.counter = self.link_status.counter.saturating_add(elapsed_secs);
            if self.link_status.counter >= neighbor::LINK_STATUS_PERIOD_SECS {
                self.link_status.counter = 0;
                self.link_status.due = true;
            }
            // R22 §3.6.3.4.3: a router neighbor's age counts whole
            // nwkLinkStatusPeriod intervals, and its outgoing cost is
            // discarded once nwkRouterAgeLimit of them pass without a Link
            // Status. Counted separately from the second-resolution `age`
            // field, which drives eviction ordering and provisional-child
            // expiry.
            self.link_status.age_counter = self.link_status.age_counter.saturating_add(elapsed_secs);
            while self.link_status.age_counter >= neighbor::LINK_STATUS_PERIOD_SECS {
                self.link_status.age_counter =
                    self.link_status.age_counter.saturating_sub(neighbor::LINK_STATUS_PERIOD_SECS);
                self.neighbors.age_router_link_status();
            }
        }

        // Periodic many-to-one RREQ for concentrators
        if self.concentrator.active && self.joined && self.concentrator.interval != 0 {
            self.concentrator.counter = self.concentrator.counter.saturating_add(elapsed_secs);
            if self.concentrator.counter >= self.concentrator.interval {
                self.concentrator.counter = 0;
                self.concentrator.rreq_due = true;
            }
        }
        #[cfg(feature = "adaptive-policy")]
        self.pace_concentrator(elapsed_secs);
    }

    /// Whole seconds that no End Device Timeout countdown has been charged
    /// yet: a lower bound, because every countdown was last brought up to
    /// date at or before the mark, and the wrapping microsecond clock can
    /// only under-count a gap longer than its period (≈ 71.6 min).
    #[cfg(feature = "router")]
    fn uncharged_child_countdown_secs(&self) -> u32 {
        self.mac.monotonic_micros().wrapping_sub(self.child_countdown_mark_us).div_euclid(1_000_000)
    }

    /// Record an IEEE ↔ short pairing in the NWK address map.
    ///
    /// This is the right sink for identity learned about a device that may be
    /// any number of hops away (a `Device_annce`, a relayed frame's source
    /// IEEE address). On a routing build it never creates a neighbor table
    /// entry, so it can never make a multi-hop device look directly
    /// reachable. An existing non-parent/non-child neighbor entry for the same
    /// IEEE address follows the device to its new short address; parent and
    /// end-device child entries are only changed through join, rejoin,
    /// conflict processing and End Device Timeout aging.
    ///
    /// A device seen under a new short address no longer owns its previous
    /// one (R22 §2.4.3.1.11): every route to or through the previous address
    /// is dropped, and a router child — whose address only changes when it
    /// rejoins elsewhere or resolves a conflict itself (§3.6.1.9.3) — stops
    /// being our child. Its next Link Status relearns it as a neighbor.
    ///
    /// A build without the `router` feature sends every unicast to its parent
    /// and never routes on its neighbor table, so its small neighbor cache
    /// keeps doubling as the identity cache (no separate map is linked). The
    /// parent mapping is still never rewritten from here.
    #[inline]
    pub fn update_address_map(&mut self, nwk_addr: ShortAddress, ieee_addr: IeeeAddress) {
        #[cfg(feature = "router")]
        {
            if let Some(previous) = self.find_short_by_ieee(&ieee_addr).filter(|previous| *previous != nwk_addr) {
                use Relationship::{Child, Parent, PreviousChild, Sibling, UnauthenticatedChild};
                let relation =
                    self.neighbors.find_by_ieee(&ieee_addr).map(|entry| (entry.relationship, entry.is_router()));
                match relation {
                    Some((UnauthenticatedChild, _)) => {
                        // The device now holds a network address it was not
                        // given by us: its association with this router never
                        // completed (e.g. it missed our ACKs and joined
                        // through another parent, even though its MAC
                        // acknowledged our Association Response). Drop the
                        // provisional child at once instead of waiting for the
                        // unauthenticated-child timeout, so frames for the
                        // stale address stop being queued or routed to it.
                        self.remove_unauthenticated_child(&ieee_addr, previous);
                        self.routing.remove_through(previous);
                    },
                    // Parent and end-device child entries are only changed
                    // through join, rejoin, conflict processing and aging.
                    Some((Parent, _) | (Child, false)) => {},
                    Some((Child, true)) => {
                        self.neighbors.remove(previous);
                        self.routing.remove_through(previous);
                    },
                    Some((PreviousChild | Sibling, _)) | None => self.routing.remove_through(previous),
                }
            }
            self.address_map.update(nwk_addr, ieee_addr);
            if let Some(entry) = self.neighbors.find_by_ieee_mut(&ieee_addr)
                && !matches!(
                    entry.relationship,
                    Relationship::Parent | Relationship::Child | Relationship::UnauthenticatedChild
                )
            {
                entry.network_address = nwk_addr;
            }
        }
        #[cfg(not(feature = "router"))]
        {
            if self
                .neighbors
                .parent()
                .is_some_and(|parent| parent.network_address == nwk_addr || parent.ieee_address == ieee_addr)
            {
                return;
            }
            self.update_neighbor_address(nwk_addr, ieee_addr);
        }
    }

    /// Insert or refresh a **one-hop neighbor** entry for `nwk_addr`.
    ///
    /// Only call this for a device known to be directly reachable (it creates
    /// a neighbor table entry used for direct MAC delivery). Identity learned
    /// about a possibly remote device — e.g. from a `Device_annce` — belongs
    /// in the address map: use [`Self::note_announced_address`] or
    /// [`Self::update_address_map`].
    #[inline]
    pub fn update_neighbor_address(&mut self, nwk_addr: ShortAddress, ieee_addr: IeeeAddress) {
        // Try to update existing entry by NWK addr or IEEE addr
        for entry in self.neighbors.iter_mut_all() {
            if entry.network_address == nwk_addr || entry.ieee_address == ieee_addr {
                entry.network_address = nwk_addr;
                entry.ieee_address = ieee_addr;
                return;
            }
        }
        // Not found — add a new entry via add_or_update
        let mut entry = neighbor::Entry::new_from_annce(nwk_addr, ieee_addr);
        entry.active = true;
        // A full table drops the identity: it is learned again.
        self.neighbors.add_or_update(entry).unwrap_or_else(drop);
    }

    /// Construct a NWK layer directly into caller-provided storage.
    ///
    /// The tables are built one at a time ([`zigbee_types::init_field`]),
    /// the neighbor, routing and source route tables entry by entry
    /// ([`neighbor::Table::write_empty`], [`routing::Table::write_empty`],
    /// [`routing::SourceRouteTable::write_empty`]), so no table leaves a
    /// temporary in this frame: the composition roots build the stack in
    /// static storage at boot, under every frame above this one.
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
        /// Builds the field `$field` of `slot` in place with `$make`.
        macro_rules! init_field {
            ($field:ident, $make:expr) => {{
                let field = field_ptr(slot, offset_of!(Self, $field), |layer: &Self| &layer.$field);
                // SAFETY: `slot` is valid, aligned storage for `Self` (the
                // caller's contract), so `field` is valid and aligned.
                unsafe { init_field(field, $make) }
            }};
        }

        init_field!(address_map, address_map::AddressMap::new);
        #[cfg(feature = "router")]
        write_field!(broadcast_tx, routing::BroadcastTxTable::new());
        write_field!(btr, routing::BtrTable::new());
        #[cfg(feature = "router")]
        write_field!(child_countdown_mark_us, 0);
        write_field!(concentrator, Concentrator::new());
        write_field!(counters, NwkCounters::default());
        write_field!(device_type, device_type);
        #[cfg(feature = "router")]
        write_field!(held_broadcast, None);
        #[cfg(feature = "adaptive-policy")]
        write_field!(host_broadcasts, adaptive::HostBroadcasts::new());
        init_field!(host_events, host_events::HostNwkEvents::new);
        init_field!(indirect, indirect::Queue::new);
        write_field!(joined, false);
        write_field!(lifecycle_persistence_enabled, false);
        write_field!(link_status, LinkStatusTimer::new());
        write_field!(mac, mac);
        #[cfg(feature = "adaptive-policy")]
        write_field!(mtorr, adaptive::MtorrPacer::new());
        let neighbors = field_ptr(slot, offset_of!(Self, neighbors), |layer: &Self| &layer.neighbors);
        // SAFETY: `slot` is valid, aligned storage for `Self` (the caller's
        // contract), so `neighbors` is valid and aligned for writes.
        unsafe { neighbor::Table::write_empty(neighbors) }
        write_field!(next_child_addr_offset, 1);
        write_field!(nib, nib::Nib::new());
        write_field!(pan_id_conflict_reports, conflict::PanIdConflictReports::new());
        write_field!(pending_channel_change, None);
        write_field!(pending_conflicts, heapless::Vec::new());
        write_field!(pending_lifecycle_btr, None);
        #[cfg(feature = "router")]
        write_field!(pending_lifecycle_relay, None);
        write_field!(pending_lifecycle_replay, None);
        #[cfg(feature = "router")]
        write_field!(pending_nwk_status, None);
        write_field!(pending_pan_id_broadcast, None);
        write_field!(pending_pan_id_update, None);
        write_field!(pending_route_errors, heapless::Vec::new());
        write_field!(pending_route_replies, heapless::Vec::new());
        write_field!(pending_rreq_forwards, heapless::Vec::new());
        #[cfg(feature = "adaptive-indirect")]
        init_field!(poll_estimates, poll_estimate::PollEstimates::new);
        write_field!(rejoin_diagnostics, RejoinDiagnostics::default());
        write_field!(replay_drops, replay_drops::RecentDrops::new());
        #[cfg(feature = "router")]
        write_field!(retries, retry::RetryQueue::new());
        #[cfg(feature = "router")]
        write_field!(route_waits, route_wait::RouteWaits::new());
        let routing = field_ptr(slot, offset_of!(Self, routing), |layer: &Self| &layer.routing);
        // SAFETY: `slot` is valid, aligned storage for `Self` (the caller's
        // contract), so `routing` is valid and aligned for writes.
        unsafe { routing::Table::write_empty(routing) }
        #[cfg(feature = "router")]
        init_field!(rreq_records, routing::RreqRecordTable::new);
        write_field!(rx_frame, RxFrame::new());
        write_field!(rx_on_when_idle, true);
        write_field!(rx_security_stats, NwkRxSecurityStats::default());
        init_field!(security, security::Context::new);
        let source_routes =
            field_ptr(slot, offset_of!(Self, source_route_table), |layer: &Self| &layer.source_route_table);
        // SAFETY: `slot` is valid, aligned storage for `Self` (the caller's
        // contract), so `source_routes` is valid and aligned for writes.
        unsafe { routing::SourceRouteTable::write_empty(source_routes) }
        #[cfg(feature = "router")]
        write_field!(stray_pollers, stray_poll::StrayPollers::new());
        #[cfg(feature = "adaptive-policy")]
        write_field!(suspect_links, adaptive::LinkSuspicion::new());
        #[cfg(feature = "green-power")]
        write_field!(tx_alias, None);
    }

    /// Another router reported to the Trust Center that `ieee`, an
    /// end-device child of this node, joined or rejoined through it (an
    /// admitted, authenticated Update-Device): the child moved. Sleepy end
    /// devices (Aqara-class sensors after every coordinator reset) look for a
    /// new parent without a NWK Leave and usually keep their short address,
    /// so without this the stale entry would hold every unicast for the
    /// device in this node's indirect queue, where it expires unpolled, until
    /// the End Device Timeout (hours) aged the entry out. The child is evicted
    /// with all coupled state, as an aged-out child
    /// (the host hears a child that left); a router child is left to its Link
    /// Status ageing. Returns the evicted short address.
    ///
    /// `EmberZNet` keeps such a child until it times out; this is a
    /// deliberate improvement. The report is APS-secured under the reporting
    /// router's link key (or the global key of a legacy router), handled in
    /// the receive step that heard it, so the child cannot have polled since.
    #[cfg(feature = "router")]
    #[inline]
    pub fn yield_moved_child(&mut self, ieee: &IeeeAddress) -> Option<ShortAddress> {
        if !self.can_route() {
            return None;
        }
        let short = self
            .neighbors
            .find_by_ieee(ieee)
            .filter(|entry| {
                entry.relationship == Relationship::Child && entry.device_type == neighbor::DeviceType::EndDevice
            })
            .map(|entry| entry.network_address)?;
        self.evict_child(short, *ieee);
        host_event!(self.host_note_aged(&[short]));
        log::info!("[NWK] End-device child 0x{:04X} moved to another parent: evicted", short.get());
        Some(short)
    }
}

/// Whether `ieee` names a device: all zeros and all ones stand for an
/// extended address that is not known.
pub(crate) const fn is_known_ieee(ieee: IeeeAddress) -> bool {
    let bits = u64::from_le_bytes(ieee);
    bits != 0 && bits != u64::MAX
}

/// The neighbor device type of a joining device with `capability`: a router
/// when it is a full-function device, else an end device.
const fn child_device_type(capability: CapabilityInfo) -> neighbor::DeviceType {
    if capability.device_type_ffd() { neighbor::DeviceType::Router } else { neighbor::DeviceType::EndDevice }
}

/// The address of a field of the `S` storage at `slot`: `offset` bytes in,
/// typed by `_field`, which names the field `offset` measures. Only the
/// address is computed (no access), so the storage need not be initialized.
pub(crate) const fn field_ptr<S, T>(slot: *mut S, offset: usize, _field: fn(&S) -> &T) -> *mut T {
    slot.wrapping_byte_add(offset).cast()
}

/// Table capacity selection: `ncp` with the `ncp-capacity` feature (the
/// coordinator NCP, ZRHP spec 8.2/8.9), otherwise `default`. Only evaluated
/// in constant contexts.
pub(crate) const fn ncp_capacity(default: usize, ncp: usize) -> usize {
    if cfg!(feature = "ncp-capacity") { ncp } else { default }
}

/// Three-tier table capacity: `default`, `ncp` with `ncp-capacity`, and
/// `compact` with `ncp-capacity-compact` (a coordinator NCP on a part with
/// less RAM, e.g. the CC2652P7's 144 KiB). Only evaluated in constant
/// contexts.
pub(crate) const fn ncp_capacity_tier(default: usize, ncp: usize, compact: usize) -> usize {
    if cfg!(feature = "ncp-capacity-compact") { compact } else { ncp_capacity(default, ncp) }
}

#[cfg(test)]
mod tests {
    /// Coordinator NCP table sizes (`ncp-capacity`, ZRHP spec 8.2/8.9).
    #[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
    mod ncp_capacity {
        use super::super::*;
        use crate::neighbor::{self, Relationship};

        #[test]
        fn tables_have_the_coordinator_ncp_capacities() {
            assert_eq!(neighbor::MAX_NEIGHBORS, 160);
            assert_eq!(address_map::MAX_ADDRESS_MAP_ENTRIES, 512);
            assert_eq!(routing::MAX_SOURCE_ROUTES, 256);
            // The stock xG24 NCP's `SL_ZIGBEE_ROUTE_TABLE_SIZE`.
            assert_eq!(routing::MAX_ROUTES, 254);
            assert_eq!(indirect::MAX_INDIRECT, 32);
            assert_eq!(routing::MAX_BTR, 32);
            assert_eq!(security::MAX_FRAME_COUNTER_ENTRIES, 192);
            // 128 children plus room for 32 router neighbors; every neighbor
            // (and a margin) has an NWK replay floor that is never displaced.
            assert_eq!(nib::Nib::new().max_children, 128);
            const { assert!(neighbor::MAX_NEIGHBORS >= 128 + 32) };
            const { assert!(security::MAX_FRAME_COUNTER_ENTRIES > neighbor::MAX_NEIGHBORS) };
            // What bellows asks for (`CONFIG_SOURCE_ROUTE_TABLE_SIZE` 200).
            const { assert!(routing::MAX_SOURCE_ROUTES >= 200) };
        }

        #[cfg(feature = "adaptive-indirect")]
        #[test]
        fn every_child_has_a_poll_estimate() {
            assert_eq!(poll_estimate::MAX_TRACKED, 128);
            const { assert!(poll_estimate::MAX_TRACKED >= 128) };
        }

        #[test]
        fn the_neighbor_table_holds_128_children_and_32_routers() {
            let mut table = neighbor::Table::new();
            for index in (0_u16..).take(neighbor::MAX_NEIGHBORS) {
                let [lo, hi] = index.to_le_bytes();
                let mut entry = neighbor::Entry::new_from_annce(ShortAddress::new(0x1000 + index), [
                    lo, hi, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
                ]);
                entry.relationship = if index < 128 { Relationship::Child } else { Relationship::Sibling };
                assert!(table.add_or_update(entry).is_ok(), "slot {index}");
            }
            assert_eq!(table.len(), neighbor::MAX_NEIGHBORS);
            assert_eq!(table.children().count(), 128);
            assert!(table.find_by_short(ShortAddress::new(0x1000 + 159)).is_some());
        }

        #[test]
        fn the_source_route_cache_keeps_256_destinations() {
            let mut table = routing::SourceRouteTable::new();
            for index in (0_u16..).take(routing::MAX_SOURCE_ROUTES) {
                table.insert(ShortAddress::new(0x2000 + index), &[ShortAddress::new(index + 1)]);
            }
            for index in (0_u16..).take(routing::MAX_SOURCE_ROUTES) {
                assert_eq!(table.lookup(ShortAddress::new(0x2000 + index)), Some(&[ShortAddress::new(index + 1)][..]));
            }
        }

        #[test]
        fn the_indirect_queue_buffers_32_frames() {
            let mut queue = indirect::Queue::new();
            for index in (0_u16..).take(indirect::MAX_INDIRECT) {
                assert!(queue.enqueue(ShortAddress::new(0x3000 + index), &[0x41, 0x88], 0));
            }
            assert!(!queue.enqueue(ShortAddress::new(0x4000), &[0x41, 0x88], 0));
        }
    }

    /// Compact coordinator NCP table sizes (`ncp-capacity-compact`).
    #[cfg(feature = "ncp-capacity-compact")]
    mod ncp_capacity_compact {
        use super::super::*;
        use crate::neighbor::{self, Relationship};

        #[test]
        fn tables_have_the_compact_capacities() {
            assert_eq!(neighbor::MAX_NEIGHBORS, 64);
            assert_eq!(address_map::MAX_ADDRESS_MAP_ENTRIES, 256);
            assert_eq!(routing::MAX_SOURCE_ROUTES, 64);
            assert_eq!(routing::MAX_ROUTES, 64);
            assert_eq!(indirect::MAX_INDIRECT, 16);
            assert_eq!(security::MAX_FRAME_COUNTER_ENTRIES, 96);
            // 32 children plus 32 router neighbors; every neighbor (and a
            // margin) has an NWK replay floor that is never displaced.
            assert_eq!(nib::Nib::new().max_children, 32);
            const { assert!(neighbor::MAX_NEIGHBORS >= 32 + 32) };
            const { assert!(security::MAX_FRAME_COUNTER_ENTRIES > neighbor::MAX_NEIGHBORS) };
        }

        #[test]
        fn the_neighbor_table_holds_32_children_and_32_routers() {
            let mut table = neighbor::Table::new();
            for index in (0_u16..).take(neighbor::MAX_NEIGHBORS) {
                let [lo, hi] = index.to_le_bytes();
                let mut entry = neighbor::Entry::new_from_annce(ShortAddress::new(0x1000 + index), [
                    lo, hi, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
                ]);
                entry.relationship = if index < 32 { Relationship::Child } else { Relationship::Sibling };
                assert!(table.add_or_update(entry).is_ok(), "slot {index}");
            }
            assert_eq!(table.len(), neighbor::MAX_NEIGHBORS);
            assert_eq!(table.children().count(), 32);
        }
    }
}
