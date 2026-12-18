//! NLDE — NWK Layer Data Entity.
//!
//! Handles sending and receiving NWK data frames via the MAC layer.
//! - NLDE-DATA.request: send NWK data to a destination
//! - NLDE-DATA.indication: receive NWK data from the network
//! - Frame relay for routers/coordinators

use crate::{
    DeviceType,
    IndirectFrameKind,
    NwkLayer,
    NwkStatus,
    RejoinResponseDelivery,
    conflict::{AddressCheck, AddressConflictResolution},
    frames::{
        ED_TIMEOUT_STATUS_INCORRECT_VALUE,
        ED_TIMEOUT_STATUS_SUCCESS,
        EdTimeoutResponse,
        LeaveCommand,
        NetworkStatusCommand,
        NwkCommandId,
        NwkFrameControl,
        NwkFrameType,
        NwkHeader,
    },
    neighbor::{self, Relationship},
    security::{AesKey, NWK_AUX_HEADER_LEN, NwkReplayCounter, NwkSecurityHeader, ReplayAdmission},
};
#[cfg(feature = "router")]
use crate::{
    PendingNetworkStatus,
    PendingRouteReply,
    QueuedRreqForward,
    conflict::MAX_BROADCAST_JITTER_US,
    frames::{EdTimeoutRequest, LinkStatusReport, RouteReply, RouteRequest, SourceRoute},
    neighbor::link_cost_from_lqi,
    nwk_commands::RREQ_RETRY_INTERVAL_US,
    retry::RetryOrigin,
    routing::{
        self,
        ConcentratorType,
        MAX_PASSIVE_ACK_NEIGHBORS,
        MAX_SOURCE_ROUTE_RELAYS,
        PendingBroadcast,
        RouteDiscovery,
    },
};
use heapless::Vec;
use zigbee_crypto::key_fingerprint;
#[cfg(feature = "router")]
use zigbee_mac::MacError;
use zigbee_mac::{AddressMode, MacDriver, McpsDataRequest, TxOptions};
use zigbee_types::{IeeeAddress, MacAddress, ShortAddress};

/// Largest serialized NWK frame this stack builds, relays or accepts.
///
/// Bounds every heap-free frame buffer on the transmit and relay paths.
pub(crate) const MAX_NWK_FRAME: usize = 128;

/// Largest NWK frame one MAC data frame carries: `aMaxPhyPacketSize` (127)
/// less the 9-byte MAC header of a frame with short addresses and PAN ID
/// compression and the 2-byte FCS.
///
/// Every NWK frame this stack sends goes in such a MAC frame, so
/// [`NwkLayer::build_nwk_frame`] refuses a longer one.
const MAX_NWK_FRAME_ON_AIR: usize = 116;

/// The NWK header of a data frame without IEEE addresses, multicast control
/// or source route: frame control, destination, source, radius, sequence.
const NWK_BASE_HEADER_LEN: usize = 8;

/// Largest NSDU a frame without IEEE addresses or source route carries in
/// one MAC frame.
#[cfg(feature = "router")]
pub(crate) const MAX_NSDU_ON_AIR: usize = MAX_NWK_FRAME_ON_AIR - NWK_BASE_HEADER_LEN;

/// The MIC of NWK security level 5 (ENC-MIC-32).
const NWK_MIC_LEN: usize = 4;

/// Largest CCM* additional authenticated data block (NWK header || aux header).
///
/// A NWK header is at most 8 fixed bytes + two IEEE addresses + the multicast
/// control byte + a 16-relay source-route subframe (59 bytes), followed by the
/// 14-byte security auxiliary header. Sizing this buffer any smaller would
/// silently truncate the AAD of a source-routed frame and fail every MIC.
const MAX_NWK_AAD: usize = 80;

/// NWK data indication — received NWK-level data.
#[derive(Debug)]
#[non_exhaustive]
pub struct DataIndication<'payload> {
    /// NWK destination address of the frame.
    pub dst_addr:        ShortAddress,
    /// Link quality of the last hop.
    pub lqi:             u8,
    /// NWK payload, borrowed from the MAC receive buffer.
    pub payload:         &'payload [u8],
    /// Auxiliary security header source: the device that applied NWK
    /// security, i.e. the **last hop** of a relayed frame.
    pub security_source: Option<IeeeAddress>,
    /// Whether the frame was NWK-secured.
    pub security_use:    bool,
    /// NWK source address of the frame: its end-to-end originator.
    pub src_addr:        ShortAddress,
    /// NWK header extended source (R22 §3.3.1.6): the end-to-end
    /// originator's IEEE address, present only when the frame control's
    /// extended-source bit was set.
    pub src_ieee:        Option<IeeeAddress>,
}

impl<'payload> DataIndication<'payload> {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        dst_addr: ShortAddress,
        lqi: u8,
        payload: &'payload [u8],
        security_source: Option<IeeeAddress>,
        security_use: bool,
        src_addr: ShortAddress,
        src_ieee: Option<IeeeAddress>,
    ) -> Self {
        Self { dst_addr, lqi, payload, security_source, security_use, src_addr, src_ieee }
    }
}

/// Owned NWK data indication — for decrypted frames where payload is owned.
#[derive(Debug)]
#[non_exhaustive]
pub struct DataIndicationOwned {
    /// NWK destination address of the frame.
    pub dst_addr:        ShortAddress,
    /// Link quality of the last hop.
    pub lqi:             u8,
    /// Decrypted NWK payload.
    pub payload:         Vec<u8, 128>,
    /// Auxiliary security header source: the device that applied NWK
    /// security, i.e. the **last hop** of a relayed frame.
    pub security_source: Option<IeeeAddress>,
    /// Whether the frame was NWK-secured.
    pub security_use:    bool,
    /// NWK source address of the frame: its end-to-end originator.
    pub src_addr:        ShortAddress,
    /// NWK header extended source (R22 §3.3.1.6): the end-to-end
    /// originator's IEEE address, present only when the frame control's
    /// extended-source bit was set.
    pub src_ieee:        Option<IeeeAddress>,
}

impl DataIndicationOwned {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        dst_addr: ShortAddress,
        lqi: u8,
        payload: Vec<u8, 128>,
        security_source: Option<IeeeAddress>,
        security_use: bool,
        src_addr: ShortAddress,
        src_ieee: Option<IeeeAddress>,
    ) -> Self {
        Self { dst_addr, lqi, payload, security_source, security_use, src_addr, src_ieee }
    }
}

/// Result of processing an incoming NWK frame.
///
/// NWK commands never appear here: they are handled inside the NWK layer, and
/// the few that additionally change this device's network lifecycle are
/// reported out of band through
/// [`NwkLayer::take_command_outcome`](crate::NwkLayer::take_command_outcome).
#[derive(Debug)]
#[non_exhaustive]
pub enum NwkIndication<'payload> {
    /// Unsecured frame — payload borrows from MAC buffer.
    Borrowed(DataIndication<'payload>),
    /// Decrypted frame — payload is owned.
    Owned(DataIndicationOwned),
}

impl NwkIndication<'_> {
    /// The indication with its payload borrowed, however it is stored.
    #[inline]
    #[must_use = "the view is only built"]
    #[expect(
        clippy::pattern_type_mismatch,
        reason = "`ref_patterns` rejects the explicit `Self::Owned(ref data)`, so the indications borrow through the \
                  default binding mode"
    )]
    pub fn as_borrowed(&self) -> DataIndication<'_> {
        match self {
            Self::Borrowed(data) => DataIndication::new(
                data.dst_addr,
                data.lqi,
                data.payload,
                data.security_source,
                data.security_use,
                data.src_addr,
                data.src_ieee,
            ),
            Self::Owned(data) => DataIndication::new(
                data.dst_addr,
                data.lqi,
                data.payload.as_slice(),
                data.security_source,
                data.security_use,
                data.src_addr,
                data.src_ieee,
            ),
        }
    }
}

/// The originator of an NWK-secured frame this device authenticated under its
/// active network key, as the frame names it; collected with
/// [`NwkLayer::take_secured_origin`](crate::NwkLayer::take_secured_origin).
///
/// NWK security is hop by hop: the auxiliary header names the device that
/// transmitted the frame last and counts its frames, while the NWK header
/// keeps the originator's short address (and its IEEE address when the
/// extended-source bit is set) from hop to hop. A router relays a secured
/// frame only after it authenticated the frame under a network key it holds
/// and secures it again with its own counter, so a relayed frame shows that
/// its originator holds the network key as far as the relaying routers are
/// trusted (they hold the key too and could forge the NWK source, as they
/// could forge a relayed `Device_annce`).
///
/// Every authenticated frame counts: data and commands, for this device,
/// broadcast, or relayed by it. An unsecured frame never does, nor one that
/// was dropped (a replay, an address conflict).
#[cfg(feature = "router")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecuredOrigin {
    /// The originator's IEEE address, if the frame names it: of a frame
    /// heard from its originator, the auxiliary header's source (the device
    /// that secured it; such a frame whose extended source names another
    /// device is not reported); of a relayed frame, the NWK header's extended
    /// source, if present.
    pub ieee:    Option<IeeeAddress>,
    /// Whether a router relayed the frame (the MAC transmitter was not its
    /// NWK source).
    pub relayed: bool,
    /// The originator's short address (the NWK source).
    pub short:   ShortAddress,
}

#[cfg(feature = "router")]
impl SecuredOrigin {
    /// The originator `short` (`ieee`, if the frame names it) of a frame
    /// heard from it (`relayed` false) or relayed to this device.
    #[inline]
    #[must_use = "the origin is only built"]
    pub const fn new(short: ShortAddress, ieee: Option<IeeeAddress>, relayed: bool) -> Self {
        Self { ieee, relayed, short }
    }
}

/// NWK command outcomes that the layer above must act on.
///
/// The NWK layer applies the network-level effect itself (clearing the joined
/// flag, dropping the neighbour); the caller owns the policy that follows,
/// such as scheduling a secured rejoin or clearing persisted credentials.
///
/// Retrieved with
/// [`NwkLayer::take_command_outcome`](crate::NwkLayer::take_command_outcome)
/// immediately after `process_incoming_nwk_frame`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NwkCommandOutcome {
    /// An address conflict was detected on *this* device's own short address
    /// (R22 §3.6.1.9.2). The NWK layer has already informed the network where
    /// R22 requires it; the runtime owns the resolution, which either rejoins
    /// or applies a new locally chosen address with
    /// [`NwkLayer::assign_new_local_address`](crate::NwkLayer::assign_new_local_address)
    /// followed by persistence and a `Device_annce`.
    AddressConflict {
        /// The address that is in conflict — still this device's address until
        /// the resolution runs.
        previous:   ShortAddress,
        /// How R22 §3.6.1.9.3 requires this device to obtain a new address.
        resolution: AddressConflictResolution,
    },
    /// An address conflict was detected on the address of an end-device child
    /// of this device (R22 §3.6.1.9.3). The parent must pick a new address for
    /// the child and inform it with an unsolicited Rejoin Response.
    #[cfg(feature = "router")]
    ChildAddressConflict {
        /// The child's current (conflicting) short address.
        child: ShortAddress,
        /// The child's IEEE address, which does not change.
        ieee:  IeeeAddress,
    },
    /// A locally addressed Rejoin Request needs an asynchronous response and
    /// Trust Center notification from the runtime.
    #[cfg(feature = "router")]
    ChildRejoinRequest {
        /// Capability information of the Rejoin Request.
        capability_info: u8,
        /// IEEE address the child rejoins with.
        ieee:            IeeeAddress,
        /// Whether the request was NWK-secured.
        secured:         bool,
        /// Short address the child asked to keep.
        src:             ShortAddress,
    },
    /// A directly attached child announced that it left the network.
    #[cfg(feature = "router")]
    DeviceLeft {
        /// Durable child identity removed from the neighbor table.
        ieee: IeeeAddress,
        /// Former short address of the child.
        src:  ShortAddress,
    },
    /// A directly-attached authenticated child sent an End Device Timeout
    /// Request (0x0B). The runtime must apply the timeout policy and transmit
    /// the End Device Timeout Response (0x0C), which may be delivered
    /// indirectly to a sleepy child. The NWK layer has already checked that
    /// `src`/`ieee` name an authenticated child of this parent and that the
    /// frame was addressed to and authenticated for this device.
    #[cfg(feature = "router")]
    EndDeviceTimeoutRequest {
        /// Authenticated IEEE identity of the requesting child.
        ieee:              IeeeAddress,
        /// Requested Timeout Enumeration (already parsed to 0..=14).
        requested_timeout: u8,
        /// Short address of the requesting child (validated as our child).
        src:               ShortAddress,
    },
    /// An authorized Leave *request* was addressed to this device.
    LeaveRequested {
        /// Rejoin bit: the device is expected to rejoin the same network.
        rejoin:          bool,
        /// Remove-children bit from the Leave command.
        remove_children: bool,
        /// Sender of the Leave command: our parent or, for a router, the
        /// coordinator (enforced on RX).
        src:             ShortAddress,
    },
    /// Our parent announced that it is leaving the network, so connectivity
    /// must be re-established. Reported to an end device, and to a router
    /// only when the parent also removed its children; any other router
    /// stays joined.
    ParentLeft {
        /// Address of the parent that announced the leave.
        src: ShortAddress,
    },
}

/// Journal that must precede completion of a deferred NWK replay floor.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum NwkLifecyclePersistence {
    /// The parent-owned durable child table owns the mutation. Any concurrent
    /// network-key activation still requires the security snapshot first.
    ChildState,
    /// A locally delivered APS frame is waiting for upper-layer routing to
    /// determine whether it is an ordinary frame or a lifecycle mutation.
    LocalData,
    /// The security snapshot owns the mutation, including receive-side
    /// activation of a staged newer network key.
    SecurityState,
}

/// The hop a Route Request arrived over, as route discovery weighs it.
#[cfg(feature = "router")]
#[derive(Debug, Clone, Copy)]
struct RreqHop {
    /// Path cost to this device: the request's cost plus the link it came
    /// over.
    forward_cost: u8,
    /// Whether this copy is cheaper than every copy admitted before it.
    improves:     bool,
    /// The neighbour that transmitted the request.
    previous:     ShortAddress,
}

/// A relay held back until the lifecycle journal of the frame is durable.
#[cfg(feature = "router")]
#[derive(Debug, Clone)]
pub(crate) struct PendingLifecycleRelay {
    /// NWK header of the frame to relay.
    header:       NwkHeader,
    /// NWK payload of the frame to relay.
    payload:      Vec<u8, MAX_NWK_FRAME>,
    /// Device the frame was received from.
    previous_hop: ShortAddress,
}

/// A secured NWK payload that passed CCM* authentication.
struct AuthenticatedNwkPayload {
    /// The decrypted payload.
    payload:         Vec<u8, MAX_NWK_FRAME>,
    /// Replay counter to commit once the frame is accepted.
    replay:          NwkReplayCounter,
    /// IEEE address of the device that applied NWK security.
    security_source: IeeeAddress,
}

/// NWK data confirm — result of NLDE-DATA.request.
#[derive(Debug)]
#[non_exhaustive]
pub struct DataConfirm {
    /// Handle of the request: the NWK sequence number of the frame.
    pub nsdu_handle: u8,
    /// Status of the request.
    pub status:      NwkStatus,
}

/// NWK payload of a received frame, after authentication.
///
/// Secured frames own their decrypted plaintext; unsecured frames borrow the
/// MAC buffer. Both are handed to the relay path and to local delivery as a
/// plain slice, so a secured frame is authenticated exactly once no matter how
/// many of those consumers run.
struct NwkPayload<'payload> {
    /// A secured payload after decryption.
    authenticated: Option<AuthenticatedNwkPayload>,
    /// An unsecured payload, borrowed from the MAC receive buffer; empty for
    /// a secured one.
    plain:         &'payload [u8],
}

impl<'payload> NwkPayload<'payload> {
    /// The payload bytes.
    fn as_slice(&self) -> &[u8] {
        self.authenticated.as_ref().map_or(self.plain, |authenticated| authenticated.payload.as_slice())
    }

    /// The NLDE-DATA indication delivering this payload to the upper layer.
    fn into_indication(self, header: &NwkHeader, lqi: u8) -> NwkIndication<'payload> {
        self.authenticated.map_or_else(
            || {
                NwkIndication::Borrowed(DataIndication {
                    dst_addr: header.dst_addr,
                    lqi,
                    payload: self.plain,
                    security_source: None,
                    security_use: false,
                    src_addr: header.src_addr,
                    src_ieee: header.src_ieee,
                })
            },
            |authenticated| {
                NwkIndication::Owned(DataIndicationOwned {
                    dst_addr: header.dst_addr,
                    lqi,
                    payload: authenticated.payload,
                    security_source: Some(authenticated.security_source),
                    security_use: true,
                    src_addr: header.src_addr,
                    src_ieee: header.src_ieee,
                })
            },
        )
    }

    /// Replay counter to commit once the frame is accepted, if it is secured.
    fn replay(&self) -> Option<NwkReplayCounter> {
        self.authenticated.as_ref().map(|authenticated| authenticated.replay)
    }

    /// IEEE address of the device that applied NWK security, if any.
    fn security_source(&self) -> Option<IeeeAddress> {
        self.authenticated.as_ref().map(|authenticated| authenticated.security_source)
    }
}

/// A received frame that passed admission on its NWK header alone.
struct AdmittedFrame {
    /// The destination is a broadcast address.
    broadcast:  bool,
    /// An NWK Command frame; otherwise an NWK Data frame.
    command:    bool,
    /// The destination includes this device.
    for_us:     bool,
    /// The parsed NWK header.
    header:     NwkHeader,
    /// Length of the NWK header in the MAC payload.
    header_len: usize,
    /// The MAC device the frame arrived from, when the caller names it.
    prev_hop:   Option<ShortAddress>,
}

impl AdmittedFrame {
    /// Whether the frame arrived straight from its NWK source.
    const fn heard_from_source(&self) -> bool { self.previous_hop() == self.header.src_addr }

    /// The neighbour the frame was received from; its NWK source when the
    /// caller cannot name the MAC transmitter.
    const fn previous_hop(&self) -> ShortAddress { self.prev_hop.unwrap_or(self.header.src_addr) }
}

/// How an NLDE-DATA.request delivers its frame.
#[derive(Debug, Clone, Copy)]
struct Delivery {
    /// The indirect-queue kind of a frame for a sleepy child.
    kind:     IndirectFrameKind,
    /// Whether a unicast its next hop did not acknowledge may wait in the
    /// NWK retry queue ([`crate::retry`]).
    retrying: bool,
}

/// What the router path learned about an authenticated frame.
#[cfg(feature = "router")]
struct RouterRx {
    /// The command identifier of an NWK Command frame (authenticated
    /// plaintext).
    command_id:          Option<u8>,
    /// This router may forward the frame: it routes and the radius allows one
    /// more hop.
    may_forward:         bool,
    /// The broadcast goes into the broadcast transaction record.
    records_broadcast:   bool,
    /// A Data broadcast, or a command of the R22 set relayed unchanged.
    relayable_broadcast: bool,
}

#[cfg(feature = "router")]
impl RouterRx {
    /// Whether the frame is the NWK command `id`.
    fn is_command(&self, id: NwkCommandId) -> bool { self.command_id == Some(u8::from(id)) }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Abandon an uncommitted replay floor after journal failure.
    ///
    /// An activated key stays transmit-gated: retry with persistence enabled
    /// and complete its snapshot/replay transaction, or restore the security
    /// context. Aborting never rolls back the active key or consumes a floor.
    #[inline]
    pub fn abort_lifecycle_persistence(&mut self) { self.set_lifecycle_persistence_enabled(false); }

    /// The active network key together with its own sequence number.
    ///
    /// Every NWK-secured transmission takes both from this one entry so the
    /// auxiliary header's key sequence number always names the key CCM*
    /// actually used, whatever `nib.active_key_seq_number` holds.
    #[inline]
    pub(crate) fn active_tx_key(&self) -> Option<(AesKey, u8)> {
        self.security.active_key().map(|entry| (entry.key, entry.seq_number))
    }

    /// Admit a received frame on its NWK header alone, before any CCM* work.
    ///
    /// `None` drops the frame.
    fn admit_by_header(
        &self,
        header: NwkHeader,
        mac_payload: &[u8],
        header_len: usize,
        prev_hop: Option<ShortAddress>,
    ) -> Option<AdmittedFrame> {
        let dst = header.dst_addr;
        let frame_type = header.frame_control.frame_type();
        let command = frame_type == u8::from(NwkFrameType::Command);
        let data = frame_type == u8::from(NwkFrameType::Data);

        // ── Frame type admission ──
        // Only NWK Data and NWK Command frames exist on this network. An
        // Inter-PAN or reserved frame type may still parse as a complete NWK
        // header, so it has to be refused *here* — before the BTR records it,
        // before it is relayed or rebroadcast on our behalf and before any
        // command dispatch — rather than at the local-delivery gate below,
        // which a frame addressed elsewhere never reaches.
        //
        // NWK multicast (R22 §3.6.6) is not supported: this stack runs with
        // nwkUseMulticast = FALSE and delivers APS group traffic as NWK
        // broadcasts. The destination of a multicast frame is a *group ID*,
        // never a device, so it must not be delivered as a unicast to a
        // device whose short address happens to match, nor relayed as a
        // unicast toward that "address" (or the parent): without member-mode
        // support the frame is dropped.
        if (!data && !command) || header.frame_control.multicast() {
            log::debug!(
                "[NWK] Dropping unsupported NWK frame (type {}, multicast {}) from 0x{:04X}",
                frame_type,
                header.frame_control.multicast(),
                header.src_addr.get()
            );
            return None;
        }

        let broadcast = is_nwk_broadcast(dst);

        // ── Undefined destination addresses ──
        // `0xFFF8..=0xFFFA` are reserved and `0xFFFE` is unassigned: they name
        // neither a device nor a broadcast group, so such a frame can be
        // neither delivered nor routed. It is dropped here — before the
        // broadcast transaction record, before the MAC-broadcast relay and
        // before the unicast relay — rather than being treated as a broadcast
        // because its value happens to sit above 0xFFF7.
        if !broadcast && !is_unicast_address(dst) {
            log::debug!(
                "[NWK] Dropping frame for undefined destination 0x{:04X} from 0x{:04X}",
                dst.get(),
                header.src_addr.get()
            );
            return None;
        }

        let frame = AdmittedFrame {
            broadcast,
            command,
            for_us: if broadcast { self.broadcast_is_for_us(dst) } else { dst == self.nib.network_address },
            header,
            header_len,
            prev_hop,
        };
        if !self.unsecured_frame_admitted(&frame, mac_payload) {
            return None;
        }

        // Forwarding is bounded by the radius. Deciding this from the header
        // alone costs nothing and keeps sleepy devices from spending energy on
        // CCM* for a frame they would drop either way.
        //
        // A broadcast may need relaying even when its destination class is not
        // locally addressed to this router (for example 0xFFFB). The command
        // byte of a secured frame is ciphertext here, so authenticate first
        // and apply the exact R22 command classification below.
        let may_forward = self.can_route() && frame.header.radius > 1;
        if !(frame.for_us || may_forward) {
            return None;
        }
        Some(frame)
    }

    /// Whether every rx-on-when-idle router neighbour is in `heard`.
    #[cfg(feature = "router")]
    fn all_router_neighbors_heard(&self, heard: &[ShortAddress]) -> bool {
        heard.len() == MAX_PASSIVE_ACK_NEIGHBORS
            || self.neighbors.iter().all(|neighbor| {
                !matches!(neighbor.device_type, neighbor::DeviceType::Router | neighbor::DeviceType::Coordinator)
                    || neighbor.relationship == Relationship::PreviousChild
                    || heard.contains(&neighbor.network_address)
            })
    }

    /// Verify and decrypt a secured incoming NWK frame.
    ///
    /// Returns the plaintext NWK payload, or `None` when the frame must be
    /// dropped. No key activation or replay commit occurs here: the caller
    /// first completes admission, then orders activation and replay against
    /// lifecycle persistence. A forged/replayed frame cannot reach that path.
    fn authenticate_incoming(
        &mut self,
        mac_payload: &[u8],
        header_len: usize,
        src: ShortAddress,
    ) -> Option<AuthenticatedNwkPayload> {
        self.rx_security_stats.secured_frames = self.rx_security_stats.secured_frames.wrapping_add(1);

        let after_header = mac_payload.get(header_len..)?;
        // R22 §4.3.1.2 step 1: NWK frames are secured with the network key
        // (key identifier 1) and carry the extended nonce; anything else
        // (a link/transport key identifier, or a missing source address
        // the 14-byte auxiliary layout would otherwise misread) is rejected.
        let Some((sec_hdr, sec_consumed)) =
            NwkSecurityHeader::parse(after_header).filter(|parsed| parsed.0.uses_network_key_with_extended_nonce())
        else {
            self.rx_security_stats.security_header_parse_failures =
                self.rx_security_stats.security_header_parse_failures.wrapping_add(1);
            return None;
        };

        let Some(key) = self.security.key_by_seq(sec_hdr.key_seq_number).map(|entry| entry.key) else {
            self.rx_security_stats.missing_keys = self.rx_security_stats.missing_keys.wrapping_add(1);
            return None;
        };

        log::debug!(
            "[NWK SEC] sc=0x{:02X} fc={} key_seq={}",
            sec_hdr.security_control,
            sec_hdr.frame_counter,
            sec_hdr.key_seq_number,
        );

        // Step 1: check the replay window WITHOUT committing. A new source
        // must also fit the non-evicting RAM replay table.
        match self.incoming_replay_admission(
            sec_hdr.source_address,
            sec_hdr.key_seq_number,
            sec_hdr.frame_counter,
            None,
        ) {
            ReplayAdmission::Fresh => {},
            ReplayAdmission::Replay => {
                let floor = self.security.replay_floor(&sec_hdr.source_address, sec_hdr.key_seq_number);
                let now_us = self.mac.monotonic_micros();
                if floor == Some(sec_hdr.frame_counter) {
                    // The last accepted frame once more: a duplicate, not a
                    // counter that went back. Refused all the same.
                    self.rx_security_stats.duplicate_rejections =
                        self.rx_security_stats.duplicate_rejections.wrapping_add(1);
                    self.replay_drops.record_duplicate(sec_hdr.source_address);
                    log::debug!("[NWK] Duplicate secured frame from 0x{:04X}", src.get());
                } else {
                    self.rx_security_stats.replay_rejections = self.rx_security_stats.replay_rejections.wrapping_add(1);
                    self.replay_drops.record(sec_hdr.source_address, floor, sec_hdr.frame_counter, now_us);
                    log::warn!("[NWK] Frame counter replay from 0x{:04X}", src.get());
                }
                return None;
            },
            ReplayAdmission::TableFull => {
                self.rx_security_stats.replay_table_full = self.rx_security_stats.replay_table_full.wrapping_add(1);
                log::warn!("[NWK] Replay table full — refusing new source 0x{:04X}", src.get());
                return None;
            },
        }

        // Step 2: rebuild the AAD (NWK header || auxiliary header) with the
        // ACTUAL security level (5), not the zero carried over the air.
        let aad_len = header_len.saturating_add(sec_consumed);
        if aad_len > MAX_NWK_AAD {
            // Truncating the AAD would silently fail every MIC check instead
            // of reporting that the header cannot be authenticated.
            log::warn!("[NWK] NWK header too long to authenticate ({aad_len} bytes)");
            self.rx_security_stats.security_header_parse_failures =
                self.rx_security_stats.security_header_parse_failures.wrapping_add(1);
            return None;
        }
        let mut aad_buf = [0_u8; MAX_NWK_AAD];
        let aad = aad_buf.get_mut(..aad_len)?;
        aad.copy_from_slice(mac_payload.get(..aad_len)?);
        let security_control = aad.get_mut(header_len)?;
        *security_control = (*security_control & !0x07) | 0x05;

        if let Some(plaintext) =
            self.security.decrypt_with(&mut self.mac, aad, after_header.get(sec_consumed..)?, &key, &sec_hdr)
        {
            self.rx_security_stats.decrypt_successes = self.rx_security_stats.decrypt_successes.wrapping_add(1);
            let replay = NwkReplayCounter {
                source:          sec_hdr.source_address,
                key_sequence:    sec_hdr.key_seq_number,
                key_fingerprint: key_fingerprint(&key),
                counter:         sec_hdr.frame_counter,
            };
            log::debug!("[NWK] Decrypted frame from 0x{:04X} ({} bytes)", src.get(), plaintext.len());
            Some(AuthenticatedNwkPayload { payload: plaintext, security_source: sec_hdr.source_address, replay })
        } else {
            self.rx_security_stats.decrypt_failures = self.rx_security_stats.decrypt_failures.wrapping_add(1);
            log::warn!("[NWK] Decrypt/MIC failed from 0x{:04X}", src.get());
            // Do NOT commit the frame counter — the frame is forged.
            None
        }
    }

    /// Start receiving one frame: clear the state that describes the previous
    /// one.
    ///
    /// `false` when no frame may be received now: a lifecycle commit is still
    /// pending, or a key activation waits for lifecycle persistence.
    fn begin_incoming_frame(&mut self) -> bool {
        if self.pending_lifecycle_replay.is_some() {
            log::error!("[NWK] Dropping frame while a lifecycle commit is pending");
            return false;
        }
        if self.security.activation_pending() && !self.lifecycle_persistence_enabled {
            log::error!("[NWK] Key activation requires lifecycle persistence");
            return false;
        }
        // A command outcome describes exactly one frame. Clearing it before
        // any early return keeps an outcome from an earlier Leave from being
        // picked up after some later frame that reported nothing. The same
        // holds for the frame's authentication status, which the layers above
        // read while this frame is being delivered.
        self.rx_frame.command_outcome = None;
        self.rx_frame.authenticated = false;
        #[cfg(feature = "router")]
        {
            self.rx_frame.secured_origin = None;
        };
        true
    }

    /// Whether an authenticated broadcast NWK command is relayed unchanged.
    ///
    /// Route Request, Route Reply, Route Record and Link Status all have
    /// command-specific hop processing and are deliberately excluded. R22
    /// classifies Network Status, Network Report and Network Update as normal
    /// broadcast relays. A Network Update additionally keeps the same source
    /// authorization as local processing: only `nwkManagerAddr` may originate
    /// the network-wide transition.
    #[cfg(feature = "router")]
    const fn broadcast_command_is_relayable(&self, src: ShortAddress, command_id: Option<u8>) -> bool {
        match command_id.and_then(NwkCommandId::from_u8) {
            Some(NwkCommandId::NetworkStatus | NwkCommandId::NetworkReport) => true,
            Some(NwkCommandId::NetworkUpdate) => src == self.nib.nwk_manager_addr,
            _ => false,
        }
    }

    /// Whether a transmitted broadcast owes no further copy: its retries are
    /// spent, or (outside Route Requests) every router neighbour was heard
    /// relaying it.
    #[cfg(feature = "router")]
    fn broadcast_complete(&self, entry: &PendingBroadcast) -> bool {
        entry.retries_left == 0 || (!entry.rreq && self.all_router_neighbors_heard(&entry.heard))
    }

    /// Whether a broadcast destination is addressed to this device.
    ///
    /// Zigbee PRO R22 §3.6.5 broadcast addresses:
    /// - `0xFFFF` — all devices
    /// - `0xFFFD` — all devices with receiver on when idle
    /// - `0xFFFC` — all routers and the coordinator
    /// - `0xFFFB` — low-power routers
    ///
    /// `0xFFFD` is accepted regardless of `rx_on_when_idle`: a frame that
    /// reached this device was either received with the radio on or handed
    /// over by the parent from its indirect queue, and sleepy sensors depend
    /// on seeing those ZDO broadcasts. `0xFFFB` and the reserved values are
    /// not claimed by this stack — they are still relayed by routers, but are
    /// not delivered locally.
    const fn broadcast_is_for_us(&self, dst: ShortAddress) -> bool {
        match dst.get() {
            0xFFFF | 0xFFFD => true,
            0xFFFC => self.device_type != DeviceType::EndDevice,
            _ => false,
        }
    }

    /// Serialize `header` and `payload` into `buf`, applying NWK security when
    /// `header.frame_control.security` is set. Returns the frame length.
    ///
    /// This is the single frame builder behind the data service, the NWK
    /// command senders and the relay path. Every secured frame therefore gets:
    ///
    /// - the caller's header as CCM* additional authenticated data, so any
    ///   mutation (radius, source-route relay index) must already be applied —
    ///   security is computed over the header that actually goes on air;
    /// - an auxiliary header carrying *this* device's IEEE address and active
    ///   key sequence number, matching the hop-by-hop NWK security model;
    /// - a frame counter taken from the durable outgoing reservation, never a
    ///   counter reused from another device or another frame;
    /// - zeroed over-the-air security-level bits (spec §4.3.1.2), while CCM*
    ///   itself uses the real ENC-MIC-32 level.
    ///
    /// The key is resolved before a counter is drawn so a frame that cannot be
    /// encrypted never burns durably reserved counter space.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::FrameTooLong`] for a frame longer than one MAC frame
    /// carries ([`MAX_NWK_FRAME_ON_AIR`]), before a frame counter is drawn: the
    /// MAC would refuse it, and the caller learns why instead of a route
    /// error; the security errors otherwise.
    pub(crate) fn build_nwk_frame(
        &mut self,
        header: &NwkHeader,
        payload: &[u8],
        buf: &mut [u8; MAX_NWK_FRAME],
    ) -> Result<usize, NwkStatus> {
        let hdr_len = header.serialize(buf);

        if !header.frame_control.security() {
            let end = hdr_len
                .checked_add(payload.len())
                .filter(|&len| len <= MAX_NWK_FRAME_ON_AIR)
                .ok_or(NwkStatus::FrameTooLong)?;
            buf.get_mut(hdr_len..end).ok_or(NwkStatus::FrameTooLong)?.copy_from_slice(payload);
            return Ok(end);
        }
        // The whole frame, auxiliary header and MIC included, must fit
        // before a counter is drawn.
        let secured_len = hdr_len.saturating_add(NWK_AUX_HEADER_LEN).saturating_add(NWK_MIC_LEN);
        if secured_len.saturating_add(payload.len()) > MAX_NWK_FRAME_ON_AIR {
            return Err(NwkStatus::FrameTooLong);
        }

        // This also fences queued routing responses and upper-layer sends
        // while receive-side activation is waiting for durable completion.
        if self.security.activation_pending() {
            return Err(NwkStatus::NotPermitted);
        }
        // The key and the sequence number named in the auxiliary header come
        // from the same active key entry, so they cannot diverge.
        let Some((key, key_seq_number)) = self.active_tx_key() else {
            log::warn!("[NWK] No active network key for encryption");
            return Err(NwkStatus::NoKey);
        };
        let sec_hdr = NwkSecurityHeader {
            security_control: NwkSecurityHeader::ZIGBEE_DEFAULT,
            frame_counter: self.nib.next_frame_counter().ok_or(NwkStatus::MaxFrmCounterReached)?,
            source_address: self.nib.ieee_address,
            key_seq_number,
        };
        let aux_len = sec_hdr.serialize(buf.get_mut(hdr_len..).ok_or(NwkStatus::FrameTooLong)?);
        let aad_len = hdr_len.checked_add(aux_len).ok_or(NwkStatus::FrameTooLong)?;

        let aad = buf.get(..aad_len).ok_or(NwkStatus::FrameTooLong)?;
        let Some(encrypted) = self.security.encrypt_with(&mut self.mac, aad, payload, &key, &sec_hdr) else {
            log::warn!("[NWK] Encryption failed");
            return Err(NwkStatus::BadCcmOutput);
        };
        let end = aad_len.checked_add(encrypted.len()).ok_or(NwkStatus::FrameTooLong)?;
        buf.get_mut(aad_len..end).ok_or(NwkStatus::FrameTooLong)?.copy_from_slice(&encrypted);
        // Zigbee transmits zero in the over-the-air security-level bits.
        *buf.get_mut(hdr_len).ok_or(NwkStatus::FrameTooLong)? &= !0x07;

        log::debug!(
            "[NWK TX] sec: fc={} key_seq={} ieee={:02X?}",
            sec_hdr.frame_counter,
            sec_hdr.key_seq_number,
            sec_hdr.source_address,
        );
        Ok(end)
    }

    /// Refuse a data request this device cannot serve now, before any
    /// route handling: a frame too long for one MAC frame would otherwise
    /// start a route discovery for an unrouted destination and wait for a
    /// route it could never take.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when not joined,
    /// [`NwkStatus::FrameTooLong`] when a frame of `payload_len` NSDU bytes
    /// (`secured` if the sender asks for NWK security) exceeds
    /// [`MAX_NWK_FRAME_ON_AIR`] even without a source route, and
    /// [`NwkStatus::RouteError`] while a failed many-to-one route to
    /// `dst_addr` awaits a new route discovery.
    fn check_data_request(&self, dst_addr: ShortAddress, payload_len: usize, secured: bool) -> Result<(), NwkStatus> {
        if !self.joined {
            log::warn!("[NWK] nlde_data_request called but not joined! dst=0x{:04X}", dst_addr.get());
            return Err(NwkStatus::InvalidRequest);
        }
        let frame_len = self.data_frame_len(payload_len, secured);
        if frame_len > MAX_NWK_FRAME_ON_AIR {
            log::warn!("[NWK] {frame_len} B frame to 0x{:04X} is longer than a MAC frame carries", dst_addr.get());
            return Err(NwkStatus::FrameTooLong);
        }
        #[cfg(feature = "router")]
        if self.routing.has_failed_many_to_one(dst_addr) {
            log::warn!("[NWK] Failed many-to-one route to 0x{:04X} awaits a new MTOR discovery", dst_addr.get());
            return Err(NwkStatus::RouteError);
        }
        Ok(())
    }

    /// The journal that must precede the replay floor of a NWK command
    /// addressed to this device, or `None` for a command that changes no
    /// lifecycle state.
    fn classify_lifecycle_command(
        &self,
        src: ShortAddress,
        dst: ShortAddress,
        payload: &[u8],
    ) -> Option<NwkLifecyclePersistence> {
        let command = NwkCommandId::from_u8(*payload.first()?)?;
        match command {
            NwkCommandId::NetworkReport | NwkCommandId::NetworkUpdate => Some(NwkLifecyclePersistence::SecurityState),
            NwkCommandId::Leave => {
                let leave = LeaveCommand::parse(payload.get(1..)?)?;
                if leave.request {
                    self.leave_request_authorized(src, dst).then_some(if leave.remove_children && self.can_route() {
                        NwkLifecyclePersistence::ChildState
                    } else {
                        NwkLifecyclePersistence::SecurityState
                    })
                } else if self.is_parent(src) {
                    self.parent_leave_ends_membership(leave.remove_children)
                        .then_some(NwkLifecyclePersistence::SecurityState)
                } else {
                    let entry = self.neighbors.find_by_short(src)?;
                    matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
                        .then_some(NwkLifecyclePersistence::ChildState)
                }
            },
            NwkCommandId::NetworkStatus => {
                let status = NetworkStatusCommand::parse(payload.get(1..)?)?;
                if status.status_code != NetworkStatusCommand::ADDRESS_CONFLICT {
                    return None;
                }
                // Mirrors the receive handler: an end device's report changes
                // nothing, so it must not schedule lifecycle persistence.
                #[cfg(feature = "router")]
                if self.address_conflict_reporter_is_end_device(src) {
                    return None;
                }
                if status.destination == self.nib.network_address {
                    Some(NwkLifecyclePersistence::SecurityState)
                } else {
                    let entry = self.neighbors.find_by_short(status.destination)?;
                    (entry.device_type == neighbor::DeviceType::EndDevice
                        && matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild))
                    .then_some(NwkLifecyclePersistence::ChildState)
                }
            },
            NwkCommandId::RouteRequest
            | NwkCommandId::RouteReply
            | NwkCommandId::RouteRecord
            | NwkCommandId::RejoinRequest
            | NwkCommandId::RejoinResponse
            | NwkCommandId::LinkStatus
            | NwkCommandId::EdTimeoutRequest
            | NwkCommandId::EdTimeoutResponse
            | NwkCommandId::LinkPowerDelta => None,
        }
    }

    /// Reclassify a deferred local data frame after upper-layer dispatch.
    #[inline]
    pub const fn classify_pending_lifecycle_replay(&mut self, kind: NwkLifecyclePersistence) {
        if let Some((replay, pending_kind)) = self.pending_lifecycle_replay
            && pending_kind == NwkLifecyclePersistence::LocalData
        {
            self.pending_lifecycle_replay = Some((replay, kind));
        }
    }

    /// Commit a verified replay counter through the caller's durable hook,
    /// then record it as the RAM replay floor. `false` refuses the frame.
    fn commit_incoming_replay(
        &mut self,
        replay: NwkReplayCounter,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) -> bool {
        if !replay_commit(replay) {
            log::error!("[NWK] Replay-counter commit hook refused the frame");
            return false;
        }
        self.commit_replay_floor(replay, None)
    }

    /// Record a verified incoming counter in the RAM-only replay authority.
    ///
    /// Admission already reserved room for a new domain, so this only fails
    /// if that invariant was broken; the floor is then reported and the frame
    /// refused rather than silently accepted without a floor.
    ///
    /// `rejoin_parent` names the new parent while a secure rejoin response is
    /// verified; otherwise an end device protects its current parent.
    pub(crate) fn commit_replay_floor(
        &mut self,
        replay: NwkReplayCounter,
        rejoin_parent: Option<&IeeeAddress>,
    ) -> bool {
        #[cfg(feature = "router")]
        let recorded = {
            let _: Option<&IeeeAddress> = rejoin_parent;
            let neighbors = &self.neighbors;
            self.security.commit_frame_counter_for_key_protecting(
                &replay.source,
                replay.key_sequence,
                replay.counter,
                |source| replay_protected(neighbors, *source),
            )
        };
        #[cfg(not(feature = "router"))]
        let recorded = {
            let parent = rejoin_parent.copied().or_else(|| self.neighbors.parent().map(|entry| entry.ieee_address));
            self.security.commit_frame_counter_for_key_with_parent(
                &replay.source,
                replay.key_sequence,
                replay.counter,
                parent.as_ref(),
            )
        };
        if !recorded {
            self.rx_security_stats.replay_table_full = self.rx_security_stats.replay_table_full.wrapping_add(1);
            log::error!("[NWK] Replay floor could not be recorded");
        }
        recorded
    }

    /// Complete after the security snapshot, owning journal and durable replay
    /// floor have been committed, in that order. Only then release relays.
    #[inline]
    #[cfg_attr(
        not(feature = "router"),
        expect(clippy::unused_async, reason = "with the router feature it awaits the deferred relay")
    )]
    pub async fn complete_lifecycle_persistence(&mut self) {
        if let Some((replay, _)) = self.pending_lifecycle_replay.take() {
            // Admission reserved this domain's slot; a failure is logged.
            let _: bool = self.commit_replay_floor(replay, None);
            self.security.set_activation_pending(false);
        }
        if let Some((source, sequence)) = self.pending_lifecycle_btr.take()
            && !self.btr.record(source, sequence)
        {
            log::debug!("[NWK] BTT full: deferred src=0x{:04X} seq={} not recorded", source.get(), sequence);
        }
        #[cfg(feature = "router")]
        {
            if let Some(relay) = self.pending_lifecycle_relay.take() {
                let result = if is_nwk_broadcast(relay.header.dst_addr) {
                    self.relay_broadcast(&relay.header, relay.payload.as_slice(), relay.previous_hop)
                } else if relay.header.frame_control.frame_type() == u8::from(NwkFrameType::Command)
                    && relay.payload.first() == Some(&(u8::from(NwkCommandId::RouteRecord)))
                {
                    self.relay_route_record(&relay.header, relay.payload.as_slice()).await
                } else {
                    self.relay_frame(&relay.header, relay.payload.as_slice(), relay.previous_hop).await
                };
                if let Err(error) = result {
                    log::warn!("[NWK] Deferred relay from 0x{:04X} failed: {:?}", relay.header.src_addr.get(), error);
                }
            }
        }
        self.lifecycle_persistence_enabled = false;
    }

    /// The length of a data frame without source route: its base header,
    /// the auxiliary header and MIC when it will be secured, and
    /// `payload_len` NSDU bytes.
    const fn data_frame_len(&self, payload_len: usize, secured: bool) -> usize {
        let security_len =
            if secured && self.nib.security_enabled { NWK_AUX_HEADER_LEN.saturating_add(NWK_MIC_LEN) } else { 0 };
        NWK_BASE_HEADER_LEN.saturating_add(security_len).saturating_add(payload_len)
    }

    /// Sequence number and NWK source of the next data frame: the one-shot
    /// Green Power alias when one is set, otherwise our own.
    #[cfg(feature = "green-power")]
    const fn data_frame_source(&mut self, alias: Option<(ShortAddress, u8)>) -> (u8, ShortAddress) {
        match alias {
            Some((alias_addr, alias_seq)) => (alias_seq, alias_addr),
            None => (self.nib.next_seq(), self.nib.network_address),
        }
    }

    /// Hold a verified replay counter until the journal `kind` is durable.
    const fn defer_incoming_replay(&mut self, replay: NwkReplayCounter, kind: NwkLifecyclePersistence) {
        self.pending_lifecycle_replay = Some((replay, kind));
    }

    /// Park what a lifecycle frame still owes the network — its broadcast
    /// transaction and its relay — until the frame's journal is durable.
    #[cfg(feature = "router")]
    fn defer_lifecycle_relay(&mut self, frame: &AdmittedFrame, payload: &NwkPayload<'_>, routing: &RouterRx) {
        if routing.records_broadcast {
            self.pending_lifecycle_btr = Some((frame.header.src_addr, frame.header.seq_number));
        }
        let relays = if frame.broadcast {
            routing.relayable_broadcast
        } else {
            !frame.for_us && !routing.is_command(NwkCommandId::RejoinRequest)
        };
        if routing.may_forward && relays {
            let mut relay_payload = Vec::new();
            if relay_payload.extend_from_slice(payload.as_slice()).is_ok() {
                self.pending_lifecycle_relay = Some(PendingLifecycleRelay {
                    header:       frame.header.clone(),
                    payload:      relay_payload,
                    previous_hop: frame.previous_hop(),
                });
            }
        }
    }

    /// R22 §3.6.1.9.2 detection on an authenticated received frame.
    ///
    /// Two statements of identity can appear in a NWK header:
    ///
    /// * the destination IEEE address, checked "even if it is the 0xff..ff
    ///   address" — a frame addressed to our short address but to another
    ///   identity means two devices answer to it;
    /// * the source IEEE address, which travels end to end and is therefore the
    ///   identity a relayed frame still carries. On a frame received straight
    ///   from its originator the auxiliary security header names the same
    ///   device, so a disagreement there is a forged header rather than an
    ///   address conflict and is refused as evidence.
    #[inline(never)]
    fn detect_frame_address_conflict(
        &mut self,
        header: &NwkHeader,
        addressed_to_us: bool,
        single_hop: bool,
        security_source: Option<IeeeAddress>,
    ) -> Option<NwkCommandOutcome> {
        if !self.joined || !self.address_conflict_detection_enabled() {
            return None;
        }
        // Before a network key is active an unsecured APS-command unicast is
        // still accepted on a secured network so that pre-key commissioning
        // traffic arrives, and its NWK header is plaintext a device with no
        // keys at all can write. Resolving a
        // conflict changes this device's own address or costs it a rejoin, so
        // only an authenticated header may claim one.
        if self.nib.security_enabled && security_source.is_none() {
            return None;
        }

        if addressed_to_us
            && let Some(dst_ieee) = header.dst_ieee
            && dst_ieee != self.nib.ieee_address
        {
            log::warn!("[NWK] Frame for 0x{:04X} names another IEEE address", header.dst_addr.get());
            return Some(self.detect_local_address_conflict());
        }

        if !cfg!(feature = "router") {
            // A non-routing build keeps no network-wide address map: it detects
            // a conflict on its *own* address (above, and from the network's
            // own R22 §3.6.1.9.3 announcement) and rejoins, which is the only
            // resolution R22 gives an end device.
            return None;
        }
        let src_ieee = header.src_ieee?;
        if single_hop && security_source.is_some_and(|source| source != src_ieee) {
            log::warn!("[NWK] Ignoring inconsistent identity for 0x{:04X}", header.src_addr.get());
            return None;
        }
        match self.note_address_information(header.src_addr, src_ieee) {
            AddressCheck::Conflict { outcome } => outcome,
            AddressCheck::Consistent => None,
        }
    }

    /// Detect an address conflict revealed by a frame that claims *our* short
    /// address as its source (R22 §3.6.1.9.2).
    ///
    /// Only an explicit origin identity in the NWK header may move this
    /// device's address. The auxiliary security source is hop-by-hop: a router
    /// legitimately re-securing our own broadcast names itself there while
    /// preserving our NWK source address. It therefore authenticates the frame
    /// but is not evidence that another device owns our short address.
    ///
    /// On a secured network the frame must additionally pass CCM*, so a forged
    /// header alone cannot push a device off its address. On an unsecured
    /// network the explicit NWK source IEEE is the only evidence available.
    #[inline(never)]
    fn detect_self_addressed_conflict(
        &mut self,
        header: &NwkHeader,
        mac_payload: &[u8],
        consumed: usize,
    ) -> Option<(NwkCommandOutcome, Option<NwkReplayCounter>)> {
        // Self-address conflicts take an early authentication path, but must
        // still obey the same type/destination admission as ordinary receive.
        if (header.frame_control.frame_type() != u8::from(NwkFrameType::Data)
            && header.frame_control.frame_type() != u8::from(NwkFrameType::Command))
            || (!is_unicast_address(header.dst_addr) && !is_nwk_broadcast(header.dst_addr))
        {
            return None;
        }
        if !self.joined || !self.address_conflict_detection_enabled() {
            return None;
        }
        let src_ieee = header.src_ieee?;
        if src_ieee == self.nib.ieee_address {
            return None;
        }

        let replay = if self.nib.security_enabled {
            if !header.frame_control.security() {
                return None;
            }
            // A frame that cannot be authenticated proves nothing at all.
            Some(self.authenticate_incoming(mac_payload, consumed, header.src_addr)?.replay)
        } else {
            None
        };

        Some((self.detect_local_address_conflict(), replay))
    }

    /// Whether `next_hop`, chosen by [`Self::resolve_next_hop`] for a unicast
    /// to `destination`, is only a best-effort hop: no routing-table entry
    /// backs it, and it is either the parent standing in for a route to the
    /// coordinator ([`Self::toward_root`]) or a direct link not known to work
    /// both ways.
    ///
    /// R22 §3.6.3.3: with no routing-table entry and route discovery allowed,
    /// a router initiates route discovery; meanwhile the frame may be
    /// delivered along the best path available, which is this neighbor.
    ///
    /// Only a neighbor known to be a router or coordinator qualifies: every
    /// routing device periodically reports its link costs (§3.6.3.4.1), so a
    /// missing, unusable or penalised outgoing cost is real evidence against
    /// the link. A neighbor of unknown type gives no such evidence and keeps
    /// the plain direct path.
    #[cfg(feature = "router")]
    fn direct_hop_unconfirmed(&self, destination: ShortAddress, next_hop: ShortAddress) -> bool {
        self.device_type != DeviceType::EndDevice
            && self.routing.next_hop(destination).is_none()
            && if next_hop == destination {
                self.neighbors
                    .find_by_short(destination)
                    .is_some_and(|neighbor| neighbor.is_router() && !neighbor.is_confirmed_direct_hop())
            } else {
                // Only the parent standing in for the coordinator; a
                // broadcast's MAC hop never names its destination either.
                destination == ShortAddress::COORDINATOR
            }
    }

    /// Dispatch an incoming NWK command frame to the appropriate handler.
    ///
    /// Routing and neighbour maintenance commands are handled entirely here.
    /// Commands that change the device's network lifecycle are reported back
    /// so the layer above can schedule a rejoin or update persistence.
    #[inline(never)]
    fn dispatch_nwk_command(
        &mut self,
        header: &NwkHeader,
        prev_hop: ShortAddress,
        lqi: u8,
        secured: bool,
        security_source: Option<IeeeAddress>,
        payload: &[u8],
    ) -> Option<NwkCommandOutcome> {
        #[cfg(not(feature = "router"))]
        let _: (ShortAddress, u8, Option<IeeeAddress>) = (prev_hop, lqi, security_source);
        let src = header.src_addr;
        let dst = header.dst_addr;
        let Some((&cmd_id_byte, cmd_payload)) = payload.split_first() else {
            log::warn!("[NWK] Empty NWK command payload from 0x{:04X}", src.get());
            return None;
        };

        // On a secured network every NWK command is NWK-encrypted. Accepting
        // an unsecured one would let any nearby device forge a Leave, a route
        // error or a link-status update.
        #[cfg(feature = "router")]
        let is_local_rejoin = cmd_id_byte == u8::from(NwkCommandId::RejoinRequest)
            && dst == self.nib.network_address
            && self.can_route()
            && header.src_ieee.is_some();
        #[cfg(not(feature = "router"))]
        let is_local_rejoin = false;
        if self.nib.security_enabled && !secured && !is_local_rejoin {
            log::warn!("[NWK] Dropping unsecured NWK command 0x{:02X} from 0x{:04X}", cmd_id_byte, src.get());
            return None;
        }

        match NwkCommandId::from_u8(cmd_id_byte) {
            Some(NwkCommandId::Leave) => return self.handle_nwk_leave(src, dst, security_source, cmd_payload),
            #[cfg(feature = "router")]
            Some(NwkCommandId::RouteRequest) => self.handle_route_request(header, prev_hop, lqi, cmd_payload),
            // A Route Reply installs a next hop, so it uses the neighbour the
            // frame came from. A Route Record names the *originating* device
            // whose path is being recorded, and a Link Status describes the
            // sender's own links: both stay keyed on the NWK source.
            #[cfg(feature = "router")]
            Some(NwkCommandId::RouteReply) => self.handle_route_reply(prev_hop, lqi, cmd_payload),
            #[cfg(feature = "router")]
            Some(NwkCommandId::RouteRecord) => self.handle_route_record(header, lqi, cmd_payload),
            #[cfg(feature = "router")]
            // Link Status is a one-hop frame (radius 1): a copy that did not
            // come straight from its sender describes somebody else's links.
            Some(NwkCommandId::LinkStatus) if prev_hop == src => self.handle_link_status(src, cmd_payload),
            Some(NwkCommandId::NetworkStatus) => {
                return self.handle_network_status(src, cmd_payload);
            },
            // R22 §3.6.1.13.2: only the network manager acts on a report, and
            // the resulting Network Update is broadcast from the async path.
            // A report that produces nothing — a duplicate of one already being
            // acted on, a foreign network, a device that is not the manager —
            // must never clear an update that is still waiting to go out, or
            // the manager would change PAN ID without telling anyone.
            #[cfg(feature = "router")]
            Some(NwkCommandId::NetworkReport) => {
                self.queue_pan_id_update_from_report(src, cmd_payload);
            },
            // R22 §3.6.1.13.3: adopt the new PAN identifier after
            // nwkNetworkBroadcastDeliveryTime.
            Some(NwkCommandId::NetworkUpdate) => self.handle_network_update(src, cmd_payload),
            Some(NwkCommandId::EdTimeoutResponse) => self.handle_ed_timeout_response(src, dst, cmd_payload),
            #[cfg(feature = "router")]
            Some(NwkCommandId::EdTimeoutRequest) => {
                return self.handle_ed_timeout_request(header, secured, security_source, cmd_payload);
            },
            #[cfg(feature = "router")]
            Some(NwkCommandId::RejoinRequest) => {
                return self.handle_rejoin_request(header, secured, security_source, cmd_payload);
            },
            Some(other) => {
                log::debug!("[NWK] Ignoring NWK command {:?} from 0x{:04X}", other, src.get());
            },
            None => {
                log::warn!("[NWK] Unknown NWK command ID 0x{:02X} from 0x{:04X}", cmd_id_byte, src.get());
            },
        }
        None
    }

    /// Handle incoming NWK End Device Timeout Request (0x0B) on a parent.
    ///
    /// The R22 server side. Accepted only when every one of these holds, so an
    /// arbitrary network member can never rewrite a child's timeout state:
    /// - this device can route (only a parent answers requests);
    /// - the frame was addressed directly to this parent's own short address
    ///   (and matching IEEE, if the sender included one);
    /// - the source is a real unicast address;
    /// - the reserved End Device Configuration byte is zero and the requested
    ///   enumeration is defined (0..=14) — enforced by the wire parser;
    /// - on a secured network the frame was NWK-authenticated (the shared
    ///   dispatcher guard) and its auxiliary-header source IEEE matches the
    ///   IEEE the sender advertised;
    /// - the sender is a directly-attached, **authenticated** child of this
    ///   parent whose stored IEEE matches that authenticated identity.
    ///
    /// The actual policy decision and the 0x0C transmission (which may be
    /// indirect for a sleepy child) are performed asynchronously by the layer
    /// above via [`NwkLayer::respond_to_end_device_timeout_request`], so this
    /// synchronous handler only validates and reports.
    #[cfg(feature = "router")]
    fn handle_ed_timeout_request(
        &self,
        header: &NwkHeader,
        secured: bool,
        security_source: Option<IeeeAddress>,
        payload: &[u8],
    ) -> Option<NwkCommandOutcome> {
        if !self.can_route() {
            return None;
        }
        if header.dst_addr != self.nib.network_address {
            return None;
        }
        if header.dst_ieee.is_some_and(|address| address != self.nib.ieee_address) {
            return None;
        }
        if !is_unicast_address(header.src_addr) {
            return None;
        }
        // On a secured network the request must be authenticated; the shared
        // dispatcher guard already enforced this, so a false `secured` here can
        // only occur on an unsecured network, where no authenticated child can
        // exist and the relationship check below fails anyway.
        if self.nib.security_enabled && !secured {
            return None;
        }
        let request = EdTimeoutRequest::parse(payload)?;

        // Authenticated identity of the sender: the NWK security source on a
        // secured network, otherwise the IEEE the sender embedded in the
        // header. Any embedded IEEE must agree with the authenticated one.
        let ieee = if secured { security_source? } else { header.src_ieee? };
        if header.src_ieee.is_some_and(|address| address != ieee) {
            log::warn!(
                "[NWK] ED Timeout Request IEEE does not match its security source (0x{:04X})",
                header.src_addr.get()
            );
            return None;
        }

        // The sender must be a directly-attached authenticated child, matched
        // by both its short address and the authenticated IEEE. A provisional
        // (unauthenticated) child, a router, a sibling or an unknown device is
        // refused silently — no response is sent.
        let is_attached_child = self
            .neighbors
            .find_by_short(header.src_addr)
            .is_some_and(|entry| entry.relationship == Relationship::Child && entry.ieee_address == ieee);
        if !is_attached_child {
            log::warn!("[NWK] Ignoring ED Timeout Request from non-child 0x{:04X}", header.src_addr.get());
            return None;
        }

        Some(NwkCommandOutcome::EndDeviceTimeoutRequest {
            src: header.src_addr,
            ieee,
            requested_timeout: request.requested_timeout,
        })
    }

    /// Handle incoming NWK End Device Timeout Response (0x0C).
    ///
    /// Accepted only when every one of these holds:
    /// - this device is an end device (a router never negotiates a timeout for
    ///   itself);
    /// - the frame came from the current parent, and that parent address is a
    ///   real unicast address rather than the unassigned/broadcast range;
    /// - the frame was addressed to this device's own network address;
    /// - the shared secured-NWK-command guard in the dispatcher already passed,
    ///   so on a secured network the frame was NWK-decrypted.
    ///
    /// Without the source and destination checks any neighbour could shorten
    /// this device's keepalive interval or advertise a keepalive method the
    /// real parent does not implement, which would silently age the device out
    /// of its parent's child table.
    ///
    /// No [`NwkCommandOutcome`] is produced: the effect is entirely NIB state,
    /// which the layer above detects by comparing the negotiation fields
    /// around `process_incoming_nwk_frame`.
    fn handle_ed_timeout_response(&mut self, src: ShortAddress, dst: ShortAddress, payload: &[u8]) {
        if self.device_type != DeviceType::EndDevice {
            return;
        }
        let parent = self.nib.parent_address;
        if !is_unicast_address(parent) || src != parent || dst != self.nib.network_address {
            log::warn!(
                "[NWK] Ignoring ED Timeout Response src=0x{:04X} dst=0x{:04X} (parent=0x{:04X})",
                src.get(),
                dst.get(),
                parent.get(),
            );
            return;
        }
        let Some(response) = EdTimeoutResponse::parse(payload) else {
            log::warn!("[NWK] Malformed ED Timeout Response from 0x{:04X}", src.get());
            return;
        };

        match response.status {
            ED_TIMEOUT_STATUS_SUCCESS => {
                if !self.nib.take_end_device_timeout_response_pending() {
                    log::warn!("[NWK] Ignoring unsolicited ED Timeout Response from 0x{:04X}", src.get());
                    return;
                }
                self.nib.accept_end_device_timeout(response.parent_info);
                log::info!(
                    "[NWK] ED Timeout accepted: enum={} parent_info=0x{:02X}",
                    self.nib.end_device_timeout,
                    self.nib.parent_information,
                );
            },
            ED_TIMEOUT_STATUS_INCORRECT_VALUE => {
                if !self.nib.take_end_device_timeout_response_pending() {
                    log::warn!("[NWK] Ignoring unsolicited ED Timeout Response from 0x{:04X}", src.get());
                    return;
                }
                // A refusal carries no usable parent information, so any
                // previously validated advertisement stays untouched.
                let lowered = self.nib.lower_requested_end_device_timeout();
                log::warn!(
                    "[NWK] ED Timeout refused; requested enum now {} (lowered={})",
                    self.nib.requested_end_device_timeout,
                    lowered,
                );
            },
            other => {
                log::warn!("[NWK] Unknown ED Timeout Response status 0x{other:02X}");
            },
        }
    }

    /// Handle an incoming Link Status command (R22 §3.6.3.4.2).
    ///
    /// The sender's neighbor table age is reset first, because the frame itself
    /// is the proof of life R22 ages routers against — that happens whether or
    /// not the frame says anything about us.
    ///
    /// The address range a frame covers is derived from its first and last
    /// entries together with the first-frame and last-frame flags. If our
    /// address falls outside that range this fragment simply does not describe
    /// us and is discarded. If it falls inside, our own entry decides the
    /// outgoing cost of the link to the sender: the incoming cost it reports if
    /// we are listed, and `0` — "no usable reverse cost" — if we are not.
    ///
    /// End devices do not process Link Status frames, and a build without the
    /// routing capability has no route decisions for a reverse link cost to
    /// feed, so the whole handler is compiled out of one
    /// ([`can_route`](crate::NwkLayer::can_route) is a compile-time `false`
    /// there).
    #[cfg(feature = "router")]
    fn handle_link_status(&mut self, src: ShortAddress, payload: &[u8]) {
        if !self.can_route() {
            return;
        }
        let Some(report) = LinkStatusReport::parse(payload) else {
            log::warn!("[NWK] Malformed LinkStatus from 0x{:04X}", src.get());
            return;
        };

        let our_addr = self.nib.network_address;
        // The receive path has already learned an authenticated router sender
        // as a neighbour (R22 §3.6.3.4.2: "identified, or created").
        let Some(neighbor) = self.neighbors.find_by_short_mut(src) else {
            log::debug!("[NWK] LinkStatus from unknown neighbor 0x{:04X}", src.get());
            return;
        };
        if neighbor.device_type == neighbor::DeviceType::Unknown {
            // Only routers send Link Status; an entry learned with an unknown
            // type (e.g. from a Device_annce) is a router after all.
            neighbor.device_type = if src == ShortAddress::COORDINATOR {
                neighbor::DeviceType::Coordinator
            } else {
                neighbor::DeviceType::Router
            };
        }
        // R22 §3.6.3.4.2: reset the age of the transmitting device's entry.
        neighbor.link_status_age = 0;
        neighbor.age = 0;

        if !report.covers(our_addr) {
            log::debug!("[NWK] LinkStatus fragment from 0x{:04X} does not cover 0x{:04X}", src.get(), our_addr.get());
            return;
        }

        let outgoing_cost = report.incoming_cost_for(our_addr).unwrap_or(0);
        neighbor.outgoing_cost = outgoing_cost & 0x07;
        // A router child's own report now governs its link (R22 §3.6.3.4.2).
        neighbor.awaiting_link_status = false;
        log::debug!(
            "[NWK] LinkStatus from 0x{:04X}: {} entries, our outgoing cost {}",
            src.get(),
            report.len(),
            outgoing_cost,
        );
    }

    /// Many-to-one Route Request: install the route to the concentrator and
    /// forward the request; nobody answers it with a Route Reply.
    #[cfg(feature = "router")]
    fn handle_many_to_one_request(
        &mut self,
        header: &NwkHeader,
        rreq: &RouteRequest,
        hop: RreqHop,
        concentrator_type: ConcentratorType,
    ) {
        let originator = header.src_addr;
        // The route to the concentrator goes through the neighbour this
        // request was received from. Installing the RREQ's originator as
        // the next hop instead would name a device several hops away —
        // and, once the request is forwarded, our own upstream neighbour's
        // next hop would point back at us.
        if self.routing.update_route_many_to_one(originator, hop.previous, hop.forward_cost, concentrator_type).is_err()
        {
            log::warn!("[NWK] No routing-table capacity for MTOR concentrator 0x{:04X}", originator.get());
            self.rreq_records.remove(originator, rreq.route_request_id);
            return;
        }

        log::info!(
            "[NWK] Many-to-one route installed: concentrator=0x{:04X} via 0x{:04X} (cost={})",
            originator.get(),
            hop.previous.get(),
            hop.forward_cost,
        );

        self.queue_rreq_forward(header, rreq, hop.forward_cost, hop.improves);
    }

    /// Handle incoming Network Status command (route error notification).
    fn handle_network_status(&mut self, src: ShortAddress, payload: &[u8]) -> Option<NwkCommandOutcome> {
        let Some(ns) = NetworkStatusCommand::parse(payload) else {
            log::warn!("[NWK] Malformed NetworkStatus from 0x{:04X}", src.get());
            return None;
        };

        log::info!(
            "[NWK] NetworkStatus from 0x{:04X}: code={} dst=0x{:04X}",
            src.get(),
            ns.status_code,
            ns.destination.get()
        );
        host_event!(self.host_note_network_status(src, ns.status_code, ns.destination));

        match ns.status_code {
            NetworkStatusCommand::NO_ROUTE_AVAILABLE
            | NetworkStatusCommand::TREE_LINK_FAILURE
            | NetworkStatusCommand::NON_TREE_LINK_FAILURE => {
                #[cfg(feature = "adaptive-policy")]
                self.note_route_error();
                self.routing.remove(ns.destination);
            },
            NetworkStatusCommand::SOURCE_ROUTE_FAILURE | NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE => {
                #[cfg(feature = "adaptive-policy")]
                {
                    self.note_route_error();
                    if ns.status_code == NetworkStatusCommand::SOURCE_ROUTE_FAILURE {
                        let _: usize = self.invalidate_source_routes_over(src, ns.destination);
                    }
                }
                self.source_route_table.remove(ns.destination);
                self.routing.remove(ns.destination);
            },
            // R22 §3.6.1.9.3 — the network is being told that two devices hold
            // the address in the destination field.
            NetworkStatusCommand::ADDRESS_CONFLICT => {
                return self.handle_network_status_address_conflict(src, ns.destination);
            },
            _ => {},
        }
        None
    }

    /// Handle incoming NWK Leave command.
    ///
    /// A Leave *request* is honoured only as described by
    /// [`Self::leave_request_authorized`]. A Leave *indication* (a device
    /// announcing that it left) is honoured when addressed to this device or
    /// to the rx-on-when-idle broadcast address.
    ///
    /// A neighbor that announces its departure under its own NWK security
    /// also loses its incoming replay floors here: it starts again from frame
    /// counter 0 when it joins again (factory reset and re-pairing, through
    /// any parent), and a floor of its earlier membership would silently
    /// drop its frames. Children lose theirs with their eviction.
    fn handle_nwk_leave(
        &mut self,
        src: ShortAddress,
        dst: ShortAddress,
        security_source: Option<IeeeAddress>,
        payload: &[u8],
    ) -> Option<NwkCommandOutcome> {
        let Some(leave) = LeaveCommand::parse(payload) else {
            log::warn!("[NWK] Malformed Leave command from 0x{:04X}", src.get());
            return None;
        };

        log::info!(
            "[NWK] Leave from 0x{:04X} (remove_children={}, request={}, rejoin={})",
            src.get(),
            leave.remove_children,
            leave.request,
            leave.rejoin
        );

        if leave.request {
            if !self.leave_request_authorized(src, dst) {
                log::warn!("[NWK] Ignoring unauthorized leave request src=0x{:04X} dst=0x{:04X}", src.get(), dst.get());
                return None;
            }
            // A parent asked to remove its children must keep the current
            // network/key context alive until each child Leave/eviction is
            // durably checkpointed. Leaf devices, and ordinary Leave requests,
            // stop using the network immediately.
            if !(leave.remove_children && self.can_route()) {
                self.joined = false;
            }
            // The parent relationship is over either way, so the R22 End
            // Device Timeout has to be renegotiated with whichever parent
            // accepts the device next.
            self.nib.reset_end_device_timeout_negotiation();
            self.nib.device_announce_pending = false;
            self.nib.parent_link_provisional = false;
            return Some(NwkCommandOutcome::LeaveRequested {
                src,
                rejoin: leave.rejoin,
                remove_children: leave.remove_children,
            });
        }

        if dst != self.nib.network_address && dst != ShortAddress::BROADCAST_RX_ON_WHEN_IDLE {
            return None;
        }
        host_event!(self.host_note_leave(src, leave.rejoin));
        #[cfg(feature = "router")]
        let departing_child = self.neighbors.find_by_short(src).and_then(|entry| {
            matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
                .then_some(entry.ieee_address)
        });
        if let Some(departed) = self
            .neighbors
            .find_by_short(src)
            .map(|entry| entry.ieee_address)
            .filter(|ieee| security_source == Some(*ieee))
        {
            self.security.clear_frame_counters_for_source(&departed);
        }
        self.neighbors.remove(src);
        // The departed device's address is free for reuse: routes to it or
        // through it are stale from now on.
        #[cfg(feature = "router")]
        self.forget_routes_for(src);
        if self.is_parent(src) {
            if !self.parent_leave_ends_membership(leave.remove_children) {
                // The router stays on the network with its keys and address.
                // The departed parent's address may be reassigned, so it must
                // no longer authorize Leave requests or serve as tree hop.
                log::info!("[NWK] Parent 0x{:04X} left; router stays joined without a parent", src.get());
                self.nib.parent_address = ShortAddress::new(0xFFFF);
                self.nib.parent_link_provisional = false;
                return None;
            }
            self.joined = false;
            self.nib.reset_end_device_timeout_negotiation();
            self.nib.device_announce_pending = false;
            self.nib.parent_link_provisional = false;
            return Some(NwkCommandOutcome::ParentLeft { src });
        }
        #[cfg(feature = "router")]
        {
            departing_child.map(|ieee| NwkCommandOutcome::DeviceLeft { src, ieee })
        }
        #[cfg(not(feature = "router"))]
        {
            None
        }
    }

    /// Validate a Rejoin Request addressed to this parent and report it to
    /// the runtime, which answers it asynchronously.
    #[cfg(feature = "router")]
    fn handle_rejoin_request(
        &self,
        header: &NwkHeader,
        secured: bool,
        security_source: Option<IeeeAddress>,
        payload: &[u8],
    ) -> Option<NwkCommandOutcome> {
        let &[capability_info] = payload else {
            log::warn!("[NWK] Rejecting malformed Rejoin Request from 0x{:04X}", header.src_addr.get());
            return None;
        };
        if !self.can_route()
            || header.dst_addr != self.nib.network_address
            || header.radius != 1
            || !is_unicast_address(header.src_addr)
        {
            log::warn!("[NWK] Rejecting malformed Rejoin Request from 0x{:04X}", header.src_addr.get());
            return None;
        }
        if header.dst_ieee.is_some_and(|address| address != self.nib.ieee_address) {
            return None;
        }
        let ieee = header.src_ieee?;
        if secured && security_source != Some(ieee) {
            log::warn!("[NWK] Rejoin Request IEEE does not match its security source");
            return None;
        }

        Some(NwkCommandOutcome::ChildRejoinRequest { src: header.src_addr, ieee, capability_info, secured })
    }

    /// Handle relay failure: retire the broken path and queue the R22 status.
    #[cfg(feature = "router")]
    fn handle_relay_failure(&mut self, header: &NwkHeader, failed_next_hop: ShortAddress, source_routed: bool) {
        self.handle_relay_failure_for(header.dst_addr, header.src_addr, failed_next_hop, source_routed);
    }

    /// [`Self::handle_relay_failure`] for a frame from `frame_source` to
    /// `failed_dest` (one the retry queue gave up as well).
    #[cfg(feature = "router")]
    pub(crate) fn handle_relay_failure_for(
        &mut self,
        failed_dest: ShortAddress,
        frame_source: ShortAddress,
        failed_next_hop: ShortAddress,
        source_routed: bool,
    ) {
        let many_to_one = !source_routed && self.routing.get_entry(failed_dest).is_some_and(|route| route.many_to_one);
        log::warn!("[NWK] Relay failure for dst=0x{:04X}, removing route", failed_dest.get());

        // Remove the broken route
        self.routing.remove(failed_dest);

        if frame_source == self.nib.network_address {
            return;
        }

        let pending = if source_routed {
            PendingNetworkStatus {
                destination:        frame_source,
                status_code:        NetworkStatusCommand::SOURCE_ROUTE_FAILURE,
                failed_destination: failed_dest,
                next_hop:           None,
            }
        } else if many_to_one {
            let Some(next_hop) = self.random_router_neighbor(Some(failed_next_hop), Some(frame_source)) else {
                log::warn!("[NWK] No alternate router neighbor for MTOR failure to 0x{:04X}", failed_dest.get());
                return;
            };
            PendingNetworkStatus {
                // R22 sends the command toward the concentrator named by the
                // failed data frame's NWK destination.
                destination:        failed_dest,
                status_code:        NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE,
                // The payload names the source whose upstream path failed.
                failed_destination: frame_source,
                next_hop:           Some(next_hop),
            }
        } else {
            PendingNetworkStatus {
                destination:        frame_source,
                status_code:        NetworkStatusCommand::NO_ROUTE_AVAILABLE,
                failed_destination: failed_dest,
                next_hop:           None,
            }
        };
        if self.pending_route_errors.push(pending).is_err() {
            log::warn!("[NWK] Network Status queue full");
        }
    }

    /// Handle incoming Route Record.
    ///
    /// This is the concentrator end of the path every intermediate router
    /// appended itself to (see [`NwkLayer::relay_route_record`]). The record
    /// lists the relays in the order the frame travelled — closest to the
    /// originating device first — and this device sends in the opposite
    /// direction. That is already the source-route wire order: the relay
    /// closest to the destination is first and the relay closest to this
    /// concentrator is last. The source-route index starts at that last entry,
    /// while the regular routing-table next hop is the same last relay.
    #[cfg(feature = "router")]
    fn handle_route_record(&mut self, header: &NwkHeader, lqi: u8, payload: &[u8]) {
        #[cfg(not(feature = "host-passthrough"))]
        let _: u8 = lqi;
        let src = header.src_addr;
        if !self.can_route() {
            // A Route Record exists to fill a concentrator's source route
            // table, which only a routing device keeps.
            return;
        }
        let Some((&count, list)) = payload.split_first() else {
            log::warn!("[NWK] Malformed RouteRecord from 0x{:04X}", src.get());
            return;
        };

        let relay_count = usize::from(count);
        let Some(relays) = list.as_chunks::<2>().0.get(..relay_count) else {
            log::warn!(
                "[NWK] RouteRecord too short from 0x{:04X}: need {}, have {}",
                src.get(),
                relay_count.saturating_mul(2).saturating_add(1),
                payload.len()
            );
            return;
        };
        // A path longer than this device can store cannot be source-routed
        // over: keeping the first hops of it would send over a path whose tail
        // is missing. Refuse the record rather than install a truncated one.
        if relay_count > MAX_SOURCE_ROUTE_RELAYS {
            log::warn!(
                "[NWK] RouteRecord from 0x{:04X} lists {} relays, more than the {} \
                 this device can source-route over",
                src.get(),
                relay_count,
                MAX_SOURCE_ROUTE_RELAYS,
            );
            return;
        }

        // Parse the full relay list from the payload; it fits, as checked
        // above.
        let relay_list: Vec<ShortAddress, MAX_SOURCE_ROUTE_RELAYS> = relays
            .iter()
            .take(MAX_SOURCE_ROUTE_RELAYS)
            .map(|&pair| ShortAddress::new(u16::from_le_bytes(pair)))
            .collect();

        log::debug!(
            "[NWK] RouteRecord from 0x{:04X}: {} relays travelled {:?}",
            src.get(),
            relay_count,
            relay_list.as_slice(),
        );

        // Store the full relay path in the source route table (for concentrator
        // TX)
        self.source_route_table.insert(src, relay_list.as_slice());
        #[cfg(feature = "adaptive-policy")]
        self.note_route_record();
        host_event!(self.host_note_route_record(src, header.src_ieee, lqi, &relay_list));

        // Also update the regular routing table with the relay closest to us;
        // without relays the source is a direct neighbor.
        let first_hop = relay_list.last().copied().unwrap_or(src);
        if self.routing.update_route(src, first_hop, count).is_err() {
            log::warn!("[NWK] No routing-table capacity for Route Record source 0x{:04X}", src.get());
        }

        // R22 replaces source routes not only for the message source but also
        // for every intermediary relay. For each relay, the return path is the
        // suffix after that relay; an empty suffix means it is our direct
        // neighbor.
        let mut rest = relay_list.as_slice();
        while let Some((&relay, suffix)) = rest.split_first() {
            self.source_route_table.insert(relay, suffix);
            let next_hop = suffix.last().copied().unwrap_or(relay);
            if self.routing.update_route(relay, next_hop, suffix.len().saturating_cast()).is_err() {
                log::warn!("[NWK] No routing-table capacity for Route Record relay 0x{:04X}", relay.get());
            }
            rest = suffix;
        }
    }

    /// Handle incoming Route Reply (RREP) per R22 §3.6.3.5.3.
    ///
    /// `prev_hop` is the neighbour that transmitted the reply — the next hop
    /// of the route being installed — and `lqi` the quality it was heard
    /// with. A reply is only meaningful against the route discovery entry for
    /// its (originator, route request ID): one with no matching discovery is
    /// dropped, and one whose accumulated cost is no better than a reply
    /// already accepted for that discovery is dropped too. A relaying router
    /// carries the reply back to the neighbour it heard the best copy of the
    /// request from, adding its own link cost on the way.
    #[cfg(feature = "router")]
    fn handle_route_reply(&mut self, prev_hop: ShortAddress, lqi: u8, payload: &[u8]) {
        if !self.can_route() {
            // A Route Reply answers a Route Request, which only a router or the
            // coordinator originates (see `discover_route`), and it installs a
            // next hop into a routing table a non-routing build does not have.
            return;
        }
        let Some(rrep) = RouteReply::parse(payload) else {
            log::warn!("[NWK] Malformed RREP from 0x{:04X}", prev_hop.get());
            return;
        };

        let path_cost = rrep.path_cost.saturating_add(self.received_link_cost(prev_hop, lqi));

        log::debug!(
            "[NWK] RREP from 0x{:04X}: id={}, orig=0x{:04X}, resp=0x{:04X}, cost={}→{}",
            prev_hop.get(),
            rrep.route_request_id,
            rrep.originator.get(),
            rrep.responder.get(),
            rrep.path_cost,
            path_cost,
        );

        let Some(disc) = self.routing.find_discovery_for_mut(rrep.originator, rrep.route_request_id) else {
            log::debug!(
                "[NWK] RREP id={} for originator 0x{:04X} matches no discovery — dropped",
                rrep.route_request_id,
                rrep.originator.get(),
            );
            return;
        };
        if disc.destination != rrep.responder || path_cost >= disc.residual_cost {
            // A reply for another destination, or one no better than the reply
            // already accepted for this discovery.
            return;
        }
        disc.residual_cost = path_cost;
        let reply_hop = disc.sender;

        if self.routing.update_route(rrep.responder, prev_hop, path_cost).is_err() {
            log::warn!("[NWK] No routing-table capacity for 0x{:04X}", rrep.responder.get());
            return;
        }

        if rrep.originator == self.nib.network_address {
            log::info!(
                "[NWK] Route discovered to 0x{:04X} via 0x{:04X} (cost={})",
                rrep.responder.get(),
                prev_hop.get(),
                path_cost,
            );
        } else {
            // The discovery entry stays active until it times out, so a
            // better reply arriving later can still replace this one.
            let queued = self.pending_route_replies.push(PendingRouteReply {
                next_hop: reply_hop,
                originator: rrep.originator,
                responder: rrep.responder,
                path_cost,
                route_request_id: rrep.route_request_id,
            });
            if queued.is_err() {
                log::warn!("[NWK] Route Reply queue full — RREP toward 0x{:04X} dropped", rrep.originator.get());
                return;
            }
            log::debug!(
                "[NWK] Forwarding RREP toward originator 0x{:04X} via 0x{:04X} (cost={})",
                rrep.originator.get(),
                reply_hop.get(),
                path_cost,
            );
        }
    }

    /// Handle incoming Route Request (RREQ).
    ///
    /// `header` is the NWK header the request arrived with — for a request
    /// that has already crossed the mesh it still names the *originator*, not
    /// the neighbour that transmitted it. `prev_hop` is that neighbour, and it
    /// is the only address that may be installed as a next hop.
    ///
    /// Propagation forwards the originator's own broadcast: source address,
    /// sequence number and end-device-initiator bit are preserved, the radius
    /// is decremented, and only the RREQ path cost is updated. Re-originating
    /// the request with our address and a fresh sequence number would make it
    /// a new broadcast for every receiver's transaction record, so two routers
    /// would hand the same discovery back and forth without bound and the
    /// many-to-one next hops would form a cycle.
    #[cfg(feature = "router")]
    fn handle_route_request(&mut self, header: &NwkHeader, prev_hop: ShortAddress, lqi: u8, payload: &[u8]) {
        if !self.can_route() {
            // R22 §3.6.3.5.2: route discovery is a router and coordinator
            // procedure — a parent answers a route request on behalf of its end
            // device children. A device that cannot route has no route
            // discovery table to record the request in and no routing table to
            // install the result into, so it must not reply or propagate.
            return;
        }
        let originator = header.src_addr;
        let Some(rreq) = RouteRequest::parse(payload) else {
            log::warn!("[NWK] Malformed RREQ from 0x{:04X}", prev_hop.get());
            return;
        };

        let many_to_one_value = (rreq.command_options >> 3_u32) & 0x03;
        if many_to_one_value == 3 {
            log::warn!("[NWK] Reserved MTOR option 3 from 0x{:04X}", originator.get());
            return;
        }
        let concentrator_type = ConcentratorType::from_rreq_options(rreq.command_options);
        let is_many_to_one = concentrator_type.is_some();

        if is_many_to_one
            && (header.dst_addr != ShortAddress::new(0xFFFC)
                || rreq.dst_addr != ShortAddress::new(0xFFFC)
                || !is_unicast_address(originator))
        {
            log::warn!(
                "[NWK] Malformed MTOR RREQ from 0x{:04X}: nwk_dst=0x{:04X} payload_dst=0x{:04X}",
                originator.get(),
                header.dst_addr.get(),
                rreq.dst_addr.get(),
            );
            return;
        }

        // Cost of the path the request travelled to reach us: what the
        // previous hop advertised plus our link from it.
        //
        // R22 §3.6.3.1: the link cost is estimated from the LQI of this very
        // frame; once the previous hop has reported its view of the link in a
        // Link Status (outgoing cost != 0) the worse of the two directions is
        // used, so a many-to-one route — which is used in the *opposite*
        // direction — never prefers a link the neighbour cannot hear well.
        // A request from a neighbour that has not exchanged Link Status yet
        // (e.g. a concentrator's first MTORR after boot) is accepted with the
        // incoming estimate instead of leaving the router without any route
        // to the concentrator until its next advertisement.
        let forward_cost = rreq.path_cost.saturating_add(self.received_link_cost(prev_hop, lqi));

        log::debug!(
            "[NWK] RREQ orig=0x{:04X} via 0x{:04X}: id={}, dst=0x{:04X}, cost={}→{}, m2o={}",
            originator.get(),
            prev_hop.get(),
            rreq.route_request_id,
            rreq.dst_addr.get(),
            rreq.path_cost,
            forward_cost,
            is_many_to_one,
        );

        // One route discovery is identified by (originator, request ID) on
        // every hop it reaches. The broadcast transaction record cannot
        // distinguish alternate paths because all copies preserve the
        // originator's NWK sequence number. This record compares path cost and
        // immediate sender: R22 equal-cost alternate paths remain admissible,
        // while repeated MAC transmissions from one neighbor are suppressed.
        let improves =
            self.rreq_records.recorded_cost(originator, rreq.route_request_id).is_none_or(|best| forward_cost < best);
        if !self.rreq_records.admit(originator, rreq.route_request_id, prev_hop, forward_cost) {
            log::debug!(
                "[NWK] RREQ id={} from 0x{:04X} via 0x{:04X} is not admissible (cost={})",
                rreq.route_request_id,
                originator.get(),
                prev_hop.get(),
                forward_cost,
            );
            return;
        }

        let hop = RreqHop { previous: prev_hop, forward_cost, improves };
        match concentrator_type {
            Some(concentrator) => self.handle_many_to_one_request(header, &rreq, hop, concentrator),
            None => self.handle_standard_route_request(header, &rreq, hop),
        }
    }

    /// A frame that claims our own short address as its source: evidence of
    /// an address conflict, or a neighbour relaying our own broadcast. Either
    /// way the frame itself is dropped.
    fn handle_self_originated(
        &mut self,
        header: &NwkHeader,
        mac_payload: &[u8],
        header_len: usize,
        prev_hop: Option<ShortAddress>,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) {
        let Some((outcome, replay)) = self.detect_self_addressed_conflict(header, mac_payload, header_len) else {
            // A neighbour relaying our own broadcast is its passive
            // acknowledgement (R22 §3.6.5).
            #[cfg(feature = "router")]
            if is_nwk_broadcast(header.dst_addr)
                && let Some(hop) = prev_hop
            {
                self.note_broadcast_relay(header.src_addr, header.seq_number, hop);
            }
            #[cfg(not(feature = "router"))]
            let _: Option<ShortAddress> = prev_hop;
            log::debug!("[NWK] Dropping self-originated frame seq={}", header.seq_number);
            return;
        };
        if let Some(counter) = replay {
            if self.lifecycle_persistence_enabled {
                self.activate_received_network_key(counter.key_sequence);
                self.defer_incoming_replay(counter, NwkLifecyclePersistence::SecurityState);
            } else if !self.commit_incoming_replay(counter, replay_commit) {
                return;
            } else {
                self.activate_received_network_key(counter.key_sequence);
            }
        }
        self.record_command_outcome(outcome);
        log::debug!("[NWK] Dropping self-originated frame seq={}", header.seq_number);
    }

    /// Standard Route Request (R22 §3.6.3.5.2): answer it for this device or
    /// an end-device child, or record it and forward it.
    #[cfg(feature = "router")]
    fn handle_standard_route_request(&mut self, header: &NwkHeader, rreq: &RouteRequest, hop: RreqHop) {
        let originator = header.src_addr;
        let RreqHop { previous: prev_hop, forward_cost, improves } = hop;
        // Only the destination itself, or the parent of an end-device
        // destination, answers. A router that merely holds a (possibly stale)
        // route to the destination must keep flooding the request: replying
        // on the destination's behalf would make the originator trust a path
        // that nobody has confirmed end to end. Decided before the reverse
        // route below is installed, so a request naming its own originator as
        // the destination cannot be "answered" out of the entry this hop just
        // created for it.
        let answer = rreq.dst_addr == self.nib.network_address || self.is_end_device_child(rreq.dst_addr);

        // Reverse route toward the originator, used by later traffic to the
        // originator. The Route Reply itself retraces the discovery entry's
        // `sender`, not this route.
        if self.routing.update_route(originator, prev_hop, forward_cost).is_err() {
            log::warn!("[NWK] No routing-table capacity for the reverse route to 0x{:04X}", originator.get());
        }

        // Route discovery table entry for (originator, request ID). Admission
        // above already rejected a costlier copy, so this copy is the best (or
        // an equal-cost alternative) heard so far: its sender becomes the hop
        // a Route Reply returns through.
        let now = self.mac.monotonic_micros();
        let recorded = match self.routing.find_discovery_for_mut(originator, rreq.route_request_id) {
            Some(disc) => {
                disc.sender = prev_hop;
                disc.forward_cost = forward_cost;
                true
            },
            None => self
                .routing
                .add_discovery(RouteDiscovery {
                    request_id: rreq.route_request_id,
                    originator,
                    destination: rreq.dst_addr,
                    sender: prev_hop,
                    forward_cost,
                    residual_cost: 0xFF,
                    timestamp: now,
                    active: true,
                })
                .is_ok(),
        };

        if answer {
            // The responder is the destination of the request — this device,
            // or the end-device child it answers for. The reply starts with
            // cost 0; every hop on the way back adds its own link cost.
            let queued = self.pending_route_replies.push(PendingRouteReply {
                next_hop: prev_hop,
                originator,
                responder: rreq.dst_addr,
                path_cost: 0,
                route_request_id: rreq.route_request_id,
            });
            if queued.is_err() {
                log::warn!("[NWK] Route Reply queue full — RREQ id={} not answered", rreq.route_request_id);
                return;
            }
            log::info!(
                "[NWK] RREQ id={} for 0x{:04X} answered — RREP queued toward 0x{:04X}",
                rreq.route_request_id,
                rreq.dst_addr.get(),
                prev_hop.get(),
            );
        } else if recorded {
            self.queue_rreq_forward(header, rreq, forward_cost, improves);
        } else {
            // Without a discovery entry the Route Reply could not be carried
            // back through this device, so propagating the request would only
            // attract a reply that is dropped here.
            log::warn!(
                "[NWK] Route discovery table full — RREQ id={} from 0x{:04X} not propagated",
                rreq.route_request_id,
                originator.get(),
            );
            self.rreq_records.remove(originator, rreq.route_request_id);
        }
    }

    /// Decide what to do with a unicast that currently has no next hop.
    ///
    /// Routing devices start an AODV route discovery so a retry (APS
    /// retransmission or the next report) can succeed, and report
    /// [`NwkStatus::RouteDiscoveryFailed`] for this attempt — the frame is not
    /// buffered, so the request still fails rather than silently succeeding.
    /// End devices and non-routing builds keep the original error.
    #[cfg(feature = "router")]
    /// A frame whose sender learns its outcome end to end (`waiting`: its
    /// radius, NSDU and whether it asked for NWK security) waits for the
    /// discovery ([`crate::route_wait`]) and is confirmed as accepted, with
    /// handle 0: it has no NWK sequence number yet.
    async fn handle_unroutable_destination(
        &mut self,
        dst_addr: ShortAddress,
        discover_route: bool,
        status: NwkStatus,
        waiting: Option<(u8, &[u8], bool)>,
    ) -> Result<DataConfirm, NwkStatus> {
        if !discover_route || !is_unicast_address(dst_addr) || !self.can_route() {
            log::warn!("[NWK] No route to 0x{:04X}: {:?}", dst_addr.get(), status);
            return Err(status);
        }

        // A discovery a Route Reply already answered found a route that is
        // gone again: it is no reason to wait.
        if self.routing.retire_answered_discovery(self.nib.network_address, dst_addr) {
            log::debug!("[NWK] The route the last discovery for 0x{:04X} found is gone", dst_addr.get());
        }
        if self.routing.has_active_discovery(dst_addr) {
            log::debug!("[NWK] Route discovery already underway for 0x{:04X}", dst_addr.get());
        } else {
            match self.discover_route(dst_addr).await {
                Ok(request_id) => {
                    log::info!("[NWK] No route to 0x{:04X}; started discovery (id={})", dst_addr.get(), request_id);
                },
                Err(error) => {
                    log::warn!("[NWK] Route discovery for 0x{:04X} could not be started: {:?}", dst_addr.get(), error);
                    return Err(NwkStatus::RouteDiscoveryFailed);
                },
            }
        }
        if let Some((radius, payload, secured)) = waiting
            && self.park_for_route(dst_addr, radius, payload, secured)
        {
            return Ok(DataConfirm { nsdu_handle: 0, status: NwkStatus::Success });
        }
        Err(NwkStatus::RouteDiscoveryFailed)
    }

    /// R22 §3.6.3.3: a router asked to relay a unicast it has no route for
    /// initiates route discovery when the frame permits it; otherwise (or if
    /// discovery cannot start) it tells the originator with a Network Status
    /// "no route available" so the originator can repair the route itself.
    /// The frame is not buffered pending discovery; the originator's
    /// retransmission uses the repaired route.
    #[cfg(feature = "router")]
    async fn handle_unroutable_relay(&mut self, header: &NwkHeader) {
        let destination = header.dst_addr;
        if !is_unicast_address(destination) || header.src_addr == self.nib.network_address {
            return;
        }
        if header.frame_control.discover_route() != 0
            && (self.routing.has_active_discovery(destination) || self.discover_route(destination).await.is_ok())
        {
            return;
        }
        let pending = PendingNetworkStatus {
            destination:        header.src_addr,
            status_code:        NetworkStatusCommand::NO_ROUTE_AVAILABLE,
            failed_destination: destination,
            next_hop:           None,
        };
        if self.pending_route_errors.push(pending).is_err() {
            log::warn!("[NWK] Network Status queue full");
        }
    }

    /// MAC request carrying one NWK frame to `hop`, acknowledged unless it
    /// is a broadcast.
    pub(crate) const fn hop_request<'frame>(
        &self,
        hop: ShortAddress,
        frame: &'frame [u8],
        msdu_handle: u8,
    ) -> McpsDataRequest<'frame> {
        McpsDataRequest::new(
            MacAddress::Short(self.nib.pan_id, hop),
            msdu_handle,
            frame,
            AddressMode::Short,
            TxOptions::new().with_ack_tx(hop != ShortAddress::BROADCAST),
        )
    }

    /// The journal an admitted frame's replay floor belongs to, or `None`
    /// when it commits straight away.
    fn incoming_lifecycle_kind(
        &self,
        frame: &AdmittedFrame,
        payload: &NwkPayload<'_>,
        conflict_outcome: Option<NwkCommandOutcome>,
    ) -> Option<NwkLifecyclePersistence> {
        if !self.lifecycle_persistence_enabled {
            return None;
        }
        conflict_outcome
            .map(conflict_persistence)
            .or_else(|| {
                (frame.for_us && frame.command)
                    .then(|| {
                        self.classify_lifecycle_command(
                            frame.header.src_addr,
                            frame.header.dst_addr,
                            payload.as_slice(),
                        )
                    })
                    .flatten()
            })
            .or_else(|| (frame.for_us && !frame.command).then_some(NwkLifecyclePersistence::LocalData))
            .or_else(|| self.security.activation_pending().then_some(NwkLifecyclePersistence::SecurityState))
    }

    /// Admission check for an incoming NWK frame counter, before MIC
    /// verification.
    ///
    /// A router may evict only stale floors of sources other than its parent
    /// and children, and outside a rejoin also keeps room for the parent and
    /// children that have no floor yet (a rejoin admits its new parent
    /// without that reservation). An end device keeps one slot for its
    /// parent — `rejoin_parent` during a secure rejoin, else the current
    /// parent — which may also replace the oldest other floor of a full
    /// table; other new sources need a free slot beyond that reservation.
    pub(crate) fn incoming_replay_admission(
        &self,
        source: IeeeAddress,
        key_sequence: u8,
        counter: u32,
        rejoin_parent: Option<&IeeeAddress>,
    ) -> ReplayAdmission {
        #[cfg(feature = "router")]
        {
            self.security.check_frame_counter_reserving(
                &source,
                key_sequence,
                counter,
                || {
                    if rejoin_parent.is_none() { self.replay_slots_reserved_for(source, key_sequence) } else { 0 }
                },
                |protected| replay_protected(&self.neighbors, *protected),
            )
        }
        #[cfg(not(feature = "router"))]
        {
            let parent = rejoin_parent.or_else(|| self.neighbors.parent().map(|entry| &entry.ieee_address));
            self.security.replay_admission(&source, key_sequence, counter, parent)
        }
    }

    /// Whether `addr` is one of this device's end-device children, for which
    /// it answers route requests (R22 §3.6.3.5.2).
    #[cfg(feature = "router")]
    fn is_end_device_child(&self, addr: ShortAddress) -> bool {
        self.neighbors.find_by_short(addr).is_some_and(|n| {
            n.device_type == neighbor::DeviceType::EndDevice
                && matches!(n.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        })
    }

    /// Whether `src` is this device's parent. Only a unicast parent counts:
    /// a coordinator, or a router whose parent left, has none (0xFFFF), so a
    /// Leave indication with that source address cannot end its membership.
    const fn is_parent(&self, src: ShortAddress) -> bool {
        is_unicast_address(self.nib.parent_address) && src == self.nib.parent_address
    }

    /// Whether `addr` is a child of ours that sleeps, and therefore can only
    /// be reached through indirect (polled) delivery.
    ///
    /// [`crate::neighbor::Entry::new_from_annce`] leaves
    /// `rx_on_when_idle` false for every device that merely announced itself,
    /// so that flag alone would classify arbitrary siblings and unknown
    /// announced neighbours as sleepy children. Only a device that joined
    /// through us — where the capability information came from its own
    /// Association Request — is treated as one; everything else is relayed
    /// directly.
    #[cfg(feature = "router")]
    fn is_sleepy_child(&self, addr: ShortAddress) -> bool {
        self.neighbors.find_by_short(addr).is_some_and(|neighbor| {
            !neighbor.rx_on_when_idle
                && matches!(neighbor.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        })
    }

    /// Whether a Leave *request* from `src` to `dst` may remove this device.
    ///
    /// R22 §3.6.1.10.3.1: a coordinator ignores Leave requests, as does any
    /// device for a broadcast one, so the request must be unicast to us. An
    /// end device accepts it only from its parent. A router may accept it
    /// without regard to the relationship; this stack narrows that to the
    /// parent it joined through or the coordinator, which is the Trust
    /// Center of a centralized network. The parent counts only while it is
    /// a unicast address: a router whose parent left has none.
    const fn leave_request_authorized(&self, src: ShortAddress, dst: ShortAddress) -> bool {
        if self.device_type == DeviceType::Coordinator || dst != self.nib.network_address {
            return false;
        }
        let parent = self.nib.parent_address;
        (is_unicast_address(parent) && src == parent)
            || (self.device_type == DeviceType::Router && src == ShortAddress::COORDINATOR)
    }

    /// Send NWK data to a destination address.
    ///
    /// This is the primary data service used by the APS layer above.
    /// It builds a NWK frame, determines the MAC next-hop, and sends via MAC.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] when not joined, a routing status when
    /// no route exists (a route discovery may have been started for the next
    /// frame), a security or framing status when the frame cannot be built,
    /// and [`NwkStatus::RouteError`] when the MAC could not send it.
    ///
    /// The confirm is the first transmission's: a unicast its next hop did
    /// not acknowledge fails at once, as its sender may need to know (a
    /// host's unicast without an APS ACK). See
    /// [`Self::nlde_data_request_retrying`] for one that may wait in the
    /// NWK retry queue.
    #[inline]
    pub async fn nlde_data_request(
        &mut self,
        dst_addr: ShortAddress,
        radius: u8,
        payload: &[u8],
        security_enable: bool,
        discover_route: bool,
    ) -> Result<DataConfirm, NwkStatus> {
        self.nlde_data_request_tagged(dst_addr, radius, payload, security_enable, discover_route, Delivery {
            kind:     IndirectFrameKind::Data,
            retrying: false,
        })
        .await
    }

    /// [`Self::nlde_data_request`] for a frame whose sender learns its
    /// outcome end to end (an APS ACK it waits for): a unicast its next hop
    /// did not acknowledge may wait in the NWK retry queue
    /// (module `retry`) and is confirmed as accepted, as a frame queued
    /// for a sleepy child is. A router image has no retry
    /// queue: there it is [`Self::nlde_data_request`].
    ///
    /// # Errors
    ///
    /// See [`nlde_data_request`](Self::nlde_data_request).
    #[inline]
    pub async fn nlde_data_request_retrying(
        &mut self,
        dst_addr: ShortAddress,
        radius: u8,
        payload: &[u8],
        security_enable: bool,
        discover_route: bool,
    ) -> Result<DataConfirm, NwkStatus> {
        self.nlde_data_request_tagged(dst_addr, radius, payload, security_enable, discover_route, Delivery {
            kind:     IndirectFrameKind::Data,
            retrying: true,
        })
        .await
    }

    /// NLDE-DATA.request delivered as `delivery` says: the indirect-queue
    /// kind of a frame for a sleepy child, and whether a failed unicast may
    /// wait in the NWK retry queue.
    ///
    /// # Errors
    ///
    /// See [`nlde_data_request`](Self::nlde_data_request).
    async fn nlde_data_request_tagged(
        &mut self,
        dst_addr: ShortAddress,
        radius: u8,
        payload: &[u8],
        security_enable: bool,
        discover_route: bool,
        delivery: Delivery,
    ) -> Result<DataConfirm, NwkStatus> {
        // Consume the one-shot alias first so it can never leak into a later
        // frame, whatever path this request takes. A Green Power alias frame
        // never waits in the retry queue.
        #[cfg(feature = "green-power")]
        let alias = self.tx_alias.take();
        #[cfg(feature = "green-power")]
        let retrying = delivery.retrying && alias.is_none();
        #[cfg(not(feature = "green-power"))]
        let retrying = delivery.retrying;
        #[cfg(not(feature = "router"))]
        let _: (IndirectFrameKind, bool) = (delivery.kind, retrying);
        self.check_data_request(dst_addr, payload.len(), security_enable)?;

        // A concentrator sends over the path a Route Record established, when
        // it has one. Zigbee stores the relay closest to the destination
        // first and the relay closest to this originator last. Therefore the
        // source route starts at `relay_count - 1` and each relay decrements
        // the index as the frame approaches the destination
        // (see [`process_source_route`]).
        //
        // A destination with no relays between us and it is sent to directly:
        // attaching an empty subframe would put a relay count of zero on air
        // and force every receiver to fall back to its routing table anyway.
        #[cfg(feature = "router")]
        let source_route_subframe = self.source_route_to(dst_addr, payload.len(), security_enable);
        #[cfg(not(feature = "router"))]
        let source_route_subframe = None;
        let has_source_route = source_route_subframe.is_some();

        // Resolve the MAC next hop before allocating a sequence number or a
        // durably reserved security frame counter: a frame that cannot be
        // routed must not consume counter space that can never be reused.
        //
        // A source-routed frame goes to the relay named by its initial index;
        // only a frame without one consults the routing table, and only that
        // frame can therefore be unroutable.
        #[cfg(feature = "router")]
        let next_hop = match source_route_subframe
            .as_ref()
            .and_then(|route| route.relay_list.get(usize::from(route.relay_index)).copied())
        {
            Some(first_relay) => first_relay,
            None => match self.resolve_next_hop(dst_addr) {
                Ok(hop) => hop,
                Err(status) => {
                    let waiting = retrying.then_some((radius, payload, security_enable));
                    return self.handle_unroutable_destination(dst_addr, discover_route, status, waiting).await;
                },
            },
        };
        #[cfg(not(feature = "router"))]
        let next_hop = self.resolve_next_hop(dst_addr)?;

        #[cfg(feature = "router")]
        self.prepare_data_route(dst_addr, next_hop, discover_route, has_source_route).await?;

        #[cfg(not(feature = "green-power"))]
        let (seq, src_addr) = (self.nib.next_seq(), self.nib.network_address);
        #[cfg(feature = "green-power")]
        let (seq, src_addr) = self.data_frame_source(alias);

        // Build NWK header
        // Note: multicast flag is ONLY for group-addressed frames (via APS
        // group delivery). The defined broadcast addresses must NOT set the
        // multicast flag. End devices suppress route discovery (parent handles
        // routing).

        #[cfg(feature = "router")]
        let discover = u8::from(discover_route && self.device_type != DeviceType::EndDevice);
        #[cfg(not(feature = "router"))]
        let discover = {
            let _: bool = discover_route;
            0
        };
        let header = NwkHeader {
            frame_control: NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Data))
                .with_protocol_version(0x02)
                .with_discover_route(discover)
                .with_security(security_enable && self.nib.security_enabled)
                .with_source_route(has_source_route),
            // The end device initiator flag stays clear: that maximises
            // compatibility with older stacks.
            dst_addr,
            src_addr,
            radius,
            seq_number: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_control: None,
            source_route: source_route_subframe,
        };

        // Serialize the frame, applying NWK security when the header asks for
        // it. The shared builder owns key selection, the durable frame-counter
        // reservation and CCM* so this path cannot drift from the command and
        // relay paths.
        let mut nwk_buf = [0_u8; MAX_NWK_FRAME];
        let total_len = self.build_nwk_frame(&header, payload, &mut nwk_buf)?;
        let frame = nwk_buf.get(..total_len).ok_or(NwkStatus::FrameTooLong)?;

        // Locally originated traffic uses the same bounded indirect queue as
        // relayed traffic when its final destination is our sleepy child.
        #[cfg(feature = "router")]
        if !has_source_route && next_hop == dst_addr && self.is_sleepy_child(next_hop) {
            self.enqueue_tagged_indirect_for_child(next_hop, frame, delivery.kind)?;
            return Ok(DataConfirm { nsdu_handle: seq, status: NwkStatus::Success });
        }

        log::info!(
            "[NWK TX] dst=0x{:04X} next_hop=0x{:04X} sec={} len={} hdr={:02X?}",
            dst_addr.get(),
            next_hop.get(),
            header.frame_control.security(),
            total_len,
            frame.get(..8).unwrap_or(frame),
        );
        // Send via MAC. A unicast whose sender learns its outcome end to end
        // may wait in the retry queue.
        #[cfg(feature = "router")]
        let parkable = retrying.then_some((&header, payload));
        #[cfg(feature = "router")]
        let Some((mac_result, _)) = self.send_hop(dst_addr, next_hop, frame, seq, !has_source_route, parkable).await
        else {
            return Ok(DataConfirm { nsdu_handle: seq, status: NwkStatus::Success });
        };
        #[cfg(not(feature = "router"))]
        let mac_result = {
            let request = self.hop_request(next_hop, frame, seq);
            self.mac.mcps_data(request).await
        };

        // An alias source (GP 1.1 A.3.6.3.3) escapes the own-source receive
        // filter. Recording the transaction makes a neighbour's relay of it a
        // BTT duplicate, i.e. its passive acknowledgement, instead of a new
        // broadcast we would deliver and relay again.
        #[cfg(all(feature = "router", feature = "green-power"))]
        if alias.is_some() && mac_result.is_ok() && next_hop == ShortAddress::BROADCAST {
            self.record_alias_broadcast(header.src_addr, seq);
        }
        #[cfg(feature = "router")]
        self.settle_local_transmission(&header, frame, next_hop, mac_result.is_ok());

        if let Err(error) = mac_result {
            log::warn!("[NWK TX] MAC send failed: {error:?}");
            return Err(NwkStatus::RouteError);
        }
        Ok(DataConfirm { nsdu_handle: seq, status: NwkStatus::Success })
    }

    /// `result` is a MAC result reduced to `Result<(), MacError>`: it is
    /// `Copy`, so it does not keep a confirm alive across the retry's await.
    ///
    /// After a `NoAck` from `failed_hop`, mark the link as failed
    /// ([`Self::note_link_failure`], R22 §3.6.3.7) and name the
    /// routing-table alternative that should carry the same NWK frame once.
    /// The NWK header does not name the MAC next hop, so a secured frame is
    /// resent unchanged without another security counter.
    #[cfg(feature = "router")]
    pub(crate) fn noack_alternate(
        &mut self,
        result: Result<(), MacError>,
        destination: ShortAddress,
        failed_hop: ShortAddress,
    ) -> Option<ShortAddress> {
        if result != Err(MacError::NoAck) {
            return None;
        }
        let alternate = self.note_link_failure(destination, failed_hop)?;
        log::info!("[NWK TX] dst=0x{:04X} retry via 0x{:04X}", destination.get(), alternate.get());
        Some(alternate)
    }

    /// Credit an authenticated frame to its sender: a child proving it holds
    /// the network key, a provisional parent link, an end-device keepalive.
    fn note_authenticated_sender(&mut self, frame: &AdmittedFrame, security_source: Option<IeeeAddress>) {
        let src = frame.header.src_addr;
        #[cfg(feature = "router")]
        if let Some(source) = security_source
            && self.find_ieee_by_short(src) == Some(source)
            && self.authorize_child(src)
        {
            log::info!("[NWK] Child 0x{:04X} proved possession of the network key", src.get());
        }
        if self.nib.parent_link_provisional
            && src == self.nib.parent_address
            && frame.heard_from_source()
            && let Some(source) = security_source
        {
            let known_parent = self.find_ieee_by_short(src);
            if known_parent.is_none_or(|known| known == source) {
                if known_parent.is_none() {
                    self.update_neighbor_address(src, source);
                }
                self.nib.parent_link_provisional = false;
                log::info!("[NWK] Parent 0x{:04X} proved possession of the active network key", src.get());
            }
        }
        // R22 secured-traffic keepalive: an authenticated frame from an
        // attached end-device child refreshes its End Device Timeout deadline.
        // Runs after `authorize_child` so a frame that both authenticates and
        // keeps alive is credited once, and before the relay branch so a
        // child's data relayed on to the coordinator still counts.
        #[cfg(feature = "router")]
        if let Some(source) = security_source {
            self.refresh_child_keepalive_secured(src, source);
        }
    }

    /// Record `by` relaying the broadcast (`src`, `seq`) as its passive
    /// acknowledgement (R22 §3.6.5).
    ///
    /// Once every router neighbour has been heard, a broadcast that has
    /// already made its mandatory first transmission owes no retransmission,
    /// so its schedule entry is released at once instead of at the end of the
    /// passive-acknowledgement window. A relay still waiting out its jitter
    /// keeps its entry, and Route Request forwards keep their fixed
    /// `nwkcRREQRetries` copies.
    #[cfg(feature = "router")]
    fn note_broadcast_relay(&mut self, src: ShortAddress, seq: u8, by: ShortAddress) {
        self.broadcast_tx.note_relay(src, seq, by);
        if let Some(index) = self
            .broadcast_tx
            .entries
            .iter()
            .position(|entry| entry.src == src && entry.seq == seq && entry.sent && !entry.rreq)
            && let Some(entry) = self.broadcast_tx.entries.get(index)
            && self.all_router_neighbors_heard(&entry.heard)
        {
            self.broadcast_tx.entries.swap_remove(index);
        }
    }

    /// Record a unicast the MAC could not deliver to `failed_hop` after
    /// exhausting its own retries, and return another next hop for
    /// `destination`, if the routing table has one.
    ///
    /// R22 §3.6.3.7 requires a per-neighbor failure count and leaves the
    /// scheme to the implementer; one exhausted MAC retry sequence classifies
    /// the outgoing link as failed. The penalty clears the neighbor's
    /// outgoing cost (R22 Table 3-63: `0` = no outgoing cost available), so
    /// [`Self::resolve_next_hop`] stops preferring the link until the
    /// neighbor's next Link Status reports that it hears us again
    /// (§3.6.3.4.2). Children are reached only directly and keep their entry.
    ///
    /// A normal routing-table entry whose next hop failed is removed, as a
    /// relay does and as §3.6.3.7.1 has a router do on a link-failure
    /// Network Status; otherwise an originated frame would keep a dead next
    /// hop Active forever. Many-to-one routes keep their own failure path.
    #[cfg(feature = "router")]
    pub(crate) fn note_link_failure(
        &mut self,
        destination: ShortAddress,
        failed_hop: ShortAddress,
    ) -> Option<ShortAddress> {
        if self.routing.get_entry(destination).is_some_and(|route| route.next_hop == failed_hop && !route.many_to_one) {
            self.routing.remove(destination);
        }
        // An end-device child is only ever reached through us, so a NoAck
        // says nothing about the link; its End Device Timeout governs it. A
        // router child loses the presumption its association gave it.
        if let Some(neighbor) = self.neighbors.find_by_short_mut(failed_hop)
            && (neighbor.is_router()
                || !matches!(neighbor.relationship, Relationship::Child | Relationship::UnauthenticatedChild))
        {
            neighbor.awaiting_link_status = false;
            log::warn!("[NWK] Link to 0x{:04X} failed; ignoring it until its next Link Status", failed_hop.get());
            neighbor.outgoing_cost = 0;
        }
        let other = |hop: &ShortAddress| *hop != failed_hop;
        self.routing.next_hop(destination).filter(other).or_else(|| self.toward_root(destination).filter(other))
    }

    /// Refresh (or learn) the neighbour that transmitted an authenticated
    /// frame (R22 §3.6.1.5, §3.6.3.1).
    ///
    /// An existing entry folds the frame's LQI into its average and has its
    /// age reset. An unknown transmitter is only added when it is provably a
    /// router: it relayed or rebroadcast the frame (MAC source differs from
    /// the NWK source — only routers forward), or the frame is a Link Status,
    /// Route Request or Route Reply, which only routers send. Its IEEE
    /// address must be authenticated: NWK security is hop by hop, so the
    /// auxiliary header names the transmitter; on an unsecured network only
    /// a directly sent frame's source IEEE address can name it. A known IEEE
    /// address heard from another short address has moved there: it goes
    /// through [`crate::NwkLayer::update_address_map`], exactly like a
    /// `Device_annce`.
    #[cfg(feature = "router")]
    #[inline(never)]
    fn observe_transmitting_neighbor(
        &mut self,
        header: &NwkHeader,
        hop: ShortAddress,
        lqi: u8,
        security_source: Option<IeeeAddress>,
        command_id: Option<u8>,
    ) {
        if !self.can_route() || !is_unicast_address(hop) || hop == self.nib.network_address {
            return;
        }
        if let Some(entry) = self.neighbors.find_by_short_mut(hop) {
            if security_source.is_none_or(|ieee| ieee == entry.ieee_address) {
                entry.observe_frame(lqi);
                entry.age = 0;
            }
            return;
        }
        let direct = hop == header.src_addr;
        let router_command = matches!(
            command_id.and_then(NwkCommandId::from_u8),
            Some(NwkCommandId::LinkStatus | NwkCommandId::RouteRequest | NwkCommandId::RouteReply)
        );
        if direct && !router_command {
            return;
        }
        let ieee = match security_source {
            Some(ieee) => ieee,
            None if !self.nib.security_enabled && direct => match header.src_ieee {
                Some(ieee) => ieee,
                None => return,
            },
            None => return,
        };
        if ieee == [0; 8] || ieee == [0xFF; 8] || ieee == self.nib.ieee_address {
            return;
        }
        if self.neighbors.find_by_ieee(&ieee).is_some() {
            // The authenticated transmitter now uses `hop`: the same IEEE
            // address announced there (R22 §2.4.3.1.11), so a missed
            // Device_annce does not leave a moved router behind.
            self.update_address_map(hop, ieee);
            if self.neighbors.find_by_ieee(&ieee).is_some() {
                return;
            }
        }
        let mut entry = neighbor::Entry::new_from_annce(hop, ieee);
        entry.device_type = if hop == ShortAddress::COORDINATOR {
            neighbor::DeviceType::Coordinator
        } else {
            neighbor::DeviceType::Router
        };
        entry.rx_on_when_idle = true;
        entry.relationship = Relationship::Sibling;
        entry.observe_frame(lqi);
        if self.neighbors.add_or_update(entry).is_ok() {
            log::debug!("[NWK] Learned router neighbor 0x{:04X}", hop.get());
        }
    }

    /// Whether our parent's Leave *indication* ends our own membership.
    ///
    /// R22 §3.6.1.10.3: an end device whose parent left must find a new
    /// parent. A router does not depend on the device it joined through and
    /// leaves only when that parent also removed its children; otherwise it
    /// just forgets the departed neighbour.
    const fn parent_leave_ends_membership(&self, remove_children: bool) -> bool {
        self.device_type == DeviceType::EndDevice || remove_children
    }

    /// Verified replay floor waiting for its owning journal.
    ///
    /// Activated local data is exposed as `SecurityState` so an upper-layer
    /// ordinary-data fast path cannot commit replay before the key snapshot.
    /// Internally it remains reclassifiable (e.g. a child Parent Announce).
    #[inline]
    pub const fn pending_lifecycle_replay(&self) -> Option<(NwkReplayCounter, NwkLifecyclePersistence)> {
        match self.pending_lifecycle_replay {
            Some((replay, NwkLifecyclePersistence::LocalData)) if self.security.activation_pending() => {
                Some((replay, NwkLifecyclePersistence::SecurityState))
            },
            pending => pending,
        }
    }

    /// Route work a data frame toward `dst_addr` owes before it reserves its
    /// security counter: a route discovery alongside an unconfirmed direct
    /// hop, and the Route Record a concentrator asked for.
    ///
    /// # Errors
    ///
    /// The status of a Route Record that could not be sent.
    #[cfg(feature = "router")]
    async fn prepare_data_route(
        &mut self,
        dst_addr: ShortAddress,
        next_hop: ShortAddress,
        discover_route: bool,
        has_source_route: bool,
    ) -> Result<(), NwkStatus> {
        // R22 §3.6.3.3: no routing-table entry backs a best-effort direct hop
        // (a weak, one-way, unreported or failed link), so this frame takes
        // it while route discovery looks for a usable path for the following
        // ones. The RREQ goes first, before this frame reserves its security
        // counter, so counters reach the air in order. After a NoAck without
        // an alternative the penalised link is unconfirmed, so the next frame
        // to this destination starts the discovery.
        if !has_source_route
            && discover_route
            && self.direct_hop_unconfirmed(dst_addr, next_hop)
            && let Err(status) = self.handle_unroutable_destination(dst_addr, true, NwkStatus::RouteError, None).await
        {
            log::debug!("[NWK] Direct hop to 0x{:04X} taken while discovery runs: {:?}", dst_addr.get(), status);
        }

        // Auto Route Record: if the destination route requires one, transmit
        // it before reserving the data frame's security counter. Receivers
        // commit replay counters in transmission order, so building data
        // first would assign it N, send the Route Record as N+1, then have the
        // next hop reject the later data frame N as a replay.
        if is_unicast_address(dst_addr)
            && self.routing.get_entry(dst_addr).is_some_and(|route| route.route_record_required)
        {
            log::debug!("[NWK] Sending Route Record to concentrator 0x{:04X}", dst_addr.get());
            if let Err(status) = self.send_route_record(dst_addr, &[]).await {
                self.routing.remove(dst_addr);
                return Err(status);
            }
            self.routing.clear_route_record_required(dst_addr);
        }
        Ok(())
    }

    /// Process incoming MAC data indication as a NWK frame.
    ///
    /// Parses the NWK header, authenticates the frame, and then either:
    /// - Delivers to the upper layer (if destined for us)
    /// - Handles it internally (NWK commands, optionally recording a lifecycle
    ///   outcome for
    ///   [`take_command_outcome`](crate::NwkLayer::take_command_outcome))
    /// - Relays the frame when we are a joined routing device: unicasts, NWK
    ///   Data broadcasts, and the R22 broadcast-command set that is relayed
    ///   unchanged (`NetworkStatus`, `NetworkReport`, and `NetworkUpdate`).
    ///   Commands with hop-specific semantics remain owned by their handlers.
    ///
    /// The pending command outcome is cleared on entry and set only by the
    /// frame being processed, so a stale outcome can never be observed after a
    /// later, unrelated frame.
    ///
    /// A secured frame is decrypted and MIC-checked *before* it is recorded in
    /// the broadcast transaction record, before any routing command takes
    /// effect and before it is relayed, and its incoming frame counter is
    /// committed exactly once. A broadcast that is both rebroadcast and
    /// delivered locally is therefore authenticated a single time.
    ///
    /// Two admission checks run ahead of all of that, on the header alone:
    /// a frame whose type is neither Data nor Command (Inter-PAN, reserved)
    /// is dropped, and on a secured network so is every unsecured NWK frame.
    /// None of them can reach the BTR, the relay path, a command handler or
    /// APS. The exceptions are a router-local unsecured Rejoin Request and,
    /// before any network key is active, a unicast APS command frame (the
    /// pre-key Transport-Key).
    #[inline]
    pub async fn process_incoming_nwk_frame<'frame>(
        &mut self,
        mac_payload: &'frame [u8],
        lqi: u8,
    ) -> Option<NwkIndication<'frame>> {
        let mut volatile_commit = |_| true;
        self.process_incoming_nwk_frame_from_with_replay_commit(mac_payload, lqi, None, &mut volatile_commit).await
    }

    /// Process an incoming NWK frame, naming the MAC device it arrived from.
    ///
    /// Identical to [`process_incoming_nwk_frame`](Self::process_incoming_nwk_frame)
    /// except that `prev_hop` carries the short address of the *immediate*
    /// transmitter (`McpsDataIndication::src_address`). Routing state is
    /// hop-by-hop: a Route Request keeps the originator in its NWK header all
    /// the way across the mesh, so the only address that may be installed as a
    /// next hop is the neighbour the frame was actually received from. A
    /// caller that cannot name it passes `None`, and the NWK source address is
    /// used instead — correct for a single-hop frame, and the behaviour of the
    /// two-argument entry point.
    #[inline]
    pub async fn process_incoming_nwk_frame_from<'frame>(
        &mut self,
        mac_payload: &'frame [u8],
        lqi: u8,
        prev_hop: Option<ShortAddress>,
    ) -> Option<NwkIndication<'frame>> {
        let mut volatile_commit = |_| true;
        self.process_incoming_nwk_frame_from_with_replay_commit(mac_payload, lqi, prev_hop, &mut volatile_commit).await
    }

    /// Process one NWK frame with durable incoming replay ordering.
    ///
    /// Lifecycle mutations (including newer-key activation) defer their floor
    /// and relay until `complete_lifecycle_persistence`; other secured frames
    /// commit through the hook before relay, handling or local delivery.
    ///
    /// The commit hook is *type-erased*: this is the largest function in the
    /// receive path, and a generic parameter gives every distinct caller
    /// closure its own full copy of it (plus its own `aps_decrypt_incoming`).
    /// Receiving a frame is not latency-critical at the granularity of one
    /// indirect call per verified counter.
    #[inline]
    #[cfg_attr(
        not(feature = "router"),
        expect(
            clippy::unused_async,
            clippy::unused_async_trait_impl,
            reason = "with the router feature it awaits the unicast relay"
        )
    )]
    pub async fn process_incoming_nwk_frame_from_with_replay_commit<'frame>(
        &mut self,
        mac_payload: &'frame [u8],
        lqi: u8,
        prev_hop: Option<ShortAddress>,
        replay_commit: &mut dyn FnMut(NwkReplayCounter) -> bool,
    ) -> Option<NwkIndication<'frame>> {
        if !self.begin_incoming_frame() {
            return None;
        }

        // Parse NWK header
        let (header, consumed) = NwkHeader::parse(mac_payload)?;

        // Never accept or relay a frame we originated: a neighbour's
        // rebroadcast of our own broadcast would otherwise be delivered to the
        // upper layer and rebroadcast again by us.
        //
        // A frame that carries our short address but somebody else's identity
        // is not ours at all: it is the R22 §3.6.1.9.2 evidence of an address
        // conflict on `nwkNetworkAddress`, checked here — the only point where
        // such a frame is still in hand — before the frame is dropped.
        if header.src_addr == self.nib.network_address {
            self.handle_self_originated(&header, mac_payload, consumed, prev_hop, replay_commit);
            return None;
        }

        let frame = self.admit_by_header(header, mac_payload, consumed, prev_hop)?;
        let src = frame.header.src_addr;

        // ── Authentication first ──
        // The NWK header is CCM* additional authenticated data. Nothing may
        // record, mutate, relay or act on a secured frame before its MIC has
        // been verified, and the relay path below re-secures the frame with
        // our own key material rather than replaying the original ciphertext.
        let payload = if frame.header.frame_control.security() {
            NwkPayload {
                authenticated: Some(self.authenticate_incoming(mac_payload, consumed, src)?),
                plain:         &[],
            }
        } else {
            NwkPayload { authenticated: None, plain: mac_payload.get(consumed..)? }
        };
        // A network without NWK security has no stronger evidence to offer, so
        // its plaintext headers are all the identity there is.
        self.rx_frame.authenticated = !self.nib.security_enabled || payload.security_source().is_some();

        // ── R22 §3.6.1.9.2 address conflict detection ──
        // Runs on the authenticated frame only (see above) and records what it
        // finds as a command outcome for the runtime: resolving a conflict is
        // asynchronous work. Kept in one out-of-line helper so the receive
        // future itself does not grow.
        let conflict_outcome = self.detect_frame_address_conflict(
            &frame.header,
            frame.for_us && !frame.broadcast,
            frame.heard_from_source(),
            payload.security_source(),
        );

        #[cfg(feature = "router")]
        let routing = self.route_incoming(&frame, &payload, lqi)?;

        // BTR admission has succeeded. Adoption must precede classification so
        // even an otherwise ordinary command or non-local relay acquires the
        // security-snapshot barrier. Authentication alone never commits replay.
        if self.lifecycle_persistence_enabled
            && let Some(replay) = payload.replay()
        {
            self.activate_received_network_key(replay.key_sequence);
        }
        let lifecycle_kind = self.incoming_lifecycle_kind(&frame, &payload, conflict_outcome);

        if let Some(replay) = payload.replay() {
            if let Some(kind) = lifecycle_kind {
                self.defer_incoming_replay(replay, kind);
                #[cfg(feature = "router")]
                self.defer_lifecycle_relay(&frame, &payload, &routing);
            } else if !self.commit_incoming_replay(replay, replay_commit) {
                return None;
            } else {
                self.activate_received_network_key(replay.key_sequence);
            }
        }

        #[cfg(feature = "router")]
        if routing.records_broadcast && lifecycle_kind.is_none() && !self.btr.record(src, frame.header.seq_number) {
            log::debug!(
                "[NWK] Broadcast transaction table full — src=0x{:04X} seq={} not recorded",
                src.get(),
                frame.header.seq_number
            );
        }

        if let Some(outcome) = conflict_outcome {
            self.record_command_outcome(outcome);
            if !frame.command {
                return None;
            }
        }

        self.note_authenticated_sender(&frame, payload.security_source());
        #[cfg(feature = "router")]
        {
            self.rx_frame.secured_origin = self.secured_origin(&frame, payload.replay());
        };

        #[cfg(feature = "router")]
        self.relay_incoming(&frame, &payload, &routing, payload.replay().is_some() && lifecycle_kind.is_some()).await;
        if !frame.for_us {
            return None;
        }

        // NWK command frames are handled internally, not passed to APS. A
        // command never produces an NLDE-DATA indication; a lifecycle outcome
        // is parked for the caller to collect with `take_command_outcome`.
        if frame.command {
            // Hop-by-hop routing state is installed against the neighbour the
            // frame was received from, not against the NWK source, which for a
            // propagated Route Request is still the original originator many
            // hops away. Without a MAC source the frame can only have come
            // from its NWK source.
            let previous_hop =
                prev_hop.filter(|hop| is_unicast_address(*hop) && *hop != self.nib.network_address).unwrap_or(src);
            if let Some(outcome) = self.dispatch_nwk_command(
                &frame.header,
                previous_hop,
                lqi,
                frame.header.frame_control.security(),
                payload.security_source(),
                payload.as_slice(),
            ) {
                self.record_command_outcome(outcome);
            }
            return None;
        }

        Some(payload.into_indication(&frame.header, lqi))
    }

    /// Queue the originator's Route Request for one more hop.
    ///
    /// Refused for a device that may not forward at all, and for a request
    /// whose radius is exhausted: a frame received with radius 1 has reached
    /// the last hop the originator allowed, so forwarding it with radius 0
    /// would extend the flood past its bound.
    ///
    /// One discovery holds at most one forward. `improves` is whether this
    /// copy is cheaper than every copy admitted before it:
    ///
    /// * A cheaper copy discards the forward still queued, waiting out its
    ///   jitter or owing retries, and takes its place (R22 §3.6.3.5.2 "may
    ///   choose to discard route request command frames awaiting retransmission
    ///   ... with a lower path cost").
    /// * An equal-cost copy from another neighbour while a forward is still
    ///   pending would put the same originator header, sequence number and path
    ///   cost on air again: the pending forward already is that broadcast.
    ///   Receivers that heard it hold this router as an accepted sender at that
    ///   cost and would drop the repeat. The discovery entry has already
    ///   recorded the new sender, so the copy is merged into the pending
    ///   forward. With no forward pending it is propagated as R22 specifies.
    #[cfg(feature = "router")]
    fn queue_rreq_forward(&mut self, header: &NwkHeader, rreq: &RouteRequest, path_cost: u8, improves: bool) {
        if !self.can_route() {
            return;
        }
        if is_unicast_address(header.dst_addr) {
            // Route discovery is flooded, never carried on as a unicast. A
            // request addressed to this device alone stops here rather than
            // being re-emitted as a broadcast still naming us as destination.
            log::debug!("[NWK] RREQ addressed to 0x{:04X} is not propagated", header.dst_addr.get());
            return;
        }
        if header.radius <= 1 {
            log::debug!(
                "[NWK] RREQ from 0x{:04X} not forwarded: radius {} exhausted",
                header.src_addr.get(),
                header.radius,
            );
            return;
        }

        let queued = QueuedRreqForward {
            frame_control: header.frame_control,
            dst_addr: header.dst_addr,
            originator: header.src_addr,
            src_ieee: header.src_ieee,
            seq_number: header.seq_number,
            radius: header.radius.saturating_sub(1),
            command_options: rreq.command_options,
            route_request_id: rreq.route_request_id,
            rreq_dst: rreq.dst_addr,
            rreq_dst_ieee: rreq.dst_ieee,
            path_cost,
        };

        log::debug!(
            "[NWK] Forwarding RREQ id={} for 0x{:04X} (src=0x{:04X} seq={} radius={} cost={})",
            queued.route_request_id,
            queued.rreq_dst.get(),
            queued.originator.get(),
            queued.seq_number,
            queued.radius,
            queued.path_cost,
        );

        // Every copy of one discovery carries the originator's address and
        // NWK sequence number, so that pair names its scheduled forward.
        let queued_at = self.pending_rreq_forwards.iter().position(|forward| {
            forward.originator == queued.originator && forward.route_request_id == queued.route_request_id
        });
        let scheduled_at = self
            .broadcast_tx
            .entries
            .iter()
            .position(|entry| entry.rreq && entry.src == queued.originator && entry.seq == queued.seq_number);
        if !improves && (queued_at.is_some() || scheduled_at.is_some()) {
            log::debug!(
                "[NWK] RREQ id={} from 0x{:04X} merged into its pending forward",
                queued.route_request_id,
                queued.originator.get(),
            );
            return;
        }
        if let Some(index) = scheduled_at {
            self.broadcast_tx.entries.swap_remove(index);
        }
        if let Some(slot) = queued_at.and_then(|index| self.pending_rreq_forwards.get_mut(index)) {
            *slot = queued;
            return;
        }

        if self.pending_rreq_forwards.push(queued).is_err() {
            log::warn!(
                "[NWK] RREQ forward queue full — dropping request id={} from 0x{:04X}",
                rreq.route_request_id,
                header.src_addr.get(),
            );
        }
    }

    /// Select a router neighbor for many-to-one failure recovery.
    #[cfg(feature = "router")]
    fn random_router_neighbor(
        &self,
        exclude_a: Option<ShortAddress>,
        exclude_b: Option<ShortAddress>,
    ) -> Option<ShortAddress> {
        let eligible = |neighbor: &&neighbor::Entry| {
            neighbor.device_type == neighbor::DeviceType::Router
                && neighbor.outgoing_cost != 0
                && Some(neighbor.network_address) != exclude_a
                && Some(neighbor.network_address) != exclude_b
        };
        let count = self.neighbors.iter().filter(eligible).count();
        if count == 0 {
            return None;
        }

        let sample = routing::random_sample(
            self.mac.monotonic_micros()
                ^ (u32::from(self.nib.network_address.get()) << 16)
                ^ (u32::from(self.nib.sequence_number) << 8)
                ^ u32::from(exclude_a.unwrap_or(ShortAddress::BROADCAST).get())
                ^ u32::from(exclude_b.unwrap_or(ShortAddress::BROADCAST).get()).rotate_left(11),
        );
        let index = usize::try_from(sample).ok()?.checked_rem(count)?;
        self.neighbors.iter().filter(eligible).nth(index).map(|neighbor| neighbor.network_address)
    }

    /// Cost of the link a routing command was just received over: the
    /// estimate from this frame's LQI, or — once the neighbour has reported
    /// its own view in a Link Status — the worse of both directions
    /// (R22 §3.6.3.1).
    #[cfg(feature = "router")]
    fn received_link_cost(&self, prev_hop: ShortAddress, lqi: u8) -> u8 {
        let incoming_cost = link_cost_from_lqi(lqi);
        match self.neighbors.find_by_short(prev_hop) {
            Some(neighbor) if neighbor.outgoing_cost != 0 => incoming_cost.max(neighbor.outgoing_cost),
            _ => incoming_cost,
        }
    }

    /// Record a broadcast sent from a Green Power alias source in the
    /// broadcast transaction record.
    #[cfg(all(feature = "router", feature = "green-power"))]
    fn record_alias_broadcast(&mut self, src: ShortAddress, seq: u8) {
        if self.can_route() && !self.btr.record(src, seq) {
            log::debug!("[NWK] BTT full: alias 0x{:04X} seq={} not recorded", src.get(), seq);
        }
    }

    /// Park a lifecycle outcome for the layer above, keeping the more urgent
    /// one when a single frame produces two.
    ///
    /// One frame can both reveal an address conflict and carry a command that
    /// reports something itself. There is one outcome slot per frame, so the
    /// events are ordered by how much of the device's membership they decide:
    /// losing the network outranks changing address, which outranks any
    /// per-child service action.
    pub(crate) fn record_command_outcome(&mut self, outcome: NwkCommandOutcome) {
        const fn priority(outcome: NwkCommandOutcome) -> u8 {
            match outcome {
                NwkCommandOutcome::LeaveRequested { src: _, rejoin: _, remove_children: _ }
                | NwkCommandOutcome::ParentLeft { src: _ } => 3,
                NwkCommandOutcome::AddressConflict { previous: _, resolution: _ } => 2,
                #[cfg(feature = "router")]
                NwkCommandOutcome::ChildAddressConflict { child: _, ieee: _ }
                | NwkCommandOutcome::DeviceLeft { src: _, ieee: _ } => 1,
                #[cfg(feature = "router")]
                NwkCommandOutcome::ChildRejoinRequest { src: _, ieee: _, capability_info: _, secured: _ }
                | NwkCommandOutcome::EndDeviceTimeoutRequest { src: _, ieee: _, requested_timeout: _ } => 0,
            }
        }
        let replace = self.rx_frame.command_outcome.is_none_or(|existing| priority(outcome) > priority(existing));
        if replace {
            self.rx_frame.command_outcome = Some(outcome);
        }
    }

    /// Refresh a locally secured, queued NWK frame immediately before delivery.
    ///
    /// R22 4.7.3.10.6 permits receiving with the retained previous key, not
    /// transmitting with it. Even without a switch, an enqueue-time counter
    /// may be stale by the time the child polls. Authenticate the queued
    /// ciphertext without touching incoming replay state, then use the shared
    /// builder for the current key and a fresh durably reserved counter.
    ///
    /// The NWK header and APS payload are unchanged: this is neither another
    /// routing hop nor a new APS transaction. Missing/retired keys, bad MICs,
    /// exhausted reservations and pending activation all fail closed.
    pub(crate) fn refresh_indirect_frame(
        &mut self,
        frame: &[u8],
        output: &mut [u8; MAX_NWK_FRAME],
    ) -> Result<usize, NwkStatus> {
        if self.security.activation_pending() {
            return Err(NwkStatus::NotPermitted);
        }
        if frame.len() > output.len() {
            return Err(NwkStatus::FrameTooLong);
        }
        let (header, header_len) = NwkHeader::parse(frame).ok_or(NwkStatus::InvalidRequest)?;
        if !header.frame_control.security() {
            // Unsecured commissioning responses must stay unsecured.
            output.get_mut(..frame.len()).ok_or(NwkStatus::FrameTooLong)?.copy_from_slice(frame);
            return Ok(frame.len());
        }
        let (security_header, aux_len) =
            frame.get(header_len..).and_then(NwkSecurityHeader::parse).ok_or(NwkStatus::BadCcmOutput)?;
        if security_header.source_address != self.nib.ieee_address
            || !security_header.uses_network_key_with_extended_nonce()
        {
            // The queue holds frames already secured by this hop, not raw
            // received frames that would still need admission/replay checks.
            return Err(NwkStatus::BadCcmOutput);
        }
        if self.security.active_key().is_none_or(|entry| entry.seq_number != self.nib.active_key_seq_number) {
            return Err(NwkStatus::NoKey);
        }
        let key = self.security.key_by_seq(security_header.key_seq_number).ok_or(NwkStatus::NoKey)?.key;
        let aad_len =
            header_len.checked_add(aux_len).filter(|len| *len <= MAX_NWK_AAD).ok_or(NwkStatus::FrameTooLong)?;
        let (secured_header, ciphertext) = frame.split_at_checked(aad_len).ok_or(NwkStatus::BadCcmOutput)?;
        let mut aad_buf = [0_u8; MAX_NWK_AAD];
        let aad = aad_buf.get_mut(..aad_len).ok_or(NwkStatus::FrameTooLong)?;
        aad.copy_from_slice(secured_header);
        // The security level travels as zero on air; CCM* authenticated the
        // frame with the network's level 5 in the security control field.
        let security_control = aad.get_mut(header_len).ok_or(NwkStatus::FrameTooLong)?;
        *security_control = (*security_control & !0x07) | 0x05;
        let plaintext = self
            .security
            .decrypt_with(&mut self.mac, aad, ciphertext, &key, &security_header)
            .ok_or(NwkStatus::BadCcmOutput)?;
        self.build_nwk_frame(&header, &plaintext, output)
    }

    /// Relay a broadcast NWK frame via MAC broadcast with decremented radius.
    ///
    /// `payload` is the authenticated plaintext; a secured broadcast is
    /// re-secured with this device's own key material, exactly like a unicast
    /// relay, because the decremented radius is authenticated header data.
    ///
    /// R22 §3.6.5: the relay waits a random jitter of up to
    /// `nwkcMaxBroadcastJitter` first, so neighbours that heard the same copy
    /// do not collide, and is then tracked for passive acknowledgement —
    /// `previous_hop`, which transmitted it to us, already holds it.
    ///
    /// The frame is built (and its frame counter consumed) now, but only
    /// scheduled: [`Self::service_broadcast_tx`] puts it on air once the
    /// jitter has elapsed, so the receive path never waits it out and keeps
    /// draining the radio in the meantime.
    #[cfg(feature = "router")]
    fn relay_broadcast(
        &mut self,
        header: &NwkHeader,
        payload: &[u8],
        previous_hop: ShortAddress,
    ) -> Result<(), NwkStatus> {
        let new_radius = header.radius.saturating_sub(1);
        if new_radius == 0 {
            return Ok(());
        }
        if !self.broadcast_tx.can_schedule() {
            // Every entry is a broadcast still waiting for its own first
            // transmission; building this one would only burn a counter.
            log::warn!(
                "[NWK] Broadcast schedule full ({} RREQ) — not relaying frame from 0x{:04X}",
                self.broadcast_tx.unsent_route_requests(),
                header.src_addr.get()
            );
            return Err(NwkStatus::RouteError);
        }

        let mut relay_header = header.clone();
        relay_header.radius = new_radius;
        let mut relay_buf = [0_u8; MAX_NWK_FRAME];
        let total = self.build_nwk_frame(&relay_header, payload, &mut relay_buf)?;

        log::debug!(
            "[NWK] Relaying broadcast from 0x{:04X} (radius {} → {})",
            header.src_addr.get(),
            header.radius,
            new_radius
        );

        let now = self.mac.monotonic_micros();
        let jitter = routing::random_sample(
            now ^ (u32::from(self.nib.network_address.get()) << 16)
                ^ u32::from(header.src_addr.get())
                ^ (u32::from(header.seq_number) << 8),
        )
        .rem_euclid(MAX_BROADCAST_JITTER_US);

        let retries_left = if new_radius > 1 { self.nib.max_broadcast_retries } else { 0 };
        let heard = Vec::from_slice(&[previous_hop]).unwrap_or_default();
        let frame = relay_buf.get(..total).ok_or(NwkStatus::FrameTooLong)?;
        self.schedule_broadcast(
            PendingBroadcast {
                src: header.src_addr,
                seq: header.seq_number,
                frame: Vec::new(),
                retries_left,
                deadline_us: now.wrapping_add(jitter),
                sent: false,
                rreq: false,
                handle: 0,
                heard,
            },
            frame,
        )
    }

    /// Relay a NWK frame (router/coordinator duty).
    ///
    /// `payload` is the authenticated plaintext NWK payload produced by
    /// [`NwkLayer::authenticate_incoming`] (or the frame's own plaintext when
    /// it was unsecured). Secured frames are rebuilt and re-secured with this
    /// device's key material by [`NwkLayer::build_nwk_frame`]: the NWK header
    /// is CCM* additional authenticated data, so forwarding the original
    /// ciphertext under a mutated header would fail the MIC at the next hop.
    #[cfg(feature = "router")]
    async fn relay_frame(
        &mut self,
        header: &NwkHeader,
        payload: &[u8],
        previous_hop: ShortAddress,
    ) -> Result<(), NwkStatus> {
        // Decrement radius
        let new_radius = header.radius.saturating_sub(1);
        if new_radius == 0 {
            return Ok(()); // TTL expired
        }

        // ── Source routing: use relay list instead of routing table ──
        if header.source_route.is_some() {
            return self.relay_frame_source_routed(header, payload, new_radius, previous_hop).await;
        }

        let is_many_to_one_status = header.frame_control.frame_type() == u8::from(NwkFrameType::Command)
            && payload.first() == Some(&(u8::from(NwkCommandId::NetworkStatus)))
            && NetworkStatusCommand::parse(payload.get(1..).unwrap_or_default())
                .is_some_and(|status| status.status_code == NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE);
        let route_is_many_to_one = self.routing.get_entry(header.dst_addr).is_some_and(|route| route.many_to_one);
        if self.routing.has_failed_many_to_one(header.dst_addr) && !is_many_to_one_status {
            return Err(NwkStatus::RouteError);
        }

        // Determine next hop for the final destination. A many-to-one failure
        // notification is the one exception: if the failed route is already
        // gone, R22 sends it through a random router neighbor.
        let next_hop = if is_many_to_one_status {
            match self.resolve_next_hop(header.dst_addr) {
                Ok(next_hop) => next_hop,
                Err(_) => self.random_router_neighbor(Some(previous_hop), None).ok_or(NwkStatus::RouteError)?,
            }
        } else {
            // A frame is never handed back to the hop it came from: that is a
            // routing loop, and the parent standing in for a route to the
            // coordinator could otherwise bounce it until its radius ends.
            match self.resolve_next_hop(header.dst_addr) {
                Ok(next_hop) if next_hop != previous_hop => next_hop,
                result => {
                    self.handle_unroutable_relay(header).await;
                    return Err(result.err().unwrap_or(NwkStatus::RouteError));
                },
            }
        };

        // R22 §3.6.3.3: a relay without a routing-table entry discovers a
        // route when the frame allows it; this frame meanwhile takes the
        // best-effort direct hop.
        if header.frame_control.discover_route() != 0
            && self.direct_hop_unconfirmed(header.dst_addr, next_hop)
            && !self.routing.has_active_discovery(header.dst_addr)
            && let Err(error) = self.discover_route(header.dst_addr).await
        {
            log::debug!("[NWK] Route discovery for relayed 0x{:04X} not started: {:?}", header.dst_addr.get(), error);
        }

        // A parent forwarding its direct end-device child's data over a
        // many-to-one route originates a Route Record on the child's behalf
        // before the data frame. The record starts with this parent as relay
        // and carries the child's short and IEEE identities in the NWK header.
        if route_is_many_to_one
            && header.frame_control.frame_type() == u8::from(NwkFrameType::Data)
            && previous_hop == header.src_addr
        {
            let child_ieee = self
                .neighbors
                .find_by_short(header.src_addr)
                .filter(|neighbor| neighbor.relationship == Relationship::Child)
                .filter(|neighbor| neighbor.device_type == neighbor::DeviceType::EndDevice)
                .map(|neighbor| neighbor.ieee_address);
            if let Some(child) = child_ieee
                && let Err(error) = self
                    .send_route_record_from(header.dst_addr, header.src_addr, child, &[self.nib.network_address])
                    .await
            {
                // A failed Route Record is discarded silently at the
                // protocol level. The child's data remains an independent
                // relay attempt and must not be lost with it.
                log::warn!("[NWK] Child Route Record to 0x{:04X} failed: {:?}", header.dst_addr.get(), error);
            }
        }

        // Rebuild the frame with the decremented radius
        let mut relay_header = header.clone();
        relay_header.radius = new_radius;
        let mut relay_buf = [0_u8; MAX_NWK_FRAME];
        let total = self.build_nwk_frame(&relay_header, payload, &mut relay_buf)?;
        let frame = relay_buf.get(..total).ok_or(NwkStatus::FrameTooLong)?;

        // Sleeping children receive one queued NWK frame after each matching
        // MAC Data Request. Queue first, then arm ACK Frame Pending; rollback
        // the exact slot if the MAC cannot remember this child.
        if self.is_sleepy_child(next_hop) {
            return self.enqueue_indirect_for_child(next_hop, frame);
        }

        let msdu_handle = self.nib.next_seq();
        let first_request = self.hop_request(next_hop, frame, msdu_handle);
        let first_result = self.mac.mcps_data(first_request).await.map(drop);

        // A frame the next hop did not take waits for a retransmission
        // (`crate::retry`); a many-to-one failure status keeps its own path.
        let origin = RetryOrigin::Relay { previous_hop };
        if !is_many_to_one_status && self.park_for_retry(first_result, &relay_header, payload, next_hop, origin) {
            return Ok(());
        }

        // A failed link (R22 §3.6.3.7) is penalised, and a routing-table
        // alternative to a failed direct hop is tried before the originator
        // is told that there is no route.
        let alternate = if is_many_to_one_status {
            None
        } else {
            self.noack_alternate(first_result, header.dst_addr, next_hop).filter(|alternate| *alternate != previous_hop)
        };
        let (mac_result, failed_hop) = match alternate {
            Some(alternate_hop) => {
                let retry = self.hop_request(alternate_hop, frame, msdu_handle);
                (self.mac.mcps_data(retry).await.map(drop), alternate_hop)
            },
            None => (first_result, next_hop),
        };

        // ── Route repair: if MAC TX fails, handle relay failure ──
        if mac_result.is_err() && is_many_to_one_status {
            // A failed status relay is retried through another random router
            // neighbor. Never answer a failed Network Status with another
            // Network Status.
            let Some(status_hop) = self.random_router_neighbor(Some(previous_hop), Some(next_hop)) else {
                return Err(NwkStatus::RouteError);
            };
            let status_handle = self.nib.next_seq();
            let status_request = self.hop_request(status_hop, frame, status_handle);
            return self.mac.mcps_data(status_request).await.map(drop).map_err(|error| {
                log::debug!("[NWK] Many-to-one status relay via 0x{:04X} failed: {:?}", status_hop.get(), error);
                NwkStatus::RouteError
            });
        }

        if mac_result.is_err() {
            self.handle_relay_failure(header, failed_hop, false);
            return Err(NwkStatus::RouteError);
        }

        // The hop acknowledged the frame: the route carrying it is in use.
        self.routing.note_used(header.dst_addr, failed_hop);
        Ok(())
    }

    /// Relay a frame using source routing (relay list in NWK header).
    #[cfg(feature = "router")]
    async fn relay_frame_source_routed(
        &mut self,
        header: &NwkHeader,
        payload: &[u8],
        new_radius: u8,
        previous_hop: ShortAddress,
    ) -> Result<(), NwkStatus> {
        let our_addr = self.nib.network_address;
        let sr = header.source_route.as_ref().ok_or(NwkStatus::InvalidParameter)?;
        let previous_index = sr.relay_index;

        // Find next hop from source route relay list.
        // The relay list is destination-nearest first and `relay_index` names
        // this relay. Decrement it to advance toward the destination.
        let (next_hop, new_index) = process_source_route(sr, our_addr, header.dst_addr)?;

        // A source-routed response proves that a route-record-capable
        // concentrator has the reverse path. Clear the one-shot Route Record
        // requirement on the route back to that concentrator; low-RAM
        // concentrators keep it armed through `route_record_every_frame`.
        self.routing.clear_route_record_required(header.src_addr);

        // Build new header with updated source route. Both mutable fields are
        // applied before the frame is (re-)secured, because the header is part
        // of the CCM* authenticated data.
        let mut relay_header = header.clone();
        relay_header.radius = new_radius;
        if let Some(relay_sr) = relay_header.source_route.as_mut() {
            relay_sr.relay_index = new_index;
        }

        let mut relay_buf = [0_u8; MAX_NWK_FRAME];
        let total = self.build_nwk_frame(&relay_header, payload, &mut relay_buf)?;
        let frame = relay_buf.get(..total).ok_or(NwkStatus::FrameTooLong)?;

        if self.is_sleepy_child(next_hop) {
            return self.enqueue_indirect_for_child(next_hop, frame);
        }

        log::debug!(
            "[NWK] Source-route relay: next_hop=0x{:04X} index={}→{}",
            next_hop.get(),
            previous_index,
            new_index
        );

        let mac_result = self
            .mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(self.nib.pan_id, next_hop),
                self.nib.next_seq(),
                frame,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true),
            ))
            .await
            .map(drop);

        if self.park_for_retry(mac_result, &relay_header, payload, next_hop, RetryOrigin::Relay { previous_hop }) {
            return Ok(());
        }
        if mac_result.is_err() {
            self.handle_relay_failure(header, next_hop, true);
            return Err(NwkStatus::RouteError);
        }

        Ok(())
    }

    /// Relay an authenticated frame this router forwards: a relayable
    /// broadcast is rebroadcast, a unicast for another device is sent on
    /// toward it. `deferred` frames wait for their lifecycle journal instead.
    #[cfg(feature = "router")]
    async fn relay_incoming(
        &mut self,
        frame: &AdmittedFrame,
        payload: &NwkPayload<'_>,
        routing: &RouterRx,
        deferred: bool,
    ) {
        let header = &frame.header;
        // ── Broadcast deduplication (BTR) ──
        //
        // Route Requests are deliberately exempt. Every copy of one discovery
        // carries the *originator's* source address and sequence number by
        // design, so the transaction record cannot tell an alternate path from
        // a duplicate: it would drop the copy that arrived over a cheaper route
        // before `handle_route_request` ever compared its cost, and a route
        // discovery would only ever learn the path that happened to arrive
        // first. `RreqRecordTable` owns this decision: it admits better paths
        // and equal-cost copies from another neighbor, but suppresses repeated
        // MAC transmissions from the same neighbor.
        // ── Broadcast relay (routers/coordinators rebroadcast) ──
        //
        // NWK Data broadcasts and the R22 relayable command set are propagated
        // unchanged. Other commands have hop-specific semantics: a Route
        // Request must be rebuilt by `handle_route_request` with our path cost,
        // a Route Reply travels hop by hop, and Link Status is link-local.
        // Local dispatch remains independent of this relay decision.
        if frame.broadcast
            && routing.may_forward
            && routing.relayable_broadcast
            && !deferred
            && let Err(error) = self.relay_broadcast(header, payload.as_slice(), frame.previous_hop())
        {
            log::warn!("[NWK] Rebroadcast of frame from 0x{:04X} failed: {:?}", header.src_addr.get(), error);
        }

        // Rejoin Requests are one-hop parent-selection commands and are never
        // routed beyond the prospective parent. A broadcast has already been
        // rebroadcast above and must not be sent a second time through the
        // unicast relay.
        if frame.for_us
            || frame.broadcast
            || !routing.may_forward
            || deferred
            || routing.is_command(NwkCommandId::RejoinRequest)
        {
            return;
        }
        // A Route Record is the one command that must not be carried
        // on unchanged: it exists to record the path it travels, so
        // this router appends itself to it (and re-secures it) instead
        // of relaying the originator's list verbatim.
        let relayed = if routing.is_command(NwkCommandId::RouteRecord) {
            self.relay_route_record(header, payload.as_slice()).await
        } else {
            self.relay_frame(header, payload.as_slice(), frame.previous_hop()).await
        };
        match relayed {
            Ok(()) => self.counters.relayed_unicasts = self.counters.relayed_unicasts.wrapping_add(1),
            Err(error) => log::debug!("[NWK] Relay to 0x{:04X} failed: {:?}", header.dst_addr.get(), error),
        }
    }

    /// Relay a Route Record, appending this device to its relay list.
    ///
    /// A Route Record exists to record the path a device's traffic takes to a
    /// concentrator, which then source-routes back over it. Relaying it
    /// unchanged would hand the concentrator a path missing every router
    /// between the originator and itself, so each authenticated intermediate
    /// router appends its own short address and increments the relay count.
    ///
    /// `payload` is the authenticated plaintext NWK command payload —
    /// `[command id, relay count, relay addresses...]`. The rebuilt frame
    /// keeps the originator's NWK source address, destination and sequence
    /// number, decrements the radius and is re-secured hop by hop by
    /// [`NwkLayer::build_nwk_frame`] with this device's own IEEE address and a
    /// fresh durable frame counter, exactly like any other relay.
    #[cfg(feature = "router")]
    async fn relay_route_record(&mut self, header: &NwkHeader, payload: &[u8]) -> Result<(), NwkStatus> {
        /// `[command id, relay count, relays...]` of a full Route Record.
        const MAX_ROUTE_RECORD: usize = 2 + 2 * MAX_SOURCE_ROUTE_RELAYS;

        let new_radius = header.radius.saturating_sub(1);
        if new_radius == 0 {
            return Ok(()); // TTL expired
        }

        // Skip the command identifier the caller matched on.
        let body = payload.get(1..).ok_or(NwkStatus::InvalidParameter)?;
        let (&count_byte, listed) = body.split_first().ok_or(NwkStatus::InvalidParameter)?;
        let relay_count = usize::from(count_byte);
        let Some(relays) = listed.get(..relay_count.saturating_mul(2)) else {
            log::warn!(
                "[NWK] RouteRecord from 0x{:04X} too short to extend: need {} relays, have {} bytes",
                header.src_addr.get(),
                relay_count,
                listed.len(),
            );
            return Err(NwkStatus::InvalidParameter);
        };
        // A concentrator can only store, and only source-route over,
        // `MAX_SOURCE_ROUTE_RELAYS` hops. Extending a record beyond that would
        // deliver a path that has to be truncated — a source route over the
        // wrong hops — so the record is refused explicitly instead.
        if relay_count >= MAX_SOURCE_ROUTE_RELAYS {
            log::warn!(
                "[NWK] RouteRecord from 0x{:04X} already lists {} relays (max {}) — not extended",
                header.src_addr.get(),
                relay_count,
                MAX_SOURCE_ROUTE_RELAYS,
            );
            return Err(NwkStatus::FrameTooLong);
        }

        // [command id, relay count, relays..., this device]
        let extended_count = count_byte.saturating_add(1);
        let mut command = Vec::<u8, MAX_ROUTE_RECORD>::new();
        for part in [
            &[u8::from(NwkCommandId::RouteRecord), extended_count][..],
            relays,
            &self.nib.network_address.get().to_le_bytes(),
        ] {
            command.extend_from_slice(part).or(Err(NwkStatus::FrameTooLong))?;
        }

        let next_hop = self.resolve_next_hop(header.dst_addr)?;

        let mut relay_header = header.clone();
        relay_header.radius = new_radius;
        let mut relay_buf = [0_u8; MAX_NWK_FRAME];
        let total = self.build_nwk_frame(&relay_header, &command, &mut relay_buf)?;
        let frame = relay_buf.get(..total).ok_or(NwkStatus::FrameTooLong)?;

        log::debug!(
            "[NWK] Route Record from 0x{:04X} extended to {} relays, on to 0x{:04X}",
            header.src_addr.get(),
            extended_count,
            next_hop.get(),
        );

        let mac_result = self
            .mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(self.nib.pan_id, next_hop),
                self.nib.next_seq(),
                frame,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true),
            ))
            .await;

        if mac_result.is_err() {
            // R22 requires Route Record relay failures to be discarded
            // silently: no Network Status is generated for this command.
            self.routing.remove(header.dst_addr);
            return Err(NwkStatus::RouteError);
        }

        Ok(())
    }

    /// Replay-table slots a new domain from `source` must leave free.
    ///
    /// Floors of the parent and children (the links this device exists to
    /// serve) are never evicted, and they are protected by reservation too: a
    /// source that is neither may not take the slots still needed by a parent
    /// or child that has no floor under `key_sequence` yet.
    #[cfg(feature = "router")]
    fn replay_slots_reserved_for(&self, source: IeeeAddress, key_sequence: u8) -> usize {
        if replay_protected(&self.neighbors, source) {
            return 0;
        }
        self.neighbors
            .iter()
            .filter(|entry| {
                is_replay_protected_neighbor(entry)
                    && !self.security.has_frame_counter_for_key(&entry.ieee_address, key_sequence)
            })
            .count()
    }

    /// Resolve the MAC next hop for a given NWK destination.
    ///
    /// * An end device hands every frame — unicast or broadcast — to its parent
    ///   (R22 §3.6.3.3 / §3.6.5).
    /// * A router sends broadcasts as MAC broadcasts. A unicast goes, in order:
    ///   1. straight to a child, or to a neighbor whose link is known to work
    ///      in both directions ([`neighbor::Entry::is_confirmed_direct_hop`],
    ///      R22 §3.6.3.3 "may route directly", §3.6.3.4);
    ///   2. along an active routing-table entry (§3.6.3.3 "shall");
    ///   3. best effort, straight to a neighbor heard over a weak, one-way or
    ///      not-yet-reported link, or to the parent we joined through. The
    ///      caller learns this through [`Self::direct_hop_unconfirmed`] and
    ///      starts route discovery so the next frame has a proper route;
    ///   4. for the coordinator only, through the parent
    ///      ([`Self::toward_root`], R22 §3.6.3.2), likewise best effort.
    /// * Anything else is unroutable (`RouteError`): the caller starts route
    ///   discovery or reports the failure. Knowing a device's address pair
    ///   (address map) is never evidence that it is one hop away, and
    ///   stochastic addressing has no tree to fall back on.
    ///
    /// [`neighbor::Entry::is_confirmed_direct_hop`]: crate::neighbor::Entry::is_confirmed_direct_hop
    #[inline(never)]
    pub(crate) fn resolve_next_hop(&self, destination: ShortAddress) -> Result<ShortAddress, NwkStatus> {
        if is_nwk_broadcast(destination) {
            if self.device_type == DeviceType::EndDevice {
                return Ok(self.nib.parent_address);
            }
            return Ok(ShortAddress::BROADCAST);
        }
        // Reserved (0xFFF8..=0xFFFA) or unassigned (0xFFFE): neither a device
        // nor a broadcast group. Refuse explicitly instead of flooding an
        // undefined address as a MAC broadcast.
        if !is_unicast_address(destination) {
            return Err(NwkStatus::InvalidParameter);
        }
        if !cfg!(feature = "router") || self.device_type == DeviceType::EndDevice {
            let parent = self.nib.parent_address;
            return if is_unicast_address(parent) { Ok(parent) } else { Err(NwkStatus::RouteError) };
        }
        let neighbor = self.neighbors.find_by_short(destination);
        #[cfg(feature = "router")]
        if neighbor.is_some_and(neighbor::Entry::is_confirmed_direct_hop) {
            return Ok(destination);
        }
        if let Some(next_hop) = self.routing.next_hop(destination) {
            return Ok(next_hop);
        }
        // Best effort: a neighbor we hear, or the parent we joined through (a
        // restored image may not have re-learned it yet), is still the best
        // path we have while a route is being discovered.
        if neighbor.is_some() || destination == self.nib.parent_address {
            return Ok(destination);
        }
        self.toward_root(destination).ok_or(NwkStatus::RouteError)
    }

    /// Apply the R22 End Device Timeout policy for a validated child request
    /// and transmit the End Device Timeout Response (0x0C).
    ///
    /// Called by the layer above for a
    /// `NwkCommandOutcome::EndDeviceTimeoutRequest` (router feature). The
    /// identity and authentication checks were already made by
    /// `handle_ed_timeout_request`; this re-validates that `child`/`child_ieee`
    /// still name an authenticated end-device child (the child table could have
    /// changed between receive and this async step) and then:
    /// - accepts every defined enumeration 0..=14 — this parent imposes no
    ///   tighter bound — recording it as the child's accepted timeout and
    ///   answering `SUCCESS`;
    /// - answers `INCORRECT_VALUE` and falls back to
    ///   [`crate::frames::ED_TIMEOUT_ENUM_DEFAULT`] for any other value
    ///   (unreachable through the strict wire parser, but kept as an explicit
    ///   deterministic branch);
    /// - refreshes the child's deadline, because the request itself is an End
    ///   Device Timeout Request keepalive;
    /// - advertises both supported keepalive methods in `nwkParentInformation`.
    ///
    /// A sleepy child receives the response indirectly through the parent's
    /// queue on its next MAC Data Request; an rx-on child receives it directly.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] on a device that does not route,
    /// [`NwkStatus::UnknownDevice`] when `child`/`child_ieee` no longer name
    /// a child, and the status of building, queueing or sending the response.
    #[inline]
    pub async fn respond_to_end_device_timeout_request(
        &mut self,
        child: ShortAddress,
        child_ieee: IeeeAddress,
        requested_timeout: u8,
    ) -> Result<(), NwkStatus> {
        use crate::frames::{
            ED_TIMEOUT_ENUM_DEFAULT,
            ED_TIMEOUT_STATUS_INCORRECT_VALUE,
            ED_TIMEOUT_STATUS_SUCCESS,
            PARENT_INFO_MASK,
            ed_timeout_enum_to_seconds,
        };

        if !self.can_route() {
            return Err(NwkStatus::InvalidRequest);
        }
        let rx_on_when_idle = match self.neighbors.find_by_short(child) {
            Some(entry) if entry.relationship == Relationship::Child && entry.ieee_address == child_ieee => {
                entry.rx_on_when_idle
            },
            _ => return Err(NwkStatus::UnknownDevice),
        };

        // Explicit supported-enumeration policy: accept all R22 values.
        let (status, accepted) = match ed_timeout_enum_to_seconds(requested_timeout) {
            Some(_) => (ED_TIMEOUT_STATUS_SUCCESS, requested_timeout),
            None => (ED_TIMEOUT_STATUS_INCORRECT_VALUE, ED_TIMEOUT_ENUM_DEFAULT),
        };

        if let Some(entry) = self.neighbors.find_by_short_mut(child) {
            entry.end_device_timeout = accepted;
            // The request is itself a keepalive, so re-arm the deadline from
            // the (possibly new) accepted enumeration.
            entry.refresh_end_device_timeout();
            entry.age = 0;
            entry.keepalive_confirmed = true;
            #[cfg(feature = "router")]
            self.mark_child_countdowns();
        }

        // This parent implements both keepalive methods.
        let parent_info = PARENT_INFO_MASK;
        log::info!(
            "[NWK] ED Timeout {} for child 0x{:04X}: enum={} parent_info=0x{:02X}",
            if status == ED_TIMEOUT_STATUS_SUCCESS { "accepted" } else { "refused" },
            child.get(),
            accepted,
            parent_info,
        );
        self.send_end_device_timeout_response(child, child_ieee, status, parent_info, rx_on_when_idle).await
    }

    /// Router bookkeeping for an authenticated frame: refresh the neighbour
    /// it came from and check the broadcast transaction record.
    ///
    /// `None` drops the frame: a broadcast this router already handled, or
    /// one it has no room left to record.
    #[cfg(feature = "router")]
    fn route_incoming(&mut self, frame: &AdmittedFrame, payload: &NwkPayload<'_>, lqi: u8) -> Option<RouterRx> {
        let header = &frame.header;
        let src = header.src_addr;
        let can_route = self.can_route();
        // Two commands are not handled by the generic broadcast and relay
        // paths, so their identity is needed before either runs. The payload
        // is the authenticated plaintext, so this reads a command byte that
        // has already been proven to come from a holder of the network key.
        let command_id = if frame.command { payload.as_slice().first().copied() } else { None };
        let is_route_request = command_id == Some(u8::from(NwkCommandId::RouteRequest));
        let relayable_broadcast = !frame.command || self.broadcast_command_is_relayable(src, command_id);

        // R22 §3.6.1.5 / §3.6.3.1: every authenticated frame refreshes the
        // transmitting neighbour's LQI average and incoming link cost; a
        // router heard for the first time becomes a neighbour.
        if self.rx_frame.authenticated {
            self.observe_transmitting_neighbor(
                header,
                frame.previous_hop(),
                lqi,
                payload.security_source(),
                command_id,
            );
        }

        // R22 §3.6.5: the BTT exists so a broadcast is processed and relayed
        // once. A secured radius-1 broadcast heard straight from its
        // originator (Link Status, one-hop announcements) is relayed by
        // nobody, and its only possible duplicate — a verbatim retransmission
        // — repeats the NWK frame counter that the replay check above already
        // rejects. Recording it anyway costs one entry per router neighbour
        // per nwkLinkStatusPeriod, which fills the table in a dense mesh and
        // then drops real multi-hop broadcasts. A radius-1 copy relayed by
        // another router carries that router's counter and is still recorded.
        let records_broadcast = frame.broadcast
            && can_route
            && !is_route_request
            && !(payload.replay().is_some() && header.radius <= 1 && frame.heard_from_source());

        // Check a broadcast transaction before staging its replay. Recording
        // is delayed until the replay floor is durable, otherwise a failed
        // journal write would make the legitimate retransmission look like a
        // duplicate in this boot.
        if frame.broadcast && can_route && !is_route_request {
            if self.btr.is_duplicate(src, header.seq_number) {
                // A neighbour's copy of a broadcast we already handled is its
                // passive acknowledgement of our relay (R22 §3.6.5).
                self.note_broadcast_relay(src, header.seq_number, frame.previous_hop());
                log::debug!("[NWK] BTR dup: src=0x{:04X} seq={}", src.get(), header.seq_number);
                return None;
            }
            if records_broadcast && self.btr.is_full() {
                // R22 §3.6.5: without room to record the transaction the new
                // broadcast is dropped; live entries are never evicted, or a
                // still-circulating broadcast would be accepted again.
                self.counters.broadcast_table_full = self.counters.broadcast_table_full.wrapping_add(1);
                log::warn!(
                    "[NWK] Broadcast transaction table full — dropping src=0x{:04X} seq={}",
                    src.get(),
                    header.seq_number
                );
                return None;
            }
        }

        Some(RouterRx {
            command_id,
            may_forward: can_route && header.radius > 1,
            records_broadcast,
            relayable_broadcast,
        })
    }

    /// Hold `frame` in the broadcast transmission schedule; see
    /// [`crate::routing::BroadcastTxTable::schedule`].
    #[cfg(feature = "router")]
    #[inline(never)]
    pub(crate) fn schedule_broadcast(&mut self, mut pending: PendingBroadcast, frame: &[u8]) -> Result<(), NwkStatus> {
        if pending.frame.extend_from_slice(frame).is_err() {
            return Err(NwkStatus::FrameTooLong);
        }
        if self.broadcast_tx.schedule(pending) { Ok(()) } else { Err(NwkStatus::RouteError) }
    }

    /// The originator of the authenticated frame `frame` ([`SecuredOrigin`]),
    /// if NWK security under the active network key (`verified`) protected
    /// it.
    ///
    /// A frame heard from its originator (also one whose MAC transmitter the
    /// caller cannot name) is named by the device that secured it; one whose
    /// extended source names another device is not reported.
    #[cfg(feature = "router")]
    fn secured_origin(&self, frame: &AdmittedFrame, verified: Option<NwkReplayCounter>) -> Option<SecuredOrigin> {
        let replay = verified?;
        if self.security.active_key().is_none_or(|active| active.seq_number != replay.key_sequence) {
            return None;
        }
        let relayed = !frame.heard_from_source();
        let ieee = if relayed {
            frame.header.src_ieee
        } else {
            if frame.header.src_ieee.is_some_and(|claimed| claimed != replay.source) {
                return None;
            }
            Some(replay.source)
        };
        Some(SecuredOrigin::new(frame.header.src_addr, ieee, relayed))
    }

    /// Send a one-hop End Device Timeout Response (0x0C) to a child.
    ///
    /// Mirrors [`Self::send_rejoin_response`] delivery: a sleepy child's
    /// response is queued indirectly and armed with MAC Frame Pending so it is
    /// retrieved on the child's next Data Request without bypassing ACK/Frame
    /// Pending semantics; an rx-on child is sent the response directly.
    async fn send_end_device_timeout_response(
        &mut self,
        child: ShortAddress,
        child_ieee: IeeeAddress,
        status: u8,
        parent_info: u8,
        rx_on_when_idle: bool,
    ) -> Result<(), NwkStatus> {
        if !self.can_route() || !is_unicast_address(child) {
            return Err(NwkStatus::InvalidRequest);
        }

        let sequence = self.nib.next_seq();
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(self.nib.security_enabled)
                .with_dst_ieee_present(true)
                // R22 §3.4.12.2: the source IEEE address of the issuing
                // parent is mandatory.
                .with_src_ieee_present(true),
            dst_addr:          child,
            src_addr:          self.nib.network_address,
            radius:            1,
            seq_number:        sequence,
            dst_ieee:          Some(child_ieee),
            src_ieee:          Some(self.nib.ieee_address),
            multicast_control: None,
            source_route:      None,
        };
        let command = [u8::from(NwkCommandId::EdTimeoutResponse), status, parent_info];
        let mut frame_buf = [0_u8; MAX_NWK_FRAME];
        let frame_len = self.build_nwk_frame(&header, &command, &mut frame_buf)?;
        let frame = frame_buf.get(..frame_len).ok_or(NwkStatus::FrameTooLong)?;

        if !rx_on_when_idle {
            // The response is keyed on the child's own short address so its
            // next poll retrieves it, exactly like the Rejoin Response path.
            let now_us = self.mac.monotonic_micros();
            let Some(slot) = self.indirect.enqueue_with_slot(child, frame, now_us) else {
                return Err(NwkStatus::FrameNotBuffered);
            };
            if self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, child), true).is_err() {
                self.indirect.remove_slot(slot);
                return Err(NwkStatus::FrameNotBuffered);
            }
            return Ok(());
        }

        self.mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(self.nib.pan_id, child),
                sequence,
                frame,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true),
            ))
            .await
            .map_err(|error| {
                log::warn!("[NWK] ED Timeout Response to 0x{:04X} failed: {:?}", child.get(), error);
                NwkStatus::RouteError
            })?;
        Ok(())
    }

    /// Send `frame` to `next_hop`; with `retry`, a `NoAck` is retried once
    /// along the routing-table alternative ([`Self::noack_alternate`]).
    /// With `parkable` (the frame's NWK header and plaintext payload) a
    /// failed first transmission may instead wait in the retry queue
    /// ([`Self::park_for_retry`]), which judges the link once its
    /// retransmissions failed too.
    ///
    /// The data path awaits only this future while its frame buffer is live,
    /// which keeps that buffer out of the state shared by all its await
    /// points. Returns the final MAC result and the hop that produced it,
    /// `None` for a frame that waits in the retry queue.
    #[cfg(feature = "router")]
    pub(crate) async fn send_hop(
        &mut self,
        destination: ShortAddress,
        next_hop: ShortAddress,
        frame: &[u8],
        msdu_handle: u8,
        retry: bool,
        parkable: Option<(&NwkHeader, &[u8])>,
    ) -> Option<(Result<(), MacError>, ShortAddress)> {
        let first_request = self.hop_request(next_hop, frame, msdu_handle);
        let first_result = self.mac.mcps_data(first_request).await.map(drop);
        if let Some((header, payload)) = parkable
            && self.park_for_retry(first_result, header, payload, next_hop, RetryOrigin::Local)
        {
            return None;
        }
        let alternate = if retry { self.noack_alternate(first_result, destination, next_hop) } else { None };
        let (result, used_hop) = match alternate {
            Some(alternate_hop) => {
                let retry_request = self.hop_request(alternate_hop, frame, msdu_handle);
                (self.mac.mcps_data(retry_request).await.map(drop), alternate_hop)
            },
            None => (first_result, next_hop),
        };
        if result.is_ok() {
            self.routing.note_used(destination, used_hop);
        }
        Some((result, used_hop))
    }

    /// Queue a protected one-hop key update for an authorized sleepy child.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::UnknownDevice`] when `child` is not a sleepy child of this
    /// router, [`NwkStatus::NoKey`] without NWK security, and the status of
    /// queueing the frame.
    #[cfg(feature = "router")]
    #[inline]
    pub async fn send_network_key_update_to_child(
        &mut self,
        child: ShortAddress,
        payload: &[u8],
        sequence: u8,
    ) -> Result<DataConfirm, NwkStatus> {
        if !self.can_route()
            || !self.is_sleepy_child(child)
            || !self.neighbors.find_by_short(child).is_some_and(|entry| entry.relationship == Relationship::Child)
        {
            return Err(NwkStatus::UnknownDevice);
        }
        if !self.nib.security_enabled {
            return Err(NwkStatus::NoKey);
        }
        let delivery = Delivery { kind: IndirectFrameKind::NetworkKeyUpdate(sequence), retrying: false };
        self.nlde_data_request_tagged(child, 1, payload, true, false, delivery).await
    }

    /// Send a one-hop Rejoin Response using exactly the security state of the
    /// corresponding request.
    ///
    /// `request_address` remains the MAC/NWK destination even when the
    /// response assigns a different short address. Sleepy requesters poll
    /// using that old address until they receive the response.
    ///
    /// # Errors
    ///
    /// [`NwkStatus::InvalidRequest`] on a device that does not route or for a
    /// requester without a unicast address, and the status of building,
    /// queueing or sending the response.
    #[inline]
    pub async fn send_rejoin_response(
        &mut self,
        request_address: ShortAddress,
        child_ieee: IeeeAddress,
        assigned_address: ShortAddress,
        status: u8,
        secured: bool,
        rx_on_when_idle: bool,
    ) -> Result<RejoinResponseDelivery, NwkStatus> {
        if !self.can_route() || !is_unicast_address(request_address) {
            return Err(NwkStatus::InvalidRequest);
        }

        let sequence = self.nib.next_seq();
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(secured)
                .with_dst_ieee_present(true)
                // R22 §3.4.7.2: the parent's own IEEE address rides in the
                // header so the child can tie the new parent's short address
                // to its EUI (and §3.6.1.9.1 asks it of every NWK command).
                .with_src_ieee_present(true),
            dst_addr:          request_address,
            src_addr:          self.nib.network_address,
            radius:            1,
            seq_number:        sequence,
            dst_ieee:          Some(child_ieee),
            src_ieee:          Some(self.nib.ieee_address),
            multicast_control: None,
            source_route:      None,
        };
        let [address_low, address_high] = assigned_address.get().to_le_bytes();
        let command = [u8::from(NwkCommandId::RejoinResponse), address_low, address_high, status];
        let mut frame_buf = [0_u8; MAX_NWK_FRAME];
        let frame_len = self.build_nwk_frame(&header, &command, &mut frame_buf)?;
        let frame = frame_buf.get(..frame_len).ok_or(NwkStatus::FrameTooLong)?;

        let request_address_conflicts =
            self.neighbors.find_by_short(request_address).is_some_and(|entry| entry.ieee_address != child_ieee);
        if !rx_on_when_idle && status == 0x00 && !request_address_conflicts {
            // A rejoining child may still poll with its previous address.
            // Replace only a stale Rejoin Response and preserve unrelated
            // application or lifecycle data already queued for the child.
            self.indirect.remove_kind(request_address, IndirectFrameKind::RejoinResponse);
            let now_us = self.mac.monotonic_micros();
            let Some(slot) = self.indirect.enqueue_tagged_with_slot(
                request_address,
                frame,
                IndirectFrameKind::RejoinResponse,
                now_us,
            ) else {
                return Err(NwkStatus::FrameNotBuffered);
            };
            if self.mac.set_indirect_data_pending(MacAddress::Short(self.nib.pan_id, request_address), true).is_err() {
                self.indirect.remove_slot(slot);
                return Err(NwkStatus::FrameNotBuffered);
            }
            return Ok(RejoinResponseDelivery::Indirect);
        }

        self.mac
            .mcps_data(McpsDataRequest::new(
                MacAddress::Short(self.nib.pan_id, request_address),
                sequence,
                frame,
                AddressMode::Short,
                TxOptions::new().with_ack_tx(true),
            ))
            .await
            .map_err(|error| {
                log::warn!("[NWK] Rejoin Response to 0x{:04X} failed: {:?}", request_address.get(), error);
                NwkStatus::RouteError
            })?;
        Ok(RejoinResponseDelivery::Direct)
    }

    /// Put due scheduled broadcasts on air (R22 §3.6.5, §3.6.3.5.2).
    ///
    /// * A relay whose jitter has elapsed is transmitted for the first time.
    /// * An ordinary broadcast whose passive-acknowledgement window closed
    ///   before every router neighbour was heard relaying it is retransmitted,
    ///   at most `nwkMaxBroadcastRetries` times.
    /// * A forwarded Route Request is repeated `nwkcRREQRetries` times at
    ///   `nwkcRREQRetryInterval`, with the same frame and MAC handle.
    ///
    /// Called from [`NwkLayer::process_pending_routing`]; a transmission
    /// therefore happens at the first maintenance pass after its deadline,
    /// never before it, and the receive loop runs freely in between.
    #[cfg(feature = "router")]
    #[inline(never)]
    pub(crate) async fn service_broadcast_tx(&mut self) {
        let mut index = 0_usize;
        while let Some(due) = self.broadcast_tx.entries.get(index) {
            let now = self.mac.monotonic_micros();
            if now.wrapping_sub(due.deadline_us).cast_signed() < 0_i32 {
                index = index.saturating_add(1);
                continue;
            }
            if due.sent && self.broadcast_complete(due) {
                self.broadcast_tx.entries.swap_remove(index);
                continue;
            }
            let Some(sending) = self.broadcast_tx.entries.get_mut(index) else {
                break;
            };
            if sending.sent {
                sending.retries_left = sending.retries_left.saturating_sub(1);
                log::debug!(
                    "[NWK] Retransmitting broadcast src=0x{:04X} seq={} ({} left)",
                    sending.src.get(),
                    sending.seq,
                    sending.retries_left,
                );
            }
            // A Route Request keeps one MAC handle for all of its copies; an
            // ordinary broadcast takes a fresh one per transmission.
            if !(sending.rreq && sending.sent) {
                sending.handle = self.nib.next_seq();
            }
            let first = !sending.sent;
            sending.sent = true;
            let frame = sending.frame.clone();
            let handle = sending.handle;
            let request = self.hop_request(ShortAddress::BROADCAST, &frame, handle);
            match self.mac.mcps_data(request).await {
                // A relayed broadcast to all devices is held for the sleepy
                // children once, at its first transmission.
                Ok(_) if first => self.hold_for_sleepy_children(&frame),
                Ok(_) => {},
                Err(error) => log::warn!("[NWK] Scheduled broadcast transmission failed: {error:?}"),
            }
            let Some(sent) = self.broadcast_tx.entries.get(index) else {
                break;
            };
            if self.broadcast_complete(sent) {
                self.broadcast_tx.entries.swap_remove(index);
                continue;
            }
            let interval = if sent.rreq {
                RREQ_RETRY_INTERVAL_US
            } else {
                u32::from(self.nib.passive_ack_timeout).saturating_mul(1_000)
            };
            let deadline = self.mac.monotonic_micros().wrapping_add(interval);
            if let Some(scheduled) = self.broadcast_tx.entries.get_mut(index) {
                scheduled.deadline_us = deadline;
            }
            index = index.saturating_add(1);
        }
    }

    /// Enable lifecycle replay deferral for the next receive operation.
    /// Disabling deferral cannot bypass an uncheckpointed key activation.
    #[inline]
    #[cfg_attr(
        not(feature = "router"),
        expect(
            clippy::missing_const_for_fn,
            reason = "with the router feature it also drops the deferred relay, which a const fn cannot"
        )
    )]
    pub fn set_lifecycle_persistence_enabled(&mut self, enabled: bool) {
        self.lifecycle_persistence_enabled = enabled;
        if !enabled {
            self.pending_lifecycle_replay = None;
            self.pending_lifecycle_btr = None;
            #[cfg(feature = "router")]
            {
                self.pending_lifecycle_relay = None;
            }
        }
    }

    /// A unicast this device originated to `dst_addr` could not be
    /// delivered: a source route that failed is dropped, together with the
    /// routing entry, as is a failed many-to-one route.
    #[cfg(feature = "router")]
    pub(crate) fn settle_local_failure(&mut self, dst_addr: ShortAddress, has_source_route: bool) {
        let many_to_one = self.routing.get_entry(dst_addr).is_some_and(|route| route.many_to_one);
        if has_source_route {
            #[cfg(feature = "adaptive-policy")]
            self.note_route_error();
            self.source_route_table.remove(dst_addr);
        }
        if has_source_route || many_to_one {
            self.routing.remove(dst_addr);
        }
    }

    /// Bookkeeping after a locally originated data frame went to the MAC.
    ///
    /// R22 §3.6.5: a router keeps its own broadcast for passive
    /// acknowledgement by its router neighbours, like a relayed one, and a
    /// broadcast to all devices for its sleepy children
    /// (module `sleepy_broadcast`). A source
    /// route that just carried a frame is in use; one that failed is dropped,
    /// together with the routing entry, as is a failed many-to-one route.
    #[cfg(feature = "router")]
    fn settle_local_transmission(&mut self, header: &NwkHeader, frame: &[u8], next_hop: ShortAddress, sent: bool) {
        let dst_addr = header.dst_addr;
        let has_source_route = header.source_route.is_some();
        if sent {
            if next_hop == ShortAddress::BROADCAST && self.can_route() {
                self.track_broadcast(header.src_addr, header.seq_number, frame, header.radius);
                self.hold_for_sleepy_children(frame);
            }
            if has_source_route {
                self.source_route_table.note_used(dst_addr);
            }
        } else {
            self.settle_local_failure(dst_addr, has_source_route);
        }
    }

    /// The source route a concentrator sends a `payload_len`-byte NSDU for
    /// `dst_addr` over (`secured`: the sender asked for NWK security): the path
    /// a Route Record established, when it names at least one relay.
    ///
    /// A destination this node reaches directly (an end-device child, or a
    /// neighbour with a link confirmed both ways,
    /// [`neighbor::Entry::is_confirmed_direct_hop`]) is never source-routed:
    /// a sleepy sensor that moved to this node keeps its old path in the
    /// table until a Route Record replaces it, and the path would bypass the
    /// indirect queue the frame must wait in. A path that would make the
    /// frame longer than a MAC frame carries (`2 + 2n` bytes, R22 §3.3.1.9)
    /// is left out for this frame, which then takes the routing table or
    /// route discovery: a full-size NSDU is not refused by the MAC, and the
    /// path, which is not broken, is kept.
    #[cfg(feature = "router")]
    fn source_route_to(&self, dst_addr: ShortAddress, payload_len: usize, secured: bool) -> Option<SourceRoute> {
        if !self.concentrator.active {
            return None;
        }
        if self.neighbors.find_by_short(dst_addr).is_some_and(neighbor::Entry::is_confirmed_direct_hop) {
            return None;
        }
        let relays = self.source_route_table.lookup(dst_addr).filter(|relays| !relays.is_empty())?;
        let frame_len =
            self.data_frame_len(payload_len, secured).saturating_add(relays.len().saturating_mul(2).saturating_add(2));
        if frame_len > MAX_NWK_FRAME_ON_AIR {
            log::info!(
                "[NWK] {payload_len} B to 0x{:04X} do not fit with its {}-relay source route: routed without it",
                dst_addr.get(),
                relays.len(),
            );
            return None;
        }
        let relay_list = Vec::from_slice(relays).ok()?;
        let relay_count: u8 = relay_list.len().saturating_cast();
        Some(SourceRoute { relay_count, relay_index: relay_count.saturating_sub(1), relay_list })
    }

    /// The parent, as the tree next hop for a unicast to the coordinator.
    ///
    /// R22 §3.6.3.2: a destination that is not a descendant is reached
    /// through the parent. The coordinator, the root of the tree, is never a
    /// descendant, and the parent we joined through reached it when it
    /// relayed our authentication, so this holds under stochastic addressing
    /// as well. It keeps a router that has no usable route — a freshly
    /// joined one, or one whose only route just failed — able to reach the
    /// Trust Center (Request-Key, Verify-Key, `Device_annce` replies), and
    /// [`Self::direct_hop_unconfirmed`] still starts route discovery when the
    /// caller allows it. Any other unroutable destination stays unroutable,
    /// and a parent that is the coordinator itself adds nothing: the
    /// best-effort direct hop above already covers it, and a retry straight
    /// to it would reopen the one-way coordinator link.
    const fn toward_root(&self, destination: ShortAddress) -> Option<ShortAddress> {
        let parent = self.nib.parent_address;
        (destination == ShortAddress::COORDINATOR && parent != destination && is_unicast_address(parent))
            .then_some(parent)
    }

    /// Keep a broadcast this router just put on air itself for passive
    /// acknowledgement and up to `nwkMaxBroadcastRetries` retransmissions
    /// (R22 §3.6.5).
    ///
    /// A frame sent with radius 1 is not relayed by anyone, so no
    /// acknowledgement can ever be heard for it and it is sent once.
    #[cfg(feature = "router")]
    #[inline(never)]
    fn track_broadcast(&mut self, src: ShortAddress, seq: u8, frame: &[u8], radius: u8) {
        if radius > 1 && self.nib.max_broadcast_retries > 0 && !self.all_router_neighbors_heard(&[]) {
            let deadline_us =
                self.mac.monotonic_micros().wrapping_add(u32::from(self.nib.passive_ack_timeout).saturating_mul(1_000));
            let scheduled = self.schedule_broadcast(
                PendingBroadcast {
                    src,
                    seq,
                    frame: Vec::new(),
                    retries_left: self.nib.max_broadcast_retries,
                    deadline_us,
                    sent: true,
                    rreq: false,
                    handle: 0,
                    heard: Vec::new(),
                },
                frame,
            );
            if let Err(error) = scheduled {
                log::debug!("[NWK] Own broadcast seq={seq} not kept for retransmission: {error:?}");
            }
        }
    }

    /// Whether an unsecured frame may be received on this network.
    ///
    /// ── Unsecured traffic on a secured network ──
    /// Once the network key is in use every NWK command and every NWK
    /// broadcast is NWK-encrypted, so an unsecured one is forged by
    /// construction. Drop it before it can poison the BTR (which would
    /// suppress the genuine secured broadcast carrying the same
    /// source/sequence pair), before it is rebroadcast on our behalf — the
    /// rebroadcast would be re-secured with *our* key material, laundering
    /// an attacker's frame into the network and burning a durable outgoing
    /// frame counter — and before it is acted upon.
    ///
    /// Unsecured NWK *data* is dropped too, unicast included: once a device
    /// holds the network key, APS security does not stand in for NWK
    /// security (R22 §4.3.1.2), so an unsecured unicast must not
    /// reach ZDO/ZCL, advance an APS replay floor or be relayed. The only
    /// unsecured data a device with NWK security enabled may still accept
    /// is, before any network key is active, a unicast APS command (the
    /// pre-key Transport-Key), whose per-command policy APS enforces. The
    /// Trust Center rejoin clears the NWK key material and NWK security
    /// before it waits for its Transport-Key, so that path never reaches
    /// this gate with security enabled.
    fn unsecured_frame_admitted(&self, frame: &AdmittedFrame, mac_payload: &[u8]) -> bool {
        if frame.header.frame_control.security() || !self.nib.security_enabled {
            return true;
        }
        let header = &frame.header;
        let pre_key_aps_command = !frame.command
            && !frame.broadcast
            && self.security.active_key().is_none()
            && mac_payload.get(frame.header_len).is_some_and(|aps_fc| aps_fc & 0x03 == 0x01);
        #[cfg(feature = "router")]
        let local_rejoin = frame.command
            && !frame.broadcast
            && header.dst_addr == self.nib.network_address
            && self.can_route()
            && header.radius == 1
            && header.src_ieee.is_some()
            && header.dst_ieee.is_none_or(|address| address == self.nib.ieee_address)
            && mac_payload.get(frame.header_len) == Some(&(u8::from(NwkCommandId::RejoinRequest)));
        #[cfg(not(feature = "router"))]
        let local_rejoin = false;
        if !local_rejoin && !pre_key_aps_command {
            log::warn!(
                "[NWK] Dropping unsecured NWK {} from 0x{:04X}",
                if frame.command { "command" } else { "data" },
                header.src_addr.get()
            );
            return false;
        }
        if self.child_is_unauthenticated(header.src_addr) && !local_rejoin {
            log::warn!("[NWK] Dropping unsecured traffic from provisional child 0x{:04X}", header.src_addr.get());
            return false;
        }
        true
    }
}

/// Whether `addr` is one of the NWK broadcast addresses this stack supports.
///
/// Zigbee PRO R22 3.6.5 defines exactly four broadcast destinations:
///
/// - `0xFFFF` — all devices,
/// - `0xFFFD` — all devices with the receiver on when idle,
/// - `0xFFFC` — all routers and the coordinator,
/// - `0xFFFB` — low-power routers.
///
/// `0xFFF8`–`0xFFFA` are reserved and `0xFFFE` is unassigned. Classifying the
/// whole `0xFFF8..=0xFFFF` range as broadcast — as this stack used to — hands
/// those undefined destinations to the upper layer, records them in the
/// broadcast transaction record (where they suppress a genuine broadcast that
/// shares a source and sequence number) and re-emits them as MAC broadcasts on
/// this device's behalf. Every broadcast decision therefore goes through this
/// one predicate.
pub(crate) const fn is_nwk_broadcast(addr: ShortAddress) -> bool {
    matches!(addr.get(), 0xFFFF | 0xFFFD | 0xFFFC | 0xFFFB)
}

/// Whether `addr` can name an individual device.
///
/// `0x0000..=0xFFF7` is the unicast address space. Everything above it is
/// either a defined broadcast address or reserved, so it can never be a route
/// destination, a route discovery target or a previous hop.
pub(crate) const fn is_unicast_address(addr: ShortAddress) -> bool { addr.get() < 0xFFF8 }

/// Whether a neighbour's incoming NWK replay floor is protected: the parent
/// and authenticated children are never evicted and always have room
/// reserved.
#[cfg(feature = "router")]
const fn is_replay_protected_neighbor(entry: &neighbor::Entry) -> bool {
    matches!(entry.relationship, Relationship::Parent | Relationship::Child)
}

/// The journal a frame that revealed an address conflict belongs to.
const fn conflict_persistence(outcome: NwkCommandOutcome) -> NwkLifecyclePersistence {
    match outcome {
        #[cfg(feature = "router")]
        NwkCommandOutcome::ChildAddressConflict { child: _, ieee: _ }
        | NwkCommandOutcome::DeviceLeft { src: _, ieee: _ } => NwkLifecyclePersistence::ChildState,
        _ => NwkLifecyclePersistence::SecurityState,
    }
}

/// Whether the replay floor of `source` (auxiliary-header sender IEEE) is
/// protected; see [`is_replay_protected_neighbor`].
#[cfg(feature = "router")]
fn replay_protected(neighbors: &neighbor::Table, source: IeeeAddress) -> bool {
    neighbors.find_by_ieee(&source).is_some_and(is_replay_protected_neighbor)
}

/// Process a source route relay list to determine the next hop.
///
/// The relay closest to the destination is `relay_list[0]` and the relay
/// closest to the originator is the last entry. A Route Record arrives in
/// exactly that order for traffic sent back toward its originating device.
///
/// `relay_index` names the next relay. The originator initializes it to
/// `relay_count - 1`; each receiving relay decrements it before forwarding.
/// A relay that receives index zero forwards directly to the destination.
///
/// Returns `(next_hop, new_relay_index)`.
#[cfg(feature = "router")]
fn process_source_route(
    route: &SourceRoute,
    our_addr: ShortAddress,
    dst_addr: ShortAddress,
) -> Result<(ShortAddress, u8), NwkStatus> {
    let index = route.relay_index;

    // An empty relay list (accepted by the parser only with index 0) names
    // no relay: the destination is the next hop.
    if route.relay_list.is_empty() {
        return Ok((dst_addr, 0));
    }

    // An index past the end cannot name a relay in this subframe.
    let Some(&indexed) = route.relay_list.get(usize::from(index)) else {
        log::warn!("[NWK] Source route relay_index {} out of bounds (len={})", index, route.relay_list.len());
        return Err(NwkStatus::InvalidParameter);
    };

    // Index zero is the final relay operation: the destination is next and
    // the index remains zero on that last hop.
    let Some(next_index) = index.checked_sub(1) else {
        return Ok((dst_addr, 0));
    };

    // At every earlier hop the indexed relay must be this device. Searching
    // the list and resuming from another position is not a Zigbee operation
    // and can skip or repeat relays.
    if indexed != our_addr {
        log::warn!("[NWK] Source route index {} names 0x{:04X}, not us 0x{:04X}", index, indexed.get(), our_addr.get());
        return Err(NwkStatus::InvalidParameter);
    }

    let next_hop = route.relay_list.get(usize::from(next_index)).copied().ok_or(NwkStatus::InvalidParameter)?;
    Ok((next_hop, next_index))
}

#[cfg(test)]
mod tests {
    /// Coordinator policies (`adaptive-policy`).
    #[cfg(feature = "adaptive-policy")]
    mod adaptive_policy {
        use super::*;
        use crate::{
            adaptive::{
                ConcentratorPolicy,
                DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD,
                LINK_FAILURE_WINDOW_US,
                ROUTE_RECORD_QUIET_US,
            },
            conflict::NETWORK_BROADCAST_DELIVERY_TIME_US,
            indirect::MAX_INDIRECT,
            routing::MAX_SOURCE_ROUTES,
        };

        const R1: ShortAddress = ShortAddress::new(0x5101);
        const R2: ShortAddress = ShortAddress::new(0x5102);
        const RX: ShortAddress = ShortAddress::new(0x5103);
        const D1: ShortAddress = ShortAddress::new(0x6101);
        const D2: ShortAddress = ShortAddress::new(0x6102);
        const D3: ShortAddress = ShortAddress::new(0x6103);

        /// Hand `concentrator` a Network Status `status_code` about
        /// `destination` from `reporter`.
        fn network_status(
            concentrator: &mut NwkLayer<mock::Mac>,
            reporter: ShortAddress,
            status_code: u8,
            destination: ShortAddress,
        ) {
            let status = NetworkStatusCommand { destination, status_code };
            let mut payload = [0_u8; 4];
            let len = status.serialize(&mut payload);
            assert!(concentrator.handle_network_status(reporter, assert_some!(payload.get(..len))).is_none());
        }

        /// A coordinator that is a high-RAM concentrator paced like bellows
        /// asks (10 s to 60 s, 3 route errors, 1 delivery failure), its
        /// start-up request sent.
        fn paced_concentrator() -> NwkLayer<mock::Mac> {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            concentrator.nib.parent_address = ShortAddress::BROADCAST;
            concentrator.start_concentrator_with_policy(
                ConcentratorType::HighRam,
                ConcentratorPolicy::new(10, 60, 3, 1),
                30,
            );
            assert!(concentrator.concentrator.rreq_due, "a request on start");
            let sent = block_on(concentrator.send_many_to_one_rreq());
            assert!(matches!(sent, Ok(())), "the start-up request is sent");
            assert!(!concentrator.concentrator.rreq_due);
            concentrator
        }

        /// Two nodes on the air: the concentrator source-routes a frame, the
        /// first relay cannot hand it on, and its Network Status reaches the
        /// concentrator, which drops the named destination's route and, at its
        /// threshold of one route error, schedules an early request. A second
        /// failure over the same link within the window drops every route
        /// over that link.
        #[test]
        fn a_relay_that_loses_its_next_hop_repairs_every_route_behind_it() {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            concentrator.nib.parent_address = ShortAddress::BROADCAST;
            concentrator.start_concentrator_with_policy(
                ConcentratorType::HighRam,
                ConcentratorPolicy::new(10, 60, 1, 0),
                30,
            );
            block_on(concentrator.process_pending_routing());
            neighbour_with_cost(&mut concentrator, R2, 1);
            concentrator.source_route_table.insert(D1, &[R1, R2]);
            concentrator.source_route_table.insert(D2, &[RX, R1, R2]);
            concentrator.source_route_table.insert(D3, &[R2]);
            let mut relay = node(DeviceType::Router, R2);
            relay.nib.parent_address = CONCENTRATOR;
            neighbour_with_cost(&mut relay, CONCENTRATOR, 1);
            neighbour_with_cost(&mut relay, R1, 1);

            assert_ok!(block_on(concentrator.nlde_data_request(D1, 10, &[0x01], false, false)));
            let to_relay: Vec<u8, 128> =
                assert_ok!(Vec::from_slice(assert_some!(concentrator.mac.tx_history().last()).payload.as_slice()));
            assert!(assert_some!(NwkHeader::parse(to_relay.as_slice())).0.source_route.is_some());

            // R1 is gone: the relay's transmission and its retransmissions
            // fail, it reports back.
            relay.mac.set_tx_failures(failed_sequence());
            assert!(
                block_on(relay.process_incoming_nwk_frame_from(to_relay.as_slice(), 200, Some(CONCENTRATOR))).is_none(),
                "a relayed frame is not indicated"
            );
            exhaust_retries(&mut relay);
            block_on(relay.process_pending_routing());
            let report: Vec<u8, 128> =
                assert_ok!(Vec::from_slice(assert_some!(relay.mac.tx_history().last()).payload.as_slice()));
            assert!(
                block_on(concentrator.process_incoming_nwk_frame_from(report.as_slice(), 200, Some(R2))).is_none(),
                "a Network Status is the NWK layer's own"
            );

            assert!(concentrator.source_route_table.lookup(D1).is_none());
            assert_eq!(
                concentrator.source_route_table.lookup(D2),
                Some(&[RX, R1, R2][..]),
                "one failure may be transient: D2 keeps its route"
            );
            assert_eq!(concentrator.source_route_table.lookup(D3), Some(&[R2][..]));
            concentrator.tick_router_maintenance(10);
            assert!(concentrator.concentrator.rreq_due, "one route error of one, 10 s after the last request");

            // The link fails again for D2: now it is gone for everything
            // behind it.
            assert_ok!(block_on(concentrator.nlde_data_request(D2, 10, &[0x02], false, false)));
            let to_relay_again: Vec<u8, 128> =
                assert_ok!(Vec::from_slice(assert_some!(concentrator.mac.tx_history().last()).payload.as_slice()));
            relay.mac.set_tx_failures(failed_sequence());
            assert!(
                block_on(relay.process_incoming_nwk_frame_from(to_relay_again.as_slice(), 200, Some(CONCENTRATOR)))
                    .is_none()
            );
            exhaust_retries(&mut relay);
            block_on(relay.process_pending_routing());
            let second_report: Vec<u8, 128> =
                assert_ok!(Vec::from_slice(assert_some!(relay.mac.tx_history().last()).payload.as_slice()));
            concentrator.source_route_table.insert(D1, &[R1, R2]);
            assert!(
                block_on(concentrator.process_incoming_nwk_frame_from(second_report.as_slice(), 200, Some(R2)))
                    .is_none()
            );
            assert!(concentrator.source_route_table.lookup(D2).is_none());
            assert!(concentrator.source_route_table.lookup(D1).is_none(), "D1 is behind the same link");
            assert_eq!(concentrator.source_route_table.lookup(D3), Some(&[R2][..]));
        }

        #[test]
        fn a_source_route_failure_invalidates_every_route_over_the_broken_link() {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            // Concentrator -> R2 -> R1 -> D1, -> R2 -> R1 -> X -> D2, -> R2 ->
            // D3, and R1 itself through R2 (relays listed from the
            // destination's side).
            for (destination, relays) in
                [(D1, &[R1, R2][..]), (D2, &[RX, R1, R2][..]), (D3, &[R2][..]), (R1, &[R2][..])]
            {
                concentrator.source_route_table.insert(destination, relays);
                assert_ok!(concentrator.routing.update_route(destination, R2, 2));
            }

            // R2 could not hand a frame for D1 to R1, once: only D1's route
            // goes.
            network_status(&mut concentrator, R2, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D1);
            assert!(concentrator.source_route_table.lookup(D1).is_none());
            assert!(concentrator.routing.get_entry(D1).is_none());
            for kept in [D2, R1, D3] {
                assert!(concentrator.source_route_table.lookup(kept).is_some(), "0x{:04X} is kept", kept.get());
                assert!(concentrator.routing.get_entry(kept).is_some());
            }

            // Again within the window, for D2: the link R2 -> R1 is gone.
            let now = concentrator.mac.monotonic_micros();
            concentrator.mac.set_time_micros(now.wrapping_add(LINK_FAILURE_WINDOW_US - 1));
            network_status(&mut concentrator, R2, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D2);

            for gone in [D1, D2, R1] {
                assert!(
                    concentrator.source_route_table.lookup(gone).is_none(),
                    "0x{:04X} ran over R2 -> R1",
                    gone.get()
                );
                assert!(concentrator.routing.get_entry(gone).is_none());
            }
            assert_eq!(concentrator.source_route_table.lookup(D3), Some(&[R2][..]), "R2 -> D3 is another link");
            assert!(concentrator.routing.get_entry(D3).is_some());
        }

        /// One transient failure at a central relay with every stored
        /// destination behind it (50 with `ncp-capacity`) costs one route,
        /// not one route discovery per destination; reports over one link
        /// further apart than the window never confirm it.
        #[test]
        fn one_transient_failure_at_a_busy_relay_keeps_the_other_routes() {
            let mut concentrator = paced_concentrator();
            neighbour_with_cost(&mut concentrator, R2, 1);
            let behind = MAX_SOURCE_ROUTES.min(50);
            let fan_out = || (0x7000_u16..).take(behind).map(ShortAddress::new);
            for destination in fan_out() {
                concentrator.source_route_table.insert(destination, &[R1, R2]);
            }
            let first = ShortAddress::new(0x7000);
            network_status(&mut concentrator, R2, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, first);
            let kept = fan_out().filter(|&destination| concentrator.source_route_table.lookup(destination).is_some());
            assert_eq!(kept.count(), behind - 1, "only the named route went");
            // The next frame to another destination behind the relay still
            // takes its source route, no Route Request.
            let sent_before = concentrator.mac.tx_history().len();
            assert_ok!(block_on(concentrator.nlde_data_request(ShortAddress::new(0x7001), 10, &[0x01], false, false)));
            assert_eq!(concentrator.mac.tx_history().len(), sent_before + 1, "one frame, no discovery");
            let frame = assert_some!(concentrator.mac.tx_history().last()).payload.as_slice();
            assert!(assert_some!(NwkHeader::parse(frame)).0.source_route.is_some(), "source-routed");

            let now = concentrator.mac.monotonic_micros();
            concentrator.mac.set_time_micros(now.wrapping_add(LINK_FAILURE_WINDOW_US));
            network_status(
                &mut concentrator,
                R2,
                NetworkStatusCommand::SOURCE_ROUTE_FAILURE,
                ShortAddress::new(0x7001),
            );
            let still_kept =
                fan_out().filter(|&destination| concentrator.source_route_table.lookup(destination).is_some());
            assert_eq!(still_kept.count(), behind - 2, "30 s later a report is a first one again");
        }

        #[test]
        fn a_failure_reported_beyond_the_shared_relays_keeps_the_other_routes() {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            concentrator.source_route_table.insert(D1, &[R1, R2]);
            concentrator.source_route_table.insert(D2, &[RX, R1, R2]);
            // R1 could not reach D1; R1 -> X still works.
            network_status(&mut concentrator, R1, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D1);
            assert!(concentrator.source_route_table.lookup(D1).is_none());
            assert_eq!(concentrator.source_route_table.lookup(D2), Some(&[RX, R1, R2][..]));
            // A reporter that is not on the stored route only drops the named
            // one.
            concentrator.source_route_table.insert(D1, &[R1, R2]);
            network_status(&mut concentrator, RX, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D1);
            assert!(concentrator.source_route_table.lookup(D1).is_none());
            assert_eq!(concentrator.source_route_table.lookup(D2), Some(&[RX, R1, R2][..]));
        }

        #[test]
        fn route_errors_bring_the_many_to_one_request_forward_after_the_least_interval() {
            let mut concentrator = paced_concentrator();
            for _ in 0..3_u8 {
                network_status(&mut concentrator, R2, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D1);
            }
            concentrator.tick_router_maintenance(5);
            assert!(!concentrator.concentrator.rreq_due, "within the least interval");
            concentrator.tick_router_maintenance(5);
            assert!(concentrator.concentrator.rreq_due, "10 s after the last request, not 60 s");
            assert_ok!(block_on(concentrator.send_many_to_one_rreq()));

            // Counted afresh after the request: two errors are below the
            // threshold.
            for _ in 0..2_u8 {
                network_status(&mut concentrator, R2, NetworkStatusCommand::NO_ROUTE_AVAILABLE, D1);
            }
            concentrator.tick_router_maintenance(30);
            assert!(!concentrator.concentrator.rreq_due);
            concentrator.tick_router_maintenance(30);
            assert!(concentrator.concentrator.rreq_due, "the most interval still applies");
        }

        #[test]
        fn a_delivery_failure_brings_the_request_forward_once_route_records_stop() {
            let mut concentrator = paced_concentrator();
            concentrator.note_delivery_failure();
            // A Route Record arrives: the routes of the last request are still
            // being repaired.
            concentrator.note_route_record();
            concentrator.tick_router_maintenance(12);
            assert!(!concentrator.concentrator.rreq_due, "records are still arriving");
            let now = concentrator.mac.monotonic_micros();
            concentrator.mac.set_time_micros(now.wrapping_add(ROUTE_RECORD_QUIET_US));
            concentrator.tick_router_maintenance(1);
            assert!(concentrator.concentrator.rreq_due);
        }

        #[test]
        fn a_fixed_interval_concentrator_ignores_errors() {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            concentrator.nib.parent_address = ShortAddress::BROADCAST;
            concentrator.start_concentrator(ConcentratorType::HighRam, 60, 30);
            assert_ok!(block_on(concentrator.send_many_to_one_rreq()));
            for _ in 0..5_u8 {
                network_status(&mut concentrator, R2, NetworkStatusCommand::SOURCE_ROUTE_FAILURE, D1);
                concentrator.note_delivery_failure();
            }
            concentrator.tick_router_maintenance(59);
            assert!(!concentrator.concentrator.rreq_due);
            concentrator.tick_router_maintenance(1);
            assert!(concentrator.concentrator.rreq_due);
        }

        /// The host may originate a broadcast while the broadcast
        /// transactions kept — its own of the last 9 s and the relayed ones
        /// in the BTR — stay below `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`.
        #[test]
        fn host_broadcasts_are_refused_only_near_a_full_broadcast_table() {
            let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
            assert_eq!(coordinator.new_broadcast_entry_threshold(), DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD);
            assert!(usize::from(DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD) < MAX_BTR, "some entries stay for relays");
            for _ in 0..DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD {
                assert!(coordinator.admit_host_broadcast());
            }
            assert!(!coordinator.admit_host_broadcast(), "the threshold is reached");
            let now = coordinator.mac.monotonic_micros();
            coordinator.mac.set_time_micros(now.wrapping_add(NETWORK_BROADCAST_DELIVERY_TIME_US));
            coordinator.tick_router_maintenance(1);

            // Relayed broadcasts take their share of the table.
            for seq in 0..4_u8 {
                assert!(coordinator.btr.record(ORIGIN, seq));
            }
            for _ in 4..DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD {
                assert!(coordinator.admit_host_broadcast());
            }
            assert!(!coordinator.admit_host_broadcast());

            // A threshold of the table size never refuses.
            coordinator.set_new_broadcast_entry_threshold(MAX_BTR.saturating_cast());
            assert!(coordinator.admit_host_broadcast());
        }

        #[test]
        fn the_only_sleepy_child_may_fill_the_indirect_queue() {
            let mut parent = parent_with_sleepy_child();
            for _ in 0..MAX_INDIRECT {
                // The mock records 16 Frame Pending updates; the coordinator's
                // queue (`ncp-capacity`) holds 32 frames.
                parent.mac.clear_indirect_pending_history();
                assert_ok!(parent.enqueue_indirect_for_child(ORIGIN, &[0xAA]));
            }
            assert_eq!(parent.enqueue_indirect_for_child(ORIGIN, &[0xAA]), Err(NwkStatus::FrameNotBuffered), "full");
        }

        #[test]
        fn one_sleepy_child_cannot_take_the_last_indirect_slots() {
            const SECOND: ShortAddress = ShortAddress::new(0x7778);
            let mut parent = parent_with_sleepy_child();
            assert_eq!(
                parent.handle_child_rejoin(SECOND, [0xA1; 8], sleepy_end_device_capability().to_byte(), true),
                Ok(SECOND)
            );
            let quarter = MAX_INDIRECT.div_euclid(4);
            let mut taken = 0_usize;
            while {
                parent.mac.clear_indirect_pending_history();
                parent.enqueue_indirect_for_child(ORIGIN, &[0xAA]).is_ok()
            } {
                taken += 1;
            }
            assert_eq!(taken, MAX_INDIRECT - quarter, "a quarter stays free");
            assert_eq!(parent.enqueue_indirect_for_child(ORIGIN, &[0xAA]), Err(NwkStatus::FrameNotBuffered));
            // The other child still gets its share, up to the last slot.
            for _ in 0..quarter {
                parent.mac.clear_indirect_pending_history();
                assert_ok!(parent.enqueue_indirect_for_child(SECOND, &[0xBB]));
            }
            assert_eq!(parent.indirect_queue().pending_count(SECOND), quarter);
            // What the parent owes the first child itself is never held back
            // by the share: only a full queue refuses it.
            assert_eq!(
                parent.enqueue_tagged_indirect_for_child(ORIGIN, &[0xCC], IndirectFrameKind::Leave),
                Err(NwkStatus::FrameNotBuffered),
                "the queue is full"
            );
        }
    }

    /// Unicasts waiting for their route discovery on the coordinator NCP
    /// (`crate::route_wait`).
    #[cfg(feature = "ncp-capacity")]
    mod route_wait_queue {
        use super::*;
        use crate::route_wait::{MAX_ROUTE_WAITS, ROUTE_WAIT_MAX_US};

        /// A coordinator without a route to `FAR`.
        fn coordinator() -> NwkLayer<mock::Mac> {
            let mut nwk = node(DeviceType::Coordinator, CONCENTRATOR);
            nwk.nib.parent_address = ShortAddress::new(0xFFFF);
            nwk
        }

        /// The data frames on air to `destination`, as (MAC destination,
        /// NWK payload).
        fn data_frames_to(
            nwk: &NwkLayer<mock::Mac>,
            destination: ShortAddress,
        ) -> vec::Vec<(Option<ShortAddress>, vec::Vec<u8>)> {
            nwk.mac
                .tx_history()
                .iter()
                .filter_map(|record| {
                    let bytes = record.payload.as_slice();
                    let (header, consumed) = NwkHeader::parse(bytes)?;
                    (header.frame_control.frame_type() == u8::from(NwkFrameType::Data)
                        && header.dst_addr == destination)
                        .then(|| (tx_short_dst(record), bytes.get(consumed..).unwrap_or_default().to_vec()))
                })
                .collect()
        }

        /// The field failure: the first host attempt to a device whose route
        /// is gone failed at once while the discovery ran, and so did the
        /// host's retries 0.1 s apart. Now the frame waits and goes out over
        /// the route the discovery found.
        #[test]
        fn an_acknowledged_unicast_waits_for_its_route_and_goes_out_on_it() {
            let mut nwk = coordinator();
            let confirm = assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x40, 0x41], false, true)));
            assert_eq!(confirm.status, NwkStatus::Success, "accepted");
            assert_eq!(route_request_count(&nwk), Some(1), "the discovery started");
            assert!(nwk.holds_frame_for_route(FAR));
            assert_eq!(data_frames_to(&nwk, FAR), [], "nothing goes out without a route");

            // A second frame waits for the same discovery.
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x42], false, true)));
            assert_eq!(route_request_count(&nwk), Some(1), "one discovery for both");
            block_on(nwk.process_pending_routing());
            assert!(nwk.holds_frame_for_route(FAR), "still no route");

            // The Route Reply installs the route.
            neighbour_with_cost(&mut nwk, NEXT_HOP, 1);
            assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 2));
            block_on(nwk.process_pending_routing());
            assert!(!nwk.holds_frame_for_route(FAR));
            let sent = data_frames_to(&nwk, FAR);
            assert_eq!(sent.len(), 2);
            for (frame, expected) in sent.iter().zip([[0x40, 0x41].as_slice(), &[0x42]]) {
                assert_eq!(frame.0, Some(NEXT_HOP));
                assert_eq!(frame.1.as_slice(), expected);
            }
            assert_eq!(nwk.take_route_wait_failure(), None);
            assert_eq!(nwk.counters().route_wait_failures, 0);
        }

        /// A frame too long for one MAC frame never waits for a route: it
        /// is refused at once with `FRAME_TOO_LONG` instead of being
        /// accepted, starting a discovery and failing as an unroutable
        /// frame when its route is found.
        #[test]
        fn an_oversized_unicast_never_waits_for_a_route() {
            let mut nwk = coordinator();

            let refused = block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x40; 109], false, true));

            assert_eq!(refused.err(), Some(NwkStatus::FrameTooLong));
            assert!(!nwk.holds_frame_for_route(FAR));
            assert_eq!(route_request_count(&nwk), Some(0), "no discovery");
            assert_eq!(nwk.take_route_wait_failure(), None);
            assert_eq!(nwk.counters().route_wait_failures, 0);
        }

        /// A route that a discovery found and that is lost again within the
        /// discovery's `nwkRouteDiscoveryTime` starts a new discovery: the
        /// answered one is no reason to wait.
        #[test]
        fn a_lost_route_starts_a_new_discovery_while_the_answered_one_is_young() {
            let mut nwk = coordinator();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)));
            let first = assert_some!(nwk.routing.discoveries().next()).request_id;
            let replied = assert_some!(nwk.routing.find_discovery_for_mut(CONCENTRATOR, first));
            replied.residual_cost = 2;
            neighbour_with_cost(&mut nwk, NEXT_HOP, 1);
            assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 2));
            block_on(nwk.process_pending_routing());
            assert!(!nwk.holds_frame_for_route(FAR), "sent over the route found");

            // A Network Status reports the route gone.
            nwk.routing.remove(FAR);
            nwk.mac.clear_tx_history();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x02], false, true)));
            assert_eq!(route_request_count(&nwk), Some(1), "a new discovery");
            assert!(nwk.routing.discoveries().all(|discovery| discovery.request_id != first));
        }

        /// A plain request (no end-to-end acknowledgement) is not kept: its
        /// sender learns from the confirm.
        #[test]
        fn a_plain_unicast_without_route_fails_at_once() {
            let mut nwk = coordinator();
            assert_eq!(
                block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, true)).err(),
                Some(NwkStatus::RouteDiscoveryFailed)
            );
            assert!(!nwk.holds_frame_for_route(FAR));
            assert!(nwk.routing.has_active_discovery(FAR));
        }

        /// A frame whose route is not found within `ROUTE_WAIT_MAX_US` is
        /// dropped and its destination reported once.
        #[test]
        fn a_frame_without_a_route_in_time_is_dropped_and_reported_once() {
            let mut nwk = coordinator();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)));
            pass_time(&mut nwk, ROUTE_WAIT_MAX_US - 1);
            block_on(nwk.process_pending_routing());
            assert!(nwk.holds_frame_for_route(FAR), "it still waits");
            pass_time(&mut nwk, 1);
            block_on(nwk.process_pending_routing());
            assert!(!nwk.holds_frame_for_route(FAR));
            assert_eq!(nwk.take_route_wait_failure(), Some(FAR));
            assert_eq!(nwk.take_route_wait_failure(), None, "reported once");
            assert_eq!(nwk.counters().route_wait_failures, 1);
            assert_eq!(data_frames_to(&nwk, FAR), []);
        }

        /// A discovery that ends without a route drops the frames that waited
        /// for it at once.
        #[test]
        fn a_failed_discovery_drops_the_waiting_frames() {
            let mut nwk = coordinator();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)));
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x02], false, true)));
            let request_id = assert_some!(nwk.routing.discoveries().next()).request_id;
            nwk.routing.fail_discovery_for(CONCENTRATOR, request_id);
            block_on(nwk.process_pending_routing());
            assert_eq!(nwk.route_waits.len(), 0);
            assert_eq!(nwk.take_route_wait_failure(), Some(FAR));
            assert_eq!(nwk.take_route_wait_failure(), None, "one report per destination");
            assert_eq!(nwk.counters().route_wait_failures, 2);
        }

        /// The queue is bounded: a frame it cannot keep fails as without it,
        /// and the discovery stands.
        #[test]
        fn a_full_queue_refuses_the_next_frame() {
            let mut nwk = coordinator();
            for index in 0..MAX_ROUTE_WAITS {
                let destination = ShortAddress::new(0x5000 + index.truncate::<u16>());
                assert_ok!(block_on(nwk.nlde_data_request_retrying(destination, 30, &[0x01], false, true)));
            }
            assert_eq!(
                block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)).err(),
                Some(NwkStatus::RouteDiscoveryFailed)
            );
            assert!(nwk.routing.has_active_discovery(FAR));
            assert!(!nwk.holds_frame_for_route(FAR));
        }

        /// Leaving drops the waiting frames.
        #[test]
        fn a_reset_drops_the_waiting_frames() {
            let mut nwk = coordinator();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)));
            assert_ok!(nwk.nlme_reset(false));
            assert!(!nwk.holds_frame_for_route(FAR));
        }

        /// A forced route discovery drops the route and the source route, so
        /// the next frame waits for a new route; a direct child and a
        /// many-to-one route keep theirs.
        #[test]
        fn a_forced_route_discovery_drops_the_route_and_the_frame_waits() {
            let mut nwk = coordinator();
            neighbour_with_cost(&mut nwk, NEXT_HOP, 1);
            nwk.start_concentrator(ConcentratorType::HighRam, 60, 5);
            assert_ok!(nwk.set_source_route(FAR, &[NEXT_HOP]));
            nwk.force_route_discovery(FAR);
            assert_eq!(nwk.routing.next_hop(FAR), None);
            assert!(nwk.source_route_table().lookup(FAR).is_none());
            nwk.mac.clear_tx_history();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 30, &[0x01], false, true)));
            assert_eq!(route_request_count(&nwk), Some(1));
            assert!(nwk.holds_frame_for_route(FAR));

            nwk.nib.permit_joining = true;
            let child = assert_ok!(nwk.handle_child_association([0xE7; 8], 0x80));
            nwk.force_route_discovery(child);
            nwk.mac.clear_tx_history();
            assert_ok!(block_on(nwk.nlde_data_request_retrying(child, 30, &[0x02], false, true)));
            assert_eq!(nwk.indirect.pending_count(child), 1, "a sleepy child of ours gets it at its next poll");
            assert!(!nwk.holds_frame_for_route(child));

            assert_ok!(nwk.routing.update_route_many_to_one(PEER, NEXT_HOP, 2, ConcentratorType::HighRam));
            nwk.force_route_discovery(PEER);
            assert_eq!(nwk.routing.next_hop(PEER), Some(NEXT_HOP), "a many-to-one route stays");
        }
    }

    /// The NWK retry queue of the coordinator NCP (`crate::retry`).
    #[cfg(feature = "ncp-capacity")]
    mod retry_queue {
        use super::*;

        /// A coordinator that reaches `FAR` through the router `NEXT_HOP`,
        /// over a NWK-secured network.
        fn coordinator() -> Option<NwkLayer<mock::Mac>> {
            let mut nwk = secured_node(DeviceType::Coordinator, CONCENTRATOR, RELAY_IEEE);
            neighbour_with_cost(&mut nwk, NEXT_HOP, 1);
            nwk.routing.update_route(FAR, NEXT_HOP, 2).ok()?;
            Some(nwk)
        }

        /// Wait out the longest retry delay and run the maintenance pass.
        fn retry_pass(nwk: &mut NwkLayer<mock::Mac>) {
            block_on(nwk.mac.delay_micros(RETRY_DELAY_MAX_US));
            block_on(nwk.process_pending_routing());
        }

        fn outgoing_cost(nwk: &NwkLayer<mock::Mac>, hop: ShortAddress) -> Option<u8> {
            nwk.neighbors.find_by_short(hop).map(|neighbor| neighbor.outgoing_cost)
        }

        /// A unicast its next hop did not acknowledge waits and goes to the
        /// same hop again, secured afresh, with its NWK sequence number; the
        /// route and the link stay as they were. Its confirm says accepted.
        #[test]
        fn a_missed_unicast_waits_and_is_retransmitted_to_the_same_hop() {
            let mut nwk = assert_some!(coordinator());
            nwk.mac.set_tx_failures(1);
            let confirm = assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 5, &[0xAB, 0xCD], true, false)));
            assert_eq!(confirm.status, NwkStatus::Success);
            assert_eq!(nwk.retries.len(), 1, "the frame waits");
            assert!(nwk.mac.tx_history().is_empty(), "nothing was delivered yet");
            assert_eq!(nwk.routing.next_hop(FAR), Some(NEXT_HOP), "the route stays");
            assert_eq!(outgoing_cost(&nwk, NEXT_HOP), Some(1), "the link is not judged on one failure");
            let counter_after_first = nwk.nib.outgoing_frame_counter;

            // Not before the shortest delay.
            block_on(nwk.process_pending_routing());
            assert!(nwk.mac.tx_history().is_empty());
            retry_pass(&mut nwk);

            assert_eq!(nwk.retries.len(), 0);
            let record = assert_some!(nwk.mac.tx_history().first(), "retransmitted");
            assert_eq!(tx_short_dst(record), Some(NEXT_HOP));
            let (header, aux, payload) = assert_some!(decrypt_recorded(record.payload.as_slice()));
            assert_eq!(header.seq_number, confirm.nsdu_handle, "the frame's own NWK sequence number");
            assert_eq!(header.dst_addr, FAR);
            assert_eq!(payload.as_slice(), &[0xAB, 0xCD]);
            assert!(aux.frame_counter >= counter_after_first, "a fresh frame counter, above the first copy's");
            assert_eq!(nwk.routing.next_hop(FAR), Some(NEXT_HOP));
            assert_eq!(outgoing_cost(&nwk, NEXT_HOP), Some(1));
            assert_eq!(nwk.counters().retry_overflows, 0);
        }

        /// Only when every retransmission failed too is the link judged:
        /// the route goes and the link's outgoing cost is cleared, as on the
        /// first failure before.
        #[test]
        fn a_unicast_whose_retransmissions_fail_judges_the_link() {
            let mut nwk = assert_some!(coordinator());
            nwk.mac.set_tx_failures(1 + u32::from(NWK_RETRIES));
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 5, &[0x01], true, false)));
            for _ in 1..NWK_RETRIES {
                retry_pass(&mut nwk);
                assert_eq!(nwk.retries.len(), 1, "another retransmission is owed");
                assert_eq!(nwk.routing.next_hop(FAR), Some(NEXT_HOP));
            }
            retry_pass(&mut nwk);
            assert_eq!(nwk.retries.len(), 0, "given up");
            assert_eq!(nwk.routing.next_hop(FAR), None, "the failed route is removed");
            assert_eq!(outgoing_cost(&nwk, NEXT_HOP), Some(0), "the link waits for its next Link Status");
            assert!(nwk.mac.tx_history().is_empty());
        }

        /// The plain request keeps the confirm of its first transmission:
        /// the host's unicast without an APS ACK learns its outcome from it.
        #[test]
        fn the_plain_request_fails_at_once() {
            let mut nwk = assert_some!(coordinator());
            nwk.mac.set_tx_failures(1);
            assert_eq!(
                block_on(nwk.nlde_data_request(FAR, 5, &[0x01], true, false)).err(),
                Some(NwkStatus::RouteError)
            );
            assert_eq!(nwk.retries.len(), 0);
            assert_eq!(nwk.routing.next_hop(FAR), None);
        }

        /// A unicast the full queue cannot keep fails at once, as before,
        /// and is counted (`NWK_RETRY_OVERFLOW`).
        #[test]
        fn a_full_queue_counts_the_overflow_and_fails_at_once() {
            let mut nwk = assert_some!(coordinator());
            for index in 0..MAX_RETRY_QUEUE.truncate::<u16>() {
                assert_ok!(nwk.routing.update_route(ShortAddress::new(0x5000 + index), NEXT_HOP, 2));
                nwk.mac.set_tx_failures(1);
                assert_ok!(block_on(nwk.nlde_data_request_retrying(
                    ShortAddress::new(0x5000 + index),
                    5,
                    &[0x01],
                    true,
                    false
                )));
            }
            assert_eq!(nwk.retries.len(), MAX_RETRY_QUEUE);
            nwk.mac.set_tx_failures(1);
            assert_eq!(
                block_on(nwk.nlde_data_request_retrying(FAR, 5, &[0x01], true, false)).err(),
                Some(NwkStatus::RouteError)
            );
            assert_eq!(nwk.counters().retry_overflows, 1);
            assert_eq!(nwk.routing.next_hop(FAR), None);
        }

        /// A relayed source-routed unicast waits too; the Network Status
        /// (source route failure) goes to its originator only once every
        /// retransmission failed.
        #[test]
        fn a_relay_reports_a_source_route_failure_only_after_its_retransmissions() {
            let mut relay = node(DeviceType::Router, OUR_ADDR);
            neighbour_with_cost(&mut relay, FAR, 1);
            relay.mac.set_tx_failures(1 + u32::from(NWK_RETRIES));
            let mut header = frame(NwkFrameType::Data, CONCENTRATOR, FAR);
            header.frame_control = header.frame_control.with_source_route(true);
            let mut relay_list = Vec::new();
            assert_ok!(relay_list.push(OUR_ADDR));
            header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });

            assert_ok!(block_on(relay.relay_frame_source_routed(&header, &[0x02], 4, PEER)), "kept");
            assert!(relay.pending_route_errors.is_empty());
            exhaust_retries(&mut relay);
            assert_eq!(relay.retries.len(), 0);
            assert_eq!(
                assert_some!(relay.pending_route_errors.first()).status_code,
                NetworkStatusCommand::SOURCE_ROUTE_FAILURE
            );
        }

        /// A relayed unicast delivered on a retransmission refreshes its
        /// route and sends no Network Status.
        #[test]
        fn a_relay_delivered_on_a_retransmission_keeps_its_route() {
            let mut relay = node(DeviceType::Router, OUR_ADDR);
            neighbour_with_cost(&mut relay, NEXT_HOP, 1);
            assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 2));
            relay.routing.age_by(100);
            relay.mac.set_tx_failures(1);
            let header = frame(NwkFrameType::Data, ORIGIN, FAR);
            assert_ok!(block_on(relay.relay_frame(&header, &[0x03], PEER)));
            retry_pass(&mut relay);
            assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(NEXT_HOP));
            assert_eq!(assert_some!(relay.routing.get_entry(FAR)).age, 0, "the route carried the frame");
            assert!(relay.pending_route_errors.is_empty());
        }

        /// Leaving the network drops the frames waiting for it.
        #[test]
        fn leaving_drops_the_waiting_frames() {
            let mut nwk = assert_some!(coordinator());
            nwk.mac.set_tx_failures(1);
            assert_ok!(block_on(nwk.nlde_data_request_retrying(FAR, 5, &[0x01], true, false)));
            assert_eq!(nwk.retries.len(), 1);
            assert_ok!(nwk.nlme_reset(false));
            assert_eq!(nwk.retries.len(), 0);
        }
    }

    use super::*;
    #[cfg(feature = "router")]
    use crate::frames::{PanIdConflictReport, PanIdUpdate};
    #[cfg(feature = "router")]
    use crate::{
        ChildPoll,
        ChildPollOutcome,
        ROUTER_CHILD_SILENCE_SECS,
        conflict::NETWORK_BROADCAST_DELIVERY_TIME_US,
        frames::{PARENT_INFO_MASK, ed_timeout_enum_to_seconds},
        neighbor::{LINK_STATUS_PERIOD_SECS, MAX_NEIGHBORS, ROUTER_AGE_LIMIT},
        retry::{MAX_RETRY_QUEUE, NWK_RETRIES, RETRY_DELAY_MAX_US},
        routing::{
            self,
            MAX_BTR,
            MAX_ROUTES,
            MAX_RREQ_RECORDS,
            ROUTE_DISCOVERY_TIMEOUT_US,
            ROUTE_EVICTION_MIN_AGE_SECS,
            ROUTE_EXPIRY_SECS,
        },
        security::{self, DEFAULT_REPLAY_STALE_SECS},
    };
    use crate::{
        frames::{ED_TIMEOUT_ENUM_DEFAULT, ED_TIMEOUT_ENUM_REQUESTED},
        neighbor,
        security::MAX_FRAME_COUNTER_ENTRIES,
    };
    #[cfg(feature = "adaptive-indirect")]
    use crate::{
        indirect::{DEFAULT_HOLD_MS, MAX_INDIRECT},
        poll_estimate::MAX_HOLD_SECS,
    };
    use alloc::vec;
    use core::{
        future::Future,
        iter,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    #[cfg(feature = "router")]
    use zigbee_mac::CapabilityInfo;
    #[cfg(feature = "router")]
    use zigbee_mac::PlatformServices as _;
    use zigbee_mac::mock::{self, TxRecord};
    use zigbee_types::PanId;

    const PEER: ShortAddress = ShortAddress::new(0x3333);
    const FAR: ShortAddress = ShortAddress::new(0x2222);
    const NEXT_HOP: ShortAddress = ShortAddress::new(0x4444);
    const PAN: PanId = PanId::new(0x1234);
    #[cfg(feature = "router")]
    const EPID: IeeeAddress = [0xE0; 8];
    const NETWORK_KEY: AesKey = [0x21; 16];
    const KEY_SEQ: u8 = 3;
    const ORIGIN: ShortAddress = ShortAddress::new(0x7777);
    const ORIGIN_IEEE: IeeeAddress = [0xA0; 8];
    const RELAY_IEEE: IeeeAddress = [0xB0; 8];
    #[cfg(feature = "router")]
    const DEST_IEEE: IeeeAddress = [0xC0; 8];
    /// Floor of the relaying device's durable outgoing-counter reservation.
    const RESERVED_FLOOR: u32 = 0x0100;
    /// The concentrator that originates many-to-one Route Requests.
    #[cfg(feature = "router")]
    const CONCENTRATOR: ShortAddress = ShortAddress::new(0x0000);
    /// The 2-bit frame type field has one value with no meaning in this
    /// stack (0b10). It parses like any other header, so it has to be
    /// refused explicitly.
    #[cfg(feature = "router")]
    const RESERVED_FRAME_TYPE: u8 = 0b10;
    const LEAVE_INDICATION: LeaveCommand =
        LeaveCommand { remove_children: false, request: false, rejoin: false };
    #[cfg(feature = "router")]
    const PARENT: ShortAddress = ShortAddress::new(0x1C2D);
    #[cfg(feature = "router")]
    const STALE_CHILD: ShortAddress = ShortAddress::new(0x5A5A);
    #[cfg(feature = "router")]
    const STALE_CHILD_IEEE: IeeeAddress = [0x5A; 8];
    #[cfg(feature = "router")]
    const MOVED_OLD: ShortAddress = ShortAddress::new(0x2E4D);
    #[cfg(feature = "router")]
    const MOVED_NEW: ShortAddress = ShortAddress::new(0xD724);
    #[cfg(feature = "router")]
    const MOVED_IEEE: IeeeAddress = [0x05, 0x04, 0x03, 0x02, 0x01, 0x38, 0xC1, 0xA4];
    #[cfg(feature = "router")]
    const BEYOND: ShortAddress = ShortAddress::new(0x6F5A);
    #[cfg(feature = "router")]
    const RESTORED_CHILD: ShortAddress = FAR;
    #[cfg(feature = "router")]
    const RESTORED_CHILD_IEEE: IeeeAddress = [0xC7; 8];
    /// A SONOFF SNZB-01 (the field device) behind the router `PEER`.
    #[cfg(feature = "router")]
    const BEHIND_PEER: ShortAddress = ShortAddress::new(0x23D9);
    #[cfg(feature = "router")]
    const BEHIND_PEER_IEEE: IeeeAddress = [0x5D, 0x5C, 0x5B, 0x5A, 0x00, 0x4B, 0x12, 0x00];

    const OUR_ADDR: ShortAddress = ShortAddress::new(0x1111);

    #[cfg(feature = "router")]
    #[test]
    fn empty_source_route_delivers_directly_to_the_destination() {
        let sr = SourceRoute { relay_count: 0, relay_index: 0, relay_list: Vec::new() };
        assert_eq!(process_source_route(&sr, OUR_ADDR, ShortAddress::new(0x2222)), Ok((ShortAddress::new(0x2222), 0)));
    }

    /// Minimal executor: every `mock::Mac` primitive completes without
    /// yielding.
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

    /// Let every scheduled broadcast that is still waiting out its jitter go
    /// on air — and nothing else: retransmissions that fall due later stay
    /// pending.
    #[cfg(feature = "router")]
    fn send_scheduled_relays(nwk: &mut NwkLayer<mock::Mac>) {
        let now = nwk.mac.monotonic_micros();
        let latest = nwk
            .broadcast_tx
            .entries
            .iter()
            .filter(|entry| !entry.sent)
            .map(|entry| entry.deadline_us.wrapping_sub(now))
            .filter(|remaining| remaining.cast_signed() >= 0_i32)
            .max();
        if let Some(remaining) = latest {
            block_on(nwk.mac.delay_micros(remaining));
        }
        block_on(nwk.service_broadcast_tx());
    }

    /// Run the broadcast schedule to completion: every jittered relay, every
    /// Route Request retry and every passive-acknowledgement retransmission.
    #[cfg(feature = "router")]
    fn drain_scheduled_broadcasts(nwk: &mut NwkLayer<mock::Mac>) {
        for _ in 0_i32..64_i32 {
            let now = nwk.mac.monotonic_micros();
            let Some(next) = nwk
                .broadcast_tx
                .entries
                .iter()
                .map(|entry| entry.deadline_us.wrapping_sub(now))
                .map(|remaining| if remaining.cast_signed() < 0_i32 { 0 } else { remaining })
                .min()
            else {
                return;
            };
            block_on(nwk.mac.delay_micros(next));
            block_on(nwk.service_broadcast_tx());
        }
        assert!(nwk.broadcast_tx.entries.is_empty(), "broadcast schedule never drained");
    }

    fn node(device_type: DeviceType, addr: ShortAddress) -> NwkLayer<mock::Mac> {
        let mut nwk = NwkLayer::new(mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]), device_type);
        nwk.joined = true;
        nwk.nib.network_address = addr;
        nwk.nib.pan_id = PAN;
        nwk.nib.parent_address = ShortAddress::new(0x0000);
        nwk.nib.security_enabled = false;
        nwk
    }

    fn frame(frame_type: NwkFrameType, src: ShortAddress, dst: ShortAddress) -> NwkHeader {
        NwkHeader {
            frame_control:     NwkFrameControl::new().with_frame_type(u8::from(frame_type)).with_protocol_version(0x02),
            dst_addr:          dst,
            src_addr:          src,
            radius:            5,
            seq_number:        7,
            dst_ieee:          None,
            src_ieee:          None,
            multicast_control: None,
            source_route:      None,
        }
    }

    /// The bytes of a NWK frame with `header` and `payload`.
    fn encode(header: &NwkHeader, payload: &[u8]) -> Vec<u8, 128> {
        let mut buf = [0_u8; 128];
        let header_len = header.serialize(&mut buf);
        buf.iter().take(header_len).chain(payload).copied().take(128).collect()
    }

    /// A NWK command payload: the command identifier `id`, then `body`.
    fn command_payload(id: NwkCommandId, body: &[u8]) -> Vec<u8, 32> {
        iter::once(u8::from(id)).chain(body.iter().copied()).take(32).collect()
    }

    fn tx_short_dst(record: &TxRecord) -> Option<ShortAddress> {
        if let MacAddress::Short(_, addr) = record.dst { Some(addr) } else { None }
    }

    /// Returns `(nwk_header, first payload byte)` of a recorded transmission.
    #[cfg(feature = "router")]
    fn tx_frame(record: &TxRecord) -> Option<(NwkHeader, u8)> {
        let bytes = record.payload.as_slice();
        let (header, consumed) = NwkHeader::parse(bytes)?;
        Some((header, *bytes.get(consumed)?))
    }

    /// Transmissions after which a failed unicast is final in this build:
    /// the first, and with the coordinator NCP's retry queue its
    /// retransmissions (`crate::retry`).
    #[cfg(feature = "router")]
    fn failed_sequence() -> u32 { if MAX_RETRY_QUEUE == 0 { 1 } else { u32::from(NWK_RETRIES).saturating_add(1) } }

    /// Run the retry queue's retransmissions until it gave every frame up
    /// (nothing without a queue).
    #[cfg(feature = "router")]
    fn exhaust_retries(nwk: &mut NwkLayer<mock::Mac>) {
        if MAX_RETRY_QUEUE == 0 {
            return;
        }
        for _ in 0..NWK_RETRIES {
            block_on(nwk.mac.delay_micros(RETRY_DELAY_MAX_US));
            block_on(nwk.service_nwk_retries());
        }
    }

    // ── Secured multi-hop helpers ────────────────────────────

    /// A joined device on a NWK-secured network holding the shared key.
    fn secured_node(device_type: DeviceType, addr: ShortAddress, ieee: IeeeAddress) -> NwkLayer<mock::Mac> {
        let mut nwk = node(device_type, addr);
        nwk.nib.ieee_address = ieee;
        nwk.nib.security_enabled = true;
        nwk.nib.active_key_seq_number = KEY_SEQ;
        nwk.security.set_network_key(NETWORK_KEY, KEY_SEQ);
        assert!(nwk.nib.set_frame_counter_reservation(0, RESERVED_FLOOR));
        nwk
    }

    /// Re-secure a plaintext on-air frame as `transmitter` would send it:
    /// NWK security is hop by hop, so the auxiliary header names the
    /// transmitter, not the NWK source.
    #[cfg(feature = "router")]
    fn secure_as(transmitter: &mut NwkLayer<mock::Mac>, plain: &[u8]) -> Option<Vec<u8, 128>> {
        let (mut header, consumed) = NwkHeader::parse(plain)?;
        header.frame_control = header.frame_control.with_security(true);
        let mut bytes = [0; 128];
        let len = transmitter.build_nwk_frame(&header, plain.get(consumed..)?, &mut bytes).ok()?;
        Vec::from_slice(bytes.get(..len)?).ok()
    }

    fn frame_with_network_key(
        header: &NwkHeader,
        payload: &[u8],
        key: AesKey,
        sequence: u8,
        counter: u32,
    ) -> Option<Vec<u8, 128>> {
        let mut sender = secured_node(DeviceType::EndDevice, header.src_addr, ORIGIN_IEEE);
        sender.security.set_network_key(key, sequence);
        sender.nib.active_key_seq_number = sequence;
        assert!(sender.nib.set_frame_counter_reservation(counter, counter.checked_add(1)?));
        let mut secured = header.clone();
        secured.frame_control = secured.frame_control.with_security(true);
        let mut bytes = [0; 128];
        let len = sender.build_nwk_frame(&secured, payload, &mut bytes).ok()?;
        Vec::from_slice(bytes.get(..len)?).ok()
    }

    #[test]
    fn secured_transmissions_name_the_sequence_of_the_key_actually_used() {
        // The NIB copy drifts (as public `nib_mut()` access allows); every
        // secured sender must still name the active key entry's sequence.
        let check = |nwk: &NwkLayer<mock::Mac>, index: usize| {
            let bytes = assert_some!(nwk.mac.tx_history().get(index)).payload.as_slice();
            let (_, header_len) = assert_some!(NwkHeader::parse(bytes));
            let (aux, _) = assert_some!(NwkSecurityHeader::parse(assert_some!(bytes.get(header_len..))));
            assert_eq!(aux.key_seq_number, KEY_SEQ);
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            receiver.joined = true;
            assert!(block_on(receiver.process_incoming_nwk_frame(bytes, 42)).is_some());
        };

        let mut sender = secured_node(DeviceType::EndDevice, ORIGIN, ORIGIN_IEEE);
        sender.nib.active_key_seq_number = KEY_SEQ.wrapping_add(9);
        assert_ok!(block_on(sender.nlde_data_request(OUR_ADDR, 5, &[0xAB], true, false)));
        check(&sender, 0);

        let mut leaver = secured_node(DeviceType::EndDevice, ORIGIN, ORIGIN_IEEE);
        leaver.nib.active_key_seq_number = KEY_SEQ.wrapping_add(9);
        assert_ok!(block_on(leaver.nlme_leave(false)));
        let leave_frame = assert_some!(leaver.mac.tx_history().first()).payload.as_slice();
        let (_, leave_header_len) = assert_some!(NwkHeader::parse(leave_frame));
        let (leave_aux, _) = assert_some!(NwkSecurityHeader::parse(assert_some!(leave_frame.get(leave_header_len..))));
        assert_eq!(leave_aux.key_seq_number, KEY_SEQ);
    }

    #[test]
    fn incoming_frames_must_name_the_network_key_with_the_extended_nonce() {
        let header = frame(NwkFrameType::Data, ORIGIN, OUR_ADDR);
        let on_air = assert_some!(frame_with_network_key(&header, &[0xCA, 0xFE], NETWORK_KEY, KEY_SEQ, 10));
        let (_, header_len) = assert_some!(NwkHeader::parse(&on_air));
        // Key identifier 0 (data/link key), 2 (key-transport), and the
        // extended nonce cleared, each with an otherwise valid frame.
        for tamper in [|sc: u8| sc & !0x18, |sc: u8| (sc & !0x18) | 0x10, |sc: u8| sc & !0x20] {
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            let mut bad = on_air.clone();
            *assert_some!(bad.get_mut(header_len)) = tamper(*assert_some!(bad.get(header_len)));
            assert!(block_on(receiver.process_incoming_nwk_frame(&bad, 42)).is_none());
            assert_eq!(receiver.rx_security_stats.security_header_parse_failures, 1);
            assert_eq!(receiver.rx_security_stats.decrypt_failures, 0);
            // Nothing was committed, so the genuine frame still authenticates.
            assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_some());
        }
    }

    #[test]
    fn staged_newer_key_activates_on_authenticated_data_including_sequence_wrap() {
        for (active, staged) in [(3, 4), (255, 0)] {
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            receiver.security.set_network_key(NETWORK_KEY, active);
            receiver.nib.active_key_seq_number = active;
            assert!(receiver.security.stage_network_key([0x42; 16], staged));
            let on_air = assert_some!(frame_with_network_key(
                &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
                &[0xCA, 0xFE],
                [0x42; 16],
                staged,
                10,
            ));
            assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_some());
            assert_eq!(assert_some!(receiver.security.active_key()).seq_number, staged);
            assert_eq!(receiver.nib.active_key_seq_number, staged);
            assert!(receiver.security.staged_key().is_none());
            assert_eq!(assert_some!(receiver.security.secondary_key()).seq_number, active);
            assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, staged, 10));

            // Retained old-key traffic remains readable, but never reverses
            // the switch, even after a duplicate Transport-Key delivery.
            for restage in [false, true] {
                if restage {
                    assert!(receiver.security.stage_network_key(NETWORK_KEY, active));
                }
                let previous = assert_some!(frame_with_network_key(
                    &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
                    &[0xAB],
                    NETWORK_KEY,
                    active,
                    20 + u32::from(restage),
                ));
                assert!(block_on(receiver.process_incoming_nwk_frame(&previous, 42)).is_some());
                assert_eq!(assert_some!(receiver.security.active_key()).seq_number, staged);
                assert_eq!(receiver.nib.active_key_seq_number, staged);
                assert!(receiver.security.staged_key().is_none());
            }
        }
    }

    #[test]
    fn switch_key_retransmission_cannot_reactivate_previous_key_or_release_activation_barrier() {
        for (active, newer) in [(3, 4), (255, 0)] {
            for received_activation in [false, true] {
                let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
                receiver.security.set_network_key(NETWORK_KEY, active);
                receiver.nib.active_key_seq_number = active;
                receiver.security.commit_frame_counter_for_key(&ORIGIN_IEEE, active, 100);
                assert!(receiver.security.stage_network_key([0x42; 16], newer));
                if received_activation {
                    receiver.set_lifecycle_persistence_enabled(true);
                    let on_air = assert_some!(frame_with_network_key(
                        &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
                        &[0xAB],
                        [0x42; 16],
                        newer,
                        10,
                    ));
                    assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_some());
                } else {
                    assert!(receiver.switch_active_network_key(newer));
                }

                // A duplicate Switch-Key can target the now-retained key,
                // with or without a retransmitted old Transport-Key first.
                for restage in [false, true] {
                    if restage {
                        assert!(receiver.security.stage_network_key(NETWORK_KEY, active));
                    }
                    assert!(!receiver.switch_active_network_key(active));
                    assert!(receiver.switch_active_network_key(newer));
                    assert_eq!(receiver.nib.active_key_seq_number, newer);
                    assert_eq!(assert_some!(receiver.security.active_key()).seq_number, newer);
                    assert_eq!(assert_some!(receiver.security.secondary_key()).seq_number, active);
                    assert!(receiver.security.staged_key().is_none());
                    assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, active, 100));
                    assert_eq!(receiver.security.activation_pending(), received_activation);
                }

                if received_activation {
                    assert_eq!(
                        assert_some!(receiver.pending_lifecycle_replay()).1,
                        NwkLifecyclePersistence::SecurityState
                    );
                    assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, newer, 10));
                    block_on(receiver.complete_lifecycle_persistence());
                    assert!(!receiver.security.activation_pending());
                    assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, newer, 10));
                }
            }
        }
    }

    #[test]
    fn bad_mic_or_replayed_staged_key_never_activates_or_commits_a_floor() {
        for replayed in [false, true] {
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let mut on_air = assert_some!(frame_with_network_key(
                &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
                &[0xAB],
                [0x42; 16],
                KEY_SEQ + 1,
                10,
            ));
            if replayed {
                receiver.security.commit_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10);
            } else {
                *assert_some!(on_air.last_mut()) ^= 1;
            }
            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            assert!(
                block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                    .is_none()
            );
            assert!(!replay_committed, "a rejected frame must not reach replay persistence");
            assert_eq!(assert_some!(receiver.security.active_key()).seq_number, KEY_SEQ);
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ);
            assert_eq!(assert_some!(receiver.security.staged_key()).seq_number, KEY_SEQ + 1);
            assert!(receiver.pending_lifecycle_replay().is_none());
            assert_eq!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10), !replayed,);
        }
    }

    #[test]
    fn activated_local_data_requires_security_snapshot_but_can_become_child_owned() {
        let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
            &[0xAB],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        receiver.set_lifecycle_persistence_enabled(true);
        let mut replay_committed = false;
        let mut commit = |_| {
            replay_committed = true;
            false
        };
        assert!(
            block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                .is_some()
        );
        assert!(!replay_committed, "activation must persist its snapshot before replay");
        assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState,);
        assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        receiver.classify_pending_lifecycle_replay(NwkLifecyclePersistence::ChildState);
        assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::ChildState,);
        block_on(receiver.complete_lifecycle_persistence());
        assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
    }

    #[test]
    fn rejected_frame_admission_never_activates_a_staged_key() {
        for rejected in 0_i32..4_i32 {
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let mut header = frame(NwkFrameType::Data, ORIGIN, OUR_ADDR);
            match rejected {
                0_i32 => header.frame_control = header.frame_control.with_frame_type(3),
                1_i32 => header.dst_addr = ShortAddress::new(0xFFFE),
                2_i32 => header.dst_addr = FAR,
                _ => {
                    header.src_addr = OUR_ADDR;
                    header.src_ieee = Some(ORIGIN_IEEE);
                    header.frame_control = header.frame_control.with_src_ieee_present(true);
                    header.frame_control = header.frame_control.with_frame_type(3);
                },
            }
            let on_air = assert_some!(frame_with_network_key(&header, &[0xAB], [0x42; 16], KEY_SEQ + 1, 10));
            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            assert!(
                block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                    .is_none()
            );
            assert!(!replay_committed, "a rejected frame cannot commit replay");
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ);
            assert!(!receiver.security.activation_pending());
            assert!(receiver.pending_lifecycle_replay().is_none());
            assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        }
    }

    #[test]
    fn failed_replay_hook_does_not_activate_or_consume_the_staged_keys_floor() {
        let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
            &[0xAB],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        let mut commit = |_| false;
        assert!(
            block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                .is_none()
        );
        assert_eq!(assert_some!(receiver.security.active_key()).seq_number, KEY_SEQ);
        assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ);
        assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_some());
        assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
    }

    #[test]
    fn activation_abort_preserves_floor_and_cannot_bypass_the_snapshot_on_retry() {
        let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
            &[0xAB],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        for _ in 0_i32..2_i32 {
            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            assert!(
                block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                    .is_some()
            );
            assert!(!replay_committed, "retry must still checkpoint before replay");
            assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState,);
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
            receiver.abort_lifecycle_persistence();
            // Completing a transaction that was aborted cannot release the
            // activation fence, nor can disabling durability for a retry.
            block_on(receiver.complete_lifecycle_persistence());
            receiver.set_lifecycle_persistence_enabled(false);
            assert!(receiver.security.activation_pending());
            assert!(receiver.pending_lifecycle_replay().is_none());
            assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
            assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
            assert_eq!(
                block_on(receiver.nlde_data_request(ORIGIN, 5, &[0x01], true, false)).err(),
                Some(NwkStatus::NotPermitted),
            );
            assert!(receiver.mac.tx_history().is_empty());
        }
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_some());
        block_on(receiver.complete_lifecycle_persistence());
        assert!(!receiver.security.activation_pending());
        assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        assert_ok!(block_on(receiver.nlde_data_request(ORIGIN, 5, &[0x01], true, false)));
    }

    #[test]
    fn activated_parent_leave_keeps_its_security_persistence_precedence() {
        let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        receiver.nib.parent_address = ORIGIN;
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Command, ORIGIN, OUR_ADDR),
            &[u8::from(NwkCommandId::Leave), 0x40],
            [0x42; 16],
            KEY_SEQ + 1,
            10,
        ));
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(matches!(
            receiver.take_command_outcome(),
            Some(NwkCommandOutcome::LeaveRequested { src: _, rejoin: _, remove_children: _ })
        ));
        receiver.classify_pending_lifecycle_replay(NwkLifecyclePersistence::ChildState);
        assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState);
        assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
        assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
    }

    #[test]
    fn activation_from_ordinary_command_or_self_conflict_requires_a_security_snapshot() {
        for self_conflict in [false, true] {
            let mut receiver = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let mut header = frame(NwkFrameType::Command, ORIGIN, OUR_ADDR);
            if self_conflict {
                header.src_addr = OUR_ADDR;
                header.src_ieee = Some(ORIGIN_IEEE);
                header.frame_control = header.frame_control.with_src_ieee_present(true);
            }
            let on_air = assert_some!(frame_with_network_key(
                &header,
                &[u8::from(NwkCommandId::EdTimeoutResponse), 0, 0],
                [0x42; 16],
                KEY_SEQ + 1,
                10,
            ));
            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            assert!(
                block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit,))
                    .is_none()
            );
            assert!(!replay_committed, "activation must not commit replay before its snapshot");
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
            assert_eq!(assert_some!(receiver.security.active_key()).seq_number, KEY_SEQ + 1);
            assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState);
            assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
            assert_eq!(receiver.take_command_outcome().is_some(), self_conflict);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn storeless_activation_relays_with_the_new_key_and_nib_sequence() {
        for dst in [ShortAddress::BROADCAST, FAR] {
            let mut receiver = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
            assert_ok!(receiver.routing.update_route(FAR, NEXT_HOP, 1));
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let on_air = assert_some!(frame_with_network_key(
                &frame(NwkFrameType::Data, ORIGIN, dst),
                &[0xAB],
                [0x42; 16],
                KEY_SEQ + 1,
                10
            ));
            let _: Option<NwkIndication<'_>> = block_on(receiver.process_incoming_nwk_frame(&on_air, 42));
            send_scheduled_relays(&mut receiver);
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
            assert!(!receiver.security.activation_pending());
            assert!(receiver.pending_lifecycle_replay().is_none());
            assert_eq!(receiver.mac.tx_history().len(), 1);
            let (_, aux, payload) =
                assert_some!(decrypt_recorded_with_key(&assert_some!(recorded_frame(&receiver, 0)), &[0x42; 16]));
            assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
            assert_eq!(payload.as_slice(), &[0xAB]);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn activated_child_leave_still_waits_for_the_child_store() {
        let mut receiver = parent_with_sleepy_child();
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Command, ORIGIN, OUR_ADDR),
            &[u8::from(NwkCommandId::Leave), 0],
            [0x42; 16],
            KEY_SEQ + 1,
            10,
        ));
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(matches!(receiver.take_command_outcome(), Some(NwkCommandOutcome::DeviceLeft { src: _, ieee: _ })));
        receiver.classify_pending_lifecycle_replay(NwkLifecyclePersistence::SecurityState);
        assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::ChildState);
        assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
        assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
    }

    #[test]
    #[cfg(feature = "router")]
    fn activation_defers_broadcast_and_unicast_relays_until_durable_completion() {
        for dst in [ShortAddress::BROADCAST, ShortAddress::new(0xFFFB), FAR] {
            let mut receiver = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
            assert_ok!(receiver.routing.update_route(FAR, NEXT_HOP, 1));
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let header = frame(NwkFrameType::Data, ORIGIN, dst);
            let on_air = assert_some!(frame_with_network_key(&header, &[0xAB], [0x42; 16], KEY_SEQ + 1, 10));
            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            let indication = block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(
                &on_air,
                42,
                Some(PEER),
                &mut commit,
            ));
            assert!(!replay_committed, "no replay commit before the security snapshot");
            assert_eq!(indication.is_some(), dst == ShortAddress::BROADCAST);
            assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ + 1);
            assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState);
            assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
            assert!(!receiver.btr.is_duplicate(ORIGIN, header.seq_number));
            assert!(receiver.mac.tx_history().is_empty());
            assert_eq!(receiver.nib.outgoing_frame_counter, 0);
            assert_eq!(assert_some!(receiver.pending_lifecycle_relay.as_ref()).previous_hop, PEER);
            assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
            send_scheduled_relays(&mut receiver);
            assert!(receiver.mac.tx_history().is_empty());

            // Simulates the owner having committed snapshot, child state
            // (if any), and replay floor; only this call may release the relay.
            block_on(receiver.complete_lifecycle_persistence());
            send_scheduled_relays(&mut receiver);
            assert_eq!(receiver.mac.tx_history().len(), 1);
            assert_eq!(
                tx_short_dst(assert_some!(receiver.mac.tx_history().first())),
                Some(if dst == FAR { NEXT_HOP } else { ShortAddress::BROADCAST })
            );
            let (relayed, aux, payload) =
                assert_some!(decrypt_recorded_with_key(&assert_some!(recorded_frame(&receiver, 0)), &[0x42; 16]));
            assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
            assert_eq!(aux.source_address, RELAY_IEEE);
            assert_eq!(payload.as_slice(), &[0xAB]);
            assert_eq!(relayed.radius, header.radius - 1);
            assert_eq!(relayed.src_addr, ORIGIN);
            assert_eq!(relayed.dst_addr, dst);
            assert!(!receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
            assert_eq!(receiver.btr.is_duplicate(ORIGIN, header.seq_number), dst != FAR);
            block_on(receiver.complete_lifecycle_persistence());
            send_scheduled_relays(&mut receiver);
            assert_eq!(receiver.mac.tx_history().len(), 1);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn activation_abort_discards_deferred_relay_without_poisoning_btr_or_replay() {
        for dst in [ShortAddress::BROADCAST, FAR] {
            let mut receiver = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
            assert_ok!(receiver.routing.update_route(FAR, NEXT_HOP, 1));
            assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            let header = frame(NwkFrameType::Data, ORIGIN, dst);
            let on_air = assert_some!(frame_with_network_key(&header, &[0xAB], [0x42; 16], KEY_SEQ + 1, 10));
            receiver.set_lifecycle_persistence_enabled(true);
            let _: Option<NwkIndication<'_>> = block_on(receiver.process_incoming_nwk_frame(&on_air, 42));
            receiver.abort_lifecycle_persistence();
            assert!(receiver.pending_lifecycle_relay.is_none());
            block_on(receiver.complete_lifecycle_persistence());
            send_scheduled_relays(&mut receiver);
            assert!(receiver.mac.tx_history().is_empty());
            assert_eq!(receiver.nib.outgoing_frame_counter, 0);
            assert!(!receiver.btr.is_duplicate(ORIGIN, header.seq_number));
            assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));

            receiver.set_lifecycle_persistence_enabled(true);
            let mut replay_committed = false;
            let mut commit = |_| {
                replay_committed = true;
                false
            };
            let _: Option<NwkIndication<'_>> =
                block_on(receiver.process_incoming_nwk_frame_from_with_replay_commit(&on_air, 42, None, &mut commit));
            assert!(receiver.mac.tx_history().is_empty());
            assert!(!replay_committed, "a failed activation must not take the replay fast path");
            block_on(receiver.complete_lifecycle_persistence());
            send_scheduled_relays(&mut receiver);
            assert_eq!(receiver.mac.tx_history().len(), 1);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn btr_duplicate_with_staged_key_does_not_activate_it() {
        let mut receiver = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let header = frame(NwkFrameType::Data, ORIGIN, ShortAddress::BROADCAST);
        let on_air = assert_some!(frame_with_network_key(&header, &[0xAB], [0x42; 16], KEY_SEQ + 1, 10));
        receiver.btr.record(ORIGIN, header.seq_number);
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(receiver.nib.active_key_seq_number, KEY_SEQ);
        assert_eq!(assert_some!(receiver.security.active_key()).seq_number, KEY_SEQ);
        assert!(receiver.pending_lifecycle_replay().is_none());
        assert!(receiver.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        assert!(receiver.mac.tx_history().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn activated_route_record_appends_this_hop_only_after_completion() {
        let mut receiver = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert_ok!(receiver.routing.update_route(FAR, NEXT_HOP, 1));
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Command, ORIGIN, FAR),
            &[u8::from(NwkCommandId::RouteRecord), 0],
            [0x42; 16],
            KEY_SEQ + 1,
            10,
        ));
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(receiver.mac.tx_history().is_empty());
        assert_eq!(assert_some!(receiver.pending_lifecycle_replay()).1, NwkLifecyclePersistence::SecurityState);
        block_on(receiver.complete_lifecycle_persistence());
        let (_, aux, payload) =
            assert_some!(decrypt_recorded_with_key(&assert_some!(recorded_frame(&receiver, 0)), &[0x42; 16]));
        assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
        assert_eq!(assert_some!(route_record_relays(&payload)).as_slice(), &[OUR_ADDR]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn activated_unicast_is_not_exposed_to_a_sleepy_child_before_completion() {
        let mut receiver = parent_with_sleepy_child();
        assert!(receiver.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let on_air = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, PEER, ORIGIN),
            &[0xAB],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        receiver.set_lifecycle_persistence_enabled(true);
        assert!(block_on(receiver.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(!receiver.indirect_queue().has_pending(ORIGIN));
        assert_eq!(receiver.mac.indirect_pending_history(), []);
        assert!(receiver.mac.tx_history().is_empty());
        block_on(receiver.complete_lifecycle_persistence());
        assert!(receiver.indirect_queue().has_pending(ORIGIN));
        assert_eq!(receiver.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, ORIGIN), true)),);
        assert!(receiver.mac.tx_history().is_empty());
    }

    /// Copy a recorded transmission out of the mock MAC history.
    fn recorded_frame(nwk: &NwkLayer<mock::Mac>, index: usize) -> Option<Vec<u8, 128>> {
        Vec::from_slice(nwk.mac.tx_history().get(index)?.payload.as_slice()).ok()
    }

    /// The exact bytes an originator puts on air for `dst`, produced by the
    /// real transmit path rather than by a hand-rolled test encoder.
    #[cfg(feature = "router")]
    fn secured_frame_on_air(dst: ShortAddress, payload: &[u8]) -> Option<Vec<u8, 128>> {
        let mut origin = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        if dst.get() < 0xFFF8 {
            // Reach the destination through the device under test.
            origin.routing.update_route(dst, OUR_ADDR, 1).ok()?;
        }
        // The originator secures and sends the frame.
        block_on(origin.nlde_data_request(dst, 5, payload, true, false)).ok()?;
        recorded_frame(&origin, 0)
    }

    // ── Route Request propagation helpers ────────────────────

    #[cfg(feature = "router")]
    fn standard_rreq(id: u8, dst: ShortAddress, path_cost: u8) -> RouteRequest {
        RouteRequest { command_options: 0x00, route_request_id: id, dst_addr: dst, path_cost, dst_ieee: None }
    }

    /// A many-to-one Route Request from a low-RAM concentrator (bit 3 set).
    #[cfg(feature = "router")]
    fn many_to_one_rreq(id: u8, path_cost: u8) -> RouteRequest {
        RouteRequest {
            command_options: ConcentratorType::LowRam.rreq_options(),
            route_request_id: id,
            dst_addr: ShortAddress::new(0xFFFC),
            path_cost,
            dst_ieee: None,
        }
    }

    /// The bytes a Route Request travels in: an unsecured NWK command
    /// broadcast whose header names the *originator*, not the transmitter.
    #[cfg(feature = "router")]
    fn rreq_on_air(originator: ShortAddress, seq: u8, radius: u8, rreq: &RouteRequest) -> Vec<u8, 128> {
        let destination = if ((rreq.command_options >> 3_i32) & 0x03) != 0 {
            ShortAddress::new(0xFFFC)
        } else {
            ShortAddress::BROADCAST
        };
        let mut header = frame(NwkFrameType::Command, originator, destination);
        header.seq_number = seq;
        header.radius = radius;
        let mut body = [0_u8; 16];
        let body_len = rreq.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteRequest, body.get(..body_len).unwrap_or_default());
        encode(&header, &payload)
    }

    /// Header and Route Request carried by an unsecured recorded transmission.
    #[cfg(feature = "router")]
    fn parse_rreq(bytes: &[u8]) -> Option<(NwkHeader, RouteRequest)> {
        let (header, consumed) = NwkHeader::parse(bytes)?;
        let (&id, body) = bytes.get(consumed..)?.split_first()?;
        assert_eq!(id, u8::from(NwkCommandId::RouteRequest), "the forwarded frame is a Route Request");
        Some((header, RouteRequest::parse(body)?))
    }

    /// Decrypt a recorded secured NWK frame with the shared network key.
    ///
    /// Returns `(header, auxiliary header, plaintext NWK payload)`.
    #[cfg(feature = "router")]
    fn decrypt_recorded(bytes: &[u8]) -> Option<(NwkHeader, NwkSecurityHeader, Vec<u8, MAX_NWK_FRAME>)> {
        decrypt_recorded_with_key(bytes, &NETWORK_KEY)
    }

    #[cfg(feature = "router")]
    fn decrypt_recorded_with_key(
        bytes: &[u8],
        key: &AesKey,
    ) -> Option<(NwkHeader, NwkSecurityHeader, Vec<u8, MAX_NWK_FRAME>)> {
        let (header, consumed) = NwkHeader::parse(bytes)?;
        let (aux, aux_len) = NwkSecurityHeader::parse(bytes.get(consumed..)?)?;
        let aad_len = consumed.checked_add(aux_len)?;
        let (received_aad, ciphertext) = bytes.split_at_checked(aad_len)?;
        let mut aad_buf = [0_u8; MAX_NWK_AAD];
        let aad = aad_buf.get_mut(..aad_len)?;
        aad.copy_from_slice(received_aad);
        let security_control = aad.get_mut(consumed)?;
        *security_control = (*security_control & !0x07) | 0x05;
        let plaintext = security::Context::new().decrypt(aad, ciphertext, key, &aux)?;
        Some((header, aux, plaintext))
    }

    /// Relay list carried by a Route Record command payload.
    #[cfg(feature = "router")]
    fn route_record_relays(payload: &[u8]) -> Option<Vec<ShortAddress, 8>> {
        let (&[id, count], list) = payload.split_first_chunk::<2>()?;
        assert_eq!(id, u8::from(NwkCommandId::RouteRecord));
        let (pairs, rest) = list.as_chunks::<2>();
        assert!(rest.is_empty(), "the relay list is whole addresses");
        assert_eq!(pairs.len(), usize::from(count));
        pairs.iter().map(|&pair| ShortAddress::new(u16::from_le_bytes(pair))).try_fold(
            Vec::new(),
            |mut relays, relay| {
                relays.push(relay).ok()?;
                Some(relays)
            },
        )
    }

    /// Copy the next unread transmission out of a router's MAC history.
    #[cfg(feature = "router")]
    fn next_transmission(nwk: &NwkLayer<mock::Mac>, seen: &mut usize) -> Option<Vec<u8, 128>> {
        let history = nwk.mac.tx_history();
        if history.len() <= *seen {
            return None;
        }
        let bytes = Vec::from_slice(history.get(*seen)?.payload.as_slice()).ok()?;
        *seen = seen.checked_add(1)?;
        Some(bytes)
    }

    /// Register a neighbour with an explicit link cost.
    ///
    /// The IEEE address is the one that device actually uses in these tests, so
    /// a frame from it is consistent with the neighbour table and does not look
    /// like an R22 §3.6.1.9.2 address conflict.
    #[cfg(feature = "router")]
    fn neighbour_with_cost(nwk: &mut NwkLayer<mock::Mac>, addr: ShortAddress, cost: u8) {
        let ieee = match addr {
            ORIGIN => ORIGIN_IEEE,
            OUR_ADDR => RELAY_IEEE,
            other => [other.get().truncate::<u8>(); 8],
        };
        nwk.update_neighbor_address(addr, ieee);
        let neighbor = assert_some!(nwk.neighbors.find_by_short_mut(addr), "the neighbour was just added");
        neighbor.device_type = neighbor::DeviceType::Router;
        neighbor.outgoing_cost = cost;
        neighbor.lqi = match cost {
            1 => 220,
            2 => 180,
            3 => 125,
            5 => 75,
            _ => 25,
        };
        neighbor.update_incoming_cost_from_lqi();
    }

    #[test]
    #[cfg(feature = "router")]
    fn concentrator_options_and_mtor_destinations_match_r22() {
        assert_eq!(ConcentratorType::HighRam.rreq_options(), 0x08);
        assert_eq!(ConcentratorType::LowRam.rreq_options(), 0x10);
        assert_eq!(ConcentratorType::from_rreq_options(0x08), Some(ConcentratorType::HighRam));
        assert_eq!(ConcentratorType::from_rreq_options(0x10), Some(ConcentratorType::LowRam));
        assert_eq!(ConcentratorType::from_rreq_options(0x18), None, "many-to-one value three is reserved");

        for (concentrator_type, expected_options) in
            [(ConcentratorType::HighRam, 0x08), (ConcentratorType::LowRam, 0x10)]
        {
            let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
            concentrator.start_concentrator(concentrator_type, 0, 5);
            block_on(concentrator.process_pending_routing());

            assert_eq!(concentrator.mac.tx_history().len(), 1, "an originated MTOR request is transmitted once");
            assert_eq!(
                tx_short_dst(assert_some!(concentrator.mac.tx_history().first())),
                Some(ShortAddress::BROADCAST)
            );
            let (header, rreq) =
                assert_some!(parse_rreq(assert_some!(concentrator.mac.tx_history().first()).payload.as_slice()));
            assert_eq!(header.dst_addr, ShortAddress::new(0xFFFC));
            assert_eq!(rreq.dst_addr, ShortAddress::new(0xFFFC));
            assert_eq!(rreq.command_options, expected_options);

            concentrator.tick_router_maintenance(1);
            block_on(concentrator.process_pending_routing());
            assert_eq!(concentrator.mac.tx_history().len(), 1, "discovery time zero is startup/explicit only");
        }
    }

    /// A many-to-one Route Request asked for on demand goes out at the next
    /// routing step with the requested type, within twice `nwkMaxDepth`
    /// hops for radius 0; an end device cannot ask for one.
    #[test]
    #[cfg(feature = "router")]
    fn a_requested_mtor_goes_out_once_with_the_requested_type_and_radius() {
        let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
        assert_ok!(coordinator.request_many_to_one_route(ConcentratorType::HighRam, 0));
        block_on(coordinator.process_pending_routing());
        assert_eq!(coordinator.mac.tx_history().len(), 1);
        let (header, rreq) =
            assert_some!(parse_rreq(assert_some!(coordinator.mac.tx_history().first()).payload.as_slice()));
        assert_eq!(rreq.command_options, ConcentratorType::HighRam.rreq_options());
        assert_eq!(header.radius, coordinator.nib.max_depth * 2);

        assert_ok!(coordinator.request_many_to_one_route(ConcentratorType::LowRam, 7));
        block_on(coordinator.process_pending_routing());
        let (low_header, low_rreq) =
            assert_some!(parse_rreq(assert_some!(coordinator.mac.tx_history().get(1)).payload.as_slice()));
        assert_eq!(low_rreq.command_options, ConcentratorType::LowRam.rreq_options());
        assert_eq!(low_header.radius, 7);
        block_on(coordinator.process_pending_routing());
        assert_eq!(coordinator.mac.tx_history().len(), 2, "one request per call");

        let mut end_device = node(DeviceType::EndDevice, OUR_ADDR);
        assert_eq!(end_device.request_many_to_one_route(ConcentratorType::LowRam, 5), Err(NwkStatus::InvalidRequest));
    }

    /// A source route given by the host is used like one a Route Record
    /// installed; invalid ones are refused.
    #[test]
    #[cfg(feature = "router")]
    fn a_source_route_set_by_hand_is_used_for_the_next_frame() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::LowRam, 60, 5);
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP, OUR_ADDR]));
        assert_ok!(block_on(concentrator.nlde_data_request(FAR, 5, &[0xAB], false, false)));
        assert_eq!(tx_short_dst(assert_some!(concentrator.mac.tx_history().first())), Some(OUR_ADDR));
        let originated = assert_some!(recorded_frame(&concentrator, 0));
        let (header, _) = assert_some!(NwkHeader::parse(&originated));
        let route = assert_some!(header.source_route.as_ref(), "the frame carries the given path");
        assert_eq!(route.relay_count, 2);

        let too_long = [NEXT_HOP; MAX_SOURCE_ROUTE_RELAYS + 1];
        assert_eq!(concentrator.set_source_route(FAR, &too_long), Err(NwkStatus::InvalidParameter));
        assert_eq!(concentrator.set_source_route(CONCENTRATOR, &[]), Err(NwkStatus::InvalidParameter));
        assert_eq!(concentrator.set_source_route(FAR, &[ShortAddress::BROADCAST]), Err(NwkStatus::InvalidParameter));
        let mut end_device = node(DeviceType::EndDevice, OUR_ADDR);
        assert_eq!(end_device.set_source_route(FAR, &[]), Err(NwkStatus::InvalidRequest));
    }

    /// A source route is left out of a frame it would make longer than a MAC
    /// frame carries: the frame takes the routing table and the path stays
    /// for shorter frames.
    #[test]
    #[cfg(feature = "router")]
    fn a_source_route_too_long_for_the_frame_is_left_out() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::HighRam, 60, 5);
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP, OUR_ADDR]));
        // 8 header bytes, 6 for the two-relay subframe: 102 bytes fill 116.
        let fits = [0xA5_u8; 102];
        let too_long = [0x5A_u8; 103];
        assert_ok!(block_on(concentrator.nlde_data_request(FAR, 5, &fits, false, true)));
        assert_ok!(block_on(concentrator.nlde_data_request(FAR, 5, &too_long, false, true)));
        let history = concentrator.mac.tx_history();
        assert_eq!(history.len(), 2);
        let (with_route, _) = assert_some!(NwkHeader::parse(&assert_some!(recorded_frame(&concentrator, 0))));
        assert!(with_route.source_route.is_some());
        assert_eq!(assert_some!(recorded_frame(&concentrator, 0)).len(), 116);
        let without = assert_some!(recorded_frame(&concentrator, 1));
        let (header, _) = assert_some!(NwkHeader::parse(&without));
        assert!(header.source_route.is_none(), "too long with the path");
        assert!(!header.frame_control.source_route());
        assert_eq!(without.len(), 111);
        assert_eq!(tx_short_dst(assert_some!(history.get(1))), Some(OUR_ADDR), "the routing table's next hop");
        assert!(concentrator.source_route_table().lookup(FAR).is_some(), "the path is kept");
        assert_eq!(concentrator.routing.next_hop(FAR), Some(OUR_ADDR), "and so is its route");
    }

    /// A secured frame counts its auxiliary header and MIC against the room
    /// a source route needs.
    #[test]
    #[cfg(feature = "router")]
    fn a_secured_frame_counts_its_security_overhead_against_the_source_route() {
        let mut concentrator = secured_node(DeviceType::Coordinator, CONCENTRATOR, [0xC0; 8]);
        concentrator.start_concentrator(ConcentratorType::HighRam, 60, 5);
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP, OUR_ADDR]));
        // 8 + 6 + 14 + 4: 84 bytes fill 116.
        assert_ok!(block_on(concentrator.nlde_data_request(FAR, 5, &[0x11; 84], true, true)));
        assert_ok!(block_on(concentrator.nlde_data_request(FAR, 5, &[0x22; 85], true, true)));
        let (fitting, _, _) = assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&concentrator, 0))));
        assert!(fitting.source_route.is_some());
        let (longer, _, _) = assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&concentrator, 1))));
        assert!(longer.source_route.is_none());
    }

    /// A frame longer than one MAC frame carries (116 NWK bytes) is refused
    /// with `FRAME_TOO_LONG` before it takes a security frame counter; it
    /// never reaches the MAC, which would refuse it as well.
    #[test]
    fn a_frame_longer_than_a_mac_frame_carries_is_refused() {
        let mut nwk = secured_node(DeviceType::Coordinator, ShortAddress::COORDINATOR, [0xC0; 8]);
        let broadcast = ShortAddress::BROADCAST_RX_ON_WHEN_IDLE;
        // 8 header bytes, 14 auxiliary header bytes and a 4-byte MIC: 90
        // bytes fill 116.
        assert_ok!(block_on(nwk.nlde_data_request(broadcast, 5, &[0x11; 90], true, false)));
        assert_eq!(assert_some!(recorded_frame(&nwk, 0)).len(), 116);
        let counter = nwk.nib.outgoing_frame_counter;

        let refused = block_on(nwk.nlde_data_request(broadcast, 5, &[0x22; 91], true, false));

        assert_eq!(refused.err(), Some(NwkStatus::FrameTooLong));
        assert_eq!(nwk.mac.tx_history().len(), 1, "nothing more on air");
        assert_eq!(nwk.nib.outgoing_frame_counter, counter, "no frame counter drawn");
        // Without security, 108 bytes fill 116.
        let mut plain = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        assert_ok!(block_on(plain.nlde_data_request(broadcast, 5, &[0x33; 108], false, false)));
        let plain_refused = block_on(plain.nlde_data_request(broadcast, 5, &[0x44; 109], false, false));
        assert_eq!(plain_refused.err(), Some(NwkStatus::FrameTooLong));
        assert_eq!(plain.mac.tx_history().len(), 1);
    }

    /// A destination this concentrator reaches directly is never
    /// source-routed: a sensor that moved to it as an end-device child waits
    /// in the indirect queue instead of going to its old parent.
    #[test]
    #[cfg(feature = "router")]
    fn a_direct_child_is_never_source_routed() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.nib.permit_joining = true;
        concentrator.start_concentrator(ConcentratorType::HighRam, 60, 5);
        let child =
            assert_ok!(concentrator.handle_child_association([0xE7; 8], sleepy_end_device_capability().to_byte()));
        // A path the host set before it learned of the move.
        assert_ok!(concentrator.set_source_route(child, &[NEXT_HOP]));
        assert_ok!(block_on(concentrator.nlde_data_request(child, 5, &[0x01], false, true)));
        assert!(concentrator.mac.tx_history().is_empty(), "nothing goes to the old parent");
        assert_eq!(concentrator.indirect.pending_count(child), 1, "the frame waits for the child's poll");
    }

    /// A device that becomes this node's child, by association or rejoin,
    /// loses the source route it had behind its old parent.
    #[test]
    #[cfg(feature = "router")]
    fn a_new_child_loses_its_old_source_route() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.nib.permit_joining = true;
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP]));
        assert_eq!(
            concentrator.handle_child_rejoin(FAR, [0xE8; 8], sleepy_end_device_capability().to_byte(), true),
            Ok(FAR)
        );
        assert!(concentrator.source_route_table().lookup(FAR).is_none());

        // A known child that rejoins.
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP]));
        assert_eq!(
            concentrator.handle_child_rejoin(FAR, [0xE8; 8], sleepy_end_device_capability().to_byte(), true),
            Ok(FAR)
        );
        assert!(concentrator.source_route_table().lookup(FAR).is_none());

        // An associating device given an address that had a path.
        let mut other = node(DeviceType::Coordinator, CONCENTRATOR);
        other.nib.permit_joining = true;
        let child = assert_ok!(other.handle_child_association([0xE9; 8], 0x80));
        assert_ok!(other.set_source_route(child, &[NEXT_HOP]));
        assert_eq!(other.handle_child_association([0xE9; 8], 0x80), Ok(child));
        assert!(other.source_route_table().lookup(child).is_none());
    }

    /// A parent's Update-Device about a join drops a source route whose last
    /// relay is another router, and a "device left" from the parent the path
    /// ends at drops that path.
    #[test]
    #[cfg(feature = "router")]
    fn update_device_reports_drop_the_stale_source_route() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        tc.start_concentrator(ConcentratorType::HighRam, 60, 5);
        neighbour_with_cost(&mut tc, PEER, 1);
        neighbour_with_cost(&mut tc, NEXT_HOP, 1);

        // The path through PEER survives PEER's own report.
        assert_ok!(tc.set_source_route(BEHIND_PEER, &[PEER, NEXT_HOP]));
        let _: bool = tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER);
        assert!(tc.source_route_table().lookup(BEHIND_PEER).is_some(), "it still ends at the parent");

        // The device moved to NEXT_HOP.
        assert!(tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, NEXT_HOP));
        assert!(tc.source_route_table().lookup(BEHIND_PEER).is_none(), "the old path is dropped");
        tc.mac.clear_tx_history();
        assert_ok!(block_on(tc.nlde_data_request(BEHIND_PEER, 30, &[0x00], false, true)));
        assert_eq!(tx_short_dst(assert_some!(tc.mac.tx_history().first())), Some(NEXT_HOP));
        let (header, _) = assert_some!(tx_frame(assert_some!(tc.mac.tx_history().first())));
        assert!(header.source_route.is_none());

        // A departure reported by the parent the path ends at drops it; one
        // from another router does not.
        assert_ok!(tc.set_source_route(FAR, &[PEER]));
        assert!(!tc.note_device_left_parent(FAR, NEXT_HOP));
        assert!(tc.source_route_table().lookup(FAR).is_some());
        assert!(tc.note_device_left_parent(FAR, PEER));
        assert!(tc.source_route_table().lookup(FAR).is_none());
    }

    /// A NWK reset (leave, formation, restore) and a stopped concentrator
    /// clear the source route table.
    #[test]
    #[cfg(feature = "router")]
    fn reset_and_stop_concentrator_clear_the_source_routes() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::HighRam, 60, 5);
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP]));
        concentrator.stop_concentrator();
        assert!(concentrator.source_route_table().is_empty());

        concentrator.start_concentrator(ConcentratorType::HighRam, 60, 5);
        assert_ok!(concentrator.set_source_route(FAR, &[NEXT_HOP]));
        assert_ok!(concentrator.nlme_reset(true));
        assert!(!concentrator.source_route_table().is_empty(), "a warm start keeps them");
        assert_ok!(concentrator.nlme_reset(false));
        assert!(concentrator.source_route_table().is_empty());
    }

    /// A route a host restores is used for the next frame to its
    /// destination; invalid ones are refused, and a full table refuses
    /// more without evicting the routes just restored.
    #[test]
    #[cfg(feature = "router")]
    fn a_restored_route_is_used_for_the_next_frame() {
        let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
        assert_ok!(coordinator.restore_route(FAR, NEXT_HOP, 3));
        let route = assert_some!(coordinator.routing.get_entry(FAR));
        assert_eq!((route.next_hop, route.path_cost, route.status), (NEXT_HOP, 3, routing::RouteStatus::Active));
        assert_ok!(block_on(coordinator.nlde_data_request(FAR, 5, &[0xAB], false, false)));
        assert_eq!(tx_short_dst(assert_some!(coordinator.mac.tx_history().first())), Some(NEXT_HOP));
        assert_ok!(coordinator.restore_route(FAR, OUR_ADDR, 1));
        assert_eq!(assert_some!(coordinator.routing.get_entry(FAR)).next_hop, OUR_ADDR, "replaced");

        assert_eq!(coordinator.restore_route(FAR, CONCENTRATOR, 0), Err(NwkStatus::InvalidParameter));
        assert_eq!(coordinator.restore_route(CONCENTRATOR, NEXT_HOP, 0), Err(NwkStatus::InvalidParameter));
        assert_eq!(coordinator.restore_route(ShortAddress::BROADCAST, NEXT_HOP, 0), Err(NwkStatus::InvalidParameter));
        assert_eq!(coordinator.restore_route(FAR, ShortAddress::BROADCAST, 0), Err(NwkStatus::InvalidParameter));

        let mut full = node(DeviceType::Coordinator, CONCENTRATOR);
        for index in 0..MAX_ROUTES.truncate::<u16>() {
            assert_ok!(full.restore_route(ShortAddress::new(0x1000 + index), NEXT_HOP, 0));
        }
        assert_eq!(full.restore_route(FAR, NEXT_HOP, 0), Err(NwkStatus::RouteError));
        assert_eq!(full.routing.len(), MAX_ROUTES);

        let mut end_device = node(DeviceType::EndDevice, OUR_ADDR);
        assert_eq!(end_device.restore_route(FAR, NEXT_HOP, 0), Err(NwkStatus::InvalidRequest));
    }

    /// The source route table lists its routes in table order with their
    /// relays, for a host that reads it.
    #[test]
    #[cfg(feature = "router")]
    fn the_source_route_table_lists_its_routes() {
        let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
        assert!(coordinator.source_route_table().iter().next().is_none());
        assert_ok!(coordinator.set_source_route(FAR, &[NEXT_HOP]));
        assert_ok!(coordinator.set_source_route(NEXT_HOP, &[]));
        let listed: vec::Vec<(ShortAddress, vec::Vec<ShortAddress>)> = coordinator
            .source_route_table()
            .iter()
            .map(|entry| (entry.destination, entry.relay_list.iter().copied().collect()))
            .collect();
        assert_eq!(listed, [(FAR, vec![NEXT_HOP]), (NEXT_HOP, vec![])]);
        assert_eq!(coordinator.source_route_table().len(), 2);
    }

    #[test]
    #[cfg(feature = "router")]
    fn startup_mtor_remains_pending_until_the_concentrator_is_joined() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.joined = false;
        concentrator.start_concentrator(ConcentratorType::HighRam, 0, 5);

        block_on(concentrator.process_pending_routing());
        assert!(concentrator.mac.tx_history().is_empty());

        concentrator.joined = true;
        block_on(concentrator.process_pending_routing());
        assert_eq!(concentrator.mac.tx_history().len(), 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn mtor_uses_the_worse_of_incoming_and_outgoing_link_costs() {
        for (outgoing_cost, lqi, expected_link_cost) in [(5, 180, 5), (2, 75, 5), (1, 220, 1)] {
            let mut router = node(DeviceType::Router, OUR_ADDR);
            neighbour_with_cost(&mut router, CONCENTRATOR, outgoing_cost);
            let on_air = rreq_on_air(CONCENTRATOR, 0x31, 5, &many_to_one_rreq(4, 3));

            assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, lqi, Some(CONCENTRATOR),)).is_none());
            assert_eq!(
                assert_some!(router.routing.get_entry(CONCENTRATOR), "the MTOR route is installed").path_cost,
                3 + expected_link_cost
            );
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn mtor_without_link_status_yet_uses_the_incoming_link_estimate() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        router.update_neighbor_address(CONCENTRATOR, [0xC0; 8]);
        let neighbor = assert_some!(router.neighbors.find_by_short_mut(CONCENTRATOR));
        neighbor.device_type = neighbor::DeviceType::Router;
        neighbor.outgoing_cost = 0;
        // LQI 120 → incoming link cost 3.
        let on_air = rreq_on_air(CONCENTRATOR, 0x32, 5, &many_to_one_rreq(5, 0));

        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 120, Some(CONCENTRATOR),)).is_none());
        let route = assert_some!(router.routing.get_entry(CONCENTRATOR), "the many-to-one route is installed");
        assert_eq!(route.next_hop, CONCENTRATOR);
        assert_eq!(route.path_cost, 3);
        assert_eq!(router.pending_rreq_forwards.len(), 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn mtor_from_an_unknown_relaying_router_teaches_a_neighbour_and_a_route() {
        // The concentrator is two hops away; NEXT_HOP rebroadcasts its MTORR
        // and has never been heard before.
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut rebroadcaster = secured_node(DeviceType::Router, NEXT_HOP, [0x44; 8]);
        let on_air = rreq_on_air(CONCENTRATOR, 0x32, 5, &many_to_one_rreq(5, 2));
        let secured = assert_some!(secure_as(&mut rebroadcaster, &on_air));

        assert!(block_on(router.process_incoming_nwk_frame_from(&secured, 220, Some(NEXT_HOP))).is_none());

        let neighbor = assert_some!(
            router.neighbors.find_by_short(NEXT_HOP),
            "an authenticated relaying router becomes a neighbour"
        );
        assert_eq!(neighbor.ieee_address, [0x44; 8]);
        assert!(neighbor.is_router());
        assert_eq!(neighbor.incoming_cost, 1);
        let route = assert_some!(router.routing.get_entry(CONCENTRATOR), "the many-to-one route is installed");
        assert_eq!(route.next_hop, NEXT_HOP);
        assert_eq!(route.path_cost, 3);
        assert!(router.neighbors.find_by_short(CONCENTRATOR).is_none(), "the concentrator itself is not one hop away");
    }

    #[test]
    #[cfg(feature = "router")]
    fn reserved_or_malformed_mtor_requests_are_not_installed_or_forwarded() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, CONCENTRATOR, 1);

        let mut reserved = many_to_one_rreq(6, 0);
        reserved.command_options = 0x18;
        let reserved_on_air = rreq_on_air(CONCENTRATOR, 0x33, 5, &reserved);
        assert!(block_on(router.process_incoming_nwk_frame_from(&reserved_on_air, 255, Some(CONCENTRATOR),)).is_none());

        let mut malformed = many_to_one_rreq(7, 0);
        malformed.dst_addr = CONCENTRATOR;
        let malformed_on_air = rreq_on_air(CONCENTRATOR, 0x34, 5, &malformed);
        assert!(
            block_on(router.process_incoming_nwk_frame_from(&malformed_on_air, 255, Some(CONCENTRATOR),)).is_none()
        );

        assert!(router.routing.get_entry(CONCENTRATOR).is_none());
        assert!(router.pending_rreq_forwards.is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_routing_table_prevents_mtor_propagation() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        for index in 0..MAX_ROUTES {
            assert_ok!(router.routing.update_route(
                ShortAddress::new(0x1000 + index.truncate::<u16>()),
                NEXT_HOP,
                index.truncate::<u8>()
            ));
        }
        neighbour_with_cost(&mut router, CONCENTRATOR, 1);
        let on_air = rreq_on_air(CONCENTRATOR, 0x35, 5, &many_to_one_rreq(8, 0));

        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(CONCENTRATOR),)).is_none());
        assert!(router.routing.get_entry(CONCENTRATOR).is_none());
        assert!(
            router.pending_rreq_forwards.is_empty(),
            "a request without routing-table state must not be propagated"
        );
        assert_eq!(
            router.rreq_records.recorded_cost(CONCENTRATOR, 8),
            None,
            "routing capacity requires both the discovery record and route entry"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_route_request_table_refuses_another_discovery() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        for index in 0..MAX_RREQ_RECORDS {
            assert!(router.rreq_records.admit(
                ShortAddress::new(0x1000 + index.truncate::<u16>()),
                index.truncate::<u8>(),
                PEER,
                1,
            ));
        }

        assert!(
            !router.rreq_records.admit(CONCENTRATOR, 0xA5, NEXT_HOP, 1),
            "a live discovery record must not be evicted to admit a ninth request"
        );
        assert_eq!(router.rreq_records.recorded_cost(CONCENTRATOR, 0xA5), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn route_and_source_route_ages_use_elapsed_seconds() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 1));
        router.source_route_table.insert(PEER, &[NEXT_HOP]);

        router.tick_router_maintenance(7);

        assert_eq!(assert_some!(router.routing.get_entry(FAR)).age, 7);
        assert_eq!(router.source_route_table.entry_age(PEER), Some(7));
    }

    /// Source routes age out like normal routes: one that keeps carrying
    /// frames, or that a new Route Record re-learns, stays; an idle one is
    /// retired after `ROUTE_EXPIRY_SECS` so a device that left stops holding
    /// an entry.
    #[test]
    #[cfg(all(feature = "router", not(feature = "ncp-capacity")))]
    fn idle_source_routes_expire_while_used_or_rerecorded_ones_stay() {
        use crate::routing::ROUTE_EXPIRY_SECS;
        const RERECORDED: ShortAddress = ShortAddress::new(0x5A5A);
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::LowRam, 0, 5);
        concentrator.source_route_table.insert(FAR, &[NEXT_HOP, OUR_ADDR]);
        assert_ok!(concentrator.routing.update_route(FAR, OUR_ADDR, 2));
        concentrator.source_route_table.insert(PEER, &[OUR_ADDR]);
        concentrator.source_route_table.insert(RERECORDED, &[OUR_ADDR]);

        concentrator.tick_router_maintenance(ROUTE_EXPIRY_SECS - 100);
        assert_ok!(
            block_on(concentrator.nlde_data_request(FAR, 5, &[0xAB], false, false)),
            "the acknowledged source-routed frame refreshes its path"
        );
        assert!(!assert_some!(concentrator.mac.tx_history().first()).payload.is_empty(), "the frame went out");
        concentrator.source_route_table.insert(RERECORDED, &[NEXT_HOP, OUR_ADDR]);
        concentrator.tick_router_maintenance(200);

        assert!(concentrator.source_route_table.lookup(FAR).is_some());
        assert_eq!(
            concentrator.source_route_table.lookup(RERECORDED),
            Some(&[NEXT_HOP, OUR_ADDR][..]),
            "a Route Record restarts the age"
        );
        assert!(
            concentrator.source_route_table.lookup(PEER).is_none(),
            "a source route unused for ROUTE_EXPIRY_SECS is retired"
        );

        concentrator.tick_router_maintenance(ROUTE_EXPIRY_SECS + 1);
        assert!(concentrator.source_route_table.is_empty());
    }

    /// The coordinator NCP (`ncp-capacity`) keeps an idle route and an idle
    /// source route as `EmberZNet` does: a device the host talks to a few
    /// times a day is still routed without a Route Request. Their ages only
    /// choose what a full table gives up: the least recently used.
    #[test]
    #[cfg(feature = "ncp-capacity")]
    fn the_coordinator_ncp_keeps_idle_routes_until_a_full_table_needs_room() {
        let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
        coordinator.start_concentrator(ConcentratorType::LowRam, 0, 5);
        neighbour_with_cost(&mut coordinator, NEXT_HOP, 1);
        assert_ok!(coordinator.routing.update_route(FAR, NEXT_HOP, 2));
        coordinator.source_route_table.insert(PEER, &[NEXT_HOP]);
        assert_eq!(routing::ROUTE_IDLE_EXPIRY_SECS, None);

        // Ten hours without a frame.
        for _ in 0..10_u8 {
            coordinator.tick_router_maintenance(3_600);
        }
        assert_eq!(coordinator.routing.next_hop(FAR), Some(NEXT_HOP), "an idle route stays");
        assert_eq!(coordinator.source_route_table.lookup(PEER), Some(&[NEXT_HOP][..]), "an idle source route stays");
        assert_eq!(assert_some!(coordinator.routing.get_entry(FAR)).age, 36_000, "it keeps ageing");

        // The routes used since are kept; the idle one makes room.
        for index in 1..MAX_ROUTES.truncate::<u16>() {
            assert_ok!(coordinator.routing.update_route(ShortAddress::new(0x1000 + index), NEXT_HOP, 1));
        }
        coordinator.tick_router_maintenance(ROUTE_EVICTION_MIN_AGE_SECS);
        assert_ok!(coordinator.routing.update_route(BEYOND, NEXT_HOP, 1), "a full table gives up a route");
        assert_eq!(coordinator.routing.next_hop(FAR), None, "the least recently used one");
        assert_eq!(coordinator.routing.len(), MAX_ROUTES);
        for index in 0..routing::MAX_SOURCE_ROUTES.truncate::<u16>() {
            coordinator.source_route_table.insert(ShortAddress::new(0x3000 + index), &[NEXT_HOP]);
        }
        assert_eq!(coordinator.source_route_table.lookup(PEER), None, "the oldest source route made room");
    }

    #[test]
    #[cfg(feature = "router")]
    fn high_ram_routes_rearm_route_record_only_when_the_path_changes() {
        let mut routing = routing::Table::new();
        assert_ok!(routing.update_route_many_to_one(CONCENTRATOR, PEER, 2, ConcentratorType::HighRam));
        routing.clear_route_record_required(CONCENTRATOR);
        assert!(!assert_some!(routing.get_entry(CONCENTRATOR)).route_record_required);

        assert_ok!(routing.update_route_many_to_one(CONCENTRATOR, PEER, 2, ConcentratorType::HighRam));
        assert!(!assert_some!(routing.get_entry(CONCENTRATOR)).route_record_required);

        assert_ok!(routing.update_route_many_to_one(CONCENTRATOR, NEXT_HOP, 1, ConcentratorType::HighRam));
        assert!(assert_some!(routing.get_entry(CONCENTRATOR)).route_record_required);
    }

    // ── Local delivery versus relay ──────────────────────────

    #[test]
    fn tick_end_device_maintenance_ages_the_neighbour_cache() {
        // The role-independent common maintenance path ages the neighbour cache
        // once per elapsed second — the LRU input a non-routing end device
        // still needs — without touching any router maintenance state.
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.update_neighbor_address(PEER, [0xAB; 8]);
        assert_eq!(assert_some!(nwk.neighbor_table().find_by_ieee(&[0xAB; 8])).age, 0);

        nwk.tick_end_device_maintenance(7);

        assert_eq!(
            assert_some!(nwk.neighbor_table().find_by_ieee(&[0xAB; 8])).age,
            7,
            "each elapsed second ages the neighbour cache exactly once"
        );
    }

    #[test]
    fn local_delivery_reports_the_nwk_header_extended_source() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let mut header = frame(NwkFrameType::Data, PEER, OUR_ADDR);
        header.frame_control = header.frame_control.with_src_ieee_present(true);
        header.src_ieee = Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let buf = encode(&header, &[0xAB]);

        let delivered = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        assert!(matches!(delivered, Some(NwkIndication::Borrowed(_))), "expected local delivery, got {delivered:?}");
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(
            data.src_ieee,
            Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]),
            "the end-to-end originator comes from the NWK header"
        );
        assert_eq!(data.security_source, None);

        let without_ieee = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0xAB]);
        let second_delivery = block_on(nwk.process_incoming_nwk_frame(&without_ieee, 42));
        assert!(
            matches!(second_delivery, Some(NwkIndication::Borrowed(_))),
            "expected local delivery, got {second_delivery:?}"
        );
        let Some(NwkIndication::Borrowed(second_data)) = second_delivery else { return };
        assert_eq!(second_data.src_ieee, None);
    }

    #[test]
    fn unicast_addressed_to_us_is_delivered_locally_and_not_relayed() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0xAB, 0xCD]);

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));

        let delivered = indication;
        assert!(matches!(delivered, Some(NwkIndication::Borrowed(_))), "expected local delivery, got {delivered:?}");
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(data.src_addr, PEER);
        assert_eq!(data.dst_addr, OUR_ADDR);
        assert_eq!(data.payload, &[0xAB, 0xCD]);
        assert_eq!(data.lqi, 42);
        assert!(!data.security_use);
        assert!(nwk.mac.tx_history().is_empty(), "a frame addressed to us must never be relayed");
    }

    #[test]
    #[cfg(feature = "router")]
    fn unicast_for_another_device_is_relayed_with_decremented_radius() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 1));
        let buf = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x01]);

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));

        assert!(indication.is_none(), "relayed frames are not delivered locally");
        assert_eq!(nwk.mac.tx_history().len(), 1);
        let record = assert_some!(nwk.mac.tx_history().first());
        assert_eq!(tx_short_dst(record), Some(NEXT_HOP));
        let (relayed, _) = assert_some!(tx_frame(record));
        assert_eq!(relayed.dst_addr, FAR);
        assert_eq!(relayed.src_addr, PEER, "relay must preserve the originator");
        assert_eq!(relayed.radius, 4);
        assert_eq!(nwk.counters().relayed_unicasts, 1);
        assert_ok!(nwk.neighbors.add_or_update(neighbor::Entry::new_from_annce(PEER, [0x5A; 8])));
        assert_eq!(nwk.counters().neighbors_added, 1, "the neighbour table's counts");
        nwk.clear_counters();
        assert_eq!(nwk.counters(), crate::NwkCounters::default());
    }

    #[test]
    fn end_devices_never_relay_traffic_for_other_devices() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        // An end device keeps no routing table without the router feature.
        assert_eq!(nwk.routing.update_route(FAR, NEXT_HOP, 1).is_ok(), cfg!(feature = "router"));
        let buf = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(nwk.mac.tx_history().is_empty());
        assert!(!nwk.can_route());
    }

    #[test]
    fn self_originated_frames_are_dropped_before_relay() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, OUR_ADDR, ShortAddress::BROADCAST), &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(nwk.mac.tx_history().is_empty(), "our own broadcast must not be echoed back into the network");
    }

    #[test]
    fn inter_pan_frames_are_not_handed_to_the_upper_layer() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::InterPan, PEER, OUR_ADDR), &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn inter_pan_and_reserved_unicasts_are_dropped_before_the_relay() {
        for frame_type in [u8::from(NwkFrameType::InterPan), RESERVED_FRAME_TYPE] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 1));
            let mut header = frame(NwkFrameType::Data, PEER, FAR);
            header.frame_control = header.frame_control.with_frame_type(frame_type);
            let buf = encode(&header, &[0x42]);

            assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
            assert!(nwk.mac.tx_history().is_empty(), "frame type {frame_type} must never be relayed");

            // Control: the very same setup does relay a NWK Data frame, so
            // the silence above is the frame type check and not the route.
            let data = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x42]);
            assert!(block_on(nwk.process_incoming_nwk_frame(&data, 42)).is_none());
            assert_eq!(nwk.mac.tx_history().len(), 1);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn inter_pan_and_reserved_broadcasts_are_neither_recorded_nor_rebroadcast() {
        for frame_type in [u8::from(NwkFrameType::InterPan), RESERVED_FRAME_TYPE] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            let mut header = frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST);
            header.frame_control = header.frame_control.with_frame_type(frame_type);
            let buf = encode(&header, &[0x55]);

            assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
            send_scheduled_relays(&mut nwk);
            assert!(nwk.mac.tx_history().is_empty(), "frame type {frame_type} must never be rebroadcast");

            // The BTR was not poisoned: a genuine Data broadcast carrying the
            // same source and sequence number is still accepted and relayed.
            let genuine = frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST);
            assert_eq!(genuine.seq_number, header.seq_number);
            let genuine_bytes = encode(&genuine, &[0x55]);
            assert!(block_on(nwk.process_incoming_nwk_frame(&genuine_bytes, 42)).is_some());
            send_scheduled_relays(&mut nwk);
            assert_eq!(nwk.mac.tx_history().len(), 1);
        }
    }

    // ── Broadcast eligibility and BTR ────────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn source_routed_frames_follow_the_relay_list() {
        const NEXT_RELAY: ShortAddress = ShortAddress::new(0x5555);

        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let mut header = frame(NwkFrameType::Data, PEER, FAR);
        header.frame_control = header.frame_control.with_source_route(true);
        // Ordered destination-nearest first. The index points at this device,
        // so forwarding decrements it to the next relay toward the destination.
        let mut relay_list = Vec::new();
        assert_ok!(relay_list.push(NEXT_RELAY));
        assert_ok!(relay_list.push(OUR_ADDR));
        header.source_route = Some(SourceRoute { relay_count: 2, relay_index: 1, relay_list });
        let buf = encode(&header, &[0x42]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert_eq!(nwk.mac.tx_history().len(), 1);
        let record = assert_some!(nwk.mac.tx_history().first());
        assert_eq!(tx_short_dst(record), Some(NEXT_RELAY));
        let (relayed, _) = assert_some!(tx_frame(record));
        assert_eq!(relayed.radius, 4);
        assert_eq!(
            assert_some!(relayed.source_route, "relay list is preserved").relay_index,
            0,
            "the relay index decrements one hop toward the destination"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn broadcast_is_rebroadcast_once_and_duplicates_are_suppressed() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST), &[0x55]);

        let first = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        send_scheduled_relays(&mut nwk);
        assert!(matches!(first, Some(NwkIndication::Borrowed(_))));
        assert_eq!(nwk.mac.tx_history().len(), 1, "broadcast is rebroadcast once");
        let (rebroadcast, _) = assert_some!(tx_frame(assert_some!(nwk.mac.tx_history().first())));
        assert_eq!(rebroadcast.radius, 4);
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(ShortAddress::BROADCAST));

        let second = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        send_scheduled_relays(&mut nwk);
        assert!(second.is_none(), "BTR must suppress the duplicate broadcast");
        assert_eq!(nwk.mac.tx_history().len(), 1, "a duplicate broadcast must not be rebroadcast again");
    }

    #[test]
    fn broadcast_with_expired_radius_is_delivered_but_not_rebroadcast() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let mut header = frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST);
        header.radius = 1;
        let buf = encode(&header, &[0x55]);

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));

        assert!(matches!(indication, Some(NwkIndication::Borrowed(_))));
        assert!(nwk.mac.tx_history().is_empty());
    }

    #[test]
    fn router_broadcast_reaches_routers_but_not_end_devices() {
        const ALL_ROUTERS: ShortAddress = ShortAddress::new(0xFFFC);

        let mut router = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, PEER, ALL_ROUTERS), &[0x77]);
        assert!(matches!(block_on(router.process_incoming_nwk_frame(&buf, 42)), Some(NwkIndication::Borrowed(_))));

        let mut coordinator = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        assert!(matches!(block_on(coordinator.process_incoming_nwk_frame(&buf, 42)), Some(NwkIndication::Borrowed(_))));

        let mut end_device = node(DeviceType::EndDevice, OUR_ADDR);
        assert!(
            block_on(end_device.process_incoming_nwk_frame(&buf, 42)).is_none(),
            "0xFFFC is addressed to routers and the coordinator only"
        );
    }

    #[test]
    fn rx_on_when_idle_broadcast_is_delivered_to_end_devices() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.set_rx_on_when_idle(false);
        let buf = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE), &[0x99]);

        assert!(
            matches!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)), Some(NwkIndication::Borrowed(_))),
            "sleepy sensors receive 0xFFFD broadcasts from the parent's indirect queue"
        );
    }

    // ── NWK command dispatch ─────────────────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn route_request_for_us_queues_a_route_reply_that_is_sent_on_maintenance() {
        use crate::frames::RouteRequest;

        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let rreq = RouteRequest {
            command_options:  0x00,
            route_request_id: 9,
            dst_addr:         OUR_ADDR,
            path_cost:        3,
            dst_ieee:         None,
        };
        let mut body = [0_u8; 16];
        let body_len = rreq.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteRequest, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        assert!(indication.is_none(), "routing commands are consumed by the NWK layer");
        assert_eq!(nwk.pending_route_replies.len(), 1);
        assert_eq!(nwk.routing.next_hop(PEER), Some(PEER), "the reverse route to the originator is installed");

        nwk.mac.clear_tx_history();
        block_on(nwk.process_pending_routing());

        let to_peer = assert_some!(
            nwk.mac
                .tx_history()
                .iter()
                .filter(|record| tx_short_dst(record) == Some(PEER))
                .map(tx_frame)
                .collect::<Option<vec::Vec<_>>>(),
            "every recorded frame parses"
        );
        let replies = to_peer.iter().filter(|frame| {
            frame.0.frame_control.frame_type() == u8::from(NwkFrameType::Command)
                && frame.1 == u8::from(NwkCommandId::RouteReply)
        });
        assert_eq!(replies.count(), 1, "exactly one RREP is unicast to 0x{:04X}", PEER.get());
    }

    #[test]
    #[cfg(feature = "router")]
    fn route_reply_installs_the_discovered_route() {
        use crate::frames::RouteReply;

        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(nwk.routing.add_discovery(RouteDiscovery {
            request_id:    9,
            originator:    OUR_ADDR,
            destination:   FAR,
            sender:        OUR_ADDR,
            forward_cost:  0,
            residual_cost: 0xFF,
            timestamp:     0,
            active:        true,
        }));
        let rrep = RouteReply {
            command_options:  0x00,
            route_request_id: 9,
            originator:       OUR_ADDR,
            responder:        FAR,
            path_cost:        4,
            originator_ieee:  None,
            responder_ieee:   None,
        };
        let mut body = [0_u8; 32];
        let body_len = rrep.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteReply, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, OUR_ADDR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(nwk.routing.next_hop(FAR), Some(PEER));
        assert!(nwk.pending_route_replies.is_empty(), "a reply addressed to us is not forwarded further");
    }

    // ── NWK multicast (R22 §3.6.6) ───────────────────────────

    fn multicast_to(group: ShortAddress) -> Vec<u8, 128> {
        let mut header = frame(NwkFrameType::Data, PEER, group);
        header.frame_control = header.frame_control.with_multicast(true);
        header.multicast_control = Some(0x09); // non-member mode, radius 1
        encode(&header, &[0x6D])
    }

    #[test]
    fn a_multicast_frame_is_never_taken_for_a_unicast_to_a_matching_address() {
        for device_type in [DeviceType::EndDevice, DeviceType::Router] {
            let mut nwk = node(device_type, OUR_ADDR);
            // The group ID numerically equals our own short address.
            let bytes = multicast_to(OUR_ADDR);
            assert!(block_on(nwk.process_incoming_nwk_frame(&bytes, 200)).is_none());
            assert!(nwk.mac.tx_history().is_empty());
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_never_unicasts_a_multicast_frame_to_its_group_id() {
        const GROUP: ShortAddress = ShortAddress::new(0x4321);
        let mut router = node(DeviceType::Router, OUR_ADDR);
        // A neighbour and a route that happen to match the group ID, and a
        // parent to fall back on.
        neighbour_with_cost(&mut router, GROUP, 1);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 1));
        let bytes = multicast_to(GROUP);
        assert!(block_on(router.process_incoming_nwk_frame(&bytes, 200)).is_none());
        block_on(router.process_pending_routing());
        assert!(
            router.mac.tx_history().is_empty(),
            "the frame is neither unicast to the group ID nor handed to the parent"
        );
    }

    // ── Broadcast delivery (R22 §3.6.5) ──────────────────────

    #[cfg(feature = "router")]
    fn broadcast_from(src: ShortAddress, seq: u8, radius: u8) -> Vec<u8, 128> {
        let mut header = frame(NwkFrameType::Data, src, ShortAddress::BROADCAST);
        header.seq_number = seq;
        header.radius = radius;
        encode(&header, &[0xB0])
    }

    #[cfg(feature = "router")]
    fn pass_time(nwk: &mut NwkLayer<mock::Mac>, micros: u32) { block_on(nwk.mac.delay_micros(micros)); }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_broadcast_transaction_table_drops_the_new_broadcast() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        for seq in 0..MAX_BTR.truncate::<u8>() {
            assert!(router.btr.record(ORIGIN, seq));
        }
        assert!(!router.btr.record(PEER, 0), "a full table refuses a new entry");

        let bytes = broadcast_from(PEER, 0x80, 5);
        assert!(
            block_on(router.process_incoming_nwk_frame(&bytes, 200)).is_none(),
            "a broadcast that cannot be recorded is dropped"
        );
        assert!(router.mac.tx_history().is_empty(), "and not relayed");
        for seq in 0..MAX_BTR.truncate::<u8>() {
            assert!(router.btr.is_duplicate(ORIGIN, seq), "live transactions are never evicted");
        }
        assert_eq!(router.counters().broadcast_table_full, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_broadcast_is_jittered_within_nwkc_max_broadcast_jitter() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        let mut delays = Vec::<u32, 8>::new();
        for seq in 0..8_u8 {
            let start = router.mac.monotonic_micros();
            let bytes = broadcast_from(PEER, seq, 5);
            assert!(block_on(router.process_incoming_nwk_frame(&bytes, 200)).is_some());
            assert_eq!(router.mac.monotonic_micros(), start, "the receive path never waits out the jitter itself");
            assert_eq!(router.mac.tx_history().len(), usize::from(seq));
            send_scheduled_relays(&mut router);
            assert_eq!(router.mac.tx_history().len(), usize::from(seq) + 1);
            let delay = router.mac.monotonic_micros().wrapping_sub(start);
            assert!(delay < MAX_BROADCAST_JITTER_US);
            assert_ok!(delays.push(delay));
        }
        let first_delay = *assert_some!(delays.first());
        assert!(delays.iter().any(|delay| *delay != first_delay), "the relay delay is randomised: {delays:?}");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_broadcast_is_retransmitted_until_every_router_neighbour_relays_it() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        let bytes = broadcast_from(PEER, 0x21, 5);
        assert!(block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER))).is_some());
        send_scheduled_relays(&mut router);
        assert_eq!(router.mac.tx_history().len(), 1, "relayed once");

        // Inside nwkPassiveAckTimeout nothing is repeated.
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 1);

        // NEXT_HOP stays silent: once the window closes the frame is repeated
        // verbatim.
        pass_time(&mut router, 500_001);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 2, "one retransmission");
        assert_eq!(
            assert_some!(recorded_frame(&router, 1)),
            assert_some!(recorded_frame(&router, 0)),
            "the retransmission is the same broadcast"
        );

        // NEXT_HOP's relay is the passive acknowledgement.
        let mut relayed = frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST);
        relayed.seq_number = 0x21;
        relayed.radius = 4;
        let buf = encode(&relayed, &[0xB0]);
        assert!(
            block_on(router.process_incoming_nwk_frame_from(&buf, 200, Some(NEXT_HOP))).is_none(),
            "the neighbour's copy is a duplicate"
        );
        pass_time(&mut router, 500_001);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 2, "acknowledged \u{2014} no more retries");
        assert!(router.broadcast_tx.entries.is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn broadcast_retransmissions_stop_at_nwk_max_broadcast_retries() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        let bytes = broadcast_from(PEER, 0x22, 5);
        block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER)));
        for _ in 0_i32..6_i32 {
            pass_time(&mut router, 500_001);
            block_on(router.process_pending_routing());
        }
        assert_eq!(router.mac.tx_history().len(), 1 + usize::from(router.nib.max_broadcast_retries),);
        assert!(router.broadcast_tx.entries.is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_nobody_will_relay_is_not_retransmitted() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        // Relayed with radius 1: no neighbour may carry it further.
        let bytes = broadcast_from(PEER, 0x23, 2);
        block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER)));
        // Only the router neighbour it came from exists.
        let mut lone = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut lone, PEER, 1);
        let lone_bytes = broadcast_from(PEER, 0x24, 5);
        block_on(lone.process_incoming_nwk_frame_from(&lone_bytes, 200, Some(PEER)));
        for nwk in [&mut router, &mut lone] {
            pass_time(nwk, 500_001);
            block_on(nwk.process_pending_routing());
            assert_eq!(nwk.mac.tx_history().len(), 1);
        }
    }

    /// A unicast Data frame addressed to this router.
    #[cfg(feature = "router")]
    fn data_for_us(seq: u8) -> Vec<u8, 128> {
        let mut header = frame(NwkFrameType::Data, PEER, OUR_ADDR);
        header.seq_number = seq;
        encode(&header, &[0xD0, seq])
    }

    #[test]
    #[cfg(feature = "router")]
    fn frames_received_while_a_relay_waits_out_its_jitter_are_processed() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        let start = router.mac.monotonic_micros();

        let first = broadcast_from(PEER, 0x31, 5);
        assert!(block_on(router.process_incoming_nwk_frame_from(&first, 200, Some(PEER))).is_some());
        // The relay is pending; the receive path returned at once and the
        // next frames are handled before anything goes on air.
        let unicast = data_for_us(0x32);
        let delivered = block_on(router.process_incoming_nwk_frame_from(&unicast, 200, Some(PEER)));
        assert!(
            matches!(delivered, Some(NwkIndication::Borrowed(_))),
            "a frame for us is delivered while a relay is pending: {delivered:?}"
        );
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(data.payload, &[0xD0, 0x32]);
        let second = broadcast_from(NEXT_HOP, 0x33, 5);
        assert!(block_on(router.process_incoming_nwk_frame_from(&second, 200, Some(NEXT_HOP))).is_some());
        assert_eq!(router.mac.monotonic_micros(), start, "no receive call waited");
        assert!(router.mac.tx_history().is_empty());
        assert_eq!(router.broadcast_tx.entries.len(), 2);

        // Both relays go on air once their jitter has elapsed.
        send_scheduled_relays(&mut router);
        assert!(router.mac.monotonic_micros().wrapping_sub(start) < MAX_BROADCAST_JITTER_US);
        let sources = assert_some!(
            router
                .mac
                .tx_history()
                .iter()
                .map(|record| tx_frame(record).map(|(header, _)| header.src_addr))
                .collect::<Option<Vec<ShortAddress, 2>>>()
        );
        assert_eq!(sources.len(), 2);
        assert!(sources.contains(&PEER) && sources.contains(&NEXT_HOP));

        // A frame received while the passive-acknowledgement window is open
        // is processed too, and the retries still follow on schedule: each
        // relay heard from only one of the two router neighbours is repeated
        // once the window closes.
        assert!(block_on(router.process_incoming_nwk_frame_from(&data_for_us(0x34), 200, Some(PEER))).is_some());
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 2);
        pass_time(&mut router, 500_001);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 4, "one retry per relay");
    }

    #[test]
    #[cfg(feature = "router")]
    fn route_request_retries_keep_their_interval_while_frames_are_received() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        let on_air = rreq_on_air(CONCENTRATOR, 0x41, 5, &many_to_one_rreq(2, 0));
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        let start = router.mac.monotonic_micros();
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.monotonic_micros(), start);
        assert!(router.mac.tx_history().is_empty());
        let deadline = assert_some!(router.broadcast_tx.entries.first()).deadline_us.wrapping_sub(start);
        assert!((4_000..=256_000).contains(&deadline), "2*R[2,128] ms jitter, got {deadline} us");

        // Frames keep being processed while the forward waits.
        assert!(block_on(router.process_incoming_nwk_frame_from(&data_for_us(1), 200, Some(PEER))).is_some());
        send_scheduled_relays(&mut router);
        assert_eq!(router.mac.tx_history().len(), 1);
        assert_eq!(router.mac.monotonic_micros().wrapping_sub(start), deadline);

        for copy in 2..=3_usize {
            // Not a microsecond early, even with traffic in between...
            pass_time(&mut router, RREQ_RETRY_INTERVAL_US - 1);
            assert!(
                block_on(router.process_incoming_nwk_frame_from(&data_for_us(copy.truncate::<u8>()), 200, Some(PEER)))
                    .is_some()
            );
            block_on(router.process_pending_routing());
            assert_eq!(router.mac.tx_history().len(), copy - 1);
            // ...and due at nwkcRREQRetryInterval.
            pass_time(&mut router, 1);
            block_on(router.process_pending_routing());
            assert_eq!(router.mac.tx_history().len(), copy);
        }
        let history = router.mac.tx_history();
        let first = assert_some!(history.first());
        assert!(
            history.iter().all(|record| {
                record.payload.as_slice() == first.payload.as_slice() && record.handle == first.handle
            }),
            "every copy is the same frame and MAC transaction"
        );
        assert!(router.broadcast_tx.entries.is_empty(), "retries exhausted");
        pass_time(&mut router, 1_000_000);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 3);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_broadcast_schedule_drops_a_new_relay_but_never_an_unsent_one() {
        use crate::routing::MAX_PENDING_BROADCASTS;

        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        for seq in 0..MAX_PENDING_BROADCASTS.truncate::<u8>() {
            let bytes = broadcast_from(PEER, seq, 5);
            block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER)));
        }
        assert_eq!(router.broadcast_tx.entries.len(), MAX_PENDING_BROADCASTS);

        // Every entry still waits for its first transmission: the new relay
        // is refused rather than displacing one of them.
        let overflow = broadcast_from(PEER, 0x80, 5);
        assert!(
            block_on(router.process_incoming_nwk_frame_from(&overflow, 200, Some(PEER))).is_some(),
            "local delivery does not depend on the relay"
        );
        assert_eq!(router.broadcast_tx.entries.len(), MAX_PENDING_BROADCASTS);
        assert!(
            router.broadcast_tx.entries.iter().all(|entry| entry.seq != 0x80),
            "the overflowing relay is not scheduled"
        );
        send_scheduled_relays(&mut router);
        assert_eq!(router.mac.tx_history().len(), MAX_PENDING_BROADCASTS);

        // Now every entry has been on air and only waits for passive
        // acknowledgement: a new relay displaces one of those retries.
        let fresh = broadcast_from(PEER, 0x81, 5);
        block_on(router.process_incoming_nwk_frame_from(&fresh, 200, Some(PEER)));
        assert_eq!(router.broadcast_tx.entries.len(), MAX_PENDING_BROADCASTS);
        assert!(router.broadcast_tx.entries.iter().any(|entry| entry.seq == 0x81 && !entry.sent));
        send_scheduled_relays(&mut router);
        assert_eq!(router.mac.tx_history().len(), MAX_PENDING_BROADCASTS + 1);
        let (relayed, _) = assert_some!(tx_frame(assert_some!(router.mac.tx_history().last())));
        assert_eq!(relayed.seq_number, 0x81);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unsent_broadcast_displaces_ordinary_retries_before_route_request_retries() {
        use crate::routing::{BroadcastTxTable, MAX_PENDING_BROADCASTS, PendingBroadcast};
        let entry = |seq: u8, sent: bool, rreq: bool| PendingBroadcast {
            src: PEER,
            seq,
            frame: Vec::new(),
            retries_left: 2,
            deadline_us: 0,
            sent,
            rreq,
            handle: 0,
            heard: Vec::new(),
        };
        let mut table = BroadcastTxTable::new();
        assert!(table.schedule(entry(0, true, true)));
        assert!(table.schedule(entry(1, true, false)));
        for seq in 2..MAX_PENDING_BROADCASTS.truncate::<u8>() {
            assert!(table.schedule(entry(seq, false, false)));
        }
        assert!(!table.schedule(entry(0x40, true, false)), "a transmitted broadcast never displaces anything");
        assert!(table.can_schedule());
        assert!(table.schedule(entry(0x41, false, false)));
        assert!(table.entries.iter().all(|scheduled| scheduled.seq != 1), "the ordinary retry goes first");
        assert!(table.schedule(entry(0x42, false, true)));
        assert!(table.entries.iter().all(|scheduled| scheduled.seq != 0), "then the Route Request retry");
        assert!(!table.can_schedule(), "only unsent broadcasts are left");
        assert!(!table.schedule(entry(0x43, false, false)));
        assert_eq!(table.entries.len(), MAX_PENDING_BROADCASTS);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_request_waits_in_its_queue_while_the_schedule_is_full() {
        use crate::routing::MAX_PENDING_BROADCASTS;

        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        for seq in 0..MAX_PENDING_BROADCASTS.truncate::<u8>() {
            let bytes = broadcast_from(PEER, seq, 5);
            block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER)));
        }
        let on_air = rreq_on_air(CONCENTRATOR, 0x51, 5, &many_to_one_rreq(4, 0));
        block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER)));
        assert_eq!(router.pending_rreq_forwards.len(), 1);

        let counter = router.nib.outgoing_frame_counter;
        block_on(router.process_pending_routing());
        assert_eq!(router.pending_rreq_forwards.len(), 1, "the forward stays queued instead of being dropped");
        assert_eq!(router.nib.outgoing_frame_counter, counter);

        // The relays go out; with every router neighbour heard they need no
        // retries and free their entries, so the request is scheduled next.
        send_scheduled_relays(&mut router);
        assert!(router.broadcast_tx.entries.is_empty());
        block_on(router.process_pending_routing());
        assert!(router.pending_rreq_forwards.is_empty());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(sent_route_requests(&router), 3);
    }

    /// Scheduled Route Request forwards, sent or not.
    #[cfg(feature = "router")]
    fn scheduled_route_requests(nwk: &NwkLayer<mock::Mac>) -> usize {
        nwk.broadcast_tx.entries.iter().filter(|entry| entry.rreq).count()
    }

    /// Route Requests the device put on air, with their path costs.
    #[cfg(feature = "router")]
    fn forwarded_rreq_costs(nwk: &NwkLayer<mock::Mac>) -> Option<Vec<u8, 16>> {
        let mut costs = Vec::new();
        for record in nwk.mac.tx_history() {
            let bytes = record.payload.as_slice();
            let (_, consumed) = NwkHeader::parse(bytes)?;
            if bytes.get(consumed) == Some(&u8::from(NwkCommandId::RouteRequest)) {
                let (_, rreq) = parse_rreq(bytes)?;
                costs.push(rreq.path_cost).ok()?;
            }
        }
        Some(costs)
    }

    /// A dense mesh: one discovery reaches this router over four router
    /// neighbours with the same accumulated cost, each copy handled by its own
    /// receive/maintenance pass as on hardware. The copies describe one
    /// forward — a broadcast byte-identical to the one already waiting — so
    /// they take one schedule entry, and a ZDO broadcast arriving in the
    /// middle of the flood is still relayed.
    #[test]
    #[cfg(feature = "router")]
    fn equal_cost_copies_of_one_route_request_share_one_scheduled_forward() {
        const NEIGHBOURS: [ShortAddress; 4] = [
            ShortAddress::new(0x5101),
            ShortAddress::new(0x5102),
            ShortAddress::new(0x5103),
            ShortAddress::new(0x5104),
        ];
        let mut router = node(DeviceType::Router, OUR_ADDR);
        for neighbour in NEIGHBOURS {
            neighbour_with_cost(&mut router, neighbour, 1);
        }
        let on_air = rreq_on_air(ORIGIN, 0x30, 5, &standard_rreq(7, FAR, 1));
        for neighbour in NEIGHBOURS {
            assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(neighbour))).is_none());
            block_on(router.process_pending_routing());
        }
        assert_eq!(scheduled_route_requests(&router), 1, "one discovery takes one schedule entry");
        assert!(router.pending_rreq_forwards.is_empty());
        assert_eq!(
            router.routing.find_discovery_for(ORIGIN, 7).map(|discovery| discovery.sender),
            Some(NEIGHBOURS[3]),
            "each equal-cost copy still updates the discovery sender"
        );

        // NWK_addr_req from another device in the middle of the flood.
        let zdo = broadcast_from(PEER, 0x80, 5);
        assert!(block_on(router.process_incoming_nwk_frame_from(&zdo, 200, Some(PEER))).is_some());
        assert!(
            router.broadcast_tx.entries.iter().any(|entry| entry.src == PEER && entry.seq == 0x80),
            "the ordinary relay finds room"
        );

        drain_scheduled_broadcasts(&mut router);
        assert_eq!(sent_route_requests(&router), 3, "one forward with its nwkcRREQRetries copies");
        // The ZDO relay is retransmitted nwkMaxBroadcastRetries times: none of
        // the router neighbours is heard relaying it.
        assert_eq!(
            router.mac.tx_history().len(),
            3 + 1 + usize::from(router.nib.max_broadcast_retries),
            "plus the ZDO relay"
        );
    }

    /// R22 §3.6.3.5.2: "Implementers may choose to discard route request
    /// command frames awaiting retransmission in the case that a frame with
    /// the same source and route request identifier arrives with a lower path
    /// cost." The cheaper copy replaces the forward instead of adding another
    /// one, both before its first transmission and during its retries.
    #[test]
    #[cfg(feature = "router")]
    fn a_cheaper_route_request_copy_replaces_the_forward_awaiting_transmission() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 5);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);

        // Replaced before its first transmission.
        let first = rreq_on_air(ORIGIN, 0x31, 5, &standard_rreq(8, FAR, 1));
        block_on(router.process_incoming_nwk_frame_from(&first, 255, Some(PEER)));
        block_on(router.process_pending_routing());
        assert_eq!(scheduled_route_requests(&router), 1);
        block_on(router.process_incoming_nwk_frame_from(&first, 255, Some(NEXT_HOP)));
        block_on(router.process_pending_routing());
        assert_eq!(scheduled_route_requests(&router), 1, "replaced, not added");
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(forwarded_rreq_costs(&router)).as_slice(),
            &[2, 2, 2],
            "only the cheaper copy goes on air"
        );

        // Replaced while its retries are still pending.
        let second = rreq_on_air(ORIGIN, 0x32, 5, &standard_rreq(9, FAR, 1));
        block_on(router.process_incoming_nwk_frame_from(&second, 255, Some(PEER)));
        block_on(router.process_pending_routing());
        send_scheduled_relays(&mut router);
        assert_eq!(assert_some!(forwarded_rreq_costs(&router)).len(), 4, "the costlier copy went out once");
        block_on(router.process_incoming_nwk_frame_from(&second, 255, Some(NEXT_HOP)));
        block_on(router.process_pending_routing());
        assert_eq!(scheduled_route_requests(&router), 1);
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(forwarded_rreq_costs(&router)).as_slice(),
            &[2, 2, 2, 6, 2, 2, 2],
            "its remaining retries are discarded for the cheaper forward"
        );
    }

    /// Route Request forwards wait in their own queue; an ordinary relay has
    /// none. Forwards therefore never take the last schedule entry.
    #[test]
    #[cfg(feature = "router")]
    fn route_request_forwards_leave_an_entry_for_an_ordinary_relay() {
        use crate::routing::MAX_PENDING_BROADCASTS;
        const ORIGINATORS: [ShortAddress; 4] = [
            ShortAddress::new(0x6001),
            ShortAddress::new(0x6002),
            ShortAddress::new(0x6003),
            ShortAddress::new(0x6004),
        ];
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        for (index, originator) in ORIGINATORS.iter().enumerate() {
            let on_air = rreq_on_air(*originator, 0x40, 5, &standard_rreq(index.truncate::<u8>(), FAR, 1));
            block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER)));
        }
        assert_eq!(router.pending_rreq_forwards.len(), ORIGINATORS.len());
        block_on(router.process_pending_routing());
        assert_eq!(scheduled_route_requests(&router), MAX_PENDING_BROADCASTS - 1);
        assert_eq!(router.pending_rreq_forwards.len(), 1, "one forward keeps waiting");

        let zdo = broadcast_from(NEXT_HOP, 0x81, 5);
        block_on(router.process_incoming_nwk_frame_from(&zdo, 200, Some(NEXT_HOP)));
        assert!(
            router.broadcast_tx.entries.iter().any(|entry| entry.src == NEXT_HOP && entry.seq == 0x81),
            "the relay takes the entry the forwards left free"
        );

        for _ in 0_i32..8_i32 {
            drain_scheduled_broadcasts(&mut router);
            block_on(router.process_pending_routing());
        }
        assert!(router.pending_rreq_forwards.is_empty());
        assert_eq!(sent_route_requests(&router), 3 * ORIGINATORS.len());
    }

    /// R22 §3.6.5: retransmission continues only while a router neighbour has
    /// not relayed the broadcast. Once every one has, the entry is released
    /// at once instead of being held until nwkPassiveAckTimeout.
    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_is_released_as_soon_as_every_router_neighbour_relayed_it() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        let bytes = broadcast_from(PEER, 0x22, 5);
        block_on(router.process_incoming_nwk_frame_from(&bytes, 200, Some(PEER)));
        send_scheduled_relays(&mut router);
        assert_eq!(router.broadcast_tx.entries.len(), 1, "NEXT_HOP is still owed");

        let mut relayed = frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST);
        relayed.seq_number = 0x22;
        relayed.radius = 4;
        let buf = encode(&relayed, &[0xB0]);
        block_on(router.process_incoming_nwk_frame_from(&buf, 200, Some(NEXT_HOP)));
        assert!(router.broadcast_tx.entries.is_empty(), "the last passive acknowledgement completes the broadcast");
        pass_time(&mut router, 2_000_000);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 1, "never retransmitted");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_routers_own_broadcast_is_acknowledged_by_its_neighbours_relay() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        assert_ok!(
            block_on(router.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x01], false, false)),
            "broadcast sent"
        );
        assert_eq!(router.mac.tx_history().len(), 1);
        let own = assert_some!(recorded_frame(&router, 0));
        let (mut header, consumed) = assert_some!(NwkHeader::parse(&own));
        header.radius -= 1;
        let buf = encode(&header, assert_some!(own.get(consumed..)));
        assert!(block_on(router.process_incoming_nwk_frame_from(&buf, 200, Some(PEER))).is_none());
        pass_time(&mut router, 500_001);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 1, "PEER relayed it \u{2014} no retry");

        // Without that relay the router repeats its own broadcast.
        assert_ok!(
            block_on(router.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x02], false, false)),
            "broadcast sent"
        );
        pass_time(&mut router, 500_001);
        block_on(router.process_pending_routing());
        assert_eq!(router.mac.tx_history().len(), 3);
    }

    /// GP 1.1 A.3.6.3.3: a broadcast sent under a Green Power alias carries
    /// the GPD's alias address, so the own-source filter cannot recognise a
    /// neighbour's relay of it. The originating router records the alias
    /// transaction in its BTT, so that relay is a duplicate and the passive
    /// acknowledgement of our forward (R22 §3.6.5): it is neither delivered,
    /// relayed again nor answered with a retransmission.
    #[test]
    #[cfg(all(feature = "router", feature = "green-power"))]
    fn a_neighbours_relay_of_an_alias_broadcast_is_its_passive_ack() {
        const ALIAS: ShortAddress = ShortAddress::new(0x3E41);
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        router.set_tx_alias(ALIAS, 0x6E);
        assert_ok!(
            block_on(router.nlde_data_request(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, 30, &[0x01], false, false)),
            "alias broadcast sent"
        );
        assert_eq!(router.mac.tx_history().len(), 1);
        assert!(router.btr.is_duplicate(ALIAS, 0x6E));

        let own = assert_some!(recorded_frame(&router, 0));
        let (mut header, consumed) = assert_some!(NwkHeader::parse(&own));
        assert_eq!((header.src_addr, header.seq_number), (ALIAS, 0x6E));
        header.radius -= 1;
        let buf = encode(&header, assert_some!(own.get(consumed..)));
        assert!(
            block_on(router.process_incoming_nwk_frame_from(&buf, 200, Some(PEER))).is_none(),
            "our own forward is not delivered back to the GP proxy"
        );
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(router.mac.tx_history().len(), 1, "PEER relayed it: no echo relay and no retransmission");
    }

    // ── Route Reply correlation (R22 §3.6.3.5) ───────────────

    /// The bytes of a Route Reply unicast from `transmitter` to `receiver`.
    #[cfg(feature = "router")]
    fn rrep_on_air(transmitter: ShortAddress, receiver: ShortAddress, rrep: &RouteReply) -> Vec<u8, 128> {
        let mut body = [0_u8; 32];
        let body_len = rrep.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteReply, body.get(..body_len).unwrap_or_default());
        encode(&frame(NwkFrameType::Command, transmitter, receiver), &payload)
    }

    #[cfg(feature = "router")]
    fn reply(id: u8, originator: ShortAddress, responder: ShortAddress, cost: u8) -> RouteReply {
        RouteReply {
            command_options: 0,
            route_request_id: id,
            originator,
            responder,
            path_cost: cost,
            originator_ieee: None,
            responder_ieee: None,
        }
    }

    /// Every Route Reply a node transmitted: `(MAC destination, NWK header,
    /// reply)`.
    #[cfg(feature = "router")]
    fn sent_route_replies(nwk: &NwkLayer<mock::Mac>) -> Option<Vec<(ShortAddress, NwkHeader, RouteReply), 8>> {
        let mut out = Vec::new();
        for record in nwk.mac.tx_history() {
            let bytes = record.payload.as_slice();
            let (header, consumed) = NwkHeader::parse(bytes)?;
            let (&id, body) = bytes.get(consumed..)?.split_first()?;
            if header.frame_control.frame_type() != u8::from(NwkFrameType::Command)
                || id != u8::from(NwkCommandId::RouteReply)
            {
                continue;
            }
            out.push((tx_short_dst(record)?, header, RouteReply::parse(body)?)).ok()?;
        }
        Some(out)
    }

    #[cfg(feature = "router")]
    fn sent_route_requests(nwk: &NwkLayer<mock::Mac>) -> usize {
        nwk.mac
            .tx_history()
            .iter()
            .filter(|record| {
                let bytes = record.payload.as_slice();
                NwkHeader::parse(bytes).is_some_and(|(header, consumed)| {
                    header.frame_control.frame_type() == u8::from(NwkFrameType::Command)
                        && bytes.get(consumed) == Some(&u8::from(NwkCommandId::RouteRequest))
                })
            })
            .count()
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_parent_answers_a_route_request_for_its_end_device_child() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association([0x5C; 8], 0x80), "the end device joins");
        neighbour_with_cost(&mut parent, PEER, 1);

        let on_air = rreq_on_air(ORIGIN, 0x31, 5, &standard_rreq(0x2A, child, 3));
        assert!(block_on(parent.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(parent.process_pending_routing());

        let replies = assert_some!(sent_route_replies(&parent));
        assert_eq!(replies.len(), 1, "the parent answers for its child");
        let reply = assert_some!(replies.first());
        let (mac_dst, header, rrep) = (&reply.0, &reply.1, &reply.2);
        assert_eq!(*mac_dst, PEER, "the reply goes to the neighbour the request came from");
        assert_eq!(header.dst_addr, PEER);
        assert_eq!(rrep.route_request_id, 0x2A, "the real request ID is echoed");
        assert_eq!(rrep.originator, ORIGIN);
        assert_eq!(rrep.responder, child, "the responder is the end-device child");
        assert_eq!(rrep.path_cost, 0, "the reply starts with zero cost");
        assert_eq!(sent_route_requests(&parent), 0, "an answered request is not propagated further");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_with_only_a_cached_route_forwards_instead_of_answering() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 2));

        let on_air = rreq_on_air(ORIGIN, 0x32, 5, &standard_rreq(0x11, FAR, 0));
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);

        assert!(
            assert_some!(sent_route_replies(&router)).is_empty(),
            "a cached route does not entitle a router to answer for the destination"
        );
        assert!(sent_route_requests(&router) > 0, "the request keeps flooding");
        let (_, forwarded) = assert_some!(parse_rreq(&assert_some!(recorded_frame(&router, 0))));
        assert_eq!(forwarded.path_cost, 1, "the forward carries the accumulated cost");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_reply_matching_no_discovery_is_dropped() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        let on_air = rreq_on_air(ORIGIN, 0x33, 5, &standard_rreq(9, FAR, 0));
        block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER)));
        block_on(router.process_pending_routing());
        let sent = router.mac.tx_history().len();

        // Same request ID, another originator; same originator, another ID.
        for rrep in [reply(9, CONCENTRATOR, FAR, 1), reply(10, ORIGIN, FAR, 1)] {
            let bytes = rrep_on_air(NEXT_HOP, OUR_ADDR, &rrep);
            assert!(block_on(router.process_incoming_nwk_frame_from(&bytes, 255, Some(NEXT_HOP))).is_none());
            block_on(router.process_pending_routing());
        }

        assert_eq!(router.routing.next_hop(FAR), None, "no route from an unmatched reply");
        assert_eq!(router.mac.tx_history().len(), sent, "and nothing is forwarded");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_route_reply_retraces_the_discovery_sender_with_accumulated_cost() {
        const DETOUR: ShortAddress = ShortAddress::new(0x5555);
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        neighbour_with_cost(&mut router, NEXT_HOP, 2);
        let on_air = rreq_on_air(ORIGIN, 0x34, 5, &standard_rreq(9, FAR, 0));
        block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER)));
        block_on(router.process_pending_routing());
        // Whatever the routing table says about the originator later, the
        // reply follows the path the request actually took.
        assert_ok!(router.routing.update_route(ORIGIN, DETOUR, 1));
        router.nib.parent_address = DETOUR;

        let bytes = rrep_on_air(NEXT_HOP, OUR_ADDR, &reply(9, ORIGIN, FAR, 4));
        assert!(block_on(router.process_incoming_nwk_frame_from(&bytes, 255, Some(NEXT_HOP))).is_none());
        block_on(router.process_pending_routing());

        let entry = assert_some!(router.routing.get_entry(FAR), "the forward route is installed");
        assert_eq!(entry.next_hop, NEXT_HOP);
        assert_eq!(entry.path_cost, 4 + 2, "reply cost plus our link to its sender");
        let replies = assert_some!(sent_route_replies(&router));
        assert_eq!(replies.len(), 1);
        let reply = assert_some!(replies.first());
        let (mac_dst, rrep) = (&reply.0, &reply.2);
        assert_eq!(*mac_dst, PEER, "the discovery entry's sender, not a route or the parent");
        assert_eq!(rrep.route_request_id, 9);
        assert_eq!(rrep.originator, ORIGIN);
        assert_eq!(rrep.responder, FAR);
        assert_eq!(rrep.path_cost, 6, "the forwarded reply carries the accumulated cost");
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_originator_keeps_the_cheapest_route_reply() {
        let mut origin = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut origin, PEER, 1);
        neighbour_with_cost(&mut origin, NEXT_HOP, 1);
        let id = assert_ok!(block_on(origin.discover_route(FAR)), "the discovery starts");

        let deliver = |nwk: &mut NwkLayer<mock::Mac>, from: ShortAddress, cost: u8| {
            let bytes = rrep_on_air(from, OUR_ADDR, &reply(id, OUR_ADDR, FAR, cost));
            assert!(block_on(nwk.process_incoming_nwk_frame_from(&bytes, 255, Some(from))).is_none());
        };
        deliver(&mut origin, PEER, 4);
        assert_eq!(origin.routing.next_hop(FAR), Some(PEER));
        assert_eq!(assert_some!(origin.routing.get_entry(FAR)).path_cost, 5);

        deliver(&mut origin, NEXT_HOP, 1);
        assert_eq!(origin.routing.next_hop(FAR), Some(NEXT_HOP), "a cheaper reply wins");
        assert_eq!(assert_some!(origin.routing.get_entry(FAR)).path_cost, 2);

        deliver(&mut origin, PEER, 1);
        assert_eq!(
            origin.routing.next_hop(FAR),
            Some(NEXT_HOP),
            "an equal-cost later reply does not displace the accepted one"
        );
        deliver(&mut origin, PEER, 7);
        assert_eq!(origin.routing.next_hop(FAR), Some(NEXT_HOP));
        assert!(origin.pending_route_replies.is_empty(), "the originator forwards nothing");
    }

    #[test]
    #[cfg(feature = "router")]
    fn send_route_reply_names_the_recorded_route_request_id() {
        let mut dest = node(DeviceType::Router, OUR_ADDR);
        assert_eq!(
            block_on(dest.send_route_reply(PEER, ORIGIN, 0)),
            Err(NwkStatus::InvalidRequest),
            "a reply with no discovery to answer cannot be correlated"
        );

        let on_air = rreq_on_air(ORIGIN, 0x35, 5, &standard_rreq(0x4D, OUR_ADDR, 0));
        block_on(dest.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER)));
        dest.pending_route_replies.clear();
        assert_ok!(block_on(dest.send_route_reply(PEER, ORIGIN, 0)), "the reply is sent");
        assert_ok!(block_on(dest.send_route_reply_with_id(PEER, ORIGIN, 0x13, 0)), "sent");

        let replies = assert_some!(sent_route_replies(&dest));
        assert_eq!(replies.len(), 2);
        assert_eq!(assert_some!(replies.first()).2.route_request_id, 0x4D);
        assert_eq!(assert_some!(replies.first()).2.responder, OUR_ADDR);
        assert_eq!(assert_some!(replies.get(1)).2.route_request_id, 0x13);
    }

    /// Four devices, one hop apart in a line: A — B — C ⇢ E, where E is a
    /// sleepy end-device child of C and A cannot hear C.
    #[test]
    #[cfg(feature = "router")]
    fn route_discovery_reaches_an_end_device_two_routers_away() {
        const ROUTER_A: ShortAddress = ShortAddress::new(0x000A);
        const ROUTER_B: ShortAddress = ShortAddress::new(0x000B);
        const ROUTER_C: ShortAddress = ShortAddress::new(0x000C);
        let named = |addr: ShortAddress, ieee: u8| {
            let mut nwk = node(DeviceType::Router, addr);
            nwk.nib.ieee_address = [ieee; 8];
            nwk
        };
        let (mut router_a, mut router_b, mut router_c) =
            (named(ROUTER_A, 0xA1), named(ROUTER_B, 0xB1), named(ROUTER_C, 0xC1));
        router_c.nib.permit_joining = true;
        let end_device = assert_ok!(router_c.handle_child_association([0xE1; 8], 0x80), "E joins C");

        // A floods the Route Request; only B hears it.
        let id = assert_ok!(block_on(router_a.discover_route(end_device)), "A starts discovering E");
        let request_frame = assert_some!(recorded_frame(&router_a, 0));
        assert!(block_on(router_b.process_incoming_nwk_frame_from(&request_frame, 230, Some(ROUTER_A))).is_none());
        block_on(router_b.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_b);

        // B's forward reaches C, which answers for its child.
        let forwarded = assert_some!(recorded_frame(&router_b, 0));
        assert_eq!(assert_some!(parse_rreq(&forwarded)).1.path_cost, 1);
        assert!(block_on(router_c.process_incoming_nwk_frame_from(&forwarded, 230, Some(ROUTER_B))).is_none());
        block_on(router_c.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_c);
        assert_eq!(sent_route_requests(&router_c), 0, "C answers instead of flooding further");
        let c_replies = assert_some!(sent_route_replies(&router_c));
        assert_eq!(c_replies.len(), 1);
        assert_eq!(assert_some!(c_replies.first()).0, ROUTER_B);
        assert_eq!(assert_some!(c_replies.first()).2.responder, end_device);
        assert_eq!(assert_some!(c_replies.first()).2.route_request_id, id);

        // B carries the reply back to A, adding its link to C.
        let c_tx = router_c.mac.tx_history().len() - 1;
        let reply_from_c = assert_some!(recorded_frame(&router_c, c_tx));
        assert!(block_on(router_b.process_incoming_nwk_frame_from(&reply_from_c, 230, Some(ROUTER_C))).is_none());
        block_on(router_b.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_b);
        assert_eq!(router_b.routing.next_hop(end_device), Some(ROUTER_C));
        let b_replies = assert_some!(sent_route_replies(&router_b));
        assert_eq!(b_replies.len(), 1);
        assert_eq!(assert_some!(b_replies.first()).0, ROUTER_A);
        assert_eq!(assert_some!(b_replies.first()).2.path_cost, 1);

        let b_tx = router_b.mac.tx_history().len() - 1;
        let reply_from_b = assert_some!(recorded_frame(&router_b, b_tx));
        assert!(block_on(router_a.process_incoming_nwk_frame_from(&reply_from_b, 230, Some(ROUTER_B))).is_none());
        assert_eq!(router_a.routing.next_hop(end_device), Some(ROUTER_B), "A routes to E through B");
        assert_eq!(assert_some!(router_a.routing.get_entry(end_device)).path_cost, 2);

        // Data now follows the discovered path hop by hop.
        let a_sent = router_a.mac.tx_history().len();
        assert_ok!(block_on(router_a.nlde_data_request(end_device, 5, &[0xDA], false, false)), "A sends to E");
        let data_record = assert_some!(router_a.mac.tx_history().get(a_sent));
        assert_eq!(tx_short_dst(data_record), Some(ROUTER_B));
        let data = assert_some!(recorded_frame(&router_a, a_sent));
        let b_sent = router_b.mac.tx_history().len();
        assert!(block_on(router_b.process_incoming_nwk_frame_from(&data, 230, Some(ROUTER_A))).is_none());
        assert_eq!(tx_short_dst(assert_some!(router_b.mac.tx_history().get(b_sent))), Some(ROUTER_C));
        let relayed = assert_some!(recorded_frame(&router_b, b_sent));
        assert!(block_on(router_c.process_incoming_nwk_frame_from(&relayed, 230, Some(ROUTER_B))).is_none());
        assert!(router_c.indirect_queue().has_pending(end_device), "C holds the frame for its sleeping child");
    }

    #[test]
    #[cfg(feature = "router")]
    fn network_status_removes_the_failed_route() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 1));
        let ns = NetworkStatusCommand { status_code: NetworkStatusCommand::NO_ROUTE_AVAILABLE, destination: FAR };
        let mut body = [0_u8; 4];
        let body_len = ns.serialize(&mut body);
        let payload = command_payload(NwkCommandId::NetworkStatus, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, OUR_ADDR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(nwk.routing.next_hop(FAR), None);
        assert_eq!(nwk.take_command_outcome(), None, "routing maintenance stays inside the NWK layer");
    }

    #[test]
    fn leave_request_from_the_parent_is_reported_to_the_caller() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let leave = LeaveCommand { remove_children: false, request: true, rejoin: true };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, ShortAddress::new(0x0000), OUR_ADDR), &payload);

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));

        assert!(indication.is_none(), "a NWK command never surfaces as an NLDE-DATA indication");
        assert_eq!(
            nwk.take_command_outcome(),
            Some(NwkCommandOutcome::LeaveRequested {
                src:             ShortAddress::new(0x0000),
                rejoin:          true,
                remove_children: false,
            })
        );
        assert!(!nwk.is_joined());
    }

    #[test]
    fn leave_request_from_a_non_parent_is_ignored() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let leave = LeaveCommand { remove_children: false, request: true, rejoin: true };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, PEER, OUR_ADDR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(nwk.take_command_outcome(), None, "an unauthorized leave reports no lifecycle outcome");
        assert!(nwk.is_joined());
    }

    #[test]
    #[cfg(feature = "router")]
    fn remove_children_leave_keeps_parent_online_for_the_cascade() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let leave = LeaveCommand { remove_children: true, request: true, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, ShortAddress::COORDINATOR, OUR_ADDR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(
            nwk.take_command_outcome(),
            Some(NwkCommandOutcome::LeaveRequested {
                src:             ShortAddress::COORDINATOR,
                rejoin:          false,
                remove_children: true,
            })
        );
        assert!(nwk.is_joined(), "the current key/network context is needed to send child Leave requests");
    }

    #[test]
    fn unsecured_commands_are_dropped_on_a_secured_network() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.nib.security_enabled = true;
        let leave = LeaveCommand { remove_children: false, request: true, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, ShortAddress::new(0x0000), OUR_ADDR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(nwk.take_command_outcome(), None, "a forged unsecured leave reports no lifecycle outcome");
        assert!(nwk.is_joined(), "a forged unsecured leave must not take the device off the network");
    }

    /// Deliver a NWK End Device Timeout Response (0x0C) from `src` to `dst`.
    fn deliver_ed_timeout_response(nwk: &mut NwkLayer<mock::Mac>, src: ShortAddress, dst: ShortAddress, body: &[u8]) {
        deliver_ed_timeout_response_with_seq(nwk, src, dst, body, 7);
    }

    fn deliver_ed_timeout_response_with_seq(
        nwk: &mut NwkLayer<mock::Mac>,
        src: ShortAddress,
        dst: ShortAddress,
        body: &[u8],
        sequence: u8,
    ) {
        let payload = command_payload(NwkCommandId::EdTimeoutResponse, body);
        let mut header = frame(NwkFrameType::Command, src, dst);
        header.seq_number = sequence;
        let buf = encode(&header, &payload);
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(nwk.take_command_outcome(), None, "the timeout negotiation is NIB state, not a lifecycle outcome");
    }

    fn negotiating_end_device() -> NwkLayer<mock::Mac> {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.nib.reset_end_device_timeout_negotiation();
        assert_eq!(block_on(nwk.send_ed_timeout_request()), Ok(()));
        nwk
    }

    #[test]
    fn ed_timeout_success_stores_masked_parent_information() {
        let mut nwk = negotiating_end_device();
        // Trailing byte from a future revision must be ignored, not rejected.
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0xF3, 0x5A]);

        assert!(nwk.nib.parent_information_valid);
        assert_eq!(nwk.nib.parent_information, 0x03);
        assert_eq!(nwk.nib.end_device_timeout, ED_TIMEOUT_ENUM_REQUESTED);
        assert_eq!(nwk.nib.requested_end_device_timeout, ED_TIMEOUT_ENUM_REQUESTED);
    }

    #[test]
    fn ed_timeout_incorrect_value_lowers_only_to_the_default_floor() {
        let mut nwk = negotiating_end_device();
        // Establish prior valid parent information, then refuse a request.
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x01]);
        assert!(nwk.nib.parent_information_valid);

        for _ in 0..(ED_TIMEOUT_ENUM_REQUESTED - ED_TIMEOUT_ENUM_DEFAULT + 3) {
            assert_ok!(block_on(nwk.send_ed_timeout_request()));
            deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x01, 0x02]);
        }

        assert_eq!(
            nwk.nib.requested_end_device_timeout, ED_TIMEOUT_ENUM_DEFAULT,
            "refusals must never walk below the default enumeration"
        );
        assert!(
            nwk.nib.parent_information_valid,
            "a refusal must not invalidate previously accepted parent information"
        );
        assert_eq!(nwk.nib.parent_information, 0x01, "a refusal must not overwrite prior valid parent information");
    }

    #[test]
    fn ed_timeout_unknown_status_changes_no_state() {
        let mut nwk = negotiating_end_device();
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x7F, 0x03]);

        assert!(!nwk.nib.parent_information_valid);
        assert_eq!(nwk.nib.parent_information, 0);
        assert_eq!(nwk.nib.end_device_timeout, ED_TIMEOUT_ENUM_DEFAULT);
        assert_eq!(nwk.nib.requested_end_device_timeout, ED_TIMEOUT_ENUM_REQUESTED);
    }

    #[test]
    fn unsolicited_and_duplicate_ed_timeout_responses_are_ignored() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.nib.reset_end_device_timeout_negotiation();

        deliver_ed_timeout_response_with_seq(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x03], 1);
        assert!(!nwk.nib.parent_information_valid);
        assert_eq!(nwk.nib.end_device_timeout_accepts, 0);

        assert_ok!(block_on(nwk.send_ed_timeout_request()));
        deliver_ed_timeout_response_with_seq(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x01], 2);
        assert!(nwk.nib.parent_information_valid);
        assert_eq!(nwk.nib.parent_information, 0x01);
        assert_eq!(nwk.nib.end_device_timeout_accepts, 1);

        deliver_ed_timeout_response_with_seq(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x01, 0x02], 3);
        assert_eq!(nwk.nib.parent_information, 0x01);
        assert_eq!(nwk.nib.end_device_timeout_accepts, 1);
        assert_eq!(
            nwk.nib.requested_end_device_timeout, ED_TIMEOUT_ENUM_REQUESTED,
            "a delayed duplicate must not ratchet the requested timeout"
        );
    }

    #[test]
    fn ed_timeout_response_is_only_accepted_from_the_parent_to_this_node() {
        // Wrong source: a neighbour that is not the current parent.
        let mut wrong_source = negotiating_end_device();
        deliver_ed_timeout_response(&mut wrong_source, PEER, OUR_ADDR, &[0x00, 0x03]);
        assert!(!wrong_source.nib.parent_information_valid);

        // Wrong destination: a frame addressed elsewhere.
        let mut wrong_destination = negotiating_end_device();
        deliver_ed_timeout_response(&mut wrong_destination, ShortAddress::new(0x0000), FAR, &[0x00, 0x03]);
        assert!(!wrong_destination.nib.parent_information_valid);

        // No valid parent yet.
        let mut no_parent = negotiating_end_device();
        no_parent.nib.parent_address = ShortAddress::new(0xFFFF);
        deliver_ed_timeout_response(&mut no_parent, ShortAddress::new(0xFFFF), OUR_ADDR, &[0x00, 0x03]);
        assert!(!no_parent.nib.parent_information_valid);

        // Truncated payload.
        let mut truncated = negotiating_end_device();
        deliver_ed_timeout_response(&mut truncated, ShortAddress::new(0x0000), OUR_ADDR, &[0x00]);
        assert!(!truncated.nib.parent_information_valid);
    }

    #[test]
    fn ed_timeout_response_is_ignored_by_non_end_devices() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.reset_end_device_timeout_negotiation();
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x03]);
        assert!(!nwk.nib.parent_information_valid);
    }

    #[test]
    fn unsecured_ed_timeout_response_is_dropped_on_a_secured_network() {
        let mut nwk = negotiating_end_device();
        nwk.nib.security_enabled = true;
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x03]);
        assert!(
            !nwk.nib.parent_information_valid,
            "the shared secured-command guard must run before the timeout state changes"
        );
    }

    #[test]
    fn parent_leave_clears_the_end_device_timeout_negotiation() {
        let mut nwk = negotiating_end_device();
        deliver_ed_timeout_response(&mut nwk, ShortAddress::new(0x0000), OUR_ADDR, &[0x00, 0x03]);
        assert!(nwk.nib.parent_information_valid);

        let leave = LeaveCommand { remove_children: false, request: false, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(
            &frame(NwkFrameType::Command, ShortAddress::new(0x0000), ShortAddress::BROADCAST_RX_ON_WHEN_IDLE),
            &payload,
        );
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(!nwk.nib.parent_information_valid);
        assert_eq!(nwk.nib.parent_information, 0);
        assert_eq!(nwk.nib.end_device_timeout, ED_TIMEOUT_ENUM_DEFAULT);
    }

    #[test]
    fn parent_leave_indication_is_reported_and_clears_the_joined_state() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let leave = LeaveCommand { remove_children: false, request: false, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(
            &frame(NwkFrameType::Command, ShortAddress::new(0x0000), ShortAddress::BROADCAST_RX_ON_WHEN_IDLE),
            &payload,
        );

        let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));

        assert!(indication.is_none());
        assert_eq!(nwk.take_command_outcome(), Some(NwkCommandOutcome::ParentLeft { src: ShortAddress::new(0x0000) }));
        assert!(!nwk.is_joined());
    }

    /// Deliver one unsecured NWK Leave command and return the lifecycle
    /// persistence it was classified for and the outcome it produced.
    fn deliver_leave(
        nwk: &mut NwkLayer<mock::Mac>,
        src: ShortAddress,
        dst: ShortAddress,
        leave: LeaveCommand,
    ) -> (Option<NwkLifecyclePersistence>, Option<NwkCommandOutcome>) {
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let persistence = nwk.classify_lifecycle_command(src, dst, &payload);
        let buf = encode(&frame(NwkFrameType::Command, src, dst), &payload);
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        (persistence, nwk.take_command_outcome())
    }

    const fn leave_request(rejoin: bool) -> LeaveCommand {
        LeaveCommand { remove_children: false, request: true, rejoin }
    }

    /// R22 §3.6.1.10.3: a router does not depend on the device it joined
    /// through. Its parent's Leave indication only removes that neighbour;
    /// the router keeps its network and needs neither a rejoin nor a
    /// persistence checkpoint. The departed parent's address may be reused,
    /// so it no longer authorizes a Leave request.
    #[test]
    fn router_stays_joined_when_its_parent_leaves() {
        for rejoin in [false, true] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            nwk.nib.parent_address = PEER;
            let leave = LeaveCommand { rejoin, ..LEAVE_INDICATION };

            let (persistence, outcome) = deliver_leave(&mut nwk, PEER, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, leave);

            assert_eq!(persistence, None);
            assert_eq!(outcome, None, "the router keeps its network");
            assert!(nwk.is_joined());
            assert_eq!(nwk.nib.parent_address, ShortAddress::new(0xFFFF));

            let (reused_persistence, reused_outcome) = deliver_leave(&mut nwk, PEER, OUR_ADDR, leave_request(false));
            assert_eq!(reused_persistence, None);
            assert_eq!(reused_outcome, None, "a reused parent address is not authority");
            assert!(nwk.is_joined());
        }
    }

    /// R22 §3.6.1.10.3: a router whose parent left *and* removed its
    /// children leaves as well; the runtime turns that into a secured rejoin.
    #[test]
    fn router_leaves_when_its_parent_removes_its_children() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let leave = LeaveCommand { remove_children: true, ..LEAVE_INDICATION };

        let (persistence, outcome) =
            deliver_leave(&mut nwk, ShortAddress::COORDINATOR, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, leave);

        assert_eq!(persistence, Some(NwkLifecyclePersistence::SecurityState));
        assert_eq!(outcome, Some(NwkCommandOutcome::ParentLeft { src: ShortAddress::COORDINATOR }));
        assert!(!nwk.is_joined());
    }

    /// A coordinator has no parent (`parent_address` 0xFFFF): a Leave
    /// indication carrying that source address, even one removing children,
    /// neither ends its membership nor asks the runtime for a rejoin, and a
    /// Leave request is ignored (R22 §3.6.1.10.3.1).
    #[test]
    fn coordinator_has_no_parent_to_lose() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);
        let leave = LeaveCommand { remove_children: true, ..LEAVE_INDICATION };
        let (persistence, outcome) =
            deliver_leave(&mut nwk, ShortAddress::new(0xFFFF), ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, leave);
        assert_eq!((persistence, outcome), (None, None));
        assert!(nwk.is_joined());

        let (request_persistence, request_outcome) =
            deliver_leave(&mut nwk, ShortAddress::new(0x1234), ShortAddress::COORDINATOR, leave_request(true));
        assert_eq!((request_persistence, request_outcome), (None, None));
        assert!(nwk.is_joined());
    }

    /// An end device always needs a new parent once its parent left.
    #[test]
    fn end_device_parent_leave_is_classified_for_persistence() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let (persistence, outcome) = deliver_leave(
            &mut nwk,
            ShortAddress::COORDINATOR,
            ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            LEAVE_INDICATION,
        );
        assert_eq!(persistence, Some(NwkLifecyclePersistence::SecurityState));
        assert!(matches!(outcome, Some(NwkCommandOutcome::ParentLeft { src: _ })));
        assert!(!nwk.is_joined());
    }

    /// A router accepts a Leave request from the parent it joined through
    /// and from the coordinator (the centralized Trust Center), with either
    /// rejoin value; the rejoin bit is passed through unchanged.
    #[test]
    fn router_accepts_leave_requests_from_its_parent_or_the_coordinator() {
        for src in [PEER, ShortAddress::COORDINATOR] {
            for rejoin in [false, true] {
                let mut nwk = node(DeviceType::Router, OUR_ADDR);
                nwk.nib.parent_address = PEER;

                let (persistence, outcome) = deliver_leave(&mut nwk, src, OUR_ADDR, leave_request(rejoin));

                assert_eq!(persistence, Some(NwkLifecyclePersistence::SecurityState));
                assert_eq!(outcome, Some(NwkCommandOutcome::LeaveRequested { src, rejoin, remove_children: false }));
                assert!(!nwk.is_joined());
            }
        }
    }

    /// Only the parent may ask an end device to leave (R22 §3.6.1.10.3.1),
    /// and no device honours a Leave request from an unrelated router.
    #[test]
    fn leave_requests_from_outside_the_authorized_set_are_ignored() {
        for (device_type, src) in [
            (DeviceType::EndDevice, ShortAddress::COORDINATOR),
            (DeviceType::EndDevice, FAR),
            (DeviceType::Router, FAR),
        ] {
            let mut nwk = node(device_type, OUR_ADDR);
            nwk.nib.parent_address = PEER;
            let (persistence, outcome) = deliver_leave(&mut nwk, src, OUR_ADDR, leave_request(false));
            assert_eq!(persistence, None);
            assert_eq!(outcome, None);
            assert!(nwk.is_joined());
        }
    }

    /// R22 §3.6.1.10.3.1: a broadcast Leave request is dropped by every
    /// device, and a coordinator drops any Leave request.
    #[test]
    fn broadcast_leave_requests_and_coordinator_leave_requests_are_ignored() {
        for dst in [ShortAddress::BROADCAST, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            let (persistence, outcome) = deliver_leave(&mut nwk, ShortAddress::COORDINATOR, dst, leave_request(false));
            assert_eq!(persistence, None);
            assert_eq!(outcome, None);
            assert!(nwk.is_joined());
        }

        let mut coordinator = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        coordinator.nib.parent_address = ShortAddress::new(0xFFFF);
        let (persistence, outcome) =
            deliver_leave(&mut coordinator, PEER, ShortAddress::COORDINATOR, leave_request(false));
        assert_eq!(persistence, None);
        assert_eq!(outcome, None);
        assert!(coordinator.is_joined());
    }

    #[test]
    #[cfg(feature = "router")]
    fn link_status_from_an_unknown_router_creates_a_neighbour_with_its_cost() {
        // Two routers that have never met: B advertises A (incoming cost 2).
        let mut router_a = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut router_b = secured_node(DeviceType::Router, NEXT_HOP, [0x44; 8]);
        neighbour_with_cost(&mut router_b, OUR_ADDR, 2);
        assert_ok!(block_on(router_b.send_link_status()), "B sends its link status");
        let on_air = assert_some!(recorded_frame(&router_b, 0));

        assert!(block_on(router_a.process_incoming_nwk_frame_from(&on_air, 220, Some(NEXT_HOP))).is_none());

        let learned = assert_some!(
            router_a.neighbors.find_by_short(NEXT_HOP),
            "R22 \u{a7}3.6.3.4.2: the sender's entry is created"
        );
        assert_eq!(learned.ieee_address, [0x44; 8]);
        assert!(learned.is_router());
        assert_eq!(learned.outgoing_cost, 2, "B's view of the link to A");
        assert_eq!(learned.incoming_cost, 1, "A's own LQI estimate");
        assert_eq!(learned.link_status_age, 0);

        // A now advertises B in its own Link Status.
        assert_ok!(block_on(router_a.send_link_status()), "A sends its link status");
        let (_, _, payload) = assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&router_a, 0))));
        let report = assert_some!(LinkStatusReport::parse(assert_some!(payload.get(1..))), "parses");
        assert_eq!(report.incoming_cost_for(NEXT_HOP), Some(1));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_link_status_teaches_nothing() {
        let mut router_a = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut router_b = secured_node(DeviceType::Router, NEXT_HOP, [0x44; 8]);
        neighbour_with_cost(&mut router_b, OUR_ADDR, 2);
        assert_ok!(block_on(router_b.send_link_status()), "B sends its link status");
        let on_air = assert_some!(recorded_frame(&router_b, 0));

        // Claimed to have arrived through PEER: not B's one-hop report.
        let _: Option<NwkIndication<'_>> = block_on(router_a.process_incoming_nwk_frame_from(&on_air, 220, Some(PEER)));

        assert!(router_a.neighbors.find_by_short(NEXT_HOP).is_none_or(|entry| entry.outgoing_cost == 0));
    }

    #[test]
    #[cfg(feature = "router")]
    fn every_frame_from_a_neighbour_refreshes_its_lqi_and_incoming_cost() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        router.update_neighbor_address(PEER, [0x33; 8]);
        let buf = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0x01]);

        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&buf, 220));
        let entry = assert_some!(router.neighbors.find_by_short(PEER));
        assert_eq!(entry.lqi, 220);
        assert_eq!(entry.incoming_cost, 1);

        for _ in 0_i32..20_i32 {
            let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&buf, 40));
        }
        let refreshed = assert_some!(router.neighbors.find_by_short(PEER));
        assert!(refreshed.lqi <= 50, "the average follows the link: {}", refreshed.lqi);
        assert_eq!(refreshed.incoming_cost, 7);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_direct_data_frame_from_a_stranger_does_not_create_a_neighbour() {
        // It may be somebody else's end device; only router evidence counts.
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut stranger = secured_node(DeviceType::EndDevice, PEER, [0x33; 8]);
        let buf = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0x01]);
        let secured = assert_some!(secure_as(&mut stranger, &buf));

        assert!(block_on(router.process_incoming_nwk_frame(&secured, 220)).is_some());
        assert!(router.neighbors.find_by_short(PEER).is_none());
    }

    /// `header` with the extended source `ieee` (the frame control's
    /// extended-source bit set).
    #[cfg(feature = "router")]
    fn with_extended_source(header: NwkHeader, ieee: IeeeAddress) -> NwkHeader {
        NwkHeader { frame_control: header.frame_control.with_src_ieee_present(true), src_ieee: Some(ieee), ..header }
    }

    /// NWK security is hop by hop: a frame a router relays carries the
    /// router's address and counter in its auxiliary header, the originator's
    /// short address (and its IEEE address, when the extended-source bit is
    /// set) in its NWK header. The originator is what the layer above
    /// collects, for data and commands (a Route Record) alike, once per frame.
    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_secured_frame_names_its_originator_not_the_relay() {
        let mut coordinator = secured_node(DeviceType::Router, OUR_ADDR, [0x11; 8]);
        let mut relay = secured_node(DeviceType::Router, NEXT_HOP, RELAY_IEEE);

        let first = assert_some!(secure_as(&mut relay, &encode(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x01])));
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&first, 200, Some(NEXT_HOP))).is_some());
        assert_eq!(coordinator.take_secured_origin(), Some(SecuredOrigin::new(ORIGIN, None, true)));
        assert_eq!(coordinator.take_secured_origin(), None, "taken once");

        let named = with_extended_source(frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), ORIGIN_IEEE);
        let second = assert_some!(secure_as(&mut relay, &encode(&named, &[0x02])));
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&second, 200, Some(NEXT_HOP))).is_some());
        assert_eq!(coordinator.take_secured_origin(), Some(SecuredOrigin::new(ORIGIN, Some(ORIGIN_IEEE), true)));

        let route_record = encode(
            &frame(NwkFrameType::Command, ORIGIN, OUR_ADDR),
            &command_payload(NwkCommandId::RouteRecord, &[
                1,
                NEXT_HOP.get().to_le_bytes()[0],
                NEXT_HOP.get().to_le_bytes()[1],
            ]),
        );
        let command = assert_some!(secure_as(&mut relay, &route_record));
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&command, 200, Some(NEXT_HOP))).is_none());
        assert_eq!(coordinator.take_secured_origin(), Some(SecuredOrigin::new(ORIGIN, None, true)));
    }

    /// A frame heard from its originator is named by the device that secured
    /// it (also when the caller cannot name the MAC transmitter); one whose
    /// extended source names another device names nobody.
    #[test]
    #[cfg(feature = "router")]
    fn a_frame_heard_from_its_originator_is_named_by_its_security_source() {
        let mut coordinator = secured_node(DeviceType::Router, OUR_ADDR, [0x11; 8]);
        let mut origin = secured_node(DeviceType::EndDevice, ORIGIN, ORIGIN_IEEE);

        let first =
            assert_some!(secure_as(&mut origin, &encode(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x01])));
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&first, 200, Some(ORIGIN))).is_some());
        assert_eq!(coordinator.take_secured_origin(), Some(SecuredOrigin::new(ORIGIN, Some(ORIGIN_IEEE), false)));

        let second =
            assert_some!(secure_as(&mut origin, &encode(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x02])));
        assert!(block_on(coordinator.process_incoming_nwk_frame(&second, 200)).is_some());
        assert_eq!(coordinator.take_secured_origin(), Some(SecuredOrigin::new(ORIGIN, Some(ORIGIN_IEEE), false)));

        let claimed = with_extended_source(frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), [0x99; 8]);
        let third = assert_some!(secure_as(&mut origin, &encode(&claimed, &[0x03])));
        let _: Option<NwkIndication<'_>> =
            block_on(coordinator.process_incoming_nwk_frame_from(&third, 200, Some(ORIGIN)));
        assert_eq!(coordinator.take_secured_origin(), None, "the extended source names another device");
    }

    /// Only NWK security names an originator: a frame of a network without
    /// it does not, nor does a later frame inherit an earlier one's.
    #[test]
    #[cfg(feature = "router")]
    fn an_unsecured_frame_names_no_originator() {
        let mut coordinator = secured_node(DeviceType::Router, OUR_ADDR, [0x11; 8]);
        let mut relay = secured_node(DeviceType::Router, NEXT_HOP, RELAY_IEEE);
        let first = assert_some!(secure_as(&mut relay, &encode(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x01])));
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&first, 200, Some(NEXT_HOP))).is_some());
        let unsecured = encode(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x02]);
        assert!(block_on(coordinator.process_incoming_nwk_frame_from(&unsecured, 200, Some(NEXT_HOP))).is_none());
        assert_eq!(coordinator.take_secured_origin(), None, "the dropped unsecured frame cleared the slot");

        let mut open = node(DeviceType::Router, OUR_ADDR);
        assert!(block_on(open.process_incoming_nwk_frame_from(&unsecured, 200, Some(NEXT_HOP))).is_some());
        assert_eq!(open.take_secured_origin(), None, "a network without NWK security");
    }

    #[test]
    #[cfg(feature = "router")]
    fn link_status_is_handled_internally_without_a_lifecycle_outcome() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(nwk.neighbors.add_or_update(neighbor::Entry::new_from_annce(PEER, [0x0B; 8])));
        // One entry naming us, with incoming cost 3 (R22 Figure 3-23 bits 0-2),
        // flagged as both the first and the last frame of the sender's list.
        let body = [0x61_u8, OUR_ADDR.get().truncate::<u8>(), (OUR_ADDR.get() >> 8_u32).truncate::<u8>(), 0x03];
        let payload = command_payload(NwkCommandId::LinkStatus, &body);
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert_eq!(
            assert_some!(nwk.neighbors.find_by_short(PEER), "neighbour is present").outgoing_cost,
            3,
            "the link cost update is applied inside the NWK layer"
        );
        assert_eq!(nwk.take_command_outcome(), None, "link maintenance is not a lifecycle outcome");
        assert!(nwk.is_joined());
    }

    #[test]
    fn a_command_outcome_never_survives_the_next_frame() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let leave = LeaveCommand { remove_children: false, request: true, rejoin: true };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, ShortAddress::new(0x0000), OUR_ADDR), &payload);

        // The caller deliberately does not collect the outcome here.
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        // An unrelated data frame must clear it rather than let a stale Leave
        // be attributed to this frame.
        let data = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0x42]);
        let indication = block_on(nwk.process_incoming_nwk_frame(&data, 42));

        assert!(matches!(indication, Some(NwkIndication::Borrowed(_))));
        assert_eq!(nwk.take_command_outcome(), None, "an uncollected outcome must not leak into a later frame");
    }

    // ── Route failure and discovery fallback ─────────────────

    #[test]
    #[cfg(feature = "router")]
    fn unroutable_unicast_starts_one_route_discovery() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);

        let first = block_on(nwk.nlde_data_request(FAR, 30, &[0x01, 0x02], false, true));
        assert_eq!(first.err(), Some(NwkStatus::RouteDiscoveryFailed));

        assert_eq!(
            assert_some!(route_request_count(&nwk), "every recorded frame parses"),
            1,
            "one RREQ is broadcast for the missing route"
        );
        assert!(nwk.routing.has_active_discovery(FAR));

        let second = block_on(nwk.nlde_data_request(FAR, 30, &[0x03], false, true));
        assert_eq!(second.err(), Some(NwkStatus::RouteDiscoveryFailed));
        assert_eq!(nwk.mac.tx_history().len(), 1, "an outstanding discovery must not be restarted per frame");
        assert_eq!(nwk.counters().route_discoveries, 1, "one discovery counted");
    }

    /// A unicast too long for one MAC frame is refused with
    /// `FRAME_TOO_LONG` even when its destination has no route: no Route
    /// Request goes on air for a frame that could never follow it, and no
    /// frame counter is drawn. The longest frame that fits still starts
    /// the discovery.
    #[test]
    #[cfg(feature = "router")]
    fn an_oversized_unicast_without_a_route_starts_no_discovery() {
        let mut nwk = secured_node(DeviceType::Coordinator, ShortAddress::COORDINATOR, [0xC0; 8]);
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);
        let counter = nwk.nib.outgoing_frame_counter;

        // 8 header bytes, 14 auxiliary header bytes and a 4-byte MIC: 91
        // NSDU bytes are one too many.
        let refused = block_on(nwk.nlde_data_request(FAR, 30, &[0x5A; 91], true, true));

        assert_eq!(refused.err(), Some(NwkStatus::FrameTooLong));
        assert!(nwk.mac.tx_history().is_empty(), "no Route Request on air");
        assert!(!nwk.routing.has_active_discovery(FAR));
        assert_eq!(nwk.counters().route_discoveries, 0);
        assert_eq!(nwk.nib.outgoing_frame_counter, counter, "no frame counter drawn");
        // Without security, 109 bytes are one too many.
        let plain = block_on(nwk.nlde_data_request(FAR, 30, &[0x5A; 109], false, true));
        assert_eq!(plain.err(), Some(NwkStatus::FrameTooLong));
        assert!(nwk.mac.tx_history().is_empty());

        let fits = block_on(nwk.nlde_data_request(FAR, 30, &[0x5A; 90], true, true));
        assert_eq!(fits.err(), Some(NwkStatus::RouteDiscoveryFailed));
        assert!(nwk.routing.has_active_discovery(FAR), "the frame that fits starts the discovery");
    }

    #[test]
    fn unroutable_unicast_without_discovery_permission_reports_the_route_error() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);

        let result = block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, false));

        assert_eq!(result.err(), Some(NwkStatus::RouteError));
        assert!(nwk.mac.tx_history().is_empty());
        assert!(!nwk.routing.has_active_discovery(FAR));
    }

    #[test]
    fn unroutable_unicast_does_not_consume_a_reserved_frame_counter() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);
        nwk.nib.security_enabled = true;
        nwk.security.set_network_key([0xAA; 16], 0);
        assert!(nwk.nib.set_frame_counter_reservation(10, 20));

        let result = block_on(nwk.nlde_data_request(FAR, 30, &[0x01], true, false));

        assert_eq!(result.err(), Some(NwkStatus::RouteError));
        assert_eq!(nwk.nib.outgoing_frame_counter, 10, "a frame that is never transmitted must not burn counter space");
    }

    #[test]
    fn end_devices_fall_back_to_the_parent_instead_of_discovering_routes() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);

        let confirm = assert_ok!(
            block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, true)),
            "end devices always route through the parent"
        );
        assert_eq!(confirm.status, NwkStatus::Success);
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(ShortAddress::new(0x0000)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn relay_failure_removes_the_route_and_queues_a_network_status() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 1));

        let header = frame(NwkFrameType::Data, PEER, FAR);
        nwk.handle_relay_failure(&header, NEXT_HOP, false);

        assert_eq!(nwk.routing.next_hop(FAR), None);
        assert_eq!(nwk.pending_route_errors.len(), 1);
        assert_eq!(assert_some!(nwk.pending_route_errors.first()).destination, PEER);
        assert_eq!(assert_some!(nwk.pending_route_errors.first()).failed_destination, FAR);
        assert_eq!(assert_some!(nwk.pending_route_errors.first()).next_hop, None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_mtor_link_failure_is_reported_to_the_concentrator_via_another_router() {
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(relay.routing.update_route_many_to_one(CONCENTRATOR, NEXT_HOP, 2, ConcentratorType::HighRam));
        neighbour_with_cost(&mut relay, PEER, 1);
        relay.mac.set_tx_failures(failed_sequence());
        let header = frame(NwkFrameType::Data, ORIGIN, CONCENTRATOR);

        let relayed = block_on(relay.relay_frame(&header, &[0xAA], ORIGIN));
        if MAX_RETRY_QUEUE == 0 {
            assert_eq!(relayed.err(), Some(NwkStatus::RouteError));
        } else {
            assert_ok!(relayed, "kept for a retransmission");
            assert!(relay.pending_route_errors.is_empty(), "no report before the retransmissions failed");
        }
        exhaust_retries(&mut relay);
        assert!(relay.routing.has_failed_many_to_one(CONCENTRATOR));
        assert_eq!(relay.pending_route_errors.len(), 1);
        let pending = assert_some!(relay.pending_route_errors.first());
        assert_eq!(pending.status_code, NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE);
        assert_eq!(pending.destination, CONCENTRATOR);
        assert_eq!(pending.failed_destination, ORIGIN);
        assert_eq!(pending.next_hop, Some(PEER));

        block_on(relay.process_pending_routing());
        assert_eq!(relay.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(PEER));
        let bytes = assert_some!(relay.mac.tx_history().first()).payload.as_slice();
        let (status_header, consumed) = assert_some!(NwkHeader::parse(bytes));
        assert_eq!(status_header.dst_addr, CONCENTRATOR);
        assert_eq!(*assert_some!(bytes.get(consumed)), u8::from(NwkCommandId::NetworkStatus));
        let status = assert_some!(NetworkStatusCommand::parse(assert_some!(bytes.get(consumed + 1..))));
        assert_eq!(status.status_code, NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE);
        assert_eq!(status.destination, ORIGIN);

        assert_eq!(
            assert_some!(block_on(relay.nlde_data_request(CONCENTRATOR, 5, &[0x01], false, true,)).err()),
            NwkStatus::RouteError,
            "a failed MTOR route is not automatically rediscovered"
        );
        assert_eq!(relay.mac.tx_history().len(), 1, "no ordinary RREQ is emitted for the failed MTOR route");

        assert_ok!(relay.routing.update_route_many_to_one(CONCENTRATOR, NEXT_HOP, 1, ConcentratorType::HighRam));
        assert!(
            !relay.routing.has_failed_many_to_one(CONCENTRATOR),
            "a new MTOR request replaces the failed-route tombstone"
        );
        assert_ok!(
            block_on(relay.nlde_data_request(CONCENTRATOR, 5, &[0x02], false, true)),
            "the replacement MTOR route is usable"
        );
        assert_eq!(
            relay.mac.tx_history().len(),
            3,
            "the replacement path emits its required Route Record, then the data"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_source_route_failure_queues_status_0x0b_back_to_the_originator() {
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        relay.update_neighbor_address(CONCENTRATOR, [0xA5; 8]);
        assert_ok!(relay.routing.update_route(CONCENTRATOR, PEER, 1));
        relay.mac.set_tx_failures(failed_sequence());

        let mut header = frame(NwkFrameType::Data, CONCENTRATOR, FAR);
        header.frame_control = header.frame_control.with_source_route(true);
        let mut relay_list = Vec::new();
        assert_ok!(relay_list.push(OUR_ADDR));
        header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });

        let relayed = block_on(relay.relay_frame_source_routed(&header, &[0x02], 4, PEER));
        if MAX_RETRY_QUEUE == 0 {
            assert_eq!(relayed.err(), Some(NwkStatus::RouteError));
        } else {
            assert_ok!(relayed, "kept for a retransmission");
        }
        exhaust_retries(&mut relay);
        assert_eq!(relay.pending_route_errors.len(), 1);
        assert_eq!(
            assert_some!(relay.pending_route_errors.first()).status_code,
            NetworkStatusCommand::SOURCE_ROUTE_FAILURE
        );
        assert_eq!(assert_some!(relay.pending_route_errors.first()).destination, CONCENTRATOR);
        assert_eq!(assert_some!(relay.pending_route_errors.first()).failed_destination, FAR);
        assert_eq!(assert_some!(relay.pending_route_errors.first()).next_hop, None);

        block_on(relay.process_pending_routing());
        let bytes = assert_some!(relay.mac.tx_history().first()).payload.as_slice();
        let (status_header, consumed) = assert_some!(NwkHeader::parse(bytes));
        assert_eq!(status_header.dst_addr, CONCENTRATOR);
        assert_eq!(status_header.dst_ieee, Some([0xA5; 8]));
        let status = assert_some!(NetworkStatusCommand::parse(assert_some!(bytes.get(consumed + 1..))));
        assert_eq!(status.status_code, NetworkStatusCommand::SOURCE_ROUTE_FAILURE);
        assert_eq!(status.destination, FAR);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_mtor_failure_status_without_a_route_uses_a_random_router_neighbor() {
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        relay.nib.parent_address = ShortAddress::BROADCAST;
        neighbour_with_cost(&mut relay, PEER, 1);
        let header = frame(NwkFrameType::Command, ORIGIN, CONCENTRATOR);
        let status =
            NetworkStatusCommand { status_code: NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE, destination: FAR };
        let mut body = [0_u8; 4];
        let body_len = status.serialize(&mut body);
        let mut payload = [0_u8; 5];
        payload[0] = u8::from(NwkCommandId::NetworkStatus);
        assert_some!(payload.get_mut(1..=body_len)).copy_from_slice(assert_some!(body.get(..body_len)));

        assert_ok!(block_on(relay.relay_frame(&header, assert_some!(payload.get(..=body_len)), NEXT_HOP)));

        assert_eq!(relay.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn source_route_statuses_invalidate_cached_return_paths() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);

        for status_code in [NetworkStatusCommand::SOURCE_ROUTE_FAILURE, NetworkStatusCommand::MANY_TO_ONE_ROUTE_FAILURE]
        {
            concentrator.source_route_table.insert(FAR, &[PEER]);
            assert_ok!(concentrator.routing.update_route(FAR, PEER, 1));
            let status = NetworkStatusCommand { status_code, destination: FAR };
            let mut payload = [0_u8; 4];
            let len = status.serialize(&mut payload);

            concentrator.handle_network_status(PEER, assert_some!(payload.get(..len)));

            assert!(concentrator.source_route_table.lookup(FAR).is_none());
            assert!(concentrator.routing.get_entry(FAR).is_none());
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn expired_route_discoveries_allow_a_retry() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);
        assert_ok!(block_on(nwk.discover_route(FAR)));
        assert!(nwk.routing.has_active_discovery(FAR));

        block_on(nwk.mac.delay_micros(ROUTE_DISCOVERY_TIMEOUT_US + 1));
        nwk.tick_router_maintenance(1);

        assert!(!nwk.routing.has_active_discovery(FAR), "a discovery that never produced a reply must be retryable");
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn builds_without_the_router_feature_do_not_forward_traffic() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x01]);

        assert!(!nwk.can_route());
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(
            nwk.mac.tx_history().is_empty(),
            "routing tables have zero capacity without the router feature, so \
             forwarding must be refused instead of storming the network"
        );
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn builds_without_the_router_feature_report_route_errors_instead_of_discovering() {
        let mut nwk = node(DeviceType::Coordinator, ShortAddress::new(0x0000));
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);

        let result = block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, true));

        assert_eq!(result.err(), Some(NwkStatus::RouteError));
        assert_eq!(block_on(nwk.discover_route(FAR)).err(), Some(NwkStatus::InvalidRequest));
        assert!(nwk.mac.tx_history().is_empty());
    }

    // ── Secured relay (hop-by-hop NWK security) ──────────────

    #[test]
    #[cfg(feature = "router")]
    fn a_secured_unicast_relay_is_rebuilt_and_re_encrypted_for_the_next_hop() {
        let on_air = assert_some!(secured_frame_on_air(FAR, &[0xDE, 0xAD, 0xBE, 0xEF]));
        let (origin_header, _) = assert_some!(NwkHeader::parse(&on_air), "originator frame parses");

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));

        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());

        assert_eq!(
            relay.rx_security_stats().decrypt_successes,
            1,
            "a relay authenticates the frame before forwarding it"
        );
        assert_eq!(relay.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(NEXT_HOP));
        let relayed = assert_some!(recorded_frame(&relay, 0));
        let (relayed_header, consumed) = assert_some!(NwkHeader::parse(&relayed), "relayed frame parses");

        // Everything but the radius is preserved end to end.
        assert_eq!(relayed_header.dst_addr, FAR);
        assert_eq!(relayed_header.src_addr, ORIGIN, "the relay preserves the originator");
        assert_eq!(relayed_header.seq_number, origin_header.seq_number, "the relay preserves the NWK sequence number");
        assert_eq!(relayed_header.radius, origin_header.radius - 1);
        assert!(relayed_header.frame_control.security());

        // The relay owns the security applied to its own transmission.
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(relayed.get(consumed..))),
            "the relay writes its own auxiliary header"
        );
        assert_eq!(aux.source_address, RELAY_IEEE, "the auxiliary header carries the relaying device's IEEE address");
        assert_eq!(
            aux.frame_counter, RESERVED_FLOOR,
            "the relay allocates a fresh counter from its durable reservation"
        );
        assert_eq!(relay.nib.outgoing_frame_counter, RESERVED_FLOOR + 1);
        assert_ne!(
            assert_some!(relayed.get(consumed..)),
            assert_some!(on_air.get(consumed..)),
            "the original ciphertext and MIC must never be copied through"
        );

        // The next hop authenticates and decrypts what the relay produced.
        let mut destination = secured_node(DeviceType::Router, FAR, DEST_IEEE);
        let delivered = block_on(destination.process_incoming_nwk_frame(&relayed, 42));
        assert!(
            matches!(delivered, Some(NwkIndication::Owned(_))),
            "the relayed frame must authenticate at the next hop, got {delivered:?}"
        );
        let Some(NwkIndication::Owned(data)) = delivered else { return };
        assert_eq!(data.payload.as_slice(), &[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(data.src_addr, ORIGIN);
        assert!(data.security_use);
        assert_eq!(destination.rx_security_stats().decrypt_failures, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn mutating_a_secured_header_without_re_encrypting_fails_at_the_next_hop() {
        const RADIUS_OFFSET: usize = 6;
        // This is the copy-through relay the shared frame builder replaces:
        // the NWK header is CCM* additional authenticated data, so editing the
        // radius in place while keeping the original ciphertext and MIC breaks
        // authentication at the very next hop.
        let mut on_air = assert_some!(secured_frame_on_air(FAR, &[0x33, 0x44]));
        *assert_some!(on_air.get_mut(RADIUS_OFFSET)) -= 1;

        let mut destination = secured_node(DeviceType::Router, FAR, DEST_IEEE);
        assert!(block_on(destination.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(destination.rx_security_stats().decrypt_failures, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_secured_broadcast_is_authenticated_once_then_rebroadcast_and_delivered() {
        let on_air = assert_some!(secured_frame_on_air(ShortAddress::BROADCAST, &[0x5A, 0xA5]));

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));

        let delivered = block_on(relay.process_incoming_nwk_frame(&on_air, 42));
        assert!(
            matches!(delivered, Some(NwkIndication::Owned(_))),
            "expected local delivery of the broadcast, got {delivered:?}"
        );
        let Some(NwkIndication::Owned(data)) = delivered else { return };
        assert_eq!(data.payload.as_slice(), &[0x5A, 0xA5], "the local copy is plaintext");
        assert!(data.security_use);
        send_scheduled_relays(&mut relay);
        assert_eq!(
            relay.rx_security_stats().decrypt_successes,
            1,
            "one authentication covers both the rebroadcast and the local copy"
        );
        assert_eq!(relay.mac.tx_history().len(), 1, "the broadcast is rebroadcast exactly once");
        assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(ShortAddress::BROADCAST));

        let rebroadcast = assert_some!(recorded_frame(&relay, 0));
        let (header, consumed) = assert_some!(NwkHeader::parse(&rebroadcast), "rebroadcast parses");
        assert_eq!(header.radius, 4);
        assert_eq!(header.src_addr, ORIGIN);
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(rebroadcast.get(consumed..))),
            "the rebroadcast carries a fresh auxiliary header"
        );
        assert_eq!(aux.source_address, RELAY_IEEE);
        assert_eq!(aux.frame_counter, RESERVED_FLOOR);

        // A neighbour of the relay authenticates the rebroadcast.
        let mut listener = secured_node(DeviceType::Router, ShortAddress::new(0x6666), DEST_IEEE);
        let second_delivery = block_on(listener.process_incoming_nwk_frame(&rebroadcast, 42));
        assert!(
            matches!(second_delivery, Some(NwkIndication::Owned(_))),
            "the rebroadcast must authenticate at the next hop, got {second_delivery:?}"
        );
        let Some(NwkIndication::Owned(second_data)) = second_delivery else { return };
        assert_eq!(second_data.payload.as_slice(), &[0x5A, 0xA5]);
        assert_eq!(second_data.src_addr, ORIGIN);

        // The incoming counter was committed, so the very same frame is now
        // refused (an exact duplicate, not a replay) — and nothing further
        // goes on air.
        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        send_scheduled_relays(&mut relay);
        let stats = relay.rx_security_stats();
        assert_eq!((stats.duplicate_rejections, stats.replay_rejections), (1, 0));
        assert_eq!(relay.mac.tx_history().len(), 1);
    }

    /// The `index`-th source of [`fill_replay_table`]: its 16-bit number
    /// (from 1) in the first two bytes, then `0x5E`, so that no table size
    /// makes it collide with the test nodes' IEEE addresses.
    fn replay_source(index: usize) -> IeeeAddress {
        let [lo, hi] = index.truncate::<u16>().wrapping_add(1).to_le_bytes();
        [lo, hi, 0x5E, 0x5E, 0x5E, 0x5E, 0x5E, 0x5E]
    }

    /// Fill `nwk`'s RAM replay table with floors for sources
    /// `replay_source(0)` .. `replay_source(MAX - 1)` under the shared key.
    fn fill_replay_table(nwk: &mut NwkLayer<mock::Mac>) {
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(nwk.security.commit_frame_counter_for_key(&replay_source(i), KEY_SEQ, 100));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_evicts_only_stale_floors_of_non_parent_non_child_sources() {
        let on_air = assert_some!(secured_frame_on_air(ShortAddress::BROADCAST, &[0x5A, 0xA5]));
        let mut router = secured_node(DeviceType::Router, ShortAddress::new(0x6666), DEST_IEEE);
        fill_replay_table(&mut router);
        for (short, ieee, relationship) in
            [(0x0001, replay_source(0), Relationship::Parent), (0x0002, replay_source(1), Relationship::Child)]
        {
            let mut entry = neighbor::Entry::new_from_annce(ShortAddress::new(short), ieee);
            entry.relationship = relationship;
            entry.active = true;
            assert_ok!(router.neighbors.add_or_update(entry));
        }
        // The parent and child have been silent for hours; every other
        // source was heard just now.
        router.tick_router_maintenance(u16::MAX);
        for i in 2..MAX_FRAME_COUNTER_ENTRIES {
            assert!(router.security.commit_frame_counter_for_key(&replay_source(i), KEY_SEQ, 101));
        }

        // Nothing is evictable: the new source is refused as table-full, not
        // as a replay, and the protected floors survive.
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        let stats = router.rx_security_stats();
        assert_eq!(stats.replay_table_full, 1);
        assert_eq!(stats.replay_rejections, 0);
        assert_eq!(stats.decrypt_successes, 0);
        assert!(router.security.has_frame_counter_for_key(&replay_source(0), KEY_SEQ));
        assert!(router.security.has_frame_counter_for_key(&replay_source(1), KEY_SEQ));

        // After the stale timeout the other sources become evictable and the
        // newcomer is admitted, still without touching the parent or child.
        router.tick_router_maintenance(DEFAULT_REPLAY_STALE_SECS);
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_some());
        assert_eq!(router.rx_security_stats().decrypt_successes, 1);
        assert!(router.security.has_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ));
        assert!(router.security.has_frame_counter_for_key(&replay_source(0), KEY_SEQ));
        assert!(router.security.has_frame_counter_for_key(&replay_source(1), KEY_SEQ));

        // The newcomer's floor is now authoritative: the same frame is
        // refused as an exact duplicate (its counter equals the floor), not
        // as a replay, and makes no replay record.
        assert!(router.replay_drops().is_empty(), "a full table's refusal is no replay");
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        let replayed_stats = router.rx_security_stats();
        assert_eq!((replayed_stats.duplicate_rejections, replayed_stats.replay_rejections), (1, 0));
        assert_eq!(replayed_stats.replay_table_full, 1);
        assert!(router.replay_drops().is_empty(), "a duplicate is no replay");
        // A floor above the frame's counter (the source's counter went
        // back): a replay, recorded with its source, the floor that refused
        // it and the refused counter.
        let floor = assert_some!(router.security.replay_floor(&ORIGIN_IEEE, KEY_SEQ));
        assert!(router.security.commit_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ, floor + 10));
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(router.rx_security_stats().replay_rejections, 1);
        let drop = assert_some!(router.replay_drops().get(0));
        assert_eq!((drop.source, drop.count, drop.duplicates), (ORIGIN_IEEE, 1, 0));
        assert_eq!((drop.floor, drop.received), (Some(floor + 10), floor));
        assert_eq!(router.security.replay_floor_count(&ORIGIN_IEEE), 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_cleared_floor_admits_the_source_s_replayed_frame_once_more() {
        let on_air = assert_some!(secured_frame_on_air(OUR_ADDR, &[0x5A, 0xA5]));
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, DEST_IEEE);
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_some());
        let sent = assert_some!(router.security.replay_floor(&ORIGIN_IEEE, KEY_SEQ));
        // The source counted further before its counter went back.
        let floor = sent + 100;
        assert!(router.security.commit_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ, floor));

        // A device whose counter went back: dropped and recorded, twice.
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(router.rx_security_stats().replay_rejections, 2);
        let drop = *assert_some!(router.replay_drops().get(0));
        assert_eq!((drop.source, drop.count, drop.floor, drop.received), (ORIGIN_IEEE, 2, Some(floor), sent));
        assert_eq!(router.replay_drops().len(), 1);

        // The owner clears its floor: the next frame is admitted and sets
        // the floor again, so the same frame after it is a duplicate,
        // counted apart in the source's record.
        router.security.clear_frame_counters_for_source(&ORIGIN_IEEE);
        assert_eq!(router.security.replay_floor(&ORIGIN_IEEE, KEY_SEQ), None);
        assert_eq!(router.security.replay_floor_count(&ORIGIN_IEEE), 0);
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_some());
        assert_eq!(router.security.replay_floor(&ORIGIN_IEEE, KEY_SEQ), Some(sent));
        assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(router.replay_drops().get(0).map(|entry| (entry.count, entry.duplicates)), Some((2, 1)));
        let stats = router.rx_security_stats();
        assert_eq!((stats.replay_rejections, stats.duplicate_rejections), (2, 1));
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn an_end_device_refuses_a_new_source_when_its_replay_table_is_full() {
        const DEVICE: ShortAddress = ShortAddress::new(0x6666);
        let mut origin = secured_node(DeviceType::EndDevice, ORIGIN, ORIGIN_IEEE);
        assert_ok!(
            block_on(origin.nlde_data_request(DEVICE, 5, &[0x5A, 0xA5], true, false)),
            "the originator secures and sends the frame"
        );
        let on_air = assert_some!(recorded_frame(&origin, 0));
        let mut device = secured_node(DeviceType::EndDevice, DEVICE, [0xC0; 8]);
        fill_replay_table(&mut device);
        device.tick_end_device_maintenance(u16::MAX);

        assert!(block_on(device.process_incoming_nwk_frame(&on_air, 42)).is_none());
        let stats = device.rx_security_stats();
        assert_eq!(stats.replay_table_full, 1);
        assert_eq!(stats.replay_rejections, 0);
        for i in 0..MAX_FRAME_COUNTER_ENTRIES {
            assert!(!device.security.check_frame_counter_for_key(
                &[i.truncate::<u8>().wrapping_add(1); 8],
                KEY_SEQ,
                100
            ));
        }
    }

    /// An end device at 0x6666 whose parent is `parent_ieee`, plus a frame
    /// secured by `ORIGIN_IEEE` for it.
    #[cfg(not(feature = "router"))]
    fn end_device_with_parent(parent_ieee: IeeeAddress) -> Option<(NwkLayer<mock::Mac>, vec::Vec<u8>)> {
        const DEVICE: ShortAddress = ShortAddress::new(0x6666);
        let mut origin = secured_node(DeviceType::EndDevice, ORIGIN, ORIGIN_IEEE);
        // The originator secures and sends the frame.
        block_on(origin.nlde_data_request(DEVICE, 5, &[0x5A, 0xA5], true, false)).ok()?;
        let on_air = recorded_frame(&origin, 0)?;
        let mut device = secured_node(DeviceType::EndDevice, DEVICE, [0xC0; 8]);
        let mut parent = neighbor::Entry::new_from_annce(ORIGIN, parent_ieee);
        parent.relationship = Relationship::Parent;
        parent.active = true;
        device.neighbors.add_or_update(parent).ok()?;
        Some((device, on_air.to_vec()))
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn an_end_device_admits_its_parent_into_a_full_replay_table() {
        let (mut device, on_air) = assert_some!(end_device_with_parent(ORIGIN_IEEE));
        fill_replay_table(&mut device);

        assert!(block_on(device.process_incoming_nwk_frame(&on_air, 42)).is_some());
        let stats = device.rx_security_stats();
        assert_eq!(stats.decrypt_successes, 1);
        assert_eq!(stats.replay_table_full, 0);
        // The earliest-admitted other floor made room; the rest survive.
        assert!(!device.security.has_frame_counter_for_key(&replay_source(0), KEY_SEQ));
        for i in 1..MAX_FRAME_COUNTER_ENTRIES {
            assert!(device.security.has_frame_counter_for_key(&replay_source(i), KEY_SEQ));
        }
        // The parent's floor is authoritative: the same frame is now refused
        // (an exact duplicate).
        assert!(block_on(device.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(device.rx_security_stats().duplicate_rejections, 1);
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn an_end_device_keeps_the_parent_slot_from_other_senders() {
        let (mut device, on_air) = assert_some!(end_device_with_parent([0xAB; 8]));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(device.security.commit_frame_counter_for_key(
                &[i.truncate::<u8>().wrapping_add(1); 8],
                KEY_SEQ,
                100
            ));
        }

        // ORIGIN is not the parent, and only the parent's slot is left.
        assert!(block_on(device.process_incoming_nwk_frame(&on_air, 42)).is_none());
        let stats = device.rx_security_stats();
        assert_eq!(stats.replay_table_full, 1);
        assert_eq!(stats.replay_rejections, 0);
        assert_eq!(stats.decrypt_successes, 0);
        assert!(!device.security.has_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ));
        for i in 0..MAX_FRAME_COUNTER_ENTRIES - 1 {
            assert!(device.security.has_frame_counter_for_key(&[i.truncate::<u8>().wrapping_add(1); 8], KEY_SEQ));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_late_secured_rebroadcast_without_origin_ieee_is_not_an_address_conflict() {
        let on_air = assert_some!(secured_frame_on_air(ShortAddress::BROADCAST, &[0x5A, 0xA5]));
        let (origin_header, _) = assert_some!(NwkHeader::parse(&on_air), "originated frame parses");
        assert_eq!(origin_header.src_addr, ORIGIN);
        assert_eq!(origin_header.src_ieee, None, "ordinary originated data carries no explicit NWK source IEEE");

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        let _: Option<NwkIndication<'_>> = block_on(relay.process_incoming_nwk_frame(&on_air, 42));
        send_scheduled_relays(&mut relay);
        let rebroadcast = assert_some!(recorded_frame(&relay, 0));
        let (relayed_header, consumed) = assert_some!(NwkHeader::parse(&rebroadcast), "rebroadcast parses");
        assert_eq!(relayed_header.src_addr, ORIGIN);
        assert_eq!(relayed_header.src_ieee, None);
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(rebroadcast.get(consumed..))),
            "rebroadcast carries relay security"
        );
        assert_eq!(aux.source_address, RELAY_IEEE, "the hop security identity is the relay, not the NWK originator");

        let mut origin = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        block_on(origin.mac_mut().delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US + 1));
        assert!(block_on(origin.process_incoming_nwk_frame_from(&rebroadcast, 42, Some(OUR_ADDR),)).is_none());
        assert_eq!(
            origin.take_command_outcome(),
            None,
            "a relay's auxiliary IEEE is not source-address conflict evidence"
        );
        assert_eq!(origin.nib().network_address, ORIGIN, "the legitimate rebroadcast cannot move the local address");
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_explicit_different_origin_ieee_still_reports_a_self_address_conflict() {
        let mut impostor = secured_node(DeviceType::Router, ORIGIN, DEST_IEEE);
        let mut header = frame(NwkFrameType::Data, ORIGIN, ShortAddress::BROADCAST);
        header.frame_control = header.frame_control.with_security(true);
        header.frame_control = header.frame_control.with_src_ieee_present(true);
        header.src_ieee = Some(DEST_IEEE);
        let mut frame_bytes = [0_u8; 128];
        let frame_len = assert_ok!(
            impostor.build_nwk_frame(&header, &[0xC1, 0xA4], &mut frame_bytes),
            "the conflicting originated frame builds"
        );

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        let _: Option<NwkIndication<'_>> =
            block_on(relay.process_incoming_nwk_frame(assert_some!(frame_bytes.get(..frame_len)), 42));
        send_scheduled_relays(&mut relay);
        let rebroadcast = assert_some!(recorded_frame(&relay, 0));
        let (relayed_header, consumed) = assert_some!(NwkHeader::parse(&rebroadcast), "rebroadcast parses");
        assert_eq!(relayed_header.src_addr, ORIGIN);
        assert_eq!(relayed_header.src_ieee, Some(DEST_IEEE));
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(rebroadcast.get(consumed..))),
            "rebroadcast carries relay security"
        );
        assert_eq!(aux.source_address, RELAY_IEEE);

        let mut local = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        assert!(block_on(local.process_incoming_nwk_frame_from(&rebroadcast, 42, Some(OUR_ADDR),)).is_none());
        assert_eq!(
            local.take_command_outcome(),
            Some(NwkCommandOutcome::AddressConflict {
                previous:   ORIGIN,
                resolution: AddressConflictResolution::NewLocalAddress,
            }),
            "an authenticated explicit NWK origin identity retains conflict detection"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_forged_relay_neither_commits_the_replay_counter_nor_reaches_the_next_hop() {
        let mut on_air = assert_some!(secured_frame_on_air(FAR, &[0x11, 0x22]));
        let mic_byte = on_air.len() - 1;
        *assert_some!(on_air.get_mut(mic_byte)) ^= 0xFF;

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));

        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(relay.rx_security_stats().decrypt_failures, 1);
        assert!(relay.mac.tx_history().is_empty(), "a frame that fails its MIC must never be relayed");

        // The rejected frame must not have advanced the replay window: the
        // genuine frame carrying the same counter still authenticates.
        *assert_some!(on_air.get_mut(mic_byte)) ^= 0xFF;
        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(relay.rx_security_stats().decrypt_successes, 1);
        assert_eq!(relay.rx_security_stats().replay_rejections, 0);
        assert_eq!(relay.mac.tx_history().len(), 1, "the genuine frame is relayed");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_secured_relay_without_counter_space_is_refused_instead_of_malformed() {
        let on_air = assert_some!(secured_frame_on_air(FAR, &[0x01, 0x02]));
        let (header, _) = assert_some!(NwkHeader::parse(&on_air), "originator frame parses");

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        // The durable reservation is already spent: no counter may be issued.
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR));
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));

        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert!(relay.mac.tx_history().is_empty(), "a relay that cannot be secured must not go on air");
        assert_eq!(
            assert_some!(block_on(relay.relay_frame(&header, &[0x01, 0x02], header.src_addr)).err()),
            NwkStatus::MaxFrmCounterReached,
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_without_the_network_key_cannot_relay_secured_traffic() {
        let on_air = assert_some!(secured_frame_on_air(FAR, &[0x01, 0x02]));

        let mut relay = node(DeviceType::Router, OUR_ADDR);
        relay.nib.ieee_address = RELAY_IEEE;
        relay.nib.security_enabled = true;
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));

        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(relay.rx_security_stats().missing_keys, 1);
        assert!(relay.mac.tx_history().is_empty(), "an unauthenticated frame must not be forwarded");
    }

    #[test]
    #[cfg(feature = "router")]
    fn secured_non_parent_traffic_does_not_clear_the_provisional_parent_gate() {
        let on_air = assert_some!(secured_frame_on_air(OUR_ADDR, &[0x01, 0x02]));
        let mut device = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        device.nib.parent_address = PEER;
        device.nib.parent_link_provisional = true;
        device.update_neighbor_address(ORIGIN, ORIGIN_IEEE);

        let _: Option<NwkIndication<'_>> = block_on(device.process_incoming_nwk_frame(&on_air, 42));
        assert!(device.nib.parent_link_provisional);
    }

    #[test]
    #[cfg(feature = "router")]
    fn secured_selected_parent_traffic_clears_the_provisional_parent_gate() {
        let on_air = assert_some!(secured_frame_on_air(OUR_ADDR, &[0x01, 0x02]));
        let mut device = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        device.nib.parent_address = ORIGIN;
        device.nib.parent_link_provisional = true;
        device.update_neighbor_address(ORIGIN, ORIGIN_IEEE);

        let _: Option<NwkIndication<'_>> = block_on(device.process_incoming_nwk_frame(&on_air, 42));
        assert!(!device.nib.parent_link_provisional);
    }

    #[test]
    #[cfg(feature = "router")]
    fn unsecured_commands_are_not_relayed_on_a_secured_network() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.security_enabled = true;
        assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 1));
        let leave = LeaveCommand { remove_children: true, request: true, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, PEER, FAR), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(
            nwk.mac.tx_history().is_empty(),
            "a forged unsecured command must not be carried further into the network"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unsecured_broadcast_is_dropped_on_a_secured_network_without_poisoning_the_btr() {
        let genuine = assert_some!(secured_frame_on_air(ShortAddress::BROADCAST, &[0x5A, 0xA5]));
        let (genuine_header, _) = assert_some!(NwkHeader::parse(&genuine), "originator frame parses");

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));

        // A forged, unsecured copy of the same broadcast: same originator,
        // same sequence number, so accepting it would both launder it into
        // the network and suppress the genuine frame that follows.
        let mut forged = frame(NwkFrameType::Data, ORIGIN, ShortAddress::BROADCAST);
        forged.seq_number = genuine_header.seq_number;
        forged.radius = genuine_header.radius;
        let buf = encode(&forged, &[0xDE, 0xAD]);

        assert!(
            block_on(relay.process_incoming_nwk_frame(&buf, 42)).is_none(),
            "an unsecured broadcast is not delivered on a secured network"
        );
        send_scheduled_relays(&mut relay);
        assert!(relay.mac.tx_history().is_empty(), "an unsecured broadcast must never be rebroadcast");
        assert_eq!(relay.rx_security_stats().secured_frames, 0, "the forged frame never reached the CCM* path");

        // The genuine secured broadcast still works: it is delivered locally,
        // rebroadcast once, and it is the first frame to spend the durable
        // outgoing counter reservation — the forged one burned nothing.
        let delivered = block_on(relay.process_incoming_nwk_frame(&genuine, 42));
        assert!(
            matches!(delivered, Some(NwkIndication::Owned(_))),
            "expected local delivery of the secured broadcast, got {delivered:?}"
        );
        let Some(NwkIndication::Owned(data)) = delivered else { return };
        assert_eq!(data.payload.as_slice(), &[0x5A, 0xA5]);
        assert!(data.security_use);
        send_scheduled_relays(&mut relay);
        assert_eq!(relay.mac.tx_history().len(), 1, "the genuine broadcast is rebroadcast exactly once");
        let rebroadcast = assert_some!(recorded_frame(&relay, 0));
        let (header, consumed) = assert_some!(NwkHeader::parse(&rebroadcast), "rebroadcast parses");
        assert_eq!(header.src_addr, ORIGIN);
        assert_eq!(header.seq_number, genuine_header.seq_number);
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(rebroadcast.get(consumed..))),
            "the rebroadcast carries a fresh auxiliary header"
        );
        assert_eq!(aux.frame_counter, RESERVED_FLOOR, "no outgoing frame counter was spent on the forged broadcast");
    }

    #[test]
    fn a_node_holding_the_network_key_drops_every_unsecured_data_frame() {
        // Once a network key is active on a network with NWK security, an
        // unsecured NWK data frame is discarded — unicast and broadcast
        // alike, whatever APS frame type or APS security it carries — and is
        // neither delivered nor relayed. Covered for end devices and, with
        // the `router` feature, routers.
        let roles: &[DeviceType] = if cfg!(feature = "router") {
            &[DeviceType::EndDevice, DeviceType::Router]
        } else {
            &[DeviceType::EndDevice]
        };
        for &device_type in roles {
            let mut nwk = secured_node(device_type, OUR_ADDR, RELAY_IEEE);
            for (dst, aps) in [
                (OUR_ADDR, &[0x00, 0x02][..]),                  // APS data
                (OUR_ADDR, &[0x01, 0x05][..]),                  // APS command
                (OUR_ADDR, &[0x21, 0x05][..]),                  // APS-secured APS command
                (ShortAddress::new(0x3333), &[0x00, 0x02][..]), // unicast for another node
                (ShortAddress::new(0xFFFF), &[0x01, 0x05][..]), // broadcast APS command
            ] {
                let buf = encode(&frame(NwkFrameType::Data, PEER, dst), aps);
                assert!(
                    block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none(),
                    "{device_type:?} accepted unsecured data {aps:02X?} to 0x{:04X}",
                    dst.get()
                );
            }
            assert!(nwk.mac.tx_history().is_empty(), "{device_type:?} relayed or answered an unsecured data frame");
        }
    }

    #[test]
    fn before_a_network_key_only_an_unsecured_aps_command_unicast_is_admitted() {
        // Without an active network key the only unsecured NWK data a device
        // with NWK security enabled accepts is a unicast APS command (the
        // pre-key Transport-Key); APS enforces the per-command policy.
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        nwk.nib.security_enabled = true;
        assert!(nwk.security.active_key().is_none());

        let buf = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0x21, 0x05]);
        let delivered = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        assert!(
            matches!(delivered, Some(NwkIndication::Borrowed(_))),
            "expected the pre-key APS command, got {delivered:?}"
        );
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(data.payload, &[0x21, 0x05]);
        assert!(!data.security_use);

        for (dst, aps) in [
            (OUR_ADDR, &[0x00, 0x02][..]),                  // APS data
            (OUR_ADDR, &[0x02][..]),                        // APS ACK
            (OUR_ADDR, &[][..]),                            // empty APDU
            (ShortAddress::new(0xFFFF), &[0x01, 0x05][..]), // broadcast command
        ] {
            let unsecured = encode(&frame(NwkFrameType::Data, PEER, dst), aps);
            assert!(
                block_on(nwk.process_incoming_nwk_frame(&unsecured, 42)).is_none(),
                "pre-key node accepted unsecured {aps:02X?} to 0x{:04X}",
                dst.get()
            );
        }
    }

    #[test]
    fn unsecured_data_is_still_delivered_when_nwk_security_is_disabled() {
        // nwkSecurityLevel = 0 networks (and the window in which a joining or
        // Trust-Center-rejoining device has NWK security disabled) still
        // receive unsecured data unchanged.
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        assert!(!nwk.nib.security_enabled);
        let buf = encode(&frame(NwkFrameType::Data, PEER, OUR_ADDR), &[0x00, 0x02]);
        let delivered = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
        assert!(
            matches!(delivered, Some(NwkIndication::Borrowed(_))),
            "expected local delivery on an unsecured network, got {delivered:?}"
        );
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(data.payload, &[0x00, 0x02]);
        assert!(!data.security_use);
    }

    // ── Sleepy children versus announced neighbours ──────────

    #[test]
    #[cfg(feature = "router")]
    fn an_announced_neighbour_is_relayed_directly_and_never_queued() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        // A Device_annce only carries the address pair, so the entry keeps the
        // default `rx_on_when_idle == false` — it is not a sleepy child of
        // ours.
        nwk.update_neighbor_address(FAR, [9_u8; 8]);
        let buf = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert_eq!(nwk.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(FAR));
        assert!(
            !nwk.indirect_queue().has_pending(FAR),
            "an announced neighbour must not be parked in the indirect queue"
        );
    }

    // ── Address map versus neighbor table (R22 §3.6.1.5) ─────

    #[test]
    #[cfg(feature = "router")]
    fn an_announced_device_lands_in_the_address_map_not_the_neighbor_table() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let ieee = [9_u8; 8];

        nwk.note_announced_address(FAR, ieee);

        assert!(
            nwk.neighbor_table().find_by_short(FAR).is_none(),
            "an announcing device may be any number of hops away"
        );
        assert_eq!(nwk.address_map().ieee_of(FAR), Some(ieee));
        assert_eq!(nwk.find_short_by_ieee(&ieee), Some(FAR));
        assert_eq!(nwk.find_ieee_by_short(FAR), Some(ieee));
    }

    #[test]
    fn a_neighbour_of_unknown_ieee_names_no_extended_address() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        for unknown in [[0_u8; 8], [0xFF; 8]] {
            nwk.update_neighbor_address(PEER, unknown);
            assert_eq!(nwk.find_ieee_by_short(PEER), None, "{unknown:02X?} is no extended address");
        }
        nwk.update_neighbor_address(PEER, [0x33; 8]);
        assert_eq!(nwk.find_ieee_by_short(PEER), Some([0x33; 8]));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_neighbour_of_unknown_ieee_defers_to_the_address_map() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.note_announced_address(FAR, [0x44; 8]);
        nwk.update_neighbor_address(FAR, [0; 8]);
        assert_eq!(nwk.find_ieee_by_short(FAR), Some([0x44; 8]));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_source_ieee_never_makes_the_originator_a_neighbour() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.ieee_address = [0x11; 8];
        let mut header = frame(NwkFrameType::Data, FAR, OUR_ADDR);
        header.frame_control = header.frame_control.with_src_ieee_present(true);
        header.src_ieee = Some([0x22; 8]);
        let buf = encode(&header, &[0x01]);

        // The frame was relayed to us by PEER: FAR is not one hop away.
        assert!(block_on(nwk.process_incoming_nwk_frame_from(&buf, 42, Some(PEER))).is_some());

        assert!(nwk.neighbor_table().find_by_short(FAR).is_none());
        assert_eq!(nwk.find_ieee_by_short(FAR), Some([0x22; 8]));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_known_but_multi_hop_destination_is_discovered_not_sent_direct() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);
        nwk.note_announced_address(FAR, [9_u8; 8]);

        let result = block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, true));

        assert_eq!(result.err(), Some(NwkStatus::RouteDiscoveryFailed));
        assert!(nwk.routing.has_active_discovery(FAR));
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(
            tx_short_dst(assert_some!(history.first())),
            Some(ShortAddress::BROADCAST),
            "only the route request goes out; nothing is unicast to FAR"
        );
        assert_eq!(assert_some!(tx_frame(assert_some!(history.first()))).1, u8::from(NwkCommandId::RouteRequest));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_reaches_its_parent_before_relearning_it_as_a_neighbour() {
        // A restored router may not have its parent in the neighbor table yet;
        // the parent it joined through is still one hop away.
        let nwk = node(DeviceType::Router, OUR_ADDR);
        assert!(nwk.neighbor_table().find_by_short(ShortAddress::new(0x0000)).is_none());
        assert_eq!(nwk.resolve_next_hop(ShortAddress::new(0x0000)), Ok(ShortAddress::new(0x0000)));
        assert_eq!(nwk.resolve_next_hop(FAR), Err(NwkStatus::RouteError));
    }

    // ── Direct next hop only over a usable link (R22 §3.6.3.3/§3.6.3.4) ──

    /// The RREQs a device put on air.
    #[cfg(feature = "router")]
    fn route_request_count(nwk: &NwkLayer<mock::Mac>) -> Option<usize> {
        let frames = nwk.mac.tx_history().iter().map(tx_frame).collect::<Option<vec::Vec<_>>>()?;
        Some(
            frames
                .iter()
                .filter(|frame| {
                    frame.0.frame_control.frame_type() == u8::from(NwkFrameType::Command)
                        && frame.1 == u8::from(NwkCommandId::RouteRequest)
                })
                .count(),
        )
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_weak_or_one_way_neighbour_yields_to_an_existing_route() {
        // (incoming LQI cost, outgoing Link Status cost) of a link that must
        // not carry unicasts directly: the hardware case (we hear the
        // coordinator at LQI ~31, it lists us), a neighbour that never listed
        // us, and one that reports the worst cost.
        for (lqi, outgoing) in [(31, 1), (220, 0), (220, 7), (25, 7)] {
            let coordinator = ShortAddress::new(0x0000);
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            nwk.nib.parent_address = ShortAddress::new(0xFFFF);
            neighbour_with_cost(&mut nwk, coordinator, 1);
            let neighbor = assert_some!(nwk.neighbors.find_by_short_mut(coordinator));
            neighbor.lqi = lqi;
            neighbor.update_incoming_cost_from_lqi();
            neighbor.outgoing_cost = outgoing;
            assert_ok!(nwk.routing.update_route(coordinator, NEXT_HOP, 2));

            assert_eq!(nwk.resolve_next_hop(coordinator), Ok(NEXT_HOP), "lqi={lqi} outgoing={outgoing}");
            assert_ok!(block_on(nwk.nlde_data_request(coordinator, 30, &[0x01], false, true)));
            let history = nwk.mac.tx_history();
            assert_eq!(history.len(), 1, "no RREQ: the route is known");
            assert_eq!(tx_short_dst(assert_some!(history.first())), Some(NEXT_HOP));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_bidirectional_neighbour_is_reached_directly() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut nwk, PEER, 3);
        assert_ok!(nwk.routing.update_route(PEER, NEXT_HOP, 2));

        assert_eq!(nwk.resolve_next_hop(PEER), Ok(PEER));
        assert_ok!(block_on(nwk.nlde_data_request(PEER, 30, &[0x01], false, true)));
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_end_device_child_is_always_reached_directly() {
        // R22 §3.6.3.3: an end-device child "shall" be routed directly, with
        // no Link Status and whatever its LQI.
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        let child = assert_some!(nwk.neighbors.find_by_short_mut(ORIGIN));
        child.relationship = Relationship::Child;
        child.device_type = neighbor::DeviceType::EndDevice;
        child.rx_on_when_idle = true;
        child.lqi = 20;
        child.update_incoming_cost_from_lqi();
        child.outgoing_cost = 0;
        assert_ok!(nwk.routing.update_route(ORIGIN, NEXT_HOP, 2));

        assert_eq!(nwk.resolve_next_hop(ORIGIN), Ok(ORIGIN));
        assert_ok!(block_on(nwk.nlde_data_request(ORIGIN, 30, &[0x01], false, true)));
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 1, "a child never triggers route discovery");
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(ORIGIN));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_weak_neighbour_without_a_route_carries_the_frame_while_discovering() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut nwk, PEER, 7);

        assert_eq!(nwk.resolve_next_hop(PEER), Ok(PEER), "best effort");
        assert_ok!(
            block_on(nwk.nlde_data_request(PEER, 30, &[0x01], false, true)),
            "the frame is not dropped while the route is discovered"
        );
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 2);
        // The RREQ precedes the data frame, so counters reach the air in order.
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(ShortAddress::BROADCAST));
        assert_eq!(assert_some!(tx_frame(assert_some!(history.first()))).1, u8::from(NwkCommandId::RouteRequest));
        assert_eq!(tx_short_dst(assert_some!(history.get(1))), Some(PEER));
        assert!(nwk.routing.has_active_discovery(PEER));

        assert_ok!(block_on(nwk.nlde_data_request(PEER, 30, &[0x02], false, true)));
        assert_eq!(route_request_count(&nwk), Some(1), "one discovery at a time");

        // Without permission to discover, the frame still goes best effort.
        let mut quiet = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut quiet, PEER, 7);
        assert_ok!(block_on(quiet.nlde_data_request(PEER, 30, &[0x01], false, false)));
        assert_eq!(route_request_count(&quiet), Some(0));
        assert_eq!(tx_short_dst(assert_some!(quiet.mac.tx_history().first())), Some(PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_noack_penalises_the_link_and_retries_along_the_route() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut nwk, PEER, 2);
        assert_ok!(nwk.routing.update_route(PEER, NEXT_HOP, 2));
        nwk.mac.set_tx_failures(1);

        assert_ok!(
            block_on(nwk.nlde_data_request(PEER, 30, &[0x01], false, true)),
            "the routing-table alternative delivers the frame"
        );
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(NEXT_HOP));
        assert_eq!(
            assert_some!(nwk.neighbors.find_by_short(PEER)).outgoing_cost,
            0,
            "R22 \u{a7}3.6.3.7: the failed link is no longer preferred"
        );
        assert_eq!(nwk.resolve_next_hop(PEER), Ok(NEXT_HOP));

        // The neighbour's next Link Status listing us restores the link.
        let mut payload = [0_u8; 4];
        payload[0] = 0x61; // first + last frame, one entry
        payload[1..3].copy_from_slice(&OUR_ADDR.get().to_le_bytes());
        payload[3] = 0x22;
        nwk.handle_link_status(PEER, &payload);
        assert_eq!(nwk.resolve_next_hop(PEER), Ok(PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_noack_without_an_alternative_starts_route_discovery() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut nwk, PEER, 2);
        nwk.mac.set_tx_failures(1);

        let result = block_on(nwk.nlde_data_request(PEER, 30, &[0x01], false, true));
        assert_eq!(result.err(), Some(NwkStatus::RouteError));
        assert_eq!(assert_some!(nwk.neighbors.find_by_short(PEER)).outgoing_cost, 0);

        // The penalised link no longer counts as confirmed: the next frame
        // discovers a route first and still goes out best effort.
        assert_ok!(block_on(nwk.nlde_data_request(PEER, 30, &[0x02], false, true)));
        assert!(nwk.routing.has_active_discovery(PEER));
        assert_eq!(route_request_count(&nwk), Some(1));
        let history = nwk.mac.tx_history();
        assert_eq!(tx_short_dst(assert_some!(history.last())), Some(PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relay_noack_takes_the_route_before_reporting_a_failure() {
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut relay, PEER, 2);
        assert_ok!(relay.routing.update_route(PEER, NEXT_HOP, 2));
        relay.mac.set_tx_failures(failed_sequence());

        let header = frame(NwkFrameType::Data, ORIGIN, PEER);
        assert_ok!(block_on(relay.relay_frame(&header, &[0x01], ORIGIN)), "relayed via the route");
        exhaust_retries(&mut relay);
        let history = relay.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(NEXT_HOP));
        assert!(relay.pending_route_errors.is_empty(), "no Network Status");
        assert_eq!(assert_some!(relay.neighbors.find_by_short(PEER)).outgoing_cost, 0);
    }

    /// A router that has just joined through `PARENT`: the parent is its only
    /// neighbour and has sent no Link Status yet (outgoing cost unknown).
    #[cfg(feature = "router")]
    fn freshly_joined_router() -> Option<NwkLayer<mock::Mac>> {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.parent_address = PARENT;
        neighbour_with_cost(&mut nwk, PARENT, 0);
        let parent = nwk.neighbors.find_by_short_mut(PARENT)?;
        parent.relationship = Relationship::Parent;
        parent.lqi = 180;
        parent.update_incoming_cost_from_lqi();
        Some(nwk)
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_fresh_router_is_never_stranded_from_the_coordinator() {
        // The ESP32-H2 join failure: the discovered route to the TC failed
        // with a NoAck, its relay then reported "no route", and every
        // commissioning frame to 0x0000 (which may not discover) ended in
        // RouteError until Request-Key gave up.
        let coordinator = ShortAddress::COORDINATOR;
        let mut nwk = assert_some!(freshly_joined_router());
        assert_ok!(nwk.routing.update_route(coordinator, NEXT_HOP, 7));
        nwk.mac.set_tx_failures(1);

        assert_ok!(
            block_on(nwk.nlde_data_request(coordinator, 30, &[0x01], false, false)),
            "the parent carries the frame the failed route could not"
        );
        // The mock records delivered frames only: the route's NoAck left no
        // entry, the parent took the same frame.
        let sent: vec::Vec<_> = nwk.mac.tx_history().iter().map(tx_short_dst).collect();
        assert_eq!(sent, [Some(PARENT)]);

        // The relay's Network Status removes the route: the parent, the tree
        // hop towards the root, still reaches the coordinator.
        nwk.routing.remove(coordinator);
        assert_eq!(nwk.resolve_next_hop(coordinator), Ok(PARENT));
        nwk.mac.clear_tx_history();
        assert_ok!(block_on(nwk.nlde_data_request(coordinator, 30, &[0x02], false, false)));
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(PARENT));

        // A NoAck from the parent itself penalises it but cannot strand us.
        nwk.mac.set_tx_failures(1);
        assert_eq!(
            block_on(nwk.nlde_data_request(coordinator, 30, &[0x03], false, false)).err(),
            Some(NwkStatus::RouteError)
        );
        assert_eq!(nwk.resolve_next_hop(coordinator), Ok(PARENT));
        assert_eq!(nwk.resolve_next_hop(PARENT), Ok(PARENT));
        assert_ok!(block_on(nwk.nlde_data_request(coordinator, 30, &[0x04], false, false)));
        assert_ok!(block_on(nwk.send_route_record(coordinator, &[])), "NWK commands to the TC take the parent too");
        let history = nwk.mac.tx_history();
        assert_eq!(tx_short_dst(assert_some!(history.get(history.len() - 2))), Some(PARENT));
        assert_eq!(tx_short_dst(assert_some!(history.last())), Some(PARENT));
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_parent_carries_coordinator_traffic_while_a_route_is_discovered() {
        let coordinator = ShortAddress::COORDINATOR;
        let mut nwk = assert_some!(freshly_joined_router());

        assert_ok!(
            block_on(nwk.nlde_data_request(coordinator, 30, &[0x01], false, true)),
            "not dropped while discovering"
        );
        let history = nwk.mac.tx_history();
        assert_eq!(history.len(), 2);
        assert_eq!(assert_some!(tx_frame(assert_some!(history.first()))).1, u8::from(NwkCommandId::RouteRequest));
        assert_eq!(tx_short_dst(assert_some!(history.get(1))), Some(PARENT));
        assert!(nwk.routing.has_active_discovery(coordinator));

        // A broadcast (Device_annce, permit joining) is never "unconfirmed":
        // it neither discovers a route nor warns about a missing one.
        nwk.mac.clear_tx_history();
        for broadcast in [ShortAddress::new(0xFFFD), ShortAddress::new(0xFFFC)] {
            assert!(!nwk.direct_hop_unconfirmed(broadcast, ShortAddress::BROADCAST));
            assert_ok!(block_on(nwk.nlde_data_request(broadcast, 30, &[0x02], false, true)));
        }
        assert!(nwk.mac.tx_history().iter().all(|tx| {
            tx_frame(tx).is_some_and(|(header, _)| header.frame_control.frame_type() == u8::from(NwkFrameType::Data))
        }));
        // Only the coordinator, the root every parent leads to, falls back.
        assert_eq!(nwk.resolve_next_hop(FAR), Err(NwkStatus::RouteError));
        let mut orphan = node(DeviceType::Router, OUR_ADDR);
        orphan.nib.parent_address = ShortAddress::new(0xFFFF);
        assert_eq!(orphan.resolve_next_hop(coordinator), Err(NwkStatus::RouteError));

        // A frame the parent relayed to us is never handed back to it.
        let mut relay = assert_some!(freshly_joined_router());
        let header = frame(NwkFrameType::Data, PEER, coordinator);
        assert_eq!(block_on(relay.relay_frame(&header, &[0xAA], PARENT)).err(), Some(NwkStatus::RouteError));
        assert!(relay.mac.tx_history().iter().all(|tx| {
            tx_frame(tx).is_some_and(|(sent, _)| sent.frame_control.frame_type() != u8::from(NwkFrameType::Data))
        }));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relay_prefers_the_route_over_a_one_way_neighbour() {
        // The hardware failure: relaying to the coordinator straight over a
        // link it never ACKs, while a many-to-one route via a good router
        // exists, ended in NoAck and Network Status storms.
        let coordinator = ShortAddress::new(0x0000);
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut relay, coordinator, 7);
        assert_ok!(relay.routing.update_route_many_to_one(coordinator, NEXT_HOP, 2, ConcentratorType::HighRam));

        let header = frame(NwkFrameType::Data, PEER, coordinator);
        assert_ok!(block_on(relay.relay_frame(&header, &[0x01], PEER)));
        let sent: vec::Vec<_> = relay.mac.tx_history().iter().map(tx_short_dst).collect();
        assert_eq!(sent.last(), Some(&Some(NEXT_HOP)));
        assert!(!sent.contains(&Some(coordinator)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_relaying_to_an_unroutable_destination_discovers_or_reports() {
        // discover_route set: the relay starts discovery itself.
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        let mut header = frame(NwkFrameType::Data, PEER, FAR);
        header.frame_control = header.frame_control.with_discover_route(1);
        let buf = encode(&header, &[0x01]);
        assert!(block_on(relay.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(relay.routing.has_active_discovery(FAR));
        assert!(relay.pending_route_errors.is_empty());

        // discover_route clear: the originator learns there is no route.
        let mut reporting_relay = node(DeviceType::Router, OUR_ADDR);
        let without_discovery = encode(&frame(NwkFrameType::Data, PEER, FAR), &[0x01]);
        assert!(block_on(reporting_relay.process_incoming_nwk_frame(&without_discovery, 42)).is_none());
        assert!(!reporting_relay.routing.has_active_discovery(FAR));
        assert!(
            reporting_relay
                .mac
                .tx_history()
                .iter()
                .all(|record| tx_short_dst(record) != Some(ShortAddress::new(0x0000))),
            "an unroutable relay never falls back to the parent"
        );
        assert_eq!(reporting_relay.pending_route_errors.len(), 1);
        assert_eq!(assert_some!(reporting_relay.pending_route_errors.first()).destination, PEER);
        assert_eq!(assert_some!(reporting_relay.pending_route_errors.first()).failed_destination, FAR);
        assert_eq!(
            assert_some!(reporting_relay.pending_route_errors.first()).status_code,
            NetworkStatusCommand::NO_ROUTE_AVAILABLE
        );
    }

    #[test]
    fn an_unauthenticated_announce_is_ignored_on_a_secured_network() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.security_enabled = true;

        nwk.note_announced_address(FAR, [9_u8; 8]);

        assert_eq!(nwk.find_ieee_by_short(FAR), None);
        assert!(nwk.take_command_outcome().is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_announce_never_rewrites_a_child_mapping() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.permit_joining = true;
        let child_ieee = [7_u8; 8];
        let child = assert_ok!(nwk.handle_child_association(child_ieee, 0x80), "the child associates");
        // A provisional child announced elsewhere is dropped instead (see
        // `an_unauthenticated_child_announced_elsewhere_is_dropped_at_once`).
        assert!(nwk.authorize_child(child));

        nwk.note_announced_address(FAR, child_ieee);

        let entry =
            assert_some!(nwk.neighbor_table().find_by_ieee(&child_ieee), "the child stays in the neighbor table");
        assert_eq!(entry.network_address, child, "only join/rejoin/conflict processing may move a child");
    }

    /// A router child at `addr` that has been silent long enough to be
    /// stale is not distinguishable from a live one here; the relationship
    /// is what matters.
    #[cfg(feature = "router")]
    fn router_child(nwk: &mut NwkLayer<mock::Mac>, addr: ShortAddress, ieee: IeeeAddress) {
        nwk.update_neighbor_address(addr, ieee);
        let child = assert_some!(nwk.neighbors.find_by_short_mut(addr));
        child.relationship = Relationship::Child;
        child.device_type = neighbor::DeviceType::Router;
        child.rx_on_when_idle = true;
        child.lqi = 159;
        child.update_incoming_cost_from_lqi();
    }

    // ── Route aging, router-child staleness, Leave purge, stochastic
    //    addresses and broadcast-transaction admission ─────────────

    /// A router child installed the way a reboot restores it.
    #[cfg(feature = "router")]
    fn restored_router_child(nwk: &mut NwkLayer<mock::Mac>) {
        assert!(nwk.restore_child(STALE_CHILD_IEEE, STALE_CHILD, true, true, true, ED_TIMEOUT_ENUM_DEFAULT,));
    }

    /// Run the parent maintenance pass the runtime runs, one second at a time.
    #[cfg(feature = "router")]
    fn maintain(nwk: &mut NwkLayer<mock::Mac>, secs: u16) -> Vec<ShortAddress, 32> {
        let mut evicted = Vec::new();
        for _ in 0..secs {
            nwk.tick_router_maintenance(1);
            for child in nwk.age_end_device_children(1) {
                evicted.push(child).unwrap_or_default();
            }
        }
        evicted
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_routing_table_reclaims_its_least_recently_used_idle_route() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        for index in 0..MAX_ROUTES.truncate::<u16>() {
            assert_ok!(router.routing.update_route(ShortAddress::new(0x1000 + index), NEXT_HOP, 1));
            router.routing.age_by(1);
        }
        router.routing.age_by(ROUTE_EVICTION_MIN_AGE_SECS);
        // The oldest route is still carrying traffic; the second oldest is not.
        router.routing.note_used(ShortAddress::new(0x1000), NEXT_HOP);

        assert_ok!(router.routing.update_route(FAR, PEER, 2), "an idle Active route is reclaimed for a new one");
        assert_eq!(router.routing.next_hop(FAR), Some(PEER));
        assert_eq!(router.routing.next_hop(ShortAddress::new(0x1000)), Some(NEXT_HOP));
        assert_eq!(router.routing.next_hop(ShortAddress::new(0x1001)), None, "the least recently used route made room");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_many_to_one_route_is_never_reclaimed_or_expired() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(router.routing.update_route_many_to_one(CONCENTRATOR, NEXT_HOP, 1, ConcentratorType::HighRam));
        for index in 1..MAX_ROUTES.truncate::<u16>() {
            assert_ok!(router.routing.update_route(ShortAddress::new(0x1000 + index), NEXT_HOP, 1));
        }
        router.routing.age_by(u16::MAX);

        for index in 1..MAX_ROUTES.truncate::<u16>() {
            assert_ok!(
                router.routing.update_route(ShortAddress::new(0x2000 + index), PEER, 1),
                "idle normal routes make room"
            );
        }
        assert!(
            router.routing.update_route(FAR, PEER, 1).is_err(),
            "neither the fresh routes nor the many-to-one route are displaced"
        );
        let concentrator =
            assert_some!(router.routing.get_entry(CONCENTRATOR), "the many-to-one route is never displaced");
        assert!(concentrator.many_to_one);

        router.tick_router_maintenance(ROUTE_EXPIRY_SECS + 1);
        assert!(
            router.routing.get_entry(CONCENTRATOR).is_some(),
            "nor expired: only the concentrator's next MTOR refreshes it"
        );
        if routing::ROUTE_IDLE_EXPIRY_SECS.is_some() {
            assert_eq!(router.routing.len(), 1, "every idle normal route expired");
        } else {
            assert_eq!(router.routing.len(), MAX_ROUTES, "no route expires for being idle");
        }
    }

    #[test]
    #[cfg(all(feature = "router", not(feature = "ncp-capacity")))]
    fn idle_routes_expire_while_routes_carrying_traffic_stay() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 1));
        assert_ok!(router.routing.update_route(BEYOND, NEXT_HOP, 1));

        router.tick_router_maintenance(ROUTE_EXPIRY_SECS - 100);
        assert_ok!(
            block_on(router.nlde_data_request(FAR, 30, &[0x01], false, false)),
            "the acknowledged frame refreshes its route"
        );
        router.tick_router_maintenance(200);

        assert_eq!(router.routing.next_hop(FAR), Some(NEXT_HOP));
        assert_eq!(router.routing.next_hop(BEYOND), None, "a route unused for ROUTE_EXPIRY_SECS is retired");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_unicast_refreshes_the_route_it_used() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 1));
        router.routing.age_by(500);

        let mut header = frame(NwkFrameType::Data, PEER, FAR);
        header.radius = 5;
        let buf = encode(&header, &[0xB0]);
        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&buf, 200));

        assert_eq!(tx_short_dst(assert_some!(router.mac.tx_history().first())), Some(NEXT_HOP));
        assert_eq!(assert_some!(router.routing.get_entry(FAR)).age, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_noack_withdraws_a_router_childs_presumed_link() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);
        let child = assert_some!(parent.neighbors.find_by_short(STALE_CHILD));
        assert!(child.is_confirmed_direct_hop(), "a fresh router child is a direct hop before its first Link Status");

        let _: Option<ShortAddress> = parent.note_link_failure(FAR, STALE_CHILD);

        assert!(
            !assert_some!(parent.neighbors.find_by_short(STALE_CHILD)).is_confirmed_direct_hop(),
            "the NoAck penalty applies to a router child as well"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_childs_link_status_decides_whether_it_is_a_direct_hop() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);

        // A complete Link Status that does not list us: it does not hear us.
        let mut omits_us = [0_u8; 4];
        omits_us[0] = 0x61;
        omits_us[1..3].copy_from_slice(&0x0001_u16.to_le_bytes());
        omits_us[3] = 0x11;
        parent.handle_link_status(STALE_CHILD, &omits_us);
        assert!(!assert_some!(parent.neighbors.find_by_short(STALE_CHILD)).is_confirmed_direct_hop());

        let mut lists_us = [0_u8; 4];
        lists_us[0] = 0x61;
        lists_us[1..3].copy_from_slice(&OUR_ADDR.get().to_le_bytes());
        lists_us[3] = 0x22;
        parent.handle_link_status(STALE_CHILD, &lists_us);
        assert!(assert_some!(parent.neighbors.find_by_short(STALE_CHILD)).is_confirmed_direct_hop());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_fresh_router_child_stays_a_direct_hop_only_within_its_link_status_allowance() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);
        let confirmed = |nwk: &NwkLayer<mock::Mac>| {
            nwk.neighbors.find_by_short(STALE_CHILD).is_some_and(super::super::neighbor::Entry::is_confirmed_direct_hop)
        };

        let allowance = u16::from(ROUTER_AGE_LIMIT) * LINK_STATUS_PERIOD_SECS;
        let _: Vec<ShortAddress, 32> = maintain(&mut parent, allowance);
        assert!(confirmed(&parent), "no route discovery for a fresh router child");
        let _: Vec<ShortAddress, 32> = maintain(&mut parent, LINK_STATUS_PERIOD_SECS);
        assert!(!confirmed(&parent), "R22 \u{a7}3.6.3.4.3: its link is now unknown");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_silent_router_child_ages_out_with_its_routes() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);
        assert_ok!(parent.routing.update_route(BEYOND, STALE_CHILD, 2));

        let evicted = maintain(&mut parent, ROUTER_CHILD_SILENCE_SECS - 1);
        assert!(evicted.is_empty());
        assert!(parent.neighbors.find_by_short(STALE_CHILD).is_some());

        let aged_out = maintain(&mut parent, 1);
        assert_eq!(aged_out.as_slice(), &[STALE_CHILD]);
        assert!(parent.neighbors.find_by_short(STALE_CHILD).is_none());
        assert_eq!(parent.routing.next_hop(BEYOND), None);
        assert_eq!(parent.counters().children_removed, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_child_that_keeps_transmitting_is_not_aged_out() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);
        for _ in 0_i32..4_i32 {
            let _: Vec<ShortAddress, 32> = maintain(&mut parent, ROUTER_CHILD_SILENCE_SECS - 1);
            assert_some!(parent.neighbors.find_by_short_mut(STALE_CHILD)).age = 0;
        }
        assert!(parent.neighbors.find_by_short(STALE_CHILD).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_full_neighbour_table_reuses_a_stale_router_child() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        restored_router_child(&mut parent);
        for index in 1..MAX_NEIGHBORS.truncate::<u16>() {
            assert!(parent.restore_child(
                [0x10, index.truncate::<u8>(), 0, 0, 0, 0, 0, 1],
                ShortAddress::new(0x6000 + index),
                false,
                true,
                false,
                ED_TIMEOUT_ENUM_DEFAULT,
            ));
        }
        assert!(!parent.neighbors.has_child_slot());

        for _ in 0..=ROUTER_AGE_LIMIT {
            parent.neighbors.age_router_link_status();
        }
        assert!(parent.neighbors.has_child_slot());
        let incoming = neighbor::Entry::new_from_annce(FAR, [0x77; 8]);
        assert_ok!(
            parent.neighbors.add_or_update(incoming),
            "R22 \u{a7}3.6.3.4.3: the stale router child's entry is reused"
        );
        assert!(parent.neighbors.find_by_short(STALE_CHILD).is_none());
        assert!(parent.neighbors.find_by_short(FAR).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_leave_indication_purges_routes_to_and_through_the_leaver() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        assert_ok!(router.routing.update_route(PEER, PEER, 1));
        assert_ok!(router.routing.update_route(FAR, PEER, 2));
        assert_ok!(router.routing.update_route(BEYOND, NEXT_HOP, 2));

        let leave = LeaveCommand { remove_children: false, request: false, rejoin: false };
        let payload = command_payload(NwkCommandId::Leave, &[leave.serialize()]);
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE), &payload);
        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&buf, 200));

        assert_eq!(router.routing.next_hop(PEER), None);
        assert_eq!(router.routing.next_hop(FAR), None);
        assert_eq!(router.routing.next_hop(BEYOND), Some(NEXT_HOP));
    }

    /// A router neighbor that leaves (and is factory reset, then re-paired
    /// through another parent) restarts its NWK frame counter: its Leave,
    /// secured by itself, drops the floor of its earlier membership, so its
    /// first frames after the new join are not taken for replays. A Leave
    /// that another device secured does not touch the floor.
    #[test]
    #[cfg(feature = "router")]
    fn a_neighbor_leave_secured_by_the_leaver_drops_its_replay_floor() {
        let data = |counter| {
            frame_with_network_key(&frame(NwkFrameType::Data, ORIGIN, OUR_ADDR), &[0x5A], NETWORK_KEY, KEY_SEQ, counter)
        };
        let leave_payload = command_payload(NwkCommandId::Leave, &[LEAVE_INDICATION.serialize()]);
        let leave = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Command, ORIGIN, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE),
            &leave_payload,
            NETWORK_KEY,
            KEY_SEQ,
            501,
        ));

        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        neighbour_with_cost(&mut router, ORIGIN, 1);
        assert!(block_on(router.process_incoming_nwk_frame(&assert_some!(data(500)), 200)).is_some());
        assert!(block_on(router.process_incoming_nwk_frame(&assert_some!(data(1)), 200)).is_none(), "a replay");
        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame(&leave, 200));
        assert!(router.neighbors.find_by_short(ORIGIN).is_none());
        assert!(router.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ, 1));
        assert!(
            block_on(router.process_incoming_nwk_frame(&assert_some!(data(1)), 200)).is_some(),
            "the re-paired router starts again at 1"
        );

        // The neighbor at that address is another device: its floor stays.
        let mut other = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        other.update_neighbor_address(ORIGIN, [0xB1; 8]);
        other.security.commit_frame_counter_for_key(&[0xB1; 8], KEY_SEQ, 900);
        let _: Option<NwkIndication<'_>> = block_on(other.process_incoming_nwk_frame(&leave, 200));
        assert!(!other.security.check_frame_counter_for_key(&[0xB1; 8], KEY_SEQ, 900));
    }

    #[test]
    #[cfg(feature = "router")]
    fn removing_a_departed_device_purges_its_routes() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        router.update_address_map(FAR, [0x22; 8]);
        assert_ok!(router.routing.update_route(FAR, NEXT_HOP, 2));
        assert_ok!(router.routing.update_route(BEYOND, FAR, 3));

        router.remove_neighbor(FAR);

        assert_eq!(router.routing.next_hop(FAR), None);
        assert_eq!(router.routing.next_hop(BEYOND), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn stochastic_child_addresses_are_random_across_rejoins() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        let ieee = [0x9A, 0x20, 1, 2, 3, 4, 5, 6];
        let mut drawn = Vec::<u16, 8>::new();
        for _ in 0_i32..8_i32 {
            assert_ok!(drawn.push(parent.assign_child_address(&ieee).get()));
        }
        for (index, first) in drawn.iter().enumerate() {
            for second in assert_some!(drawn.get(index + 1..)) {
                assert!(first.abs_diff(*second) > 16, "R22 §3.6.1.7 requires random addresses, got {drawn:04X?}");
            }
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_stochastic_child_address_avoids_addresses_already_in_use() {
        let ieee = [0x9A, 0x20, 1, 2, 3, 4, 5, 6];
        let first = node(DeviceType::Router, OUR_ADDR).assign_child_address(&ieee);

        let mut mapped = node(DeviceType::Router, OUR_ADDR);
        mapped.update_address_map(first, [0x33; 8]);
        assert_ne!(mapped.assign_child_address(&ieee), first);

        let mut routed = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(routed.routing.update_route(first, NEXT_HOP, 1));
        assert_ne!(routed.assign_child_address(&ieee), first);

        let mut own = node(DeviceType::Router, OUR_ADDR);
        own.update_address_map(first, ieee);
        assert_eq!(own.assign_child_address(&ieee), first, "the child's own previous address is not a conflict");
    }

    /// Secured Link Status frames from `count` distinct router neighbours,
    /// each heard directly from its originator.
    #[cfg(feature = "router")]
    fn link_status_burst(router: &mut NwkLayer<mock::Mac>, count: u16) {
        for index in 0..count {
            let address = ShortAddress::new(0x3000_u16.wrapping_add(index));
            let mut neighbour =
                secured_node(DeviceType::Router, address, [0x30, index.truncate::<u8>(), 0, 0, 0, 0, 0, 2]);
            neighbour_with_cost(&mut neighbour, OUR_ADDR, 1);
            assert_ok!(block_on(neighbour.send_link_status()), "the neighbour sends link status");
            let on_air = assert_some!(recorded_frame(&neighbour, 0));
            let _: Option<NwkIndication<'_>> =
                block_on(router.process_incoming_nwk_frame_from(&on_air, 220, Some(address)));
            assert!(router.neighbors.find_by_short(address).is_some());
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn one_hop_link_status_does_not_exhaust_the_broadcast_transaction_table() {
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        link_status_burst(&mut router, MAX_BTR.truncate::<u16>() + 4);
        assert!(!router.btr.is_full());

        let mut header = frame(NwkFrameType::Data, ORIGIN, ShortAddress::BROADCAST);
        header.seq_number = 0x42;
        header.radius = 5;
        let on_air = assert_some!(frame_with_network_key(&header, &[0xB0], NETWORK_KEY, KEY_SEQ, 10));
        assert!(
            block_on(router.process_incoming_nwk_frame(&on_air, 200)).is_some(),
            "a multi-hop broadcast is still admitted after a Link Status burst"
        );
        assert!(router.btr.is_duplicate(ORIGIN, 0x42));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_retransmitted_link_status_is_rejected_by_its_frame_counter() {
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut neighbour = secured_node(DeviceType::Router, NEXT_HOP, [0x44; 8]);
        neighbour_with_cost(&mut neighbour, OUR_ADDR, 1);
        assert_ok!(block_on(neighbour.send_link_status()));
        let on_air = assert_some!(recorded_frame(&neighbour, 0));

        let _: Option<NwkIndication<'_>> =
            block_on(router.process_incoming_nwk_frame_from(&on_air, 220, Some(NEXT_HOP)));
        router.neighbors.age_router_link_status();
        let _: Option<NwkIndication<'_>> =
            block_on(router.process_incoming_nwk_frame_from(&on_air, 220, Some(NEXT_HOP)));

        assert_eq!(
            assert_some!(router.neighbors.find_by_short(NEXT_HOP)).link_status_age,
            1,
            "the verbatim copy is not processed a second time"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_radius_one_broadcast_is_still_recorded() {
        let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let mut header = frame(NwkFrameType::Data, ORIGIN, ShortAddress::BROADCAST);
        header.seq_number = 0x43;
        header.radius = 1;
        let on_air = assert_some!(frame_with_network_key(&header, &[0xB0], NETWORK_KEY, KEY_SEQ, 11));
        let _: Option<NwkIndication<'_>> = block_on(router.process_incoming_nwk_frame_from(&on_air, 200, Some(PEER)));
        assert!(router.btr.is_duplicate(ORIGIN, 0x43));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_router_child_announcing_a_new_address_is_retired_with_its_routes() {
        // ZBT-1 field state: former router child 0x2E4D rejoined elsewhere as
        // 0xD724, yet stayed a Child and the next hop of an Active route.
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        router_child(&mut nwk, MOVED_OLD, MOVED_IEEE);
        assert_ok!(nwk.routing.update_route(BEYOND, MOVED_OLD, 3));
        assert_ok!(nwk.routing.update_route(MOVED_OLD, MOVED_OLD, 1));
        assert_ok!(nwk.routing.update_route(PEER, NEXT_HOP, 2));

        nwk.note_announced_address(MOVED_NEW, MOVED_IEEE);

        assert!(
            nwk.neighbors.find_by_short(MOVED_OLD).is_none(),
            "R22 \u{a7}2.4.3.1.11: the old short address no longer names the device"
        );
        assert_eq!(nwk.find_short_by_ieee(&MOVED_IEEE), Some(MOVED_NEW));
        assert_eq!(nwk.routing.next_hop(BEYOND), None, "next hop is gone");
        assert_eq!(nwk.routing.next_hop(MOVED_OLD), None);
        assert_eq!(nwk.routing.next_hop(PEER), Some(NEXT_HOP), "unrelated");
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_new_address_of_a_known_router_is_learned_from_its_link_status() {
        // The Device_annce may be missed; the moved router's next
        // authenticated Link Status names the same IEEE at its new address.
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        router_child(&mut nwk, MOVED_OLD, MOVED_IEEE);
        assert_ok!(nwk.routing.update_route(BEYOND, MOVED_OLD, 3));

        let header = frame(NwkFrameType::Command, MOVED_NEW, ShortAddress::new(0xFFFC));
        nwk.observe_transmitting_neighbor(
            &header,
            MOVED_NEW,
            200,
            Some(MOVED_IEEE),
            Some(u8::from(NwkCommandId::LinkStatus)),
        );

        assert!(nwk.neighbors.find_by_short(MOVED_OLD).is_none());
        let moved = assert_some!(nwk.neighbors.find_by_short(MOVED_NEW), "the router is learned at its new address");
        assert_eq!(moved.ieee_address, MOVED_IEEE);
        assert_eq!(moved.relationship, Relationship::Sibling, "it joined through another parent");
        assert_eq!(nwk.routing.next_hop(BEYOND), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_sibling_that_moves_takes_no_stale_route_along() {
        // ESP32-H2 field state: 0x2E4D kept as Sibling plus an Active route
        // 0x2E4D -> 0x2E4D after the device became 0xD724.
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.update_neighbor_address(MOVED_OLD, MOVED_IEEE);
        assert_some!(nwk.neighbors.find_by_short_mut(MOVED_OLD)).device_type = neighbor::DeviceType::Router;
        assert_ok!(nwk.routing.update_route(MOVED_OLD, MOVED_OLD, 1));

        nwk.note_announced_address(MOVED_NEW, MOVED_IEEE);

        let moved = assert_some!(nwk.neighbors.find_by_ieee(&MOVED_IEEE));
        assert_eq!(moved.network_address, MOVED_NEW);
        assert_eq!(nwk.routing.next_hop(MOVED_OLD), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_to_a_former_address_is_dropped_when_the_device_reannounces() {
        // TLSR field state: an Active route to 0x7E31, ZBT-1's previous
        // address, learned from its route request, outlived its rejoin as
        // 0x7E32.
        let old = ShortAddress::new(0x7E31);
        let new = ShortAddress::new(0x7E32);
        let ieee = [0x5A; 8];
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.update_address_map(old, ieee);
        assert_ok!(nwk.routing.update_route(old, NEXT_HOP, 4));

        nwk.note_announced_address(new, ieee);

        assert_eq!(nwk.routing.next_hop(old), None);
        assert_eq!(nwk.find_ieee_by_short(old), None);
        assert_eq!(nwk.find_short_by_ieee(&ieee), Some(new));
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_originated_noack_drops_the_route_through_the_failed_hop() {
        // R22 §3.6.3.7.1: a router removes a routing-table entry whose link
        // failed; an originated frame must not keep a dead next hop Active.
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut nwk, NEXT_HOP, 2);
        assert_ok!(nwk.routing.update_route(FAR, NEXT_HOP, 3));
        nwk.mac.set_tx_failures(1);

        let result = block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, false));

        assert_eq!(result.err(), Some(NwkStatus::RouteError));
        assert_eq!(nwk.routing.next_hop(FAR), None);
    }

    #[test]
    #[cfg(not(feature = "router"))]
    fn an_end_device_announce_never_rewrites_the_parent_mapping() {
        let mut nwk = node(DeviceType::EndDevice, OUR_ADDR);
        let parent_ieee = [0xAA; 8];
        let mut parent = neighbor::Entry::new_from_annce(ShortAddress::new(0x0000), parent_ieee);
        parent.relationship = Relationship::Parent;
        parent.active = true;
        assert_ok!(nwk.neighbors.add_or_update(parent));

        nwk.note_announced_address(FAR, parent_ieee);

        assert_eq!(nwk.find_short_by_ieee(&parent_ieee), Some(ShortAddress::new(0x0000)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_last_hop_source_route_to_a_sleeping_child_is_buffered_indirectly() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.permit_joining = true;
        // Capability information without the rx-on-when-idle bit: a real
        // sleeping end device that joined through us.
        let child = assert_ok!(nwk.handle_child_association([7_u8; 8], 0x80), "the child associates");

        // A source route whose last relay is this device: the next hop is the
        // destination itself, i.e. the sleeping child.
        let mut header = frame(NwkFrameType::Data, PEER, child);
        header.frame_control = header.frame_control.with_source_route(true);
        let mut relay_list = Vec::new();
        assert_ok!(relay_list.push(OUR_ADDR));
        header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });
        let buf = encode(&header, &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(nwk.mac.tx_history().is_empty(), "a sleeping child cannot receive a direct source-routed relay either");
        assert!(nwk.indirect_queue().has_pending(child), "the source-routed frame must wait for the child's poll");
        assert_eq!(nwk.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, child), true)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_buffered_secured_source_route_reserves_one_frame_counter() {
        let mut nwk = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(nwk.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        nwk.nib.permit_joining = true;
        let child = assert_ok!(nwk.handle_child_association([7_u8; 8], 0x80), "the child associates");

        let mut header = frame(NwkFrameType::Data, PEER, child);
        header.frame_control = header.frame_control.with_security(true);
        header.frame_control = header.frame_control.with_source_route(true);
        let mut relay_list = Vec::new();
        assert_ok!(relay_list.push(OUR_ADDR));
        header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });

        assert_ok!(block_on(nwk.relay_frame(&header, &[0x01], header.src_addr)));
        assert!(nwk.mac.tx_history().is_empty());
        assert!(nwk.indirect_queue().has_pending(child));
        assert_eq!(
            nwk.nib.outgoing_frame_counter,
            RESERVED_FLOOR + 1,
            "the buffered secured frame owns its reserved outgoing counter"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_source_routed_relay_to_an_announced_neighbour_still_goes_out_directly() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        // A Device_annce only carries the address pair, so the entry keeps the
        // default `rx_on_when_idle == false`. It is a sibling, not our child,
        // and must still be relayed to directly.
        nwk.update_neighbor_address(FAR, [9_u8; 8]);

        let mut header = frame(NwkFrameType::Data, PEER, FAR);
        header.frame_control = header.frame_control.with_source_route(true);
        let mut relay_list = Vec::new();
        assert_ok!(relay_list.push(OUR_ADDR));
        header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });
        let buf = encode(&header, &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert_eq!(nwk.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(FAR));
        assert!(!nwk.indirect_queue().has_pending(FAR));
    }

    // ── NWK command propagation policy ───────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_route_request_is_never_relayed_verbatim() {
        use crate::frames::RouteRequest;

        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        // Nothing known about the RREQ target, so this router must propagate
        // the discovery rather than answer it.
        let rreq = RouteRequest {
            command_options:  0x00,
            route_request_id: 9,
            dst_addr:         FAR,
            path_cost:        3,
            dst_ieee:         None,
        };
        let mut body = [0_u8; 16];
        let body_len = rreq.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteRequest, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(
            nwk.mac.tx_history().is_empty(),
            "the generic broadcast relay must not flood a verbatim copy of the RREQ"
        );
        assert_eq!(nwk.pending_rreq_forwards.len(), 1, "propagation is owned by the RREQ handler");
        // Unknown neighbour → the default link cost of 7 is added to the
        // originator's cost.
        assert_eq!(assert_some!(nwk.pending_rreq_forwards.first()).path_cost, 3 + 7);

        block_on(nwk.process_pending_routing());
        assert!(
            nwk.mac.tx_history().is_empty() && nwk.mac.monotonic_micros() == 0,
            "the forward is scheduled, never waited for in line"
        );
        drain_scheduled_broadcasts(&mut nwk);

        assert_eq!(nwk.mac.tx_history().len(), 3, "the handler emits the original relay plus two R22 retries");
        assert!(
            (512_000..=764_000).contains(&nwk.mac.monotonic_micros()),
            "2*R[2,128] ms jitter plus two 254 ms retry intervals"
        );
        assert_eq!(
            assert_some!(nwk.mac.tx_history().first()).payload.as_slice(),
            assert_some!(nwk.mac.tx_history().get(1)).payload.as_slice(),
            "a retry reuses the same NWK/security transaction"
        );
        assert_eq!(
            assert_some!(nwk.mac.tx_history().get(1)).payload.as_slice(),
            assert_some!(nwk.mac.tx_history().get(2)).payload.as_slice()
        );
        assert_eq!(
            assert_some!(nwk.mac.tx_history().first()).handle,
            assert_some!(nwk.mac.tx_history().get(2)).handle,
            "all MAC retries belong to one request"
        );
        assert_eq!(tx_short_dst(assert_some!(nwk.mac.tx_history().first())), Some(ShortAddress::BROADCAST));
        let bytes = assert_some!(nwk.mac.tx_history().first()).payload.as_slice();
        let (forwarded_header, consumed) = assert_some!(NwkHeader::parse(bytes), "the forward parses");
        assert_eq!(*assert_some!(bytes.get(consumed)), u8::from(NwkCommandId::RouteRequest));
        assert_eq!(forwarded_header.src_addr, PEER, "a forwarded RREQ stays the originator's broadcast");
        assert_eq!(forwarded_header.seq_number, 7, "the originator's NWK sequence number is preserved for the BTR");
        assert_eq!(forwarded_header.radius, 4, "the received radius is decremented, never reset");
        let propagated =
            assert_some!(RouteRequest::parse(assert_some!(bytes.get(consumed + 1..))), "the forwarded RREQ parses");
        assert_eq!(propagated.route_request_id, 9);
        assert_eq!(propagated.dst_addr, FAR);
        assert_eq!(propagated.path_cost, 3 + 7, "the forward carries our accumulated path cost, not the originator's");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_storeless_router_relays_the_r22_broadcast_command_set_once() {
        let status_body =
            [NetworkStatusCommand::ADDRESS_CONFLICT, FAR.get().truncate::<u8>(), (FAR.get() >> 8_u32).truncate::<u8>()];

        let mut report = PanIdConflictReport { epid: EPID, pan_ids: Vec::new() };
        assert_ok!(report.pan_ids.push(PAN));
        let mut report_body = [0_u8; 32];
        let report_len = assert_some!(report.serialize(&mut report_body));

        let update = PanIdUpdate { epid: EPID, update_id: 8, new_pan_id: PanId::new(0xBEEF) };
        let mut update_body = [0_u8; PanIdUpdate::WIRE_SIZE];
        let update_len = assert_some!(update.serialize(&mut update_body));

        for (command, body) in [
            (NwkCommandId::NetworkStatus, &status_body[..]),
            (NwkCommandId::NetworkReport, assert_some!(report_body.get(..report_len))),
            (NwkCommandId::NetworkUpdate, assert_some!(update_body.get(..update_len))),
        ] {
            let mut router = node(DeviceType::Router, OUR_ADDR);
            router.nib.extended_pan_id = EPID;
            router.nib.nwk_manager_addr = PEER;
            router.nib.set_nwk_update_id(7);

            let payload = command_payload(command, body);
            let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

            assert!(
                block_on(router.process_incoming_nwk_frame(&buf, 42)).is_none(),
                "{command:?} is handled inside NWK",
            );
            send_scheduled_relays(&mut router);
            assert_eq!(
                router.mac.tx_history().len(),
                1,
                "a generic router must relay {command:?} without parent state",
            );
            assert!(
                router.pending_lifecycle_replay().is_none(),
                "the storeless path must not depend on lifecycle persistence",
            );

            let record = assert_some!(router.mac.tx_history().first());
            assert_eq!(tx_short_dst(record), Some(ShortAddress::BROADCAST));
            let bytes = record.payload.as_slice();
            let (relayed, consumed) = assert_some!(NwkHeader::parse(bytes), "the relay parses");
            assert_eq!(relayed.src_addr, PEER);
            assert_eq!(relayed.dst_addr, ShortAddress::BROADCAST);
            assert_eq!(relayed.radius, 4, "the relay decrements the radius");
            assert_eq!(*assert_some!(bytes.get(consumed)), u8::from(command));

            assert!(block_on(router.process_incoming_nwk_frame(&buf, 42)).is_none());
            send_scheduled_relays(&mut router);
            assert_eq!(router.mac.tx_history().len(), 1, "the broadcast transaction record suppresses the duplicate");
        }
    }

    /// Soak regression: an authenticated sleepy end device child sent a
    /// Network Status 0x0D naming its parent router's address right after
    /// rejoining, and the router renumbered itself. An end device is never
    /// the reporter R22 §3.6.1.9.3 lets move a router, so the report must
    /// change nothing and must not schedule lifecycle persistence; the same
    /// report from a router still does both.
    #[test]
    #[cfg(feature = "router")]
    fn an_end_device_child_cannot_renumber_its_parent_with_a_conflict_status() {
        let body = [
            NetworkStatusCommand::ADDRESS_CONFLICT,
            OUR_ADDR.get().truncate::<u8>(),
            (OUR_ADDR.get() >> 8_u32).truncate::<u8>(),
        ];
        let payload = command_payload(NwkCommandId::NetworkStatus, &body);

        for reporter_type in [neighbor::DeviceType::EndDevice, neighbor::DeviceType::Router] {
            for dst in [ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, OUR_ADDR] {
                let mut router = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
                router.set_lifecycle_persistence_enabled(true);
                let mut entry = neighbor::Entry::new_from_annce(ORIGIN, ORIGIN_IEEE);
                entry.device_type = reporter_type;
                if reporter_type == neighbor::DeviceType::EndDevice {
                    entry.relationship = Relationship::Child;
                }
                assert_ok!(router.neighbors.add_or_update(entry));

                let on_air = assert_some!(frame_with_network_key(
                    &frame(NwkFrameType::Command, ORIGIN, dst),
                    &payload,
                    NETWORK_KEY,
                    KEY_SEQ,
                    50,
                ));
                assert!(block_on(router.process_incoming_nwk_frame(&on_air, 42)).is_none());

                if reporter_type == neighbor::DeviceType::EndDevice {
                    assert_eq!(router.take_command_outcome(), None, "dst=0x{:04X}", dst.get());
                    assert_eq!(router.nib.network_address, OUR_ADDR);
                    assert!(
                        router.pending_lifecycle_replay().is_none(),
                        "an ignored report must not demand a persistence snapshot",
                    );
                } else {
                    assert_eq!(
                        router.take_command_outcome(),
                        Some(NwkCommandOutcome::AddressConflict {
                            previous:   OUR_ADDR,
                            resolution: AddressConflictResolution::NewLocalAddress,
                        }),
                        "dst=0x{:04X}",
                        dst.get(),
                    );
                    assert_eq!(
                        router.pending_lifecycle_replay().map(|(_, kind)| kind),
                        Some(NwkLifecyclePersistence::SecurityState),
                    );
                }
            }
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_network_update_from_a_non_manager_is_not_relayed() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        router.nib.extended_pan_id = EPID;
        router.nib.nwk_manager_addr = FAR;
        router.nib.set_nwk_update_id(7);

        let update = PanIdUpdate { epid: EPID, update_id: 8, new_pan_id: PanId::new(0xBEEF) };
        let mut body = [0_u8; PanIdUpdate::WIRE_SIZE];
        let body_len = assert_some!(update.serialize(&mut body));
        let payload = command_payload(NwkCommandId::NetworkUpdate, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

        assert!(block_on(router.process_incoming_nwk_frame(&buf, 42)).is_none());
        assert!(router.mac.tx_history().is_empty(), "a non-manager must not inject a relayed network transition");
        assert_eq!(router.nib.nwk_update_id(), Some(7));
        assert!(router.pending_pan_id().is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_failed_manager_update_send_leaves_the_transition_uncommitted() {
        let mut manager = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        manager.nib.logical_channel = 15;
        manager.nib.extended_pan_id = EPID;
        manager.nib.nwk_manager_addr = ShortAddress::COORDINATOR;
        manager.nib.set_nwk_update_id(0xFF);

        let mut report = PanIdConflictReport { epid: EPID, pan_ids: Vec::new() };
        assert_ok!(report.pan_ids.push(PAN));
        let mut body = [0_u8; 32];
        let body_len = assert_some!(report.serialize(&mut body));
        let payload = command_payload(NwkCommandId::NetworkReport, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

        assert!(block_on(manager.process_incoming_nwk_frame(&buf, 42)).is_none());
        send_scheduled_relays(&mut manager);
        assert_eq!(
            manager.nib.nwk_update_id(),
            Some(0xFF),
            "preparing the outbound command must not advance nwkUpdateId",
        );
        assert_eq!(manager.nib.pan_id, PAN);
        assert_eq!(manager.nib.logical_channel, 15);
        let staged_pan =
            assert_some!(manager.pending_pan_id(), "the selected PAN is retained for retry and persistence");
        assert!(manager.pan_id_update_broadcast_pending());

        // Discard the correctly relayed incoming Network Report so the next
        // history entry can only be the manager's outbound Network Update.
        manager.mac.clear_tx_history();
        manager.mac.set_tx_failures(1);
        block_on(manager.process_pending_routing());

        assert!(manager.mac.tx_history().is_empty());
        assert_eq!(manager.nib.nwk_update_id(), Some(0xFF));
        assert_eq!(manager.nib.pan_id, PAN);
        assert_eq!(manager.nib.logical_channel, 15);
        assert_eq!(manager.pending_pan_id(), Some(staged_pan));
        assert!(manager.pan_id_update_broadcast_pending(), "the unchanged transition remains retryable");

        // Even if the provisional timer has elapsed, the transition is not
        // eligible until the outbound command is accepted.
        block_on(manager.mac.delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US + 1));
        manager.mac.set_tx_failures(1);
        block_on(manager.process_pending_routing());
        assert_eq!(manager.nib.nwk_update_id(), Some(0xFF));
        assert_eq!(manager.nib.pan_id, PAN);
        assert_eq!(manager.nib.logical_channel, 15);
        assert_eq!(manager.pending_pan_id(), Some(staged_pan));
        assert!(manager.pan_id_update_broadcast_pending());

        block_on(manager.process_pending_routing());

        assert_eq!(manager.nib.nwk_update_id(), Some(0), "the accepted send advances the serial number across wrap");
        assert_eq!(manager.nib.pan_id, PAN);
        assert_eq!(manager.nib.logical_channel, 15);
        let pending_pan =
            assert_some!(manager.pending_pan_id(), "the delivery timer is re-armed after the successful send");
        assert!(!manager.pan_id_update_broadcast_pending());

        let bytes = assert_some!(manager.mac.tx_history().first()).payload.as_slice();
        let (header, consumed) = assert_some!(NwkHeader::parse(bytes), "the update parses");
        assert_eq!(header.dst_addr, ShortAddress::BROADCAST);
        assert_eq!(*assert_some!(bytes.get(consumed)), u8::from(NwkCommandId::NetworkUpdate));
        let sent =
            assert_some!(PanIdUpdate::parse(assert_some!(bytes.get(consumed + 1..))), "the update payload is valid");
        assert_eq!(sent.update_id, 0);
        assert_eq!(sent.new_pan_id, pending_pan);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_restored_unsent_manager_update_uses_the_next_update_id() {
        let mut manager = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        manager.nib.extended_pan_id = EPID;
        manager.nib.nwk_manager_addr = ShortAddress::COORDINATOR;
        manager.nib.set_nwk_update_id(7);
        let new_pan = PanId::new(0xBEEF);

        assert!(manager.restore_pending_pan_id_update(new_pan, true), "the persisted transition is valid");
        block_on(manager.mac.delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US + 1));
        manager.mac.set_tx_failures(1);
        block_on(manager.process_pending_routing());

        assert_eq!(manager.nib.nwk_update_id(), Some(7));
        assert_eq!(manager.nib.pan_id, PAN);
        assert_eq!(manager.pending_pan_id(), Some(new_pan));
        assert!(manager.pan_id_update_broadcast_pending());

        block_on(manager.process_pending_routing());

        assert_eq!(manager.nib.nwk_update_id(), Some(8));
        assert_eq!(manager.nib.pan_id, PAN);
        assert!(!manager.pan_id_update_broadcast_pending());
        let bytes = assert_some!(manager.mac.tx_history().first()).payload.as_slice();
        let (_, consumed) = assert_some!(NwkHeader::parse(bytes), "the update parses");
        let sent = assert_some!(PanIdUpdate::parse(assert_some!(bytes.get(consumed + 1..))), "the payload is valid");
        assert_eq!(sent.update_id, 8);
        assert_eq!(sent.new_pan_id, new_pan);

        block_on(manager.mac.delay_micros(NETWORK_BROADCAST_DELIVERY_TIME_US + 1));
        block_on(manager.process_pending_routing());
        assert_eq!(manager.nib.pan_id, new_pan);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_link_status_is_handled_without_any_relay_transmission() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.update_neighbor_address(PEER, [0x0B; 8]);
        // One entry naming us, with incoming cost 3 (low nibble bits 0..2).
        let body = [0x01_u8, OUR_ADDR.get().truncate::<u8>(), (OUR_ADDR.get() >> 8_u32).truncate::<u8>(), 0x03];
        let payload = command_payload(NwkCommandId::LinkStatus, &body);
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert_eq!(
            assert_some!(nwk.neighbors.find_by_short(PEER), "neighbour is present").outgoing_cost,
            3,
            "local dispatch of the command is preserved"
        );
        assert!(nwk.mac.tx_history().is_empty(), "Link Status is link-local: a router must never flood a neighbour's");

        block_on(nwk.process_pending_routing());
        assert!(nwk.mac.tx_history().is_empty(), "and nothing is queued for later transmission either");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_data_frame_is_still_rebroadcast_after_commands_stopped_being() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        let buf = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST), &[0x55]);

        assert!(matches!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)), Some(NwkIndication::Borrowed(_))));
        send_scheduled_relays(&mut nwk);
        assert_eq!(nwk.mac.tx_history().len(), 1);
        let (rebroadcast, _) = assert_some!(tx_frame(assert_some!(nwk.mac.tx_history().first())));
        assert_eq!(rebroadcast.frame_control.frame_type(), u8::from(NwkFrameType::Data));
        assert_eq!(rebroadcast.radius, 4);
    }

    // ── Network membership gates forwarding ──────────────────

    #[test]
    #[cfg(feature = "router")]
    fn an_unjoined_router_neither_relays_nor_burns_a_reserved_frame_counter() {
        let on_air = assert_some!(secured_frame_on_air(FAR, &[0xDE, 0xAD]));

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));
        // Never joined, or told to leave: the routing state is still in place
        // but this device is no longer a member of the network.
        relay.set_joined(false);
        assert!(!relay.can_route());

        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());

        assert!(relay.mac.tx_history().is_empty(), "an unjoined router must not transmit on behalf of the network");
        assert_eq!(
            relay.nib.outgoing_frame_counter, RESERVED_FLOOR,
            "a relay that never happens must not burn durable counter space"
        );
        assert_eq!(relay.rx_security_stats().decrypt_successes, 0, "the frame is dropped before CCM* runs on it");
        assert_eq!(relay.nib.outgoing_frame_counter, RESERVED_FLOOR);

        // Rejoining restores forwarding without any other change.
        relay.set_joined(true);
        assert!(relay.can_route());
        assert!(block_on(relay.process_incoming_nwk_frame(&on_air, 42)).is_none());
        assert_eq!(relay.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay.mac.tx_history().first())), Some(NEXT_HOP));
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unjoined_router_neither_rebroadcasts_broadcasts_nor_propagates_route_requests() {
        use crate::frames::RouteRequest;

        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.set_joined(false);

        let data = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST), &[0x55]);
        // Reception still works — a rejoining device has to hear the network.
        // What it must not do is carry the frame any further.
        assert!(matches!(block_on(nwk.process_incoming_nwk_frame(&data, 42)), Some(NwkIndication::Borrowed(_))));
        assert!(nwk.mac.tx_history().is_empty(), "an unjoined router must not rebroadcast");

        let rreq = RouteRequest {
            command_options:  0x00,
            route_request_id: 9,
            dst_addr:         FAR,
            path_cost:        3,
            dst_ieee:         None,
        };
        let mut body = [0_u8; 16];
        let body_len = rreq.serialize(&mut body);
        let payload = command_payload(NwkCommandId::RouteRequest, assert_some!(body.get(..body_len)));
        let buf = encode(&frame(NwkFrameType::Command, PEER, ShortAddress::BROADCAST), &payload);
        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(nwk.pending_rreq_forwards.is_empty(), "an unjoined router must not queue a RREQ forward");
        block_on(nwk.process_pending_routing());
        assert!(nwk.mac.tx_history().is_empty(), "and nothing reaches the air on the next maintenance pass");
    }

    #[test]
    #[cfg(feature = "router")]
    fn locally_originated_data_for_a_sleeping_child_is_buffered() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.permit_joining = true;
        let child = assert_ok!(nwk.handle_child_association([7_u8; 8], 0x80), "the child associates");

        assert_ok!(block_on(nwk.nlde_data_request(child, 5, &[0x01], false, false)));
        assert!(nwk.mac.tx_history().is_empty());
        assert!(nwk.indirect_queue().has_pending(child));
        assert_eq!(nwk.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, child), true)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn relaying_to_a_sleeping_child_buffers_and_arms_frame_pending() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        nwk.nib.permit_joining = true;
        // Capability information without the rx-on-when-idle bit: a real
        // sleeping end device that joined through us.
        let child = assert_ok!(nwk.handle_child_association([7_u8; 8], 0x80), "the child associates");
        let header = frame(NwkFrameType::Data, PEER, child);
        let buf = encode(&header, &[0x01]);

        assert!(block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(nwk.mac.tx_history().is_empty(), "a sleeping child cannot receive a direct relay");
        assert!(nwk.indirect_queue().has_pending(child), "the frame must remain queued until the child polls");
        assert_eq!(nwk.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, child), true)));
    }
    // ── Route Request propagation across routers ─────────────

    #[test]
    #[cfg(feature = "router")]
    fn a_forwarded_route_request_keeps_the_originators_header_and_decrements_the_radius() {
        // A originated the discovery; B transmitted the copy we hear. Only B
        // is our neighbour — A may be several hops away.
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 2);
        let on_air = rreq_on_air(ORIGIN, 0x5A, 5, &standard_rreq(9, NEXT_HOP, 3));

        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);

        assert_eq!(router.mac.tx_history().len(), 3, "the request is relayed once and retried twice");
        let (header, forwarded) =
            assert_some!(parse_rreq(assert_some!(router.mac.tx_history().first()).payload.as_slice()));
        assert_eq!(header.src_addr, ORIGIN, "the forward stays A's broadcast, not a new one of ours");
        assert_eq!(
            header.seq_number, 0x5A,
            "A's NWK sequence number is preserved so receivers can suppress duplicates"
        );
        assert_eq!(header.radius, 4, "the received radius is decremented, never reset to the broadcast default");
        assert_eq!(header.frame_control.frame_type(), u8::from(NwkFrameType::Command));
        assert_eq!(forwarded.route_request_id, 9);
        assert_eq!(forwarded.dst_addr, NEXT_HOP);
        assert_eq!(forwarded.path_cost, 3 + 2, "only the path cost changes: the previous hop's cost plus our link");
        assert_eq!(
            router.routing.next_hop(ORIGIN),
            Some(PEER),
            "the reverse route to the originator points at the previous hop"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_equal_cost_route_request_copy_is_admitted_but_a_costlier_return_is_suppressed() {
        let mut first = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut first, PEER, 1);
        let on_air = rreq_on_air(ORIGIN, 0x5A, 5, &standard_rreq(9, NEXT_HOP, 0));
        assert!(block_on(first.process_incoming_nwk_frame_from(&on_air, 42, Some(PEER))).is_none());
        block_on(first.process_pending_routing());
        drain_scheduled_broadcasts(&mut first);
        let forwarded = assert_some!(next_transmission(&first, &mut 0), "the first router forwards");

        // The next router hears an equal-cost retry through another neighbour.
        // R22 drops only a strictly greater path cost, so both copies relay.
        let mut second = node(DeviceType::Router, FAR);
        neighbour_with_cost(&mut second, OUR_ADDR, 1);
        neighbour_with_cost(&mut second, NEXT_HOP, 1);
        assert!(block_on(second.process_incoming_nwk_frame_from(&forwarded, 42, Some(OUR_ADDR))).is_none());
        block_on(second.process_pending_routing());
        drain_scheduled_broadcasts(&mut second);
        assert_eq!(second.mac.tx_history().len(), 3);
        assert!(
            !second.btr.is_duplicate(ORIGIN, 0x5A),
            "Route Requests use their discovery record so a better alternate path remains admissible"
        );
        assert!(block_on(second.process_incoming_nwk_frame_from(&forwarded, 42, Some(NEXT_HOP))).is_none());
        block_on(second.process_pending_routing());
        drain_scheduled_broadcasts(&mut second);

        assert_eq!(second.mac.tx_history().len(), 6, "an equal-cost alternate copy is relayed with its two retries");

        // Once that forward returns to the first router its accumulated cost
        // is greater, so it cannot restart the flood.
        let costlier_return = assert_some!(recorded_frame(&second, 3));
        assert!(block_on(first.process_incoming_nwk_frame_from(costlier_return.as_slice(), 42, Some(FAR),)).is_none());
        block_on(first.process_pending_routing());
        drain_scheduled_broadcasts(&mut first);
        assert_eq!(first.mac.tx_history().len(), 3);
    }

    #[test]
    #[cfg(feature = "router")]
    fn two_routers_do_not_ping_pong_a_costlier_route_request() {
        let mut router_b = node(DeviceType::Router, OUR_ADDR);
        let mut router_c = node(DeviceType::Router, FAR);
        neighbour_with_cost(&mut router_b, ORIGIN, 1);
        neighbour_with_cost(&mut router_b, FAR, 1);
        neighbour_with_cost(&mut router_c, OUR_ADDR, 1);

        // A's request reaches B first.
        let a_request = rreq_on_air(ORIGIN, 0x11, 8, &standard_rreq(4, NEXT_HOP, 0));
        assert!(block_on(router_b.process_incoming_nwk_frame_from(&a_request, 42, Some(ORIGIN))).is_none());
        block_on(router_b.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_b);
        assert_eq!(router_b.mac.tx_history().len(), 3);

        // One of B's relays reaches C and is forwarded with a strictly larger
        // path cost. When that copy returns to B it is rejected.
        let from_b = assert_some!(recorded_frame(&router_b, 0));
        let _: Option<NwkIndication<'_>> =
            block_on(router_c.process_incoming_nwk_frame_from(from_b.as_slice(), 42, Some(OUR_ADDR)));
        block_on(router_c.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_c);
        assert_eq!(router_c.mac.tx_history().len(), 3);
        let from_c = assert_some!(recorded_frame(&router_c, 0));
        let _: Option<NwkIndication<'_>> =
            block_on(router_b.process_incoming_nwk_frame_from(from_c.as_slice(), 42, Some(FAR)));
        block_on(router_b.process_pending_routing());
        drain_scheduled_broadcasts(&mut router_b);

        assert_eq!(router_b.mac.tx_history().len(), 3, "the costlier returning copy does not restart B's relay");
    }

    #[test]
    #[cfg(feature = "router")]
    fn many_to_one_routes_point_at_the_previous_hop_on_every_hop() {
        // First hop: the concentrator's own broadcast.
        let mut first = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut first, CONCENTRATOR, 1);
        let on_air = rreq_on_air(CONCENTRATOR, 0x21, 5, &many_to_one_rreq(3, 0));
        assert!(block_on(first.process_incoming_nwk_frame_from(&on_air, 42, Some(CONCENTRATOR))).is_none());
        block_on(first.process_pending_routing());
        drain_scheduled_broadcasts(&mut first);

        let entry = assert_some!(first.routing.get_entry(CONCENTRATOR), "the concentrator route is installed");
        assert_eq!(entry.next_hop, CONCENTRATOR, "one hop away: direct");
        assert!(entry.many_to_one);
        assert!(entry.route_record_required, "low-RAM concentrator");

        // Second hop: the same request, heard from the first router.
        let forwarded = assert_some!(next_transmission(&first, &mut 0), "the first router forwards");
        let (header, _) = assert_some!(parse_rreq(&forwarded));
        assert_eq!(header.src_addr, CONCENTRATOR, "the forward still names the concentrator as NWK source");

        let mut second = node(DeviceType::Router, FAR);
        neighbour_with_cost(&mut second, OUR_ADDR, 1);
        assert!(block_on(second.process_incoming_nwk_frame_from(&forwarded, 42, Some(OUR_ADDR))).is_none());

        let second_entry =
            assert_some!(second.routing.get_entry(CONCENTRATOR), "the second hop installs a concentrator route too");
        assert_eq!(
            second_entry.next_hop, OUR_ADDR,
            "traffic to the concentrator goes through the router we heard it from, \
             not straight at the concentrator's address"
        );
        assert!(second_entry.many_to_one);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_reply_goes_to_the_previous_hop_and_names_the_original_originator() {
        use crate::frames::RouteReply;

        // We are the destination of a discovery that A started and B relayed.
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 1);
        let on_air = rreq_on_air(ORIGIN, 0x33, 5, &standard_rreq(6, OUR_ADDR, 4));

        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 42, Some(PEER))).is_none());

        assert_eq!(router.pending_route_replies.len(), 1);
        assert_eq!(assert_some!(router.pending_route_replies.first()).next_hop, PEER);
        assert_eq!(assert_some!(router.pending_route_replies.first()).originator, ORIGIN);
        assert_eq!(
            router.routing.next_hop(ORIGIN),
            Some(PEER),
            "the reverse route the reply follows points at the previous hop"
        );
        assert!(router.pending_rreq_forwards.is_empty(), "a request we can answer is not propagated further");

        block_on(router.process_pending_routing());

        let replies: vec::Vec<_> =
            router.mac.tx_history().iter().filter(|record| tx_short_dst(record) == Some(PEER)).collect();
        assert_eq!(replies.len(), 1, "exactly one RREP is unicast to the previous hop");
        let bytes = assert_some!(replies.first()).payload.as_slice();
        let (header, consumed) = assert_some!(NwkHeader::parse(bytes), "the reply parses");
        assert_eq!(header.dst_addr, PEER, "the reply is addressed to the previous hop");
        assert_eq!(*assert_some!(bytes.get(consumed)), u8::from(NwkCommandId::RouteReply));
        let reply = assert_some!(RouteReply::parse(assert_some!(bytes.get(consumed + 1..))), "the RREP parses");
        assert_eq!(reply.originator, ORIGIN, "the reply still names the device that started the discovery");
        assert_eq!(reply.responder, OUR_ADDR);
        assert_eq!(reply.route_request_id, 6);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_request_received_with_radius_one_is_handled_but_never_forwarded() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, CONCENTRATOR, 1);
        let on_air = rreq_on_air(CONCENTRATOR, 0x44, 1, &many_to_one_rreq(5, 0));

        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 42, Some(CONCENTRATOR))).is_none());

        assert!(
            router.routing.get_entry(CONCENTRATOR).is_some(),
            "the last hop still installs its own route to the concentrator"
        );
        assert!(
            router.pending_rreq_forwards.is_empty(),
            "a request received with radius 1 has reached the bound the originator set"
        );
        block_on(router.process_pending_routing());
        assert!(router.mac.tx_history().is_empty(), "and nothing reaches the air on the next maintenance pass");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_repeated_route_request_cannot_replace_a_better_route_or_restart_propagation() {
        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 2);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);

        let first = rreq_on_air(CONCENTRATOR, 0x51, 5, &many_to_one_rreq(7, 0));
        assert!(block_on(router.process_incoming_nwk_frame_from(&first, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop, PEER);
        assert_eq!(router.mac.tx_history().len(), 3);
        assert_eq!(
            router.rreq_records.recorded_cost(CONCENTRATOR, 7),
            Some(2),
            "the best cost this discovery arrived with is remembered"
        );

        // The originator retried with a fresh NWK sequence number, so the
        // broadcast transaction record cannot suppress it — but the path it
        // travelled is worse, so it must change nothing.
        let worse = rreq_on_air(CONCENTRATOR, 0x52, 5, &many_to_one_rreq(7, 5));
        assert!(block_on(router.process_incoming_nwk_frame_from(&worse, 255, Some(NEXT_HOP))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop,
            PEER,
            "a worse copy of the same discovery must not overwrite the installed route"
        );
        assert_eq!(router.mac.tx_history().len(), 3, "and it must not be propagated a second time");

        // A strictly better path is adopted and relayed with two retries.
        let better = rreq_on_air(CONCENTRATOR, 0x53, 5, &many_to_one_rreq(7, 0));
        assert!(block_on(router.process_incoming_nwk_frame_from(&better, 255, Some(NEXT_HOP))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop,
            NEXT_HOP,
            "a strictly cheaper path replaces the installed next hop"
        );
        assert_eq!(router.mac.tx_history().len(), 6);
        assert_eq!(router.rreq_records.recorded_cost(CONCENTRATOR, 7), Some(1));
    }

    // ── Route Record path recording ──────────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn an_automatic_route_record_uses_the_counter_before_its_data_frame() {
        let mut origin = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        assert!(origin.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert_ok!(origin.routing.update_route_many_to_one(CONCENTRATOR, CONCENTRATOR, 1, ConcentratorType::HighRam));

        assert_ok!(
            block_on(origin.nlde_data_request(CONCENTRATOR, 5, &[0xAB], true, false)),
            "Route Record and data are transmitted"
        );

        assert_eq!(origin.mac.tx_history().len(), 2);
        let (_, route_record_aux, route_record) =
            assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&origin, 0))));
        let (_, data_aux, data) = assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&origin, 1))));
        assert_eq!(*assert_some!(route_record.first()), u8::from(NwkCommandId::RouteRecord));
        assert_eq!(data.as_slice(), &[0xAB]);
        assert_eq!(route_record_aux.frame_counter, RESERVED_FLOOR);
        assert_eq!(data_aux.frame_counter, RESERVED_FLOOR + 1);
        assert!(
            !assert_some!(origin.routing.get_entry(CONCENTRATOR)).route_record_required,
            "a high-RAM concentrator caches the successfully sent record"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_low_ram_concentrator_gets_a_route_record_before_every_data_frame() {
        let mut origin = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        assert!(origin.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert_ok!(origin.routing.update_route_many_to_one(CONCENTRATOR, CONCENTRATOR, 1, ConcentratorType::LowRam));

        for payload in [[0xA1], [0xA2]] {
            assert_ok!(
                block_on(origin.nlde_data_request(CONCENTRATOR, 5, &payload, true, false)),
                "each data frame follows its Route Record"
            );
        }

        assert_eq!(origin.mac.tx_history().len(), 4);
        for (index, counter) in (RESERVED_FLOOR..RESERVED_FLOOR + 4).enumerate() {
            let (_, aux, payload) = assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&origin, index))));
            assert_eq!(aux.frame_counter, counter);
            if index.is_multiple_of(2) {
                assert_eq!(*assert_some!(payload.first()), u8::from(NwkCommandId::RouteRecord));
            }
        }
        assert!(
            assert_some!(origin.routing.get_entry(CONCENTRATOR)).route_record_required,
            "low-RAM concentrators require a record for the next frame too"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_parent_originates_a_child_route_record_before_relaying_mtor_data() {
        let child_ieee = [0xA5; 8];
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(child_ieee, 0x80), "the child associates");
        assert_some!(parent.neighbors.find_by_short_mut(child), "the child is present").relationship =
            Relationship::Child;
        assert_ok!(parent.routing.update_route_many_to_one(CONCENTRATOR, NEXT_HOP, 2, ConcentratorType::HighRam));

        let header = frame(NwkFrameType::Data, child, CONCENTRATOR);
        let bytes = encode(&header, &[0xAA]);
        assert!(block_on(parent.process_incoming_nwk_frame_from(&bytes, 255, Some(child),)).is_none());

        assert_eq!(parent.mac.tx_history().len(), 2, "the child Route Record precedes the relayed data");
        let route_record = assert_some!(parent.mac.tx_history().first()).payload.as_slice();
        let (route_record_header, consumed) = assert_some!(NwkHeader::parse(route_record), "the Route Record parses");
        assert_eq!(route_record_header.src_addr, child);
        assert_eq!(route_record_header.src_ieee, Some(child_ieee));
        assert_eq!(route_record_header.dst_addr, CONCENTRATOR);
        assert_eq!(
            assert_some!(route_record_relays(assert_some!(route_record.get(consumed..)))).as_slice(),
            [OUR_ADDR].as_slice(),
            "the parent is the first relay in the child's record"
        );

        let data = assert_some!(parent.mac.tx_history().get(1)).payload.as_slice();
        let (data_header, data_consumed) = assert_some!(NwkHeader::parse(data), "the data parses");
        assert_eq!(data_header.src_addr, child);
        assert_eq!(assert_some!(data.get(data_consumed..)), &[0xAA]);

        parent.mac.clear_tx_history();
        assert_some!(parent.neighbors.find_by_short_mut(child), "the child is present").device_type =
            neighbor::DeviceType::Router;
        assert!(block_on(parent.process_incoming_nwk_frame_from(&bytes, 255, Some(child),)).is_none());
        assert_eq!(parent.mac.tx_history().len(), 1, "a router child originates its own Route Record");

        parent.mac.clear_tx_history();
        parent.mac.set_tx_failures(1);
        assert_some!(parent.neighbors.find_by_short_mut(child), "the child is present").device_type =
            neighbor::DeviceType::EndDevice;
        assert!(block_on(parent.process_incoming_nwk_frame_from(&bytes, 255, Some(child),)).is_none());
        assert_eq!(parent.mac.tx_history().len(), 1, "a failed child Route Record does not discard the relayed data");
        let relayed_data = assert_some!(parent.mac.tx_history().first()).payload.as_slice();
        let (relayed_header, relayed_consumed) =
            assert_some!(NwkHeader::parse(relayed_data), "the relayed data parses");
        assert_eq!(relayed_header.src_addr, child);
        assert_eq!(assert_some!(relayed_data.get(relayed_consumed..)), &[0xAA]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_route_record_appends_each_router_exactly_once() {
        const RELAY_B: ShortAddress = FAR;
        const CONCENTRATOR_IEEE: IeeeAddress = [0xD0; 8];

        // The device whose path is being recorded starts with an empty list.
        let mut origin = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        assert_ok!(origin.routing.update_route(CONCENTRATOR, OUR_ADDR, 2));
        assert_ok!(block_on(origin.send_route_record(CONCENTRATOR, &[])), "the originator sends its Route Record");
        let originated = assert_some!(recorded_frame(&origin, 0));
        let (_, _, payload) = assert_some!(decrypt_recorded(&originated));
        assert!(assert_some!(route_record_relays(&payload)).is_empty(), "the originator records no relays of its own");

        // First intermediate router.
        let mut relay_a = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(relay_a.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert_ok!(relay_a.routing.update_route(CONCENTRATOR, RELAY_B, 1));
        assert!(block_on(relay_a.process_incoming_nwk_frame_from(&originated, 42, Some(ORIGIN))).is_none());
        assert_eq!(
            relay_a.rx_security_stats().decrypt_successes,
            1,
            "the record is authenticated before this router extends it"
        );
        assert_eq!(relay_a.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay_a.mac.tx_history().first())), Some(RELAY_B));

        let from_a = assert_some!(recorded_frame(&relay_a, 0));
        let (header_a, aux_a, payload_a) = assert_some!(decrypt_recorded(&from_a));
        assert_eq!(header_a.src_addr, ORIGIN, "the record still names the device whose path it describes");
        assert_eq!(header_a.dst_addr, CONCENTRATOR);
        assert_eq!(header_a.radius, 9, "the relay decrements the radius");
        assert_eq!(
            aux_a.source_address, RELAY_IEEE,
            "NWK security is hop by hop: the relay re-encrypts with its own IEEE address"
        );
        assert_eq!(aux_a.frame_counter, RESERVED_FLOOR, "and spends its own durably reserved counter");
        assert_eq!(
            assert_some!(route_record_relays(&payload_a)).as_slice(),
            [OUR_ADDR].as_slice(),
            "the first router appended itself exactly once"
        );

        // Second intermediate router.
        let mut relay_b = secured_node(DeviceType::Router, RELAY_B, DEST_IEEE);
        assert_ok!(relay_b.routing.update_route(CONCENTRATOR, CONCENTRATOR, 1));
        assert!(block_on(relay_b.process_incoming_nwk_frame_from(&from_a, 42, Some(OUR_ADDR))).is_none());
        assert_eq!(
            relay_b.rx_security_stats().decrypt_successes,
            1,
            "the next hop authenticates the re-encrypted command"
        );
        assert_eq!(relay_b.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(relay_b.mac.tx_history().first())), Some(CONCENTRATOR));

        let from_b = assert_some!(recorded_frame(&relay_b, 0));
        let (_, _, payload_b) = assert_some!(decrypt_recorded(&from_b));
        assert_eq!(
            assert_some!(route_record_relays(&payload_b)).as_slice(),
            [OUR_ADDR, RELAY_B].as_slice(),
            "every router appears exactly once, in the order the record travelled"
        );

        // The concentrator consumes the final record into source-route state.
        let mut concentrator = secured_node(DeviceType::Coordinator, CONCENTRATOR, CONCENTRATOR_IEEE);
        assert!(block_on(concentrator.process_incoming_nwk_frame_from(&from_b, 42, Some(RELAY_B))).is_none());
        assert_eq!(concentrator.rx_security_stats().decrypt_successes, 1);
        assert!(concentrator.mac.tx_history().is_empty(), "the record stops at the device it was addressed to");
        assert_eq!(
            concentrator.source_route_table.lookup(ORIGIN),
            Some([OUR_ADDR, RELAY_B].as_slice()),
            "the stored path is destination-nearest first"
        );
        assert_eq!(
            concentrator.routing.next_hop(ORIGIN),
            Some(RELAY_B),
            "and the routing table names that same first hop"
        );
        assert_eq!(
            concentrator.source_route_table.lookup(OUR_ADDR),
            Some([RELAY_B].as_slice()),
            "the destination-nearest intermediary gets the remaining suffix"
        );
        assert_eq!(
            concentrator.source_route_table.lookup(RELAY_B),
            Some([].as_slice()),
            "the concentrator-nearest relay is stored as a direct route"
        );
        assert_eq!(concentrator.routing.next_hop(OUR_ADDR), Some(RELAY_B));
        assert_eq!(concentrator.routing.next_hop(RELAY_B), Some(RELAY_B));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_record_relay_failure_is_silent() {
        let mut relay = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(relay.routing.update_route(CONCENTRATOR, NEXT_HOP, 1));
        relay.mac.set_tx_failures(1);
        let header = frame(NwkFrameType::Command, ORIGIN, CONCENTRATOR);
        let payload = [u8::from(NwkCommandId::RouteRecord), 0];

        assert_eq!(assert_some!(block_on(relay.relay_route_record(&header, &payload)).err()), NwkStatus::RouteError);
        assert!(
            relay.pending_route_errors.is_empty(),
            "R22 forbids a Network Status response to a failed Route Record"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_source_routed_return_clears_only_a_cached_route_record_requirement() {
        for (concentrator_type, remains_required) in
            [(ConcentratorType::HighRam, false), (ConcentratorType::LowRam, true)]
        {
            let mut relay = node(DeviceType::Router, OUR_ADDR);
            assert_ok!(relay.routing.update_route_many_to_one(CONCENTRATOR, PEER, 1, concentrator_type));

            let mut header = frame(NwkFrameType::Data, CONCENTRATOR, FAR);
            header.frame_control = header.frame_control.with_source_route(true);
            let mut relay_list = Vec::new();
            assert_ok!(relay_list.push(OUR_ADDR));
            header.source_route = Some(SourceRoute { relay_count: 1, relay_index: 0, relay_list });

            assert_ok!(block_on(relay.relay_frame_source_routed(&header, &[0x01], 4, PEER)));
            assert_eq!(assert_some!(relay.routing.get_entry(CONCENTRATOR)).route_record_required, remains_required);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_record_longer_than_this_device_can_store_is_refused_not_truncated() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        let relays = MAX_SOURCE_ROUTE_RELAYS + 1;
        let mut body = [0_u8; 1 + 2 * (MAX_SOURCE_ROUTE_RELAYS + 1)];
        body[0] = relays.truncate::<u8>();
        for i in 0..relays {
            *assert_some!(body.get_mut(1 + i * 2)) = i.wrapping_add(1).truncate::<u8>();
        }
        let payload = command_payload(NwkCommandId::RouteRecord, &body);
        let buf = encode(&frame(NwkFrameType::Command, PEER, CONCENTRATOR), &payload);

        assert!(block_on(concentrator.process_incoming_nwk_frame(&buf, 42)).is_none());

        assert!(
            concentrator.source_route_table.lookup(PEER).is_none(),
            "a path this device cannot hold must not be stored with its tail cut off"
        );
        assert_eq!(concentrator.routing.next_hop(PEER), None);
    }

    /// `EmberZNet` keeps routes of up to 11 relays: a Route Record of 11 is
    /// stored whole and the next frame is source-routed over all of them,
    /// within one PHY frame.
    #[test]
    #[cfg(feature = "router")]
    fn a_route_record_of_eleven_relays_is_stored_and_routed_over() {
        assert_eq!(MAX_SOURCE_ROUTE_RELAYS, 11);
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::LowRam, 60, 5);
        let mut body = [0_u8; 1 + 2 * 11];
        body[0] = 11;
        for i in 0..11_usize {
            // 0x0101, 0x0102, ..., 0x010B: the last is the neighbour.
            *assert_some!(body.get_mut(1 + i * 2)) = i.wrapping_add(1).truncate::<u8>();
            *assert_some!(body.get_mut(2 + i * 2)) = 0x01;
        }
        let payload = command_payload(NwkCommandId::RouteRecord, &body);
        let buf = encode(&frame(NwkFrameType::Command, PEER, CONCENTRATOR), &payload);
        assert!(block_on(concentrator.process_incoming_nwk_frame(&buf, 42)).is_none());
        let stored = assert_some!(concentrator.source_route_table.lookup(PEER), "all 11 relays are kept");
        assert_eq!(stored.len(), 11);
        assert_eq!(stored.last(), Some(&ShortAddress::new(0x010B)));

        assert_ok!(concentrator.routing.update_route(PEER, ShortAddress::new(0x010B), 12));
        assert_ok!(block_on(concentrator.nlde_data_request(PEER, 30, &[0xAB; 20], false, false)));
        let sent = assert_some!(concentrator.mac.tx_history().first());
        assert_eq!(tx_short_dst(sent), Some(ShortAddress::new(0x010B)), "the first hop is the last relay");
        let originated = assert_some!(recorded_frame(&concentrator, 0));
        let (header, _) = assert_some!(NwkHeader::parse(&originated));
        let route = assert_some!(header.source_route.as_ref());
        assert_eq!((route.relay_count, route.relay_index), (11, 10));
    }

    // ── Source routing from a concentrator ───────────────────

    #[test]
    #[cfg(feature = "router")]
    fn a_source_routed_frame_walks_the_relay_list_from_its_last_entry() {
        // The path a Route Record established: destination-nearest first,
        // concentrator-nearest last.
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::LowRam, 60, 5);
        concentrator.source_route_table.insert(FAR, &[NEXT_HOP, OUR_ADDR]);
        assert_ok!(concentrator.routing.update_route(FAR, OUR_ADDR, 2));

        assert_ok!(
            block_on(concentrator.nlde_data_request(FAR, 5, &[0xAB], false, false)),
            "the concentrator sends over its stored path"
        );

        assert_eq!(concentrator.mac.tx_history().len(), 1);
        assert_eq!(
            tx_short_dst(assert_some!(concentrator.mac.tx_history().first())),
            Some(OUR_ADDR),
            "the first hop is the last entry, closest to the concentrator"
        );
        let originated = assert_some!(recorded_frame(&concentrator, 0));
        let (header, _) = assert_some!(NwkHeader::parse(&originated), "the originated frame parses");
        let sr = assert_some!(header.source_route.as_ref(), "the frame carries its path");
        assert_eq!(sr.relay_count, 2);
        assert_eq!(sr.relay_index, 1, "the index names the relay that carries the frame next");

        // First relay: hands it on, decrementing the index.
        let mut first = node(DeviceType::Router, OUR_ADDR);
        assert!(block_on(first.process_incoming_nwk_frame(&originated, 42)).is_none());
        assert_eq!(first.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(first.mac.tx_history().first())), Some(NEXT_HOP));
        let at_second = assert_some!(recorded_frame(&first, 0));
        let (relayed_header, _) = assert_some!(NwkHeader::parse(&at_second), "the relayed frame parses");
        assert_eq!(relayed_header.radius, 4);
        assert_eq!(assert_some!(relayed_header.source_route.as_ref()).relay_index, 0);

        // Last relay: the list is exhausted, so the destination is next.
        let mut second = node(DeviceType::Router, NEXT_HOP);
        assert!(block_on(second.process_incoming_nwk_frame(&at_second, 42)).is_none());
        assert_eq!(second.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(second.mac.tx_history().first())), Some(FAR));
        let at_destination = assert_some!(recorded_frame(&second, 0));
        let (final_header, _) = assert_some!(NwkHeader::parse(&at_destination), "the last hop parses");
        assert_eq!(
            assert_some!(final_header.source_route.as_ref()).relay_index,
            0,
            "the last relay leaves the index at zero for the destination hop"
        );

        // The destination delivers it instead of relaying it again.
        let mut destination = node(DeviceType::Router, FAR);
        let delivered = block_on(destination.process_incoming_nwk_frame(&at_destination, 42));
        assert!(matches!(delivered, Some(NwkIndication::Borrowed(_))), "expected local delivery, got {delivered:?}");
        let Some(NwkIndication::Borrowed(data)) = delivered else { return };
        assert_eq!(data.src_addr, CONCENTRATOR);
        assert_eq!(data.payload, &[0xAB]);
        assert!(destination.mac.tx_history().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_stored_path_with_no_relays_is_sent_straight_to_the_destination() {
        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.start_concentrator(ConcentratorType::LowRam, 60, 5);
        // A Route Record from a direct neighbour lists no relays at all.
        concentrator.source_route_table.insert(FAR, &[]);
        assert_ok!(concentrator.routing.update_route(FAR, FAR, 1));

        assert_ok!(
            block_on(concentrator.nlde_data_request(FAR, 5, &[0xAB], false, false)),
            "a neighbour needs no source route"
        );

        assert_eq!(concentrator.mac.tx_history().len(), 1);
        assert_eq!(tx_short_dst(assert_some!(concentrator.mac.tx_history().first())), Some(FAR));
        let originated = assert_some!(recorded_frame(&concentrator, 0));
        let (header, _) = assert_some!(NwkHeader::parse(&originated), "the originated frame parses");
        assert!(!header.frame_control.source_route(), "an empty path attaches no source route subframe");
        assert!(header.source_route.is_none());
    }

    // ── Broadcast address classification ─────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn reserved_and_unassigned_destinations_are_neither_delivered_nor_relayed() {
        for dst in [0xFFF8_u16, 0xFFF9, 0xFFFA, 0xFFFE] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            let buf = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::new(dst)), &[0x55]);

            assert!(
                block_on(nwk.process_incoming_nwk_frame(&buf, 42)).is_none(),
                "0x{dst:04X} names no device and no broadcast group"
            );
            send_scheduled_relays(&mut nwk);
            assert!(nwk.mac.tx_history().is_empty(), "0x{dst:04X} must be neither rebroadcast nor relayed");
            assert!(!nwk.btr.is_duplicate(PEER, 7), "0x{dst:04X} must not enter the broadcast transaction record");

            // Control: the genuine broadcast carrying the same source and
            // sequence number is still delivered and rebroadcast.
            let genuine = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::BROADCAST), &[0x55]);
            assert!(matches!(block_on(nwk.process_incoming_nwk_frame(&genuine, 42)), Some(NwkIndication::Borrowed(_))));
            send_scheduled_relays(&mut nwk);
            assert_eq!(nwk.mac.tx_history().len(), 1);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn every_defined_broadcast_address_is_still_rebroadcast() {
        for (dst, delivered) in [(0xFFFF_u16, true), (0xFFFD, true), (0xFFFC, true), (0xFFFB, false)] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            let buf = encode(&frame(NwkFrameType::Data, PEER, ShortAddress::new(dst)), &[0x55]);

            let indication = block_on(nwk.process_incoming_nwk_frame(&buf, 42));
            send_scheduled_relays(&mut nwk);
            assert_eq!(indication.is_some(), delivered, "0x{dst:04X} local delivery follows the addressed device set");
            assert_eq!(nwk.mac.tx_history().len(), 1, "0x{dst:04X} is a defined broadcast and is carried further");
            assert!(nwk.btr.is_duplicate(PEER, 7), "0x{dst:04X} is recorded so its duplicates are suppressed");
        }
    }

    #[test]
    fn sending_to_a_reserved_address_is_refused_instead_of_broadcast() {
        for dst in [0xFFF8_u16, 0xFFF9, 0xFFFA, 0xFFFE] {
            let mut nwk = node(DeviceType::Router, OUR_ADDR);
            let result = block_on(nwk.nlde_data_request(ShortAddress::new(dst), 5, &[0x01], false, true));

            assert_eq!(
                result.err(),
                Some(NwkStatus::InvalidParameter),
                "0x{dst:04X} is not a destination this stack can send to"
            );
            assert!(nwk.mac.tx_history().is_empty());
            assert!(
                !nwk.routing.has_active_discovery(ShortAddress::new(dst)),
                "and it must not start a route discovery either"
            );
        }
    }

    // ── Route discovery startup failures ─────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn a_route_request_that_cannot_be_secured_leaves_no_discovery_behind() {
        let mut nwk = node(DeviceType::Router, OUR_ADDR);
        // A secured network, but this device holds no network key yet.
        nwk.nib.security_enabled = true;

        assert_eq!(block_on(nwk.discover_route(FAR)).err(), Some(NwkStatus::NoKey));
        assert!(nwk.mac.tx_history().is_empty());
        assert!(
            !nwk.routing.has_active_discovery(FAR),
            "a discovery that never reached the air must not suppress the retry"
        );

        // The immediate retry is allowed, and reaches the air once the key is
        // installed.
        nwk.security.set_network_key(NETWORK_KEY, KEY_SEQ);
        nwk.nib.active_key_seq_number = KEY_SEQ;
        assert!(nwk.nib.set_frame_counter_reservation(0, RESERVED_FLOOR));
        assert_ok!(block_on(nwk.discover_route(FAR)));
        assert_eq!(nwk.mac.tx_history().len(), 1);
        assert!(nwk.routing.has_active_discovery(FAR));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_request_without_counter_space_leaves_no_discovery_behind() {
        let mut nwk = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        // A reservation with nothing left in it.
        assert!(nwk.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR));

        assert_eq!(block_on(nwk.discover_route(FAR)).err(), Some(NwkStatus::MaxFrmCounterReached));
        assert!(nwk.mac.tx_history().is_empty());
        assert_eq!(
            nwk.nib.outgoing_frame_counter, RESERVED_FLOOR,
            "a request that is never transmitted must not burn counter space"
        );
        assert!(!nwk.routing.has_active_discovery(FAR), "and it must not leave a discovery record blocking the retry");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_transmitted_route_request_keeps_its_discovery_and_suppresses_a_retry() {
        let mut nwk = node(DeviceType::Coordinator, CONCENTRATOR);
        nwk.nib.parent_address = ShortAddress::new(0xFFFF);

        assert_ok!(block_on(nwk.discover_route(FAR)));
        assert_eq!(nwk.mac.tx_history().len(), 1);
        assert!(nwk.routing.has_active_discovery(FAR), "a request that went out is waited for");

        // A data request for the same destination rides the outstanding
        // discovery instead of flooding a second one.
        assert_eq!(
            block_on(nwk.nlde_data_request(FAR, 30, &[0x01], false, true)).err(),
            Some(NwkStatus::RouteDiscoveryFailed)
        );
        assert_eq!(nwk.mac.tx_history().len(), 1, "an outstanding discovery must not be restarted per frame");
    }

    // ── Alternate Route Request copies ───────────────────────

    #[test]
    #[cfg(feature = "router")]
    fn an_alternate_route_request_copy_is_judged_on_cost_not_on_the_broadcast_record() {
        const THIRD_HOP: ShortAddress = ShortAddress::new(0x6666);

        let mut router = node(DeviceType::Router, OUR_ADDR);
        neighbour_with_cost(&mut router, PEER, 5);
        neighbour_with_cost(&mut router, THIRD_HOP, 5);
        neighbour_with_cost(&mut router, NEXT_HOP, 1);

        // One discovery, heard through three different neighbours: same
        // originator, same NWK sequence number, same request ID. The broadcast
        // transaction record cannot tell these copies apart at all.
        let on_air = rreq_on_air(CONCENTRATOR, 0x60, 5, &many_to_one_rreq(3, 0));

        // The first copy installs the route it arrived over.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop, PEER);
        assert_eq!(router.mac.tx_history().len(), 3);
        assert_eq!(router.rreq_records.recorded_cost(CONCENTRATOR, 3), Some(5));

        // The same neighbor's MAC retry is not a new equal-cost path and must
        // not start another three-transmission propagation round.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(router.mac.tx_history().len(), 3, "same-neighbor retries are suppressed by the discovery record");

        // R22 admits an equal-cost copy and updates the sender address.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(THIRD_HOP))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop,
            THIRD_HOP,
            "an equal-cost copy updates the recorded sender"
        );
        assert_eq!(router.mac.tx_history().len(), 6, "and is relayed with the required retries");

        // Interleaved retries from the first equal-cost neighbor remain
        // suppressed after the alternate neighbor was accepted.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(router.mac.tx_history().len(), 6, "all previously accepted equal-cost senders remain deduplicated");

        // A strictly cheaper copy is adopted and propagated once more — the
        // case the broadcast transaction record used to hide.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(NEXT_HOP))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(
            assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop,
            NEXT_HOP,
            "a strictly better path reaches the cost comparison and wins"
        );
        assert_eq!(router.mac.tx_history().len(), 9);
        assert_eq!(router.rreq_records.recorded_cost(CONCENTRATOR, 3), Some(1));

        // And a worse copy after that is still refused.
        assert!(block_on(router.process_incoming_nwk_frame_from(&on_air, 255, Some(PEER))).is_none());
        block_on(router.process_pending_routing());
        drain_scheduled_broadcasts(&mut router);
        assert_eq!(assert_some!(router.routing.get_entry(CONCENTRATOR)).next_hop, NEXT_HOP);
        assert_eq!(router.mac.tx_history().len(), 9);

        assert!(
            !router.btr.is_duplicate(CONCENTRATOR, 0x60),
            "route requests are deduplicated by their own record, not by the BTR"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_secured_route_request_forward_authenticates_at_the_next_router() {
        // The concentrator's own secured many-to-one request, produced by the
        // real transmit path.
        let mut concentrator = secured_node(DeviceType::Router, ORIGIN, ORIGIN_IEEE);
        concentrator.start_concentrator(ConcentratorType::LowRam, 60, 5);
        assert_ok!(block_on(concentrator.send_many_to_one_rreq()), "the concentrator sends its RREQ");
        let originated = assert_some!(recorded_frame(&concentrator, 0));
        let (originated_header, _) = assert_some!(NwkHeader::parse(&originated), "the RREQ parses");
        assert!(originated_header.frame_control.security());

        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        neighbour_with_cost(&mut relay, ORIGIN, 1);
        assert!(relay.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 8));
        assert!(block_on(relay.process_incoming_nwk_frame_from(&originated, 42, Some(ORIGIN))).is_none());
        block_on(relay.process_pending_routing());
        drain_scheduled_broadcasts(&mut relay);
        assert_eq!(
            relay.rx_security_stats().decrypt_successes,
            1,
            "the request is authenticated before it is acted upon"
        );
        assert_eq!(relay.mac.tx_history().len(), 3);

        let forwarded = assert_some!(recorded_frame(&relay, 0));
        let (header, consumed) = assert_some!(NwkHeader::parse(&forwarded), "the forward parses");
        assert_eq!(header.src_addr, ORIGIN, "a secured forward is still the originator's broadcast");
        assert_eq!(
            header.seq_number, originated_header.seq_number,
            "the originator's sequence number survives re-encryption"
        );
        assert_eq!(header.radius, originated_header.radius - 1);
        let (aux, _) = assert_some!(
            NwkSecurityHeader::parse(assert_some!(forwarded.get(consumed..))),
            "the forward carries a fresh auxiliary header"
        );
        assert_eq!(
            aux.source_address, RELAY_IEEE,
            "NWK security is hop by hop: the relay signs with its own IEEE address"
        );
        assert_eq!(aux.frame_counter, RESERVED_FLOOR, "and spends its own durably reserved counter");

        // The next router downstream authenticates and installs its own route.
        let mut next = secured_node(DeviceType::Router, FAR, DEST_IEEE);
        neighbour_with_cost(&mut next, OUR_ADDR, 1);
        assert!(block_on(next.process_incoming_nwk_frame_from(&forwarded, 42, Some(OUR_ADDR))).is_none());
        assert_eq!(next.rx_security_stats().decrypt_successes, 1, "the re-secured forward decrypts at the next hop");
        assert_eq!(
            assert_some!(next.routing.get_entry(ORIGIN), "the concentrator route is installed downstream").next_hop,
            OUR_ADDR,
            "the downstream route points at the relay, not at the concentrator"
        );
    }

    #[cfg(feature = "router")]
    fn rejoin_request_on_air(
        dst: ShortAddress,
        radius: u8,
        secured: bool,
        header_ieee: IeeeAddress,
        security_ieee: IeeeAddress,
        capability_info: u8,
    ) -> Option<Vec<u8, 128>> {
        let mut sender = secured_node(DeviceType::EndDevice, ORIGIN, security_ieee);
        let header = NwkHeader {
            frame_control: NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(secured)
                .with_src_ieee_present(true)
                .with_end_device_initiator(true),
            dst_addr: dst,
            src_addr: ORIGIN,
            radius,
            seq_number: 0x5A,
            dst_ieee: None,
            src_ieee: Some(header_ieee),
            multicast_control: None,
            source_route: None,
        };
        let mut frame = [0_u8; 128];
        let len = sender
            .build_nwk_frame(&header, &[u8::from(NwkCommandId::RejoinRequest), capability_info], &mut frame)
            .ok()?;
        Vec::from_slice(frame.get(..len)?).ok()
    }

    #[test]
    #[cfg(feature = "router")]
    fn unsecured_rejoin_is_the_only_local_unsecured_command_exception() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true).to_byte();
        let request = assert_some!(rejoin_request_on_air(OUR_ADDR, 1, false, ORIGIN_IEEE, ORIGIN_IEEE, capability));
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);

        assert!(block_on(parent.process_incoming_nwk_frame_from(&request, 42, Some(ORIGIN))).is_none());
        assert_eq!(
            parent.take_command_outcome(),
            Some(NwkCommandOutcome::ChildRejoinRequest {
                src:             ORIGIN,
                ieee:            ORIGIN_IEEE,
                capability_info: capability,
                secured:         false,
            })
        );

        let wrong_radius =
            assert_some!(rejoin_request_on_air(OUR_ADDR, 2, false, ORIGIN_IEEE, ORIGIN_IEEE, capability));
        assert!(block_on(parent.process_incoming_nwk_frame_from(&wrong_radius, 42, Some(ORIGIN))).is_none());
        assert_eq!(parent.take_command_outcome(), None);

        let mut leave_header = frame(NwkFrameType::Command, ORIGIN, OUR_ADDR);
        leave_header.radius = 1;
        leave_header.src_ieee = Some(ORIGIN_IEEE);
        leave_header.frame_control = leave_header.frame_control.with_src_ieee_present(true);
        let unsecured_leave = encode(&leave_header, &[u8::from(NwkCommandId::Leave), 0]);
        assert!(block_on(parent.process_incoming_nwk_frame_from(&unsecured_leave, 42, Some(ORIGIN),)).is_none());
        assert_eq!(parent.take_command_outcome(), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn secured_rejoin_requires_the_header_and_security_source_ieees_to_match() {
        let capability = CapabilityInfo::new()
            .with_rx_on_when_idle(true)
            .with_security_capable(true)
            .with_allocate_address(true)
            .to_byte();
        let request = assert_some!(rejoin_request_on_air(OUR_ADDR, 1, true, ORIGIN_IEEE, RELAY_IEEE, capability));
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, DEST_IEEE);

        assert!(block_on(parent.process_incoming_nwk_frame_from(&request, 42, Some(ORIGIN))).is_none());
        assert_eq!(parent.rx_security_stats().decrypt_successes, 1);
        assert_eq!(parent.take_command_outcome(), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_rejoin_request_is_never_relayed() {
        let capability = CapabilityInfo::new()
            .with_rx_on_when_idle(true)
            .with_security_capable(true)
            .with_allocate_address(true)
            .to_byte();
        let request = assert_some!(rejoin_request_on_air(FAR, 5, true, ORIGIN_IEEE, ORIGIN_IEEE, capability));
        let mut relay = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert_ok!(relay.routing.update_route(FAR, NEXT_HOP, 1));

        assert!(block_on(relay.process_incoming_nwk_frame_from(&request, 42, Some(ORIGIN))).is_none());
        assert!(relay.mac.tx_history().is_empty());
        assert_eq!(relay.take_command_outcome(), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_rejoin_response_reports_its_delivery_kind() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        let assigned = ShortAddress::new(0x1235);

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, assigned, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );

        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::RejoinResponse,
            }
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn pending_indirect_kind_check_distinguishes_queued_from_expired_rejoin_response() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);

        assert!(!parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ORIGIN, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );
        assert!(parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
        assert!(!parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::Data));

        // The default lifetime is 7.68 s on the MAC's clock.
        pass_seconds(&mut parent, 7);
        assert!(parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
        pass_seconds(&mut parent, 1);
        assert!(!parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ORIGIN, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );
        assert!(parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
        assert_eq!(parent.indirect_queue().pending_count(ORIGIN), 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn cancelling_rejoin_response_preserves_unrelated_indirect_data() {
        let mut parent = parent_with_sleepy_child();
        let data = encode(&frame(NwkFrameType::Data, OUR_ADDR, ORIGIN), &[0xAA, 0xBB]);

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ORIGIN, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );
        assert_ok!(parent.enqueue_indirect_for_child(ORIGIN, &data));
        let pending_updates = parent.mac.indirect_pending_history().len();

        assert_eq!(parent.cancel_indirect_rejoin_response(ORIGIN), Ok(true));
        assert_eq!(parent.indirect_queue().pending_count(ORIGIN), 1);
        assert!(!parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
        assert!(parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::Data));
        assert_eq!(
            parent.mac.indirect_pending_history().len(),
            pending_updates,
            "unrelated queued data keeps Frame Pending armed"
        );

        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::Data,
            }
        );
        assert_eq!(assert_some!(parent.mac.tx_history().first()).payload.as_slice(), &data);
    }

    #[test]
    #[cfg(feature = "router")]
    fn cancelling_only_indirect_rejoin_response_disarms_frame_pending() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ORIGIN, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );
        let pending_updates = parent.mac.indirect_pending_history().len();

        assert_eq!(parent.cancel_indirect_rejoin_response(ORIGIN), Ok(true));
        assert!(!parent.indirect_queue().has_pending(ORIGIN));
        assert_eq!(parent.mac.indirect_pending_history().len(), pending_updates + 1);
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, ORIGIN), false)));

        assert_eq!(parent.cancel_indirect_rejoin_response(ORIGIN), Ok(false));
        assert_eq!(
            parent.mac.indirect_pending_history().len(),
            pending_updates + 1,
            "a no-op cancellation must not touch MAC state"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn failed_frame_pending_disarm_does_not_restore_cancelled_rejoin_response() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ORIGIN, 0, false, false,)),
            Ok(RejoinResponseDelivery::Indirect)
        );
        let child = MacAddress::Short(PAN, ORIGIN);
        let mut saturated = false;
        for _ in 0_i32..32_i32 {
            let marked = parent.mac.set_indirect_data_pending(child, true);
            if marked == Err(MacError::TransactionOverflow) {
                saturated = true;
                break;
            }
            assert_eq!(marked, Ok(()), "unexpected mock failure");
        }
        assert!(saturated, "the mock pending-state log must be bounded");

        assert_eq!(parent.cancel_indirect_rejoin_response(ORIGIN), Err(MacError::TransactionOverflow));
        assert!(!parent.has_pending_indirect_kind(ORIGIN, IndirectFrameKind::RejoinResponse));
    }

    #[test]
    #[cfg(feature = "router")]
    fn conflicting_sleepy_rejoin_response_is_sent_directly() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        parent.update_neighbor_address(ORIGIN, [0xEE; 8]);
        let assigned = assert_ok!(
            parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, capability.to_byte(), false),
            "the child is admitted"
        );
        assert_ne!(assigned, ORIGIN, "the old address was already occupied");

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, assigned, 0, false, false,)),
            Ok(RejoinResponseDelivery::Direct)
        );
        assert!(!parent.indirect_queue().has_pending(ORIGIN));
        let record = assert_some!(parent.mac.tx_history().first());
        assert!(!record.indirect);
        assert_eq!(tx_short_dst(record), Some(ORIGIN));
        let bytes = record.payload.as_slice();
        let (header, consumed) = assert_some!(NwkHeader::parse(bytes), "the response parses");
        assert_eq!(header.dst_addr, ORIGIN);
        assert_eq!(header.dst_ieee, Some(ORIGIN_IEEE));
        // R22 §3.4.7.2: the parent's own IEEE address is in the header.
        assert!(header.frame_control.src_ieee_present());
        assert_eq!(header.src_addr, OUR_ADDR);
        assert_eq!(header.src_ieee, Some(parent.nib.ieee_address));
        assert_eq!(header.radius, 1);
        assert!(!header.frame_control.security());
        assert_eq!(assert_some!(bytes.get(consumed..)), &[
            u8::from(NwkCommandId::RejoinResponse),
            assigned.get().truncate::<u8>(),
            (assigned.get() >> 8_u32).truncate::<u8>(),
            0,
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn rejected_rejoin_type_change_preserves_the_existing_child() {
        let end_device = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let router = CapabilityInfo::new()
            .with_device_type_ffd(true)
            .with_mains_powered(true)
            .with_rx_on_when_idle(true)
            .with_security_capable(true)
            .with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, end_device.to_byte()));
        assert!(parent.authorize_child(child));
        parent.nib.permit_joining = false;

        assert_eq!(
            parent.handle_child_rejoin(child, ORIGIN_IEEE, router.to_byte(), false),
            Err(NwkStatus::NotPermitted)
        );
        let entry = assert_some!(parent.neighbors.find_by_ieee(&ORIGIN_IEEE));
        assert_eq!(entry.network_address, child);
        assert_eq!(entry.device_type, neighbor::DeviceType::EndDevice);
        assert_eq!(entry.relationship, Relationship::Child);
    }

    #[test]
    #[cfg(feature = "router")]
    fn announced_sibling_association_reuses_one_neighbor_entry() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        assert_eq!(parent.neighbors.len(), 1);

        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
        assert_eq!(child, ORIGIN);
        assert_eq!(parent.neighbors.len(), 1);
        let entry = assert_some!(parent.neighbors.find_by_ieee(&ORIGIN_IEEE));
        assert_eq!(entry.relationship, Relationship::UnauthenticatedChild);
        assert_eq!(parent.known_child_by_ieee(&ORIGIN_IEEE), Some(ORIGIN));
    }

    #[test]
    #[cfg(feature = "router")]
    fn repeated_association_requires_fresh_network_key_proof() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
        assert!(parent.authorize_child(child));
        assert!(parent.indirect.enqueue(child, &[0xAA], 0));
        assert_ok!(parent.routing.update_route(child, child, 1));
        parent.security_mut().commit_frame_counter_for_key(&ORIGIN_IEEE, 0, 100);
        assert!(!parent.security().check_frame_counter_for_key(&ORIGIN_IEEE, 0, 0));

        assert_eq!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()), Ok(child));
        assert!(!parent.child_is_authorized(&ORIGIN_IEEE));
        assert!(!parent.indirect.has_pending(child));
        assert!(parent.routing.get_entry(child).is_none());
        assert!(parent.security().check_frame_counter_for_key(&ORIGIN_IEEE, 0, 0));
    }

    #[test]
    #[cfg(feature = "router")]
    fn announced_sibling_can_perform_a_secured_rejoin() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);

        assert_eq!(parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, capability.to_byte(), true), Ok(ORIGIN));
        assert_eq!(parent.neighbors.len(), 1);
        let entry = assert_some!(parent.neighbors.find_by_ieee(&ORIGIN_IEEE));
        assert_eq!(entry.relationship, Relationship::Child);
    }

    #[test]
    #[cfg(feature = "router")]
    fn unsecured_child_rejoin_clears_stale_replay_state() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
        parent.security_mut().commit_frame_counter_for_key(&ORIGIN_IEEE, 0, 100);

        assert_eq!(parent.handle_child_rejoin(child, ORIGIN_IEEE, capability.to_byte(), false), Ok(child));
        assert!(parent.security().check_frame_counter_for_key(&ORIGIN_IEEE, 0, 0));
    }

    #[test]
    #[cfg(feature = "router")]
    fn secured_child_rejoin_preserves_authenticated_replay_state() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        parent.security_mut().commit_frame_counter_for_key(&ORIGIN_IEEE, 0, 100);

        assert_eq!(parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, capability.to_byte(), true), Ok(ORIGIN));
        assert!(!parent.security().check_frame_counter_for_key(&ORIGIN_IEEE, 0, 1));
    }

    #[test]
    #[cfg(feature = "router")]
    fn rejected_sleepy_rejoin_cannot_clear_another_childs_queue() {
        const VICTIM_IEEE: [u8; 8] = [0xEE; 8];
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, VICTIM_IEEE);
        let victim = assert_some!(parent.neighbors.find_by_short_mut(ORIGIN));
        victim.relationship = Relationship::Child;
        victim.rx_on_when_idle = false;
        let queued = encode(&frame(NwkFrameType::Data, OUR_ADDR, ORIGIN), &[0xAA, 0xBB]);
        assert!(parent.indirect.enqueue(ORIGIN, &queued, 0));

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, ShortAddress::new(0xFFFF), 0x02, false, false,)),
            Ok(RejoinResponseDelivery::Direct)
        );
        assert_eq!(assert_some!(parent.indirect.peek(ORIGIN)).as_slice(), queued.as_slice());

        let outcome = assert_ok!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            "the victim's queued frame is still deliverable"
        );
        assert_eq!(outcome, ChildPollOutcome::Delivered {
            child:        ORIGIN,
            more_pending: false,
            kind:         IndirectFrameKind::Data,
        });
        assert_eq!(assert_some!(parent.mac.tx_history().get(1)).payload.as_slice(), queued.as_slice());
    }

    /// A device that polls but is no child of ours (dropped without a
    /// Leave) gets a NWK Leave (request, rejoin) at its next poll; at most
    /// one per source per 30 s.
    #[test]
    #[cfg(feature = "router")]
    fn a_stray_poller_gets_one_leave_with_rejoin_at_its_next_poll() {
        use crate::stray_poll::STRAY_POLL_LEAVE_INTERVAL_US;
        let mut parent = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        let stray = MacAddress::Short(PAN, ORIGIN);
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(stray))), ChildPollOutcome::UnknownChild);
        assert_eq!(parent.indirect.pending_count(ORIGIN), 1, "a Leave waits for the next poll");
        assert!(parent.mac.indirect_pending_history().contains(&(stray, true)), "Frame Pending armed");
        assert_eq!(parent.counters().stray_poll_leaves, 1);

        let delivered = assert_ok!(block_on(parent.service_child_data_request(stray)));
        assert_eq!(delivered, ChildPollOutcome::Delivered {
            child:        ORIGIN,
            more_pending: false,
            kind:         IndirectFrameKind::Leave,
        });
        let sent = assert_some!(parent.mac.tx_history().last()).payload.as_slice().to_vec();
        let (header, consumed) = assert_some!(NwkHeader::parse(&sent));
        assert_eq!((header.dst_addr, header.radius), (ORIGIN, 1));
        let command = assert_some!(sent.get(consumed..));
        assert_eq!(command.first(), Some(&u8::from(NwkCommandId::Leave)));
        let leave = assert_some!(LeaveCommand::parse(assert_some!(command.get(1..))));
        assert!(leave.request && leave.rejoin && !leave.remove_children, "request, rejoin: {leave:?}");

        // Within 30 s the next stray poll gets nothing more.
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(stray))), ChildPollOutcome::UnknownChild);
        assert_eq!(parent.indirect.pending_count(ORIGIN), 0);
        pass_time(&mut parent, STRAY_POLL_LEAVE_INTERVAL_US);
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(stray))), ChildPollOutcome::UnknownChild);
        assert_eq!(parent.indirect.pending_count(ORIGIN), 1, "30 s later, another");
        assert_eq!(parent.counters().stray_poll_leaves, 2);
    }

    /// The rate limit remembers the last 8 sources; a poll from another PAN
    /// or from our own address gets no Leave, and neither does a child.
    #[test]
    #[cfg(feature = "router")]
    fn stray_poll_leaves_are_limited_to_sources_of_our_pan() {
        use crate::stray_poll::MAX_STRAY_POLLERS;
        let mut parent = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        for index in 0..=MAX_STRAY_POLLERS {
            let source = ShortAddress::new(0x5100 + index.truncate::<u16>());
            let outcome = assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, source))));
            assert_eq!(outcome, ChildPollOutcome::UnknownChild);
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, source))));
            // The mock keeps a few Frame Pending changes only.
            parent.mac.clear_indirect_pending_history();
        }
        assert_eq!(parent.counters().stray_poll_leaves, u32::try_from(MAX_STRAY_POLLERS + 1).unwrap_or(0));
        // The first source was forgotten for the ninth: it gets another.
        let first = MacAddress::Short(PAN, ShortAddress::new(0x5100));
        assert_ok!(block_on(parent.service_child_data_request(first)));
        assert_eq!(parent.counters().stray_poll_leaves, u32::try_from(MAX_STRAY_POLLERS + 2).unwrap_or(0));

        let foreign = MacAddress::Short(PanId::new(PAN.get() ^ 1), ShortAddress::new(0x5200));
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(foreign))), ChildPollOutcome::UnknownChild);
        assert_eq!(parent.indirect.pending_count(ShortAddress::new(0x5200)), 0, "another PAN's device");

        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association([0xE5; 8], 0x80));
        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, child)))),
            ChildPollOutcome::NoData,
            "a child of ours polls as ever"
        );
        assert_eq!(parent.indirect.pending_count(child), 0);
    }

    /// A parent with an authorised sleepy end-device child (`0xE1..`) and an
    /// authorised end device with its receiver on (`0xE2..`).
    #[cfg(feature = "router")]
    fn parent_with_sleepy_and_awake_child() -> Option<(NwkLayer<mock::Mac>, ShortAddress, ShortAddress)> {
        let mut parent = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        parent.nib.permit_joining = true;
        let sleepy = parent.handle_child_association([0xE1; 8], 0x80).ok()?;
        let awake = parent.handle_child_association([0xE2; 8], 0x88).ok()?;
        (parent.authorize_child(sleepy) && parent.authorize_child(awake)).then_some(())?;
        parent.mac.clear_indirect_pending_history();
        Some((parent, sleepy, awake))
    }

    /// `EmberZNet` keeps a broadcast to all devices for the sleepy children
    /// and hands it out at their polls; so does this parent, for its own
    /// broadcast: once per child, a child with its receiver on gets none.
    #[test]
    #[cfg(feature = "router")]
    fn a_broadcast_to_all_devices_waits_for_the_sleepy_childs_poll() {
        let (mut parent, sleepy, awake) = assert_some!(parent_with_sleepy_and_awake_child());
        assert_ok!(block_on(parent.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x31], false, false)));
        let on_air = assert_some!(recorded_frame(&parent, 0));
        let sleepy_mac = MacAddress::Short(PAN, sleepy);
        assert!(parent.mac.indirect_pending_history().contains(&(sleepy_mac, true)), "Frame Pending armed");
        assert!(
            !parent.mac.indirect_pending_history().iter().any(|&(address, _)| address == MacAddress::Short(PAN, awake)),
            "a child with its receiver on heard it on air"
        );

        let delivered = assert_ok!(block_on(parent.service_child_data_request(sleepy_mac)));
        assert_eq!(delivered, ChildPollOutcome::Delivered {
            child:        sleepy,
            more_pending: false,
            kind:         IndirectFrameKind::Data,
        });
        let sent = assert_some!(parent.mac.tx_history().last());
        assert_eq!(tx_short_dst(sent), Some(sleepy), "the copy goes to the child");
        assert_eq!(sent.payload.as_slice(), on_air.as_slice(), "the broadcast as it went on air");
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(sleepy_mac, false)));

        let transmissions = parent.mac.tx_history().len();
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(sleepy_mac))), ChildPollOutcome::NoData);
        assert_eq!(parent.mac.tx_history().len(), transmissions, "one copy per child");
        let awake_poll = MacAddress::Short(PAN, awake);
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(awake_poll))), ChildPollOutcome::NoData);

        // A broadcast to the devices with their receiver on is not held.
        assert_ok!(block_on(parent.nlde_data_request(
            ShortAddress::BROADCAST_RX_ON_WHEN_IDLE,
            5,
            &[0x32],
            false,
            false
        )));
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(sleepy_mac))), ChildPollOutcome::NoData);
    }

    /// The held broadcast goes before the child's own frames; Frame Pending
    /// stays armed for them.
    #[test]
    #[cfg(feature = "router")]
    fn the_held_broadcast_goes_before_the_childs_own_frames() {
        let (mut parent, sleepy, _) = assert_some!(parent_with_sleepy_and_awake_child());
        let own = encode(&frame(NwkFrameType::Data, ShortAddress::COORDINATOR, sleepy), &[0x41]);
        assert_ok!(parent.enqueue_indirect_for_child(sleepy, &own));
        assert_ok!(block_on(parent.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x31], false, false)));
        let broadcast = assert_some!(recorded_frame(&parent, parent.mac.tx_history().len().saturating_sub(1)));
        assert_eq!(tx_short_dst(assert_some!(parent.mac.tx_history().last())), Some(ShortAddress::BROADCAST));

        let sleepy_mac = MacAddress::Short(PAN, sleepy);
        let first = assert_ok!(block_on(parent.service_child_data_request(sleepy_mac)));
        assert_eq!(first, ChildPollOutcome::Delivered {
            child:        sleepy,
            more_pending: true,
            kind:         IndirectFrameKind::Data,
        });
        assert_eq!(assert_some!(parent.mac.tx_history().last()).payload.as_slice(), broadcast.as_slice());
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(sleepy_mac, true)));
        assert_eq!(parent.indirect.pending_count(sleepy), 1, "its own frame still waits");

        let second = assert_ok!(block_on(parent.service_child_data_request(sleepy_mac)));
        assert_eq!(second, ChildPollOutcome::Delivered {
            child:        sleepy,
            more_pending: false,
            kind:         IndirectFrameKind::Data,
        });
        assert_eq!(assert_some!(parent.mac.tx_history().last()).payload.as_slice(), own.as_slice());
        assert_eq!(parent.indirect.pending_count(sleepy), 0);
    }

    /// The held broadcast expires after the indirect hold: a later poll gets
    /// nothing, and Frame Pending is cleared at the expiry.
    #[test]
    #[cfg(feature = "router")]
    fn the_held_broadcast_expires_after_the_indirect_hold() {
        let (mut parent, sleepy, _) = assert_some!(parent_with_sleepy_and_awake_child());
        assert_ok!(block_on(parent.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x31], false, false)));
        let hold_secs = parent.indirect_transmission_timeout_ms().div_ceil(1_000);
        pass_seconds(&mut parent, hold_secs.saturating_sub(1));
        assert!(parent.child_awaits_broadcast(sleepy), "still held within the hold");
        pass_seconds(&mut parent, 1);
        assert!(!parent.child_awaits_broadcast(sleepy), "expired");
        let sleepy_mac = MacAddress::Short(PAN, sleepy);
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(sleepy_mac, false)), "Frame Pending cleared");
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(sleepy_mac))), ChildPollOutcome::NoData);
    }

    /// A broadcast to all devices this router relays is held for its sleepy
    /// children too, as relayed (radius one less).
    #[test]
    #[cfg(feature = "router")]
    fn a_relayed_broadcast_to_all_devices_is_held_for_the_sleepy_children() {
        let (mut parent, sleepy, _) = assert_some!(parent_with_sleepy_and_awake_child());
        let incoming = broadcast_from(PEER, 0x23, 5);
        assert!(block_on(parent.process_incoming_nwk_frame_from(&incoming, 200, Some(PEER))).is_some());
        assert!(!parent.child_awaits_broadcast(sleepy), "held once it went on air, not before");
        send_scheduled_relays(&mut parent);
        let relayed = assert_some!(recorded_frame(&parent, 0));

        let sleepy_mac = MacAddress::Short(PAN, sleepy);
        assert!(matches!(
            assert_ok!(block_on(parent.service_child_data_request(sleepy_mac))),
            ChildPollOutcome::Delivered { kind: IndirectFrameKind::Data, child: _, more_pending: _ }
        ));
        let copy = assert_some!(recorded_frame(&parent, parent.mac.tx_history().len().saturating_sub(1)));
        assert_eq!(copy.as_slice(), relayed.as_slice());
        let (header, _) = assert_some!(NwkHeader::parse(&copy));
        assert_eq!((header.src_addr, header.seq_number, header.radius), (PEER, 0x23, 4));
    }

    /// On a secured network the copy is secured afresh, under a new frame
    /// counter of this parent, like any indirect frame; leaving drops it.
    #[test]
    #[cfg(feature = "router")]
    fn the_held_broadcast_is_secured_afresh_and_dropped_at_a_reset() {
        let mut parent = secured_node(DeviceType::Coordinator, ShortAddress::COORDINATOR, [0xC0; 8]);
        parent.nib.permit_joining = true;
        let sleepy = assert_ok!(parent.handle_child_association([0xE1; 8], 0x80));
        assert!(parent.authorize_child(sleepy));
        assert_ok!(block_on(parent.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x31], true, false)));
        let on_air = assert_some!(recorded_frame(&parent, 0));
        let counter_of = |bytes: &[u8]| -> Option<u32> {
            let (_, header_len) = NwkHeader::parse(bytes)?;
            Some(bytes.get(header_len..).and_then(NwkSecurityHeader::parse)?.0.frame_counter)
        };

        let sleepy_mac = MacAddress::Short(PAN, sleepy);
        assert_ok!(block_on(parent.service_child_data_request(sleepy_mac)));
        let copy = assert_some!(recorded_frame(&parent, parent.mac.tx_history().len().saturating_sub(1)));
        assert!(assert_some!(counter_of(&copy)) > assert_some!(counter_of(&on_air)), "a fresh frame counter");
        assert_eq!(copy.len(), on_air.len());

        assert_ok!(block_on(parent.nlde_data_request(ShortAddress::BROADCAST, 5, &[0x32], true, false)));
        assert!(parent.child_awaits_broadcast(sleepy));
        assert_ok!(parent.nlme_reset(false));
        assert!(parent.held_broadcast.is_none(), "a reset drops it");
    }

    /// `secs` seconds pass for `parent`: its clock moves on and its router
    /// maintenance runs.
    #[cfg(feature = "router")]
    fn pass_seconds(parent: &mut NwkLayer<mock::Mac>, secs: u16) {
        use zigbee_mac::PlatformServices as _;

        block_on(parent.mac.delay_micros(u32::from(secs).saturating_mul(1_000_000)));
        parent.tick_router_maintenance(secs);
    }

    /// One second of `parent`'s maintenance: its clock moves on a second
    /// and its indirect queue ages; the children that lost a frame.
    #[cfg(feature = "adaptive-indirect")]
    fn age_one_second(parent: &mut NwkLayer<mock::Mac>) -> heapless::Vec<ShortAddress, { MAX_INDIRECT }> {
        use zigbee_mac::PlatformServices as _;

        block_on(parent.mac.delay_micros(1_000_000));
        let now_us = parent.mac.monotonic_micros();
        parent.indirect.age(now_us)
    }

    /// `adaptive-indirect`: a child that long-polls every 30 s finds a frame
    /// queued right after its poll still waiting at the next one (the
    /// default 7.68 s lifetime would have dropped it), and an unretrieved
    /// frame is still released once the learned hold has passed.
    #[test]
    #[cfg(feature = "adaptive-indirect")]
    fn a_long_polling_child_keeps_its_frame_until_the_next_poll() {
        use zigbee_mac::PlatformServices as _;

        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        let child = assert_some!(parent.neighbors.find_by_short_mut(ORIGIN));
        child.relationship = Relationship::Child;
        child.rx_on_when_idle = false;
        let poll =
            |nwk: &mut NwkLayer<mock::Mac>| block_on(nwk.service_child_data_request(MacAddress::Short(PAN, ORIGIN)));
        assert_eq!(parent.sleepy_child_hold_ms(ORIGIN), Some(u32::from(DEFAULT_HOLD_MS)));
        assert_eq!(parent.sleepy_child_hold_ms(OUR_ADDR), None);
        assert_eq!(poll(&mut parent), Ok(ChildPollOutcome::NoData));
        block_on(parent.mac.delay_micros(30_000_000));
        assert_eq!(poll(&mut parent), Ok(ChildPollOutcome::NoData));
        assert_eq!(parent.sleepy_child_hold_ms(ORIGIN), Some(38_000));

        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xAA], false, false)));
        for _ in 0_i32..30_i32 {
            assert!(age_one_second(&mut parent).is_empty());
        }
        assert_eq!(
            poll(&mut parent),
            Ok(ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::Data,
            })
        );

        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xBB], false, false)));
        for _ in 0_i32..37_i32 {
            assert!(age_one_second(&mut parent).is_empty());
        }
        assert_eq!(age_one_second(&mut parent).as_slice(), &[ORIGIN]);
        assert!(!parent.indirect.has_pending(ORIGIN));
    }

    /// `adaptive-indirect` after a parent reboot: nothing is known of a
    /// restored sleepy child's polling, so its frames are held up to its End
    /// Device Timeout (capped at 64 s) until it is heard to long-poll again.
    /// A frame queued right after the restore (an NCP host's Leave, say)
    /// waits for the child's 30 s poll instead of expiring after 7.68 s.
    #[test]
    #[cfg(feature = "adaptive-indirect")]
    fn a_restored_sleepy_child_keeps_its_frame_until_its_next_long_poll() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 14));
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, true, true, true, 8));
        assert_eq!(parent.sleepy_child_hold_ms(ORIGIN), Some(u32::from(MAX_HOLD_SECS) * 1_000));
        assert_eq!(parent.sleepy_child_hold_ms(RESTORED_CHILD), None, "rx-on");
        // A short End Device Timeout bounds the seed (enum 0 = 10 s).
        assert!(parent.restore_child([0x5A; 8], ShortAddress::new(0x0501), false, true, false, 0));
        assert_eq!(parent.sleepy_child_hold_ms(ShortAddress::new(0x0501)), Some(10_000));

        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xAA], false, false)));
        for _ in 0_i32..30_i32 {
            assert!(age_one_second(&mut parent).is_empty());
        }
        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::Data,
            }
        );
    }

    /// A frame queued after the parent's auto-ACK told the polling child "no
    /// data" (Frame Pending = 0) is not sent in reply to that poll — the
    /// child has turned its receiver off, its radio would acknowledge the
    /// frame and its stack drop it (an ESP32-C6 lost its first Confirm-Key
    /// and every End Device Timeout Response this way). It goes out at the
    /// next poll, whose ACK carries Frame Pending.
    #[test]
    #[cfg(feature = "router")]
    fn a_poll_acked_without_frame_pending_leaves_the_frame_for_the_next_poll() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        let child = assert_some!(parent.neighbors.find_by_short_mut(ORIGIN));
        child.relationship = Relationship::Child;
        child.rx_on_when_idle = false;
        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xAA], false, false)));

        let stale_poll = ChildPoll {
            source: MacAddress::Short(PAN, ORIGIN),
            acked_without_frame_pending: true,
            ack_frame_pending: Some(false),
        };
        assert_eq!(assert_ok!(block_on(parent.service_child_data_request(stale_poll))), ChildPollOutcome::NoData);
        assert!(parent.mac.tx_history().is_empty());
        assert!(parent.indirect.has_pending(ORIGIN));
        assert_ne!(
            parent.mac.indirect_pending_history().last(),
            Some(&(MacAddress::Short(PAN, ORIGIN), false)),
            "Frame Pending stays armed for the next poll"
        );

        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::Data,
            }
        );
        assert_eq!(assert_some!(tx_frame(assert_some!(parent.mac.tx_history().first()))).1, 0xAA);
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_delivery_advertises_each_additional_queued_frame() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        let child = assert_some!(parent.neighbors.find_by_short_mut(ORIGIN));
        child.relationship = Relationship::Child;
        child.rx_on_when_idle = false;
        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xAA], false, false)));
        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xBB], false, false)));

        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: true,
                kind:         IndirectFrameKind::Data,
            }
        );
        assert_eq!(assert_some!(tx_frame(assert_some!(parent.mac.tx_history().first()))).1, 0xAA);
        assert!(assert_some!(parent.mac.tx_history().first()).frame_pending);

        assert_eq!(
            assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN)))),
            ChildPollOutcome::Delivered {
                child:        ORIGIN,
                more_pending: false,
                kind:         IndirectFrameKind::Data,
            }
        );
        assert_eq!(assert_some!(tx_frame(assert_some!(parent.mac.tx_history().get(1)))).1, 0xBB);
        assert!(!assert_some!(parent.mac.tx_history().get(1)).frame_pending);
    }

    #[test]
    #[cfg(feature = "router")]
    fn secured_rejoin_response_matches_the_requests_security_state() {
        let capability =
            CapabilityInfo::new().with_rx_on_when_idle(true).with_security_capable(true).with_allocate_address(true);
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let assigned = assert_ok!(parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, capability.to_byte(), true));

        assert_eq!(
            block_on(parent.send_rejoin_response(ORIGIN, ORIGIN_IEEE, assigned, 0, true, true,)),
            Ok(RejoinResponseDelivery::Direct)
        );
        let recorded = assert_some!(recorded_frame(&parent, 0));
        let (header, _, payload) = assert_some!(decrypt_recorded(&recorded));
        assert!(header.frame_control.security());
        assert_eq!(header.dst_addr, ORIGIN);
        assert_eq!(header.dst_ieee, Some(ORIGIN_IEEE));
        assert!(header.frame_control.src_ieee_present());
        assert_eq!(header.src_ieee, Some(RELAY_IEEE));
        assert_eq!(header.radius, 1);
        assert_eq!(payload.as_slice(), &[
            u8::from(NwkCommandId::RejoinResponse),
            assigned.get().truncate::<u8>(),
            (assigned.get() >> 8_u32).truncate::<u8>(),
            0,
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn matching_nwk_security_proof_authorizes_a_provisional_child() {
        let capability =
            CapabilityInfo::new().with_rx_on_when_idle(true).with_security_capable(true).with_allocate_address(true);
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
        assert!(!parent.child_is_authorized(&ORIGIN_IEEE));

        let unsecured = encode(&frame(NwkFrameType::Data, child, OUR_ADDR), &[0x55]);
        assert!(block_on(parent.process_incoming_nwk_frame_from(&unsecured, 42, Some(child),)).is_none());
        assert!(!parent.child_is_authorized(&ORIGIN_IEEE));

        let mut sender = secured_node(DeviceType::EndDevice, child, ORIGIN_IEEE);
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Data))
                .with_protocol_version(0x02)
                .with_security(true)
                .with_end_device_initiator(true),
            dst_addr:          OUR_ADDR,
            src_addr:          child,
            radius:            1,
            seq_number:        1,
            dst_ieee:          None,
            src_ieee:          None,
            multicast_control: None,
            source_route:      None,
        };
        let mut frame = [0_u8; 128];
        let len = assert_ok!(sender.build_nwk_frame(&header, &[0xAA], &mut frame));

        assert!(matches!(
            block_on(parent.process_incoming_nwk_frame_from(assert_some!(frame.get(..len)), 42, Some(child),)),
            Some(NwkIndication::Owned(_))
        ));
        assert!(parent.child_is_authorized(&ORIGIN_IEEE));
    }

    #[test]
    #[cfg(feature = "router")]
    fn unauthenticated_child_timeout_clears_routes_and_pending_data() {
        let capability = CapabilityInfo::new().with_security_capable(true).with_allocate_address(true);
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        parent.nib.permit_joining = true;
        let child = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
        assert_ok!(parent.routing.update_route(child, child, 1));
        assert_ok!(parent.enqueue_indirect_for_child(child, &[0xAA]));

        parent.tick_router_maintenance(10);

        assert_eq!(parent.known_child_by_ieee(&ORIGIN_IEEE), None);
        assert!(!parent.indirect_queue().has_pending(child));
        assert!(parent.routing.get_entry(child).is_none());
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, child), false)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unauthenticated_child_announced_elsewhere_is_dropped_at_once() {
        // STM32WB55 field case: the joiner missed our late imm-ACKs, joined
        // through another parent and announced itself there, while its MAC
        // had still acknowledged our Association Response. The provisional
        // child under our address must not linger for the timeout.
        for rx_on_when_idle in [true, false] {
            let capability = CapabilityInfo::new()
                .with_device_type_ffd(rx_on_when_idle)
                .with_mains_powered(rx_on_when_idle)
                .with_rx_on_when_idle(rx_on_when_idle)
                .with_security_capable(true)
                .with_allocate_address(true);
            let mut parent = node(DeviceType::Router, OUR_ADDR);
            parent.nib.permit_joining = true;
            let stale = assert_ok!(parent.handle_child_association(ORIGIN_IEEE, capability.to_byte()));
            assert_ok!(parent.routing.update_route(stale, stale, 1));
            assert_ok!(parent.routing.update_route(FAR, stale, 2));
            if !rx_on_when_idle {
                assert_ok!(parent.enqueue_indirect_for_child(stale, &[0xAA]));
            }
            let elsewhere = ShortAddress::new(if stale.get() == 0x4321 { 0x4322 } else { 0x4321 });

            parent.note_announced_address(elsewhere, ORIGIN_IEEE);

            assert_eq!(parent.known_child_by_ieee(&ORIGIN_IEEE), None);
            assert!(parent.neighbors.find_by_short(stale).is_none());
            assert!(!parent.indirect_queue().has_pending(stale));
            assert!(parent.routing.get_entry(stale).is_none());
            assert_eq!(parent.routing.next_hop(FAR), None);
            assert_eq!(parent.find_short_by_ieee(&ORIGIN_IEEE), Some(elsewhere));
            assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, stale), false)));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn stochastic_child_addresses_are_always_allocated_unicast_values() {
        let mut parent = node(DeviceType::Router, OUR_ADDR);
        for seed in 0..=u16::MAX {
            let ieee = [seed.truncate::<u8>(), (seed >> 8_u32).truncate::<u8>(), 1, 2, 3, 4, 5, 6];
            let address = parent.assign_child_address(&ieee);
            assert!((0x0001..=0xFFF7).contains(&address.get()), "assigned reserved address 0x{:04X}", address.get());
        }
    }

    // ── R22 End Device Timeout Request server ────────────────

    /// The exact bytes a child puts on air for an End Device Timeout Request
    /// (0x0B), produced by the real transmit path of a secured node standing
    /// in for the child rather than a hand-rolled encoder.
    #[cfg(feature = "router")]
    fn ed_timeout_request_on_air(
        dst: ShortAddress,
        secured: bool,
        header_ieee: IeeeAddress,
        security_ieee: IeeeAddress,
        requested_timeout: u8,
        ed_config: u8,
    ) -> Option<Vec<u8, 128>> {
        let mut child = secured_node(DeviceType::EndDevice, ORIGIN, security_ieee);
        let header = NwkHeader {
            frame_control:     NwkFrameControl::new()
                .with_frame_type(u8::from(NwkFrameType::Command))
                .with_protocol_version(0x02)
                .with_security(secured)
                .with_src_ieee_present(true),
            dst_addr:          dst,
            src_addr:          ORIGIN,
            radius:            1,
            seq_number:        0x33,
            dst_ieee:          None,
            src_ieee:          Some(header_ieee),
            multicast_control: None,
            source_route:      None,
        };
        let mut frame = [0_u8; 128];
        let len = child
            .build_nwk_frame(
                &header,
                &[u8::from(NwkCommandId::EdTimeoutRequest), requested_timeout, ed_config],
                &mut frame,
            )
            .ok()?;
        Vec::from_slice(frame.get(..len)?).ok()
    }

    #[cfg(feature = "router")]
    fn sleepy_end_device_capability() -> CapabilityInfo {
        CapabilityInfo::new().with_security_capable(true).with_allocate_address(true)
    }

    /// A router parent that already holds `ORIGIN_IEEE` at `ORIGIN` as a
    /// secured, authenticated sleepy end-device child.
    #[cfg(feature = "router")]
    fn parent_with_sleepy_child() -> NwkLayer<mock::Mac> {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        parent.nib.permit_joining = true;
        assert_eq!(
            parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, sleepy_end_device_capability().to_byte(), true),
            Ok(ORIGIN),
            "the child is admitted at the requested address, which is free"
        );
        parent
    }

    #[test]
    #[cfg(feature = "router")]
    fn tagged_key_forwarding_waits_for_activation_commit_and_retries_with_fresh_counters() {
        let mut parent = parent_with_sleepy_child();
        assert_ok!(block_on(parent.send_network_key_update_to_child(ORIGIN, &[0xCA, 0xFE], KEY_SEQ + 1)));
        let kind = IndirectFrameKind::NetworkKeyUpdate(KEY_SEQ + 1);
        assert!(parent.has_pending_indirect_kind(ORIGIN, kind));
        assert!(parent.mac.tx_history().is_empty());
        assert!(parent.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let incoming = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
            &[0x01],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        parent.set_lifecycle_persistence_enabled(true);
        assert!(block_on(parent.process_incoming_nwk_frame(&incoming, 42)).is_some());
        assert_eq!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            Err(MacError::SecurityError)
        );
        assert!(parent.has_pending_indirect_kind(ORIGIN, kind));
        assert!(parent.mac.tx_history().is_empty());
        block_on(parent.complete_lifecycle_persistence());
        parent.mac.set_tx_failures(1);
        assert_some!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))).err());
        assert!(parent.has_pending_indirect_kind(ORIGIN, kind));
        let next_counter = parent.nib.outgoing_frame_counter;
        assert_eq!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            Ok(ChildPollOutcome::Delivered { child: ORIGIN, more_pending: false, kind })
        );
        let transmitted = assert_some!(recorded_frame(&parent, parent.mac.tx_history().len() - 1));
        let (header, aux, payload) = assert_some!(decrypt_recorded_with_key(&transmitted, &[0x42; 16]));
        assert_eq!(header.src_addr, OUR_ADDR);
        assert_eq!(header.dst_addr, ORIGIN);
        assert_eq!(aux.source_address, RELAY_IEEE);
        assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
        assert_eq!(aux.frame_counter, next_counter);
        assert_eq!(payload.as_slice(), &[0xCA, 0xFE]);
        assert!(!parent.has_pending_indirect_kind(ORIGIN, kind));
    }

    #[test]
    #[cfg(feature = "router")]
    fn tagged_key_forwarding_rejects_provisional_children_without_consuming_counters() {
        let mut parent = parent_with_sleepy_child();
        assert_some!(parent.neighbors.find_by_short_mut(ORIGIN)).relationship = Relationship::UnauthenticatedChild;
        let counter = parent.nib.outgoing_frame_counter;
        assert_eq!(
            block_on(parent.send_network_key_update_to_child(ORIGIN, &[0xCA], KEY_SEQ + 1)).err(),
            Some(NwkStatus::UnknownDevice)
        );
        assert_eq!(parent.nib.outgoing_frame_counter, counter);
        assert!(!parent.indirect_queue().has_pending(ORIGIN));
        assert!(parent.mac.tx_history().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_counter_exhaustion_never_sends_queued_ciphertext() {
        let mut parent = parent_with_sleepy_child();
        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xCA], true, false)));
        let next = parent.nib.outgoing_frame_counter;
        assert!(parent.nib.set_frame_counter_reservation(next, next));
        assert_eq!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            Err(MacError::SecurityError)
        );
        assert!(parent.indirect_queue().has_pending(ORIGIN));
        assert!(parent.mac.tx_history().is_empty());
        assert!(parent.nib.set_frame_counter_reservation(next, next + 1));
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        assert_eq!(assert_some!(decrypt_recorded(&assert_some!(recorded_frame(&parent, 0)))).1.frame_counter, next);
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_dequeue_resecures_previous_key_with_current_reserved_counter() {
        for (previous, current) in [(KEY_SEQ, KEY_SEQ + 1), (255, 0)] {
            let mut parent = parent_with_sleepy_child();
            parent.security.set_network_key(NETWORK_KEY, previous);
            parent.nib.active_key_seq_number = previous;
            assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 5, &[0xCA, 0xFE], true, false)));
            let queued = assert_some!(parent.indirect.peek(ORIGIN));
            let (_, header_len) = assert_some!(NwkHeader::parse(queued.as_slice()));
            let (_, old_aux, _) = assert_some!(decrypt_recorded(queued.as_slice()));
            assert_eq!(old_aux.key_seq_number, previous);
            assert!(parent.mac.tx_history().is_empty());

            // A failed attempt before rotation must not pin the next poll
            // to old ciphertext or reuse that attempt's reserved counter.
            parent.security.commit_frame_counter_for_key(&RELAY_IEEE, previous, u32::MAX - 1);
            parent.mac.set_tx_failures(1);
            assert_eq!(
                block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
                Err(MacError::NoAck)
            );
            assert_eq!(parent.nib.outgoing_frame_counter, old_aux.frame_counter + 2);
            assert_eq!(assert_some!(parent.indirect.peek(ORIGIN)).as_slice(), queued.as_slice());
            assert!(parent.mac.tx_history().is_empty());

            assert!(parent.security.stage_network_key([0x42; 16], current));
            assert!(parent.switch_active_network_key(current));
            assert!(parent.nib.set_frame_counter_reservation(RESERVED_FLOOR, RESERVED_FLOOR + 2));
            assert_eq!(
                block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
                Ok(ChildPollOutcome::Delivered {
                    child:        ORIGIN,
                    more_pending: false,
                    kind:         IndirectFrameKind::Data,
                })
            );

            let transmitted = assert_some!(recorded_frame(&parent, 0));
            let (_, aux, payload) = assert_some!(decrypt_recorded_with_key(&transmitted, &[0x42; 16]));
            assert_eq!(assert_some!(transmitted.get(..header_len)), assert_some!(queued.as_slice().get(..header_len)));
            assert_eq!(aux.source_address, RELAY_IEEE);
            assert_eq!(aux.key_seq_number, current);
            assert_eq!(aux.frame_counter, RESERVED_FLOOR);
            assert_eq!(payload.as_slice(), &[0xCA, 0xFE]);
            assert_eq!(parent.nib.outgoing_frame_counter, RESERVED_FLOOR + 1);
            assert!(!parent.indirect.has_pending(ORIGIN));
            assert_eq!(assert_some!(parent.security.secondary_key()).seq_number, previous);
            assert_eq!(parent.rx_security_stats().secured_frames, 0);
            assert!(parent.security.check_frame_counter_for_key(&RELAY_IEEE, current, 0));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_activation_abort_keeps_queue_and_replay_uncommitted_until_retry() {
        let mut parent = parent_with_sleepy_child();
        assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xCA], true, false)));
        let queued = assert_some!(parent.indirect.peek(ORIGIN));
        let outgoing = parent.nib.outgoing_frame_counter;
        assert!(parent.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        let incoming = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Data, ORIGIN, OUR_ADDR),
            &[0x01],
            [0x42; 16],
            KEY_SEQ + 1,
            10
        ));
        parent.set_lifecycle_persistence_enabled(true);
        assert!(block_on(parent.process_incoming_nwk_frame(&incoming, 42)).is_some());
        assert_eq!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            Err(MacError::SecurityError)
        );
        parent.abort_lifecycle_persistence();
        block_on(parent.complete_lifecycle_persistence());
        // Neither an empty completion, a duplicate Switch-Key, nor toggling
        // the NIB policy flag may expose previously encrypted queued traffic.
        assert!(parent.switch_active_network_key(KEY_SEQ + 1));
        parent.nib.security_enabled = false;
        assert_eq!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            Err(MacError::SecurityError)
        );
        assert_eq!(assert_some!(parent.indirect.peek(ORIGIN)).as_slice(), queued.as_slice());
        assert!(parent.mac.tx_history().is_empty());
        assert_eq!(parent.nib.outgoing_frame_counter, outgoing);
        assert!(parent.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));

        parent.nib.security_enabled = true;
        parent.set_lifecycle_persistence_enabled(true);
        assert!(block_on(parent.process_incoming_nwk_frame(&incoming, 42)).is_some());
        block_on(parent.complete_lifecycle_persistence());
        assert!(!parent.security.check_frame_counter_for_key(&ORIGIN_IEEE, KEY_SEQ + 1, 10));
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        let (_, aux, payload) =
            assert_some!(decrypt_recorded_with_key(&assert_some!(recorded_frame(&parent, 0)), &[0x42; 16]));
        assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
        assert_eq!(aux.frame_counter, outgoing);
        assert_eq!(payload.as_slice(), &[0xCA]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_refresh_failures_never_send_or_consume_queued_transaction() {
        for fault in 0_i32..5_i32 {
            let mut parent = parent_with_sleepy_child();
            assert_ok!(block_on(parent.nlde_data_request(ORIGIN, 1, &[0xCA], true, false)));
            let mut queued: Vec<u8, MAX_NWK_FRAME> =
                assert_ok!(Vec::from_slice(assert_some!(parent.indirect.peek(ORIGIN)).as_slice()));
            let outgoing = parent.nib.outgoing_frame_counter;
            assert!(parent.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
            assert!(parent.switch_active_network_key(KEY_SEQ + 1));
            match fault {
                0_i32 => *assert_some!(queued.last_mut()) ^= 0x80, // Corrupt MIC.
                1_i32 => {
                    // Next update evicts the retained old decrypting key.
                    assert!(parent.security.stage_network_key([0x63; 16], KEY_SEQ + 2));
                },
                2_i32 => {
                    parent.security.clear_network_keys();
                    parent.nib.security_enabled = false;
                },
                3_i32 => parent.nib.active_key_seq_number = KEY_SEQ, // Inconsistent key/NIB.
                _ => queued.truncate(7),                             // Malformed NWK header.
            }
            assert_some!(parent.indirect.complete_one(ORIGIN));
            assert_ok!(parent.enqueue_indirect_for_child(ORIGIN, &queued));
            assert_eq!(
                block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
                Err(MacError::SecurityError),
                "fault {fault}"
            );
            assert_eq!(assert_some!(parent.indirect.peek(ORIGIN)).as_slice(), queued.as_slice());
            assert_eq!(parent.nib.outgoing_frame_counter, outgoing);
            assert!(parent.mac.tx_history().is_empty());
            assert_eq!(parent.rx_security_stats().secured_frames, 0);
            assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, ORIGIN), true)));
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn indirect_refresh_preserves_extended_header_source_route_and_payload() {
        let mut parent = parent_with_sleepy_child();
        let mut header = frame(NwkFrameType::Data, FAR, ORIGIN);
        header.frame_control = header.frame_control.with_security(true);
        header.frame_control = header.frame_control.with_src_ieee_present(true);
        header.frame_control = header.frame_control.with_dst_ieee_present(true);
        header.frame_control = header.frame_control.with_source_route(true);
        header.src_ieee = Some(DEST_IEEE);
        header.dst_ieee = Some(ORIGIN_IEEE);
        header.source_route = Some(SourceRoute {
            relay_count: 16,
            relay_index: 0,
            relay_list:  assert_ok!(Vec::from_slice(&[OUR_ADDR; 16])),
        });
        let mut queued = [0; MAX_NWK_FRAME];
        let len = assert_ok!(parent.build_nwk_frame(&header, &[0xCA; 32], &mut queued));
        let (_, header_len) = assert_some!(NwkHeader::parse(assert_some!(queued.get(..len))));
        assert_ok!(parent.enqueue_indirect_for_child(ORIGIN, assert_some!(queued.get(..len))));
        assert!(parent.security.stage_network_key([0x42; 16], KEY_SEQ + 1));
        assert!(parent.switch_active_network_key(KEY_SEQ + 1));
        // An already-secured transaction stays secured even if the policy
        // flag changes after it was enqueued.
        parent.nib.security_enabled = false;
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        let transmitted = assert_some!(recorded_frame(&parent, 0));
        assert_eq!(assert_some!(transmitted.get(..header_len)), assert_some!(queued.get(..header_len)));
        let (_, aux, payload) = assert_some!(decrypt_recorded_with_key(&transmitted, &[0x42; 16]));
        assert_eq!(aux.key_seq_number, KEY_SEQ + 1);
        assert_eq!(aux.source_address, RELAY_IEEE);
        assert_eq!(payload.as_slice(), &[0xCA; 32]);
    }

    /// Decrypt a recorded secured NWK command back to its plaintext body.
    #[cfg(feature = "router")]
    fn decrypted_command_body(frame: &[u8]) -> Option<Vec<u8, MAX_NWK_FRAME>> {
        decrypt_recorded(frame).map(|(_, _, body)| body)
    }

    #[cfg(feature = "router")]
    fn assert_ed_request_refused(parent: &mut NwkLayer<mock::Mac>, frame: &[u8]) {
        assert!(block_on(parent.process_incoming_nwk_frame_from(frame, 42, Some(ORIGIN))).is_none());
        assert_eq!(parent.take_command_outcome(), None);
        assert!(parent.mac.tx_history().is_empty(), "a refused request must never draw a response");
    }

    #[test]
    #[cfg(feature = "router")]
    fn ed_timeout_request_from_an_authenticated_child_is_accepted_and_answered_indirectly() {
        let mut parent = parent_with_sleepy_child();
        let request = assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, ORIGIN_IEEE, ORIGIN_IEEE, 14, 0));

        assert!(block_on(parent.process_incoming_nwk_frame_from(&request, 42, Some(ORIGIN))).is_none());
        assert_eq!(
            parent.take_command_outcome(),
            Some(NwkCommandOutcome::EndDeviceTimeoutRequest {
                src:               ORIGIN,
                ieee:              ORIGIN_IEEE,
                requested_timeout: 14,
            })
        );

        assert_ok!(
            block_on(parent.respond_to_end_device_timeout_request(ORIGIN, ORIGIN_IEEE, 14)),
            "the response is queued"
        );

        // The accepted timeout is recorded and the deadline re-armed to it.
        let entry = assert_some!(parent.neighbor_table().find_by_short(ORIGIN));
        assert_eq!(entry.end_device_timeout, 14);
        assert_eq!(entry.keepalive_remaining_secs, assert_some!(ed_timeout_enum_to_seconds(14)));

        // A sleepy child receives the response indirectly on its next poll,
        // through the parent queue with Frame Pending armed.
        assert!(parent.indirect_queue().has_pending(ORIGIN));
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, ORIGIN), true)));
        parent.mac.clear_tx_history();
        let outcome = assert_ok!(
            block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))),
            "the poll delivers the response"
        );
        assert!(matches!(outcome, ChildPollOutcome::Delivered { child: _, kind: _, more_pending: _ }));

        let record = assert_some!(parent.mac.tx_history().first());
        assert!(record.indirect, "a sleepy child response is indirect");
        let (header, _) = assert_some!(NwkHeader::parse(record.payload.as_slice()), "the response parses");
        assert_eq!(header.dst_addr, ORIGIN);
        assert_eq!(header.dst_ieee, Some(ORIGIN_IEEE));
        // R22 §3.4.12.2: the issuing parent's IEEE address is mandatory.
        assert!(header.frame_control.src_ieee_present());
        assert_eq!(header.src_ieee, Some(parent.nib.ieee_address));
        assert_eq!(assert_some!(decrypted_command_body(record.payload.as_slice())).as_slice(), &[
            u8::from(NwkCommandId::EdTimeoutResponse),
            ED_TIMEOUT_STATUS_SUCCESS,
            PARENT_INFO_MASK,
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn ed_timeout_request_rejects_reserved_byte_and_undefined_enum() {
        // A fresh parent per frame keeps each request at frame counter zero
        // without tripping the replay filter.
        let mut reserved = parent_with_sleepy_child();
        assert_ed_request_refused(
            &mut reserved,
            &assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, ORIGIN_IEEE, ORIGIN_IEEE, 8, 0x01)),
        );

        let mut undefined = parent_with_sleepy_child();
        assert_ed_request_refused(
            &mut undefined,
            &assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, ORIGIN_IEEE, ORIGIN_IEEE, 15, 0x00)),
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn ed_timeout_request_rejects_a_spoofed_source_identity() {
        // The auxiliary-header (authenticated) IEEE is the child's, but the
        // NWK header claims a different one.
        let mut parent = parent_with_sleepy_child();
        assert_ed_request_refused(
            &mut parent,
            &assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, DEST_IEEE, ORIGIN_IEEE, 8, 0x00)),
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn ed_timeout_request_from_an_unknown_device_is_ignored() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert_ed_request_refused(
            &mut parent,
            &assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, ORIGIN_IEEE, ORIGIN_IEEE, 8, 0x00)),
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn ed_timeout_request_from_a_non_child_network_member_is_ignored() {
        // ORIGIN is a known, authenticated network member — but a sibling, not
        // a child of this parent. It must not be able to rewrite child state.
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        parent.update_neighbor_address(ORIGIN, ORIGIN_IEEE);
        assert_ed_request_refused(
            &mut parent,
            &assert_some!(ed_timeout_request_on_air(OUR_ADDR, true, ORIGIN_IEEE, ORIGIN_IEEE, 8, 0x00)),
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_unsupported_enum_is_refused_and_an_rx_on_child_is_answered_directly() {
        // rx-on end-device child at ORIGIN.
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        parent.nib.permit_joining = true;
        let capability = CapabilityInfo::new()
            .with_mains_powered(true)
            .with_rx_on_when_idle(true)
            .with_security_capable(true)
            .with_allocate_address(true);
        let assigned = assert_ok!(
            parent.handle_child_rejoin(ORIGIN, ORIGIN_IEEE, capability.to_byte(), true),
            "the child is admitted"
        );
        assert_eq!(assigned, ORIGIN);

        // A value outside 0..=14 exercises the deterministic INCORRECT_VALUE
        // fallback to the default enumeration.
        assert_ok!(
            block_on(parent.respond_to_end_device_timeout_request(ORIGIN, ORIGIN_IEEE, 15)),
            "the refusal is transmitted"
        );

        let entry = assert_some!(parent.neighbor_table().find_by_short(ORIGIN));
        assert_eq!(entry.end_device_timeout, ED_TIMEOUT_ENUM_DEFAULT);

        // rx-on child → a direct response, nothing queued indirectly.
        assert!(!parent.indirect_queue().has_pending(ORIGIN));
        let record = assert_some!(parent.mac.tx_history().first());
        assert!(!record.indirect, "an rx-on child response is direct");
        assert_eq!(assert_some!(decrypted_command_body(record.payload.as_slice())).as_slice(), &[
            u8::from(NwkCommandId::EdTimeoutResponse),
            ED_TIMEOUT_STATUS_INCORRECT_VALUE,
            PARENT_INFO_MASK,
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn respond_to_ed_timeout_request_rejects_an_evicted_child() {
        // If the child is gone by the async response step, no frame is sent.
        let mut parent = parent_with_sleepy_child();
        parent.remove_neighbor(ORIGIN);
        assert_eq!(
            block_on(parent.respond_to_end_device_timeout_request(ORIGIN, ORIGIN_IEEE, 8)),
            Err(NwkStatus::UnknownDevice)
        );
        assert!(parent.mac.tx_history().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_mac_poll_refreshes_an_end_device_child_deadline() {
        let mut parent = parent_with_sleepy_child();
        let window = assert_some!(ed_timeout_enum_to_seconds(ED_TIMEOUT_ENUM_DEFAULT)).truncate::<u16>();
        // Age almost to the deadline without evicting.
        assert!(parent.age_end_device_children(window - 2).is_empty());
        // A MAC Data Poll is an advertised keepalive and re-arms the deadline.
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        assert_eq!(
            assert_some!(parent.neighbor_table().find_by_short(ORIGIN)).keepalive_remaining_secs,
            assert_some!(ed_timeout_enum_to_seconds(ED_TIMEOUT_ENUM_DEFAULT)),
            "a MAC Data Poll re-arms the deadline"
        );
        // Without the poll this much aging would have evicted the child; it
        // survives because the poll refreshed it.
        assert!(parent.age_end_device_children(window - 1).is_empty());
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn end_device_children_age_out_and_are_cleaned_up() {
        let mut parent = parent_with_sleepy_child();
        // Queue an indirect frame so eviction has coupled state to clean.
        assert_ok!(parent.enqueue_indirect_for_child(ORIGIN, &[0xAB]));
        assert!(parent.indirect_queue().has_pending(ORIGIN));

        // Age just short of the default deadline: still present.
        let window = assert_some!(ed_timeout_enum_to_seconds(ED_TIMEOUT_ENUM_DEFAULT)).truncate::<u16>();
        // (The default enumeration's window fits in u16.)
        let evicted = parent.age_end_device_children(window - 1);
        assert!(evicted.is_empty());
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_some());

        // One more second past the deadline evicts it and cleans coupled state.
        let aged_out = parent.age_end_device_children(1);
        assert_eq!(aged_out.as_slice(), &[ORIGIN]);
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_none());
        assert!(!parent.indirect_queue().has_pending(ORIGIN));
        assert_eq!(parent.mac.indirect_pending_history().last(), Some(&(MacAddress::Short(PAN, ORIGIN), false)),);
        assert_eq!(parent.counters().children_removed, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_end_device_resume_never_ages_children() {
        // Aging is a parent-only concern; an end device returns nothing.
        let mut end_device = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert!(end_device.age_end_device_children(u16::MAX).is_empty());
    }

    #[cfg(feature = "router")]
    fn live_children(parent: &NwkLayer<mock::Mac>) -> Vec<ShortAddress, 4> {
        parent.live_children().map(|entry| entry.network_address).collect()
    }

    /// A parent vouches for a child outside the stack (backup, durable
    /// table) only while its End Device Timeout has not provably elapsed,
    /// even before an aging pass charged the elapsed time; the aging pass
    /// stays the only removal path.
    #[test]
    #[cfg(feature = "router")]
    fn a_child_past_its_deadline_is_not_live_before_the_aging_pass() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        parent.mac.set_time_micros(5_000_000);
        // Restored with enumeration 0 (10 s), not heard yet.
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 0));
        assert_eq!(live_children(&parent).as_slice(), &[ORIGIN]);

        // 9 s later, no aging pass: within its window.
        parent.mac.set_time_micros(14_000_000);
        assert_eq!(live_children(&parent).as_slice(), &[ORIGIN]);
        // A MAC Data Poll re-arms it; the time before it is not counted
        // against the new window.
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        parent.mac.set_time_micros(23_000_000);
        assert_eq!(live_children(&parent).as_slice(), &[ORIGIN]);

        // Its window elapses without an aging pass: no longer vouched for,
        // but still in the table until the pass evicts it.
        parent.mac.set_time_micros(24_500_000);
        assert!(live_children(&parent).is_empty());
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_some());
        assert_eq!(parent.age_end_device_children(11).as_slice(), &[ORIGIN]);
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_none());
    }

    /// An aging pass charges every countdown up to now: the estimate starts
    /// again from zero, so nothing is charged twice.
    #[test]
    #[cfg(feature = "router")]
    fn an_aging_pass_resets_the_uncharged_time() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 1));
        // 100 s pass and are charged by the pass: 20 s of the 2 min left.
        parent.mac.set_time_micros(100_000_000);
        assert!(parent.age_end_device_children(100).is_empty());
        parent.mac.set_time_micros(119_000_000);
        assert_eq!(live_children(&parent).as_slice(), &[ORIGIN]);
        parent.mac.set_time_micros(120_000_000);
        assert!(live_children(&parent).is_empty());
    }

    /// Only authenticated children are vouched for; a router child until it
    /// is stale and silent (the condition router-child aging evicts it on).
    #[test]
    #[cfg(feature = "router")]
    fn provisional_and_stale_router_children_are_not_live() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 8));
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, true, true, true, 8));
        assert_eq!(live_children(&parent).as_slice(), &[ORIGIN, RESTORED_CHILD]);

        assert_some!(parent.neighbors.find_by_short_mut(ORIGIN)).relationship = Relationship::UnauthenticatedChild;
        assert_eq!(live_children(&parent).as_slice(), &[RESTORED_CHILD]);

        let router = assert_some!(parent.neighbors.find_by_short_mut(RESTORED_CHILD));
        router.awaiting_link_status = false;
        router.link_status_age = ROUTER_AGE_LIMIT + 1;
        router.age = ROUTER_CHILD_SILENCE_SECS - 1;
        assert_eq!(live_children(&parent).as_slice(), &[RESTORED_CHILD], "stale but not silent long enough");
        assert_some!(parent.neighbors.find_by_short_mut(RESTORED_CHILD)).age = ROUTER_CHILD_SILENCE_SECS;
        assert!(live_children(&parent).is_empty());
    }

    // ── R22 child restore + Parent Announce ──────────────────

    #[test]
    #[cfg(feature = "router")]
    fn restore_child_reinstalls_authenticated_children_unconfirmed() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        // An end-device child and a router child.
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 8));
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, true, true, true, 8));

        let end_device = assert_some!(parent.neighbor_table().find_by_short(ORIGIN));
        assert_eq!(end_device.relationship, Relationship::Child);
        assert!(!end_device.keepalive_confirmed, "a restored child has not been heard from yet");
        assert_eq!(
            end_device.keepalive_remaining_secs,
            assert_some!(ed_timeout_enum_to_seconds(8)),
            "an end-device child's deadline is re-armed to a full window"
        );
        let router_child = assert_some!(parent.neighbor_table().find_by_short(RESTORED_CHILD));
        assert_eq!(
            router_child.keepalive_remaining_secs, 0,
            "a router child does not use the End Device Timeout deadline"
        );

        // R22 §2.4.3.1.12 announces only Device Type == ZigBee End Device
        // (0x02); the restored router child is deliberately excluded.
        let ieees: Vec<IeeeAddress, 8> = parent.authenticated_child_ieees();
        assert_eq!(ieees.as_slice(), &[ORIGIN_IEEE]);
        assert!(!ieees.contains(&RESTORED_CHILD_IEEE), "a router child is never named in a Parent Announce");

        // An end device never restores children or announces them.
        let mut end = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert!(!end.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 8));
        assert!(end.authenticated_child_ieees::<8>().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_keeps_confirmed_children_and_yields_unconfirmed_ones() {
        let mut parent = parent_with_sleepy_child(); // ORIGIN is confirmed (live rejoin)
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, false, true, false, 14));

        let outcome = parent.apply_parent_annce(&[ORIGIN_IEEE, RESTORED_CHILD_IEEE]);
        assert_eq!(outcome.kept.as_slice(), &[ORIGIN_IEEE], "a child we actively parent is defended and reported");
        assert_eq!(
            outcome.dropped.as_slice(),
            &[RESTORED_CHILD],
            "an unconfirmed restored child yields to the announcer"
        );
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_some());
        assert!(parent.neighbor_table().find_by_short(RESTORED_CHILD).is_none());

        // An unrelated IEEE that we do not parent is neither kept nor dropped.
        let unrelated = parent.apply_parent_annce(&[[0x99; 8]]);
        assert!(unrelated.kept.is_empty() && unrelated.dropped.is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_parent_annce_never_touches_a_router_child() {
        // R22 §2.4.4.2.22 processes only Device Type == ZigBee End Device
        // (0x02). A router child that is announced by someone else must be
        // neither defended nor evicted.
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, true, true, true, 8));

        let outcome = parent.apply_parent_annce(&[RESTORED_CHILD_IEEE]);
        assert!(
            outcome.kept.is_empty() && outcome.dropped.is_empty(),
            "a router child is outside Parent Announce reconciliation"
        );
        assert!(
            parent.neighbor_table().find_by_short(RESTORED_CHILD).is_some(),
            "an unconfirmed router child survives a Parent Announce"
        );

        // The same rule applies to the response path.
        assert!(parent.remove_children_by_ieee(&[RESTORED_CHILD_IEEE]).is_empty());
        assert!(parent.neighbor_table().find_by_short(RESTORED_CHILD).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_construction_marks_every_end_device_child_and_chunks_them() {
        let mut parent = parent_with_sleepy_child();
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, false, true, false, 8));
        // A router child is never part of the announcement.
        assert!(parent.restore_child([0x5A; 8], ShortAddress::new(0x0501), true, true, true, 8));

        assert!(!parent.has_parent_annce_pending());
        assert_eq!(
            parent.mark_parent_annce_pending(),
            2,
            "both end-device children are marked; the router child is not"
        );
        assert!(parent.has_parent_annce_pending());

        // One child per chunk: two chunks, then nothing left.
        let first = parent.take_parent_annce_chunk::<1>();
        assert_eq!(first.len(), 1);
        assert!(parent.has_parent_annce_pending());
        let second = parent.take_parent_annce_chunk::<1>();
        assert_eq!(second.len(), 1);
        assert!(!parent.has_parent_annce_pending());
        assert!(parent.take_parent_annce_chunk::<4>().is_empty());

        let announced = [*assert_some!(first.first()), *assert_some!(second.first())];
        assert!(announced.contains(&ORIGIN_IEEE));
        assert!(announced.contains(&RESTORED_CHILD_IEEE));
        assert!(!announced.contains(&[0x5A; 8]));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_keepalive_removes_a_child_from_a_not_yet_sent_parent_annce_message() {
        // R22 §2.4.3.1.12: "If the device must send multiple Parent_annce
        // messages but receives a keepalive from an end device before it has
        // sent the Parent_Annce message, it shall not include that device in
        // the message."
        let mut parent = parent_with_sleepy_child();
        assert!(parent.restore_child(RESTORED_CHILD_IEEE, RESTORED_CHILD, false, true, false, 8));
        assert_eq!(parent.mark_parent_annce_pending(), 2);

        // First message carries one child; the other is still outstanding.
        let first = parent.take_parent_annce_chunk::<1>();
        assert_eq!(first.len(), 1);
        let remaining = if *assert_some!(first.first()) == ORIGIN_IEEE {
            (RESTORED_CHILD, RESTORED_CHILD_IEEE)
        } else {
            (ORIGIN, ORIGIN_IEEE)
        };

        // A poll from the outstanding child arrives before the next message.
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, remaining.0))));

        assert!(!parent.has_parent_annce_pending(), "a keepalive clears the outstanding announcement for that child");
        let second = parent.take_parent_annce_chunk::<4>();
        assert!(!second.contains(&remaining.1), "the child that kept alive is excluded from the additional message");
        assert!(second.is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_orphan_is_realigned_only_when_it_is_an_authenticated_child() {
        let parent = parent_with_sleepy_child();
        assert_eq!(parent.orphan_child_short(&ORIGIN_IEEE), Some(ORIGIN));

        // A device we have never parented is not our child.
        assert_eq!(parent.orphan_child_short(&[0x99; 8]), None);

        // A provisionally admitted child has not proven network-key
        // possession, so it must associate rather than be realigned.
        let mut provisional = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(
            provisional.handle_child_association(RESTORED_CHILD_IEEE, 0x80).is_err(),
            "no association while joining is not permitted"
        );
        provisional.nib_mut().permit_joining = true;
        let assigned =
            assert_ok!(provisional.handle_child_association(RESTORED_CHILD_IEEE, 0x80), "provisional admission");
        assert!(provisional.child_is_unauthenticated(assigned));
        assert_eq!(provisional.orphan_child_short(&RESTORED_CHILD_IEEE), None);
        assert!(provisional.authorize_child(assigned));
        assert_eq!(
            provisional.orphan_child_short(&RESTORED_CHILD_IEEE),
            Some(assigned),
            "an authorized child is realigned to the address we already hold"
        );

        // An end device has no children and never answers an orphan.
        let end = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert_eq!(end.orphan_child_short(&ORIGIN_IEEE), None);

        // A router that is not joined cannot realign anyone onto its network.
        let mut unjoined = parent_with_sleepy_child();
        unjoined.set_joined(false);
        assert_eq!(unjoined.orphan_child_short(&ORIGIN_IEEE), None);
    }

    #[test]
    #[cfg(feature = "router")]
    fn the_child_table_fingerprint_tracks_every_persisted_field() {
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        let empty = parent.child_table_fingerprint();
        assert_eq!(empty, 0, "no children hashes to the empty-table value");

        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 8));
        let one = parent.child_table_fingerprint();
        assert_ne!(one, empty, "an admission changes the fingerprint");
        assert_eq!(parent.child_table_fingerprint(), one, "an unchanged table keeps its fingerprint");

        // A negotiated End Device Timeout is persisted, so it must move the
        // fingerprint.
        assert_ok!(block_on(parent.respond_to_end_device_timeout_request(ORIGIN, ORIGIN_IEEE, 14)));
        let renegotiated = parent.child_table_fingerprint();
        assert_ne!(renegotiated, one);

        // A keepalive is *not* persisted, so it must not move it.
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));
        assert_eq!(parent.child_table_fingerprint(), renegotiated);

        // Eviction returns to the empty-table fingerprint.
        assert_eq!(parent.remove_children_by_ieee(&[ORIGIN_IEEE]).len(), 1);
        assert_eq!(parent.child_table_fingerprint(), empty);

        // A non-routing device has no child table to persist.
        let end = secured_node(DeviceType::EndDevice, OUR_ADDR, RELAY_IEEE);
        assert_eq!(end.child_table_fingerprint(), 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_confirms_a_child_after_a_keepalive() {
        // A restored (unconfirmed) child that then polls becomes confirmed and
        // is thereafter defended rather than yielded.
        let mut parent = secured_node(DeviceType::Router, OUR_ADDR, RELAY_IEEE);
        assert!(parent.restore_child(ORIGIN_IEEE, ORIGIN, false, true, false, 8));
        assert_ok!(block_on(parent.service_child_data_request(MacAddress::Short(PAN, ORIGIN))));

        let outcome = parent.apply_parent_annce(&[ORIGIN_IEEE]);
        assert_eq!(outcome.kept.as_slice(), &[ORIGIN_IEEE]);
        assert!(outcome.dropped.is_empty());
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_rsp_relinquishes_moved_children() {
        let mut parent = parent_with_sleepy_child();
        let dropped = parent.remove_children_by_ieee(&[ORIGIN_IEEE]);
        assert_eq!(dropped.as_slice(), &[ORIGIN]);
        assert!(parent.neighbor_table().find_by_short(ORIGIN).is_none());
        // An IEEE we do not parent is ignored.
        assert!(parent.remove_children_by_ieee(&[[0x99; 8]]).is_empty());
    }

    // ── Network co-processor departures (`host-passthrough`) ────────

    /// A child's Leave indication is recorded with its IEEE and rejoin bit,
    /// an aged-out child with its timeout cause; the queue is bounded and
    /// counts what it drops.
    #[test]
    #[cfg(all(feature = "router", feature = "host-passthrough"))]
    fn departures_are_recorded_for_the_host() {
        use crate::host_events::{HOST_DEPARTURE_QUEUE_LEN, NwkDeparture, NwkDepartureCause};

        let mut parent = parent_with_sleepy_child();
        assert_eq!(parent.take_host_departure(), None);
        let rejoin_leave = assert_some!(frame_with_network_key(
            &frame(NwkFrameType::Command, ORIGIN, OUR_ADDR),
            &[u8::from(NwkCommandId::Leave), 1 << 5_i32],
            NETWORK_KEY,
            KEY_SEQ,
            10,
        ));
        let _: Option<NwkIndication<'_>> = block_on(parent.process_incoming_nwk_frame(&rejoin_leave, 42));
        assert!(matches!(parent.take_command_outcome(), Some(NwkCommandOutcome::DeviceLeft { src: _, ieee: _ })));
        assert_eq!(
            parent.take_host_departure(),
            Some(NwkDeparture {
                short_address: ORIGIN,
                ieee_address:  Some(ORIGIN_IEEE),
                child:         true,
                cause:         NwkDepartureCause::Leave { rejoin: true },
            })
        );
        assert_eq!(parent.take_host_departure(), None);

        let mut aging_parent = parent_with_sleepy_child();
        aging_parent.update_address_map(ORIGIN, ORIGIN_IEEE);
        let window = assert_some!(ed_timeout_enum_to_seconds(ED_TIMEOUT_ENUM_DEFAULT)).truncate::<u16>();
        assert!(aging_parent.age_end_device_children(window - 1).is_empty());
        assert_eq!(aging_parent.take_host_departure(), None);
        assert_eq!(aging_parent.age_end_device_children(1).as_slice(), &[ORIGIN]);
        assert_eq!(
            aging_parent.take_host_departure(),
            Some(NwkDeparture {
                short_address: ORIGIN,
                ieee_address:  Some(ORIGIN_IEEE),
                child:         true,
                cause:         NwkDepartureCause::ChildTimedOut,
            })
        );

        for _ in 0..HOST_DEPARTURE_QUEUE_LEN + 3 {
            aging_parent.host_note_aged(&[ORIGIN]);
        }
        assert_eq!(aging_parent.take_host_departures_dropped(), 3);
        assert_eq!(aging_parent.take_host_departures_dropped(), 0);
        aging_parent.clear_host_departures();
        assert_eq!(aging_parent.take_host_departure(), None);
    }

    /// Every poll of a child is recorded with its ACK's Frame Pending as
    /// the MAC reported it; polls from non-children are not. The queue keeps
    /// the newest polls and counts the ones it dropped.
    #[test]
    #[cfg(all(feature = "router", feature = "host-passthrough"))]
    fn child_polls_are_recorded_for_the_host() {
        use crate::host_events::{HOST_POLL_QUEUE_LEN, NwkChildPoll};

        let mut parent = parent_with_sleepy_child();
        let source = MacAddress::Short(PAN, ORIGIN);
        let poll = |acked_without_frame_pending, ack_frame_pending| ChildPoll {
            ack_frame_pending,
            acked_without_frame_pending,
            source,
        };
        // The exact value is passed on as is, also for a mark the MAC does
        // not vouch for (FP = 0 mark, value unknown).
        for (acked_without, exact) in [(true, Some(false)), (false, Some(true)), (true, None)] {
            assert_ok!(block_on(parent.service_child_data_request(poll(acked_without, exact))));
        }
        let recorded: Vec<_, 4> = iter::from_fn(|| parent.take_host_poll()).collect();
        assert_eq!(
            recorded
                .iter()
                .map(|host_poll| (host_poll.short_address, host_poll.ack_frame_pending))
                .collect::<Vec<_, 4>>(),
            [(ORIGIN, Some(false)), (ORIGIN, Some(true)), (ORIGIN, None)]
        );

        // Not a child of this node.
        let stranger = MacAddress::Short(PAN, ShortAddress::new(0x5A5A));
        assert_ok!(block_on(parent.service_child_data_request(stranger)));
        assert_eq!(parent.take_host_poll(), None);

        for index in 0..HOST_POLL_QUEUE_LEN + 2 {
            parent.host_note_poll(&source, Some(index.is_multiple_of(2)));
        }
        assert_eq!(parent.take_host_polls_dropped(), 2);
        assert_eq!(parent.take_host_polls_dropped(), 0);
        assert_eq!(
            parent.take_host_poll(),
            Some(NwkChildPoll { short_address: ORIGIN, ack_frame_pending: Some(true) }),
            "the two oldest were dropped"
        );
        parent.clear_host_departures();
        assert_eq!(parent.take_host_poll(), None);
    }

    /// A Route Record for this concentrator, a Network Status for this
    /// node and an address conflict are recorded as host notices; the queue
    /// keeps the newest notices and counts the ones it dropped.
    #[test]
    #[cfg(all(feature = "router", feature = "host-passthrough"))]
    fn routing_and_conflict_notices_are_recorded_for_the_host() {
        use crate::host_events::{HOST_NOTICE_QUEUE_LEN, NwkHostNotice};

        let mut concentrator = node(DeviceType::Coordinator, CONCENTRATOR);
        concentrator.update_address_map(PEER, ORIGIN_IEEE);
        concentrator.set_host_rx_rssi(-47);
        let record = command_payload(NwkCommandId::RouteRecord, &[2, 0x34, 0x12, 0x78, 0x56]);
        let record_frame = encode(&frame(NwkFrameType::Command, PEER, CONCENTRATOR), &record);
        assert!(block_on(concentrator.process_incoming_nwk_frame(&record_frame, 77)).is_none());
        assert_eq!(
            concentrator.take_host_notice(),
            Some(NwkHostNotice::RouteRecord {
                lqi:         77,
                relays:      assert_ok!(Vec::from_slice(&[ShortAddress::new(0x1234), ShortAddress::new(0x5678)])),
                rssi:        -47,
                source:      PEER,
                source_ieee: Some(ORIGIN_IEEE),
            })
        );
        assert_eq!(concentrator.take_host_notice(), None);

        let status = NetworkStatusCommand { status_code: NetworkStatusCommand::SOURCE_ROUTE_FAILURE, destination: FAR };
        let mut body = [0_u8; 4];
        let status_len = status.serialize(&mut body);
        let status_payload = command_payload(NwkCommandId::NetworkStatus, assert_some!(body.get(..status_len)));
        let status_frame = encode(&frame(NwkFrameType::Command, PEER, CONCENTRATOR), &status_payload);
        assert!(block_on(concentrator.process_incoming_nwk_frame(&status_frame, 42)).is_none());
        assert_eq!(
            concentrator.take_host_notice(),
            Some(NwkHostNotice::NetworkStatus {
                destination: FAR,
                reporter:    PEER,
                status:      NetworkStatusCommand::SOURCE_ROUTE_FAILURE,
            })
        );

        let conflict =
            NetworkStatusCommand { status_code: NetworkStatusCommand::ADDRESS_CONFLICT, destination: NEXT_HOP };
        let conflict_len = conflict.serialize(&mut body);
        let conflict_payload = command_payload(NwkCommandId::NetworkStatus, assert_some!(body.get(..conflict_len)));
        let conflict_frame = encode(&frame(NwkFrameType::Command, PEER, CONCENTRATOR), &conflict_payload);
        assert!(block_on(concentrator.process_incoming_nwk_frame(&conflict_frame, 42)).is_none());
        assert_eq!(
            concentrator.take_host_notice(),
            Some(NwkHostNotice::NetworkStatus {
                destination: NEXT_HOP,
                reporter:    PEER,
                status:      NetworkStatusCommand::ADDRESS_CONFLICT,
            })
        );
        assert_eq!(concentrator.take_host_notice(), Some(NwkHostNotice::AddressConflict { address: NEXT_HOP }));
        assert_eq!(concentrator.take_host_notice(), None);

        for index in 0..HOST_NOTICE_QUEUE_LEN + 2 {
            concentrator.host_note_conflict(ShortAddress::new(index.truncate::<u16>()));
        }
        assert_eq!(concentrator.take_host_notices_dropped(), 2);
        assert_eq!(concentrator.take_host_notices_dropped(), 0);
        assert_eq!(
            concentrator.take_host_notice(),
            Some(NwkHostNotice::AddressConflict { address: ShortAddress::new(2) }),
            "the two oldest were dropped"
        );
        concentrator.clear_host_departures();
        assert_eq!(concentrator.take_host_notice(), None);
    }

    // ── Route discovery toward devices behind another parent ──

    /// R22 §3.4.1.1/§3.4.1.2: a MAC broadcast to the NWK address of all
    /// routers and the coordinator (0xFFFC), carrying the originator's IEEE
    /// address; §3.4.1.3.1: the destination IEEE address the originator
    /// knows; §3.6.3.5.1: path cost 0 and `nwkcInitialRREQRetries` (3)
    /// repeats `nwkcRREQRetryInterval` apart, as the same frame and MAC
    /// handle.
    #[test]
    #[cfg(feature = "router")]
    fn an_originated_route_request_follows_r22() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        tc.nib.ieee_address = [0x4E, 0x3D, 0x2C, 0xFE, 0xFF, 0xF9, 0x55, 0x60];
        tc.update_address_map(BEHIND_PEER, BEHIND_PEER_IEEE);
        let id = assert_ok!(block_on(tc.discover_route(BEHIND_PEER)), "the discovery starts");

        assert_eq!(tc.mac.tx_history().len(), 1, "the first copy goes out at once");
        let record = assert_some!(tc.mac.tx_history().first());
        assert_eq!(tx_short_dst(record), Some(ShortAddress::BROADCAST));
        assert!(!record.ack_requested);
        let handle = record.handle;
        let first = assert_some!(recorded_frame(&tc, 0));
        let (header, rreq) = assert_some!(parse_rreq(&first));
        assert_eq!(header.dst_addr, ShortAddress::new(0xFFFC));
        assert_eq!(header.src_addr, ShortAddress::COORDINATOR);
        assert_eq!(header.src_ieee, Some(tc.nib.ieee_address));
        assert_eq!(header.radius, 30);
        assert_eq!(header.frame_control.discover_route(), 0);
        assert_eq!(rreq.route_request_id, id);
        assert_eq!(rreq.dst_addr, BEHIND_PEER);
        assert_eq!(rreq.path_cost, 0);
        assert_eq!(rreq.command_options, 0x20, "unicast, not many-to-one, destination IEEE address present");
        assert_eq!(rreq.dst_ieee, Some(BEHIND_PEER_IEEE));

        let interval = RREQ_RETRY_INTERVAL_US;
        for sent in 1..=3 {
            pass_time(&mut tc, interval - 10_000);
            block_on(tc.service_broadcast_tx());
            assert_eq!(tc.mac.tx_history().len(), sent, "not before the interval");
            pass_time(&mut tc, 20_000);
            block_on(tc.service_broadcast_tx());
            assert_eq!(tc.mac.tx_history().len(), sent + 1, "repeat {sent}");
            let repeat = assert_some!(tc.mac.tx_history().get(sent));
            assert_eq!(tx_short_dst(repeat), Some(ShortAddress::BROADCAST));
            assert_eq!(repeat.handle, handle);
            assert_eq!(assert_some!(recorded_frame(&tc, sent)), first, "the same frame");
        }
        drain_scheduled_broadcasts(&mut tc);
        assert_eq!(tc.mac.tx_history().len(), 4, "nwkcInitialRREQRetries + 1 transmissions");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_route_request_names_no_destination_ieee_it_does_not_know() {
        let mut origin = node(DeviceType::Router, OUR_ADDR);
        assert_ok!(block_on(origin.discover_route(FAR)), "the discovery starts");
        let (header, rreq) = assert_some!(parse_rreq(&assert_some!(recorded_frame(&origin, 0))));
        assert_eq!(header.dst_addr, ShortAddress::new(0xFFFC));
        assert_eq!(rreq.command_options, 0x00);
        assert_eq!(rreq.dst_ieee, None);
    }

    /// The field failure: the Trust Center's first unicast to a device that
    /// just joined behind a router went out as a Route Request the parent
    /// may not answer yet (R22 §4.6.3.2.1). With the parent's Update-Device
    /// noted, it goes to the parent straight away.
    #[test]
    #[cfg(feature = "router")]
    fn a_device_joined_through_a_neighbour_router_is_routed_through_it() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        neighbour_with_cost(&mut tc, PEER, 1);
        assert!(assert_some!(tc.neighbors.find_by_short(PEER)).is_confirmed_direct_hop());
        assert!(tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), Some(PEER));
        assert_eq!(tc.find_ieee_by_short(BEHIND_PEER), Some(BEHIND_PEER_IEEE));

        assert_ok!(
            block_on(tc.nlde_data_request(BEHIND_PEER, 30, &[0x00, 0x02], false, true)),
            "sent through the parent"
        );
        drain_scheduled_broadcasts(&mut tc);
        assert_eq!(sent_route_requests(&tc), 0, "no route discovery");
        let history = tc.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(PEER));
        assert!(assert_some!(history.first()).ack_requested);
        let (header, _) = assert_some!(tx_frame(assert_some!(history.first())));
        assert_eq!(header.dst_addr, BEHIND_PEER);
        assert_eq!(header.frame_control.discover_route(), 1);
    }

    /// An end-device child that rejoined through another router (its
    /// Update-Device reached the Trust Center) is evicted, so the next
    /// unicast to it goes through its new parent instead of into this node's
    /// indirect queue; a router child and an unknown device are left alone.
    #[test]
    #[cfg(feature = "router")]
    fn a_child_that_moved_to_another_parent_is_evicted_and_routed_through_it() {
        #[cfg(feature = "host-passthrough")]
        use crate::host_events::{NwkDeparture, NwkDepartureCause};

        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        tc.nib.permit_joining = true;
        neighbour_with_cost(&mut tc, PEER, 1);
        let sleepy = [0xE2; 8];
        let child = ShortAddress::new(0x6A21);
        assert_eq!(tc.handle_child_rejoin(child, sleepy, sleepy_end_device_capability().to_byte(), true), Ok(child));
        tc.update_address_map(child, sleepy);
        assert_ok!(tc.enqueue_indirect_for_child(child, &[0x01, 0x02]));
        // Before the move a unicast waits for the child's poll.
        assert!(!tc.note_device_joined_through(child, sleepy, PEER), "our own child is left alone");

        assert_eq!(tc.yield_moved_child(&sleepy), Some(child));
        assert!(tc.neighbors.find_by_short(child).is_none());
        #[cfg(feature = "host-passthrough")]
        assert_eq!(
            tc.take_host_departure(),
            Some(NwkDeparture {
                short_address: child,
                ieee_address:  Some(sleepy),
                child:         true,
                cause:         NwkDepartureCause::ChildTimedOut,
            }),
            "the host hears a child that left"
        );
        assert_eq!(tc.indirect.pending_count(child), 0, "its held frames are dropped");
        assert!(tc.note_device_joined_through(child, sleepy, PEER), "it keeps its address behind the new parent");
        tc.mac.clear_tx_history();
        assert_ok!(block_on(tc.nlde_data_request(child, 30, &[0x00, 0x02], false, true)));
        drain_scheduled_broadcasts(&mut tc);
        let history = tc.mac.tx_history();
        assert_eq!(history.len(), 1);
        assert_eq!(tx_short_dst(assert_some!(history.first())), Some(PEER), "sent through the new parent at once");
        assert_eq!(tc.yield_moved_child(&sleepy), None, "only once");

        // A router child and a stranger are not touched.
        let router = [0xE3; 8];
        let router_child = ShortAddress::new(0x6A22);
        assert_eq!(tc.handle_child_rejoin(router_child, router, 0x8E, true), Ok(router_child));
        assert_eq!(tc.yield_moved_child(&router), None);
        assert!(tc.neighbors.find_by_short(router_child).is_some());
        assert_eq!(tc.yield_moved_child(&[0x99; 8]), None);
    }

    /// A parent without a confirmed two-way link, or beyond one hop, is left
    /// to route discovery; the Route Request then names the device's IEEE
    /// address learned from the join.
    #[test]
    #[cfg(feature = "router")]
    fn a_parent_without_a_confirmed_link_is_left_to_route_discovery() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        // Heard, but it has not reported hearing us (no outgoing cost).
        neighbour_with_cost(&mut tc, PEER, 0);
        assert!(!tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
        // Not a neighbour at all.
        let far_child = ShortAddress::new(0x372A);
        assert!(!tc.note_device_joined_through(far_child, [0x37; 8], NEXT_HOP));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), None);
        assert_eq!(tc.routing.next_hop(far_child), None);

        assert_eq!(
            block_on(tc.nlde_data_request(far_child, 30, &[0x00], false, true)).err(),
            Some(NwkStatus::RouteDiscoveryFailed)
        );
        let (header, rreq) = assert_some!(parse_rreq(&assert_some!(recorded_frame(&tc, 0))));
        assert_eq!(header.dst_addr, ShortAddress::new(0xFFFC));
        assert_eq!(rreq.dst_addr, far_child);
        assert_eq!(rreq.dst_ieee, Some([0x37; 8]));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_join_report_leaves_own_children_many_to_one_routes_and_bad_input_alone() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        tc.nib.permit_joining = true;
        neighbour_with_cost(&mut tc, PEER, 1);
        let own_child = assert_ok!(tc.handle_child_association([0xE1; 8], 0x80), "a child of ours");
        assert!(!tc.note_device_joined_through(own_child, [0xE1; 8], PEER));
        assert_eq!(tc.routing.next_hop(own_child), None);

        for (device, ieee, parent) in [
            (ShortAddress::COORDINATOR, BEHIND_PEER_IEEE, PEER),
            (BEHIND_PEER, BEHIND_PEER_IEEE, ShortAddress::COORDINATOR),
            (BEHIND_PEER, BEHIND_PEER_IEEE, ShortAddress::new(0xFFFD)),
            (ShortAddress::new(0xFFFF), BEHIND_PEER_IEEE, PEER),
            (PEER, BEHIND_PEER_IEEE, PEER),
            (BEHIND_PEER, [0; 8], PEER),
            (BEHIND_PEER, [0xFF; 8], PEER),
        ] {
            assert!(!tc.note_device_joined_through(device, ieee, parent), "{device:?} through {parent:?}");
        }
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), None);

        assert_ok!(tc.routing.update_route_many_to_one(BEHIND_PEER, NEXT_HOP, 2, ConcentratorType::HighRam));
        assert!(!tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), Some(NEXT_HOP));

        let mut end_device = node(DeviceType::EndDevice, OUR_ADDR);
        neighbour_with_cost(&mut end_device, PEER, 1);
        assert!(!end_device.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_departure_drops_only_the_route_through_the_reporting_parent() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        neighbour_with_cost(&mut tc, PEER, 1);
        neighbour_with_cost(&mut tc, NEXT_HOP, 1);
        assert!(tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
        assert!(!tc.note_device_left_parent(BEHIND_PEER, NEXT_HOP), "another router's report");
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), Some(PEER));

        // It rejoins through NEXT_HOP: the new parent's report replaces the
        // route, and the old parent's late departure report leaves it.
        assert!(tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, NEXT_HOP));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), Some(NEXT_HOP));
        assert!(!tc.note_device_left_parent(BEHIND_PEER, PEER));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), Some(NEXT_HOP));

        assert!(tc.note_device_left_parent(BEHIND_PEER, NEXT_HOP));
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), None);
    }

    /// A route through the parent is an ordinary one: when the parent stops
    /// acknowledging, it is dropped and the next frame starts a discovery.
    #[test]
    #[cfg(feature = "router")]
    fn a_route_through_a_silent_parent_falls_back_to_discovery() {
        let mut tc = node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        neighbour_with_cost(&mut tc, PEER, 1);
        assert!(tc.note_device_joined_through(BEHIND_PEER, BEHIND_PEER_IEEE, PEER));
        tc.mac.set_tx_failures(1);
        assert_some!(block_on(tc.nlde_data_request(BEHIND_PEER, 30, &[0x00], false, true)).err());
        assert_eq!(tc.routing.next_hop(BEHIND_PEER), None);
        tc.mac.clear_tx_history();
        assert_eq!(
            block_on(tc.nlde_data_request(BEHIND_PEER, 30, &[0x00], false, true)).err(),
            Some(NwkStatus::RouteDiscoveryFailed)
        );
        assert_eq!(sent_route_requests(&tc), 1);
    }

    /// Persistent interference is the host's to act on: a coordinator whose
    /// transmissions keep failing neither moves the network to another
    /// channel nor schedules a move, so the channel the host stored (zigpy
    /// compares it with its backup at every start) stays the network's.
    #[test]
    #[cfg(feature = "router")]
    fn failing_transmissions_never_move_the_network_to_another_channel() {
        let mut coordinator = node(DeviceType::Coordinator, CONCENTRATOR);
        coordinator.nib.parent_address = ShortAddress::BROADCAST;
        coordinator.nib.logical_channel = 15;
        neighbour_with_cost(&mut coordinator, PEER, 1);
        coordinator.mac.set_tx_failures(u32::MAX);
        for _ in 0..40_u8 {
            let sent = block_on(coordinator.nlde_data_request(PEER, 5, &[0x01], false, false));
            assert!(sent.is_err(), "every transmission fails");
            coordinator.tick_router_maintenance(15);
        }
        assert_eq!(coordinator.nib.logical_channel, 15);
        assert_eq!(coordinator.pending_channel_change(), None);
        assert_eq!(coordinator.nib.update_id, 0, "no network update was issued");
    }
}
