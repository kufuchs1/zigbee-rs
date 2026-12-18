//! APSDE — APS Data Entity.
//!
//! Provides the APSDE-DATA service for sending and receiving application
//! data through the APS layer (Zigbee spec 2.2.4).
//!
//! - `APSDE-DATA.request`:    send data from upper layer to a peer
//! - `APSDE-DATA.confirm`:    transmission result
//! - `APSDE-DATA.indication`: received data delivered to upper layer

#[cfg(feature = "router")]
use crate::NetworkKeyForwardingIntent;
#[cfg(any(feature = "router", test))]
use crate::PendingApsTunnel;
#[cfg(feature = "router")]
use crate::apsme::{self, ApsRequestKeyType};
#[cfg(feature = "fragmentation")]
use crate::frames::FRAG_FIRST;
use crate::{
    ApsAddress,
    ApsAddressMode,
    ApsLayer,
    ApsRxRollback,
    ApsStatus,
    ApsTxOptions,
    BROADCAST_ENDPOINT,
    NetworkKeyJoinMethod,
    PendingApsAck,
    PendingApsSecurity,
    Secret,
    apsme::ApsUpdateDeviceStatus,
    fragment::{self, APS_MAX_FRAGMENTED_ASDU},
    frames::{ApsCommandId, ApsDeliveryMode, ApsExtendedHeader, ApsFrameControl, ApsFrameType, ApsHeader, FRAG_NONE},
    security::{
        self,
        AesKey,
        ApsKeyOrigin,
        ApsKeyType,
        ApsLinkKeyEntry,
        ApsReplayCounter,
        ApsSecurityHeader,
        KEY_ID_DATA_KEY,
        KEY_ID_KEY_LOAD,
        KEY_ID_KEY_TRANSPORT,
        MAX_KEY_PAIRS_PER_PARTNER,
        SEC_LEVEL_ENC_MIC_32,
        derive_ezsp_hashed_link_key_with,
        derive_key_load_key_with,
        derive_key_transport_key_with,
        derive_verify_key_hash_with,
    },
};
use core::iter;
use zigbee_crypto::ForwardAesProvider;
#[cfg(test)]
use zigbee_crypto::SoftwareAesProvider;
use zigbee_mac::MacDriver;
#[cfg(feature = "router")]
use zigbee_nwk::DeviceType;
use zigbee_nwk::{NwkStatus, nlde::DataConfirm as NwkDataConfirm};
use zigbee_types::{IeeeAddress, ShortAddress};

/// Record the APS security of the data frame being delivered upward
/// (`host-passthrough`); without the feature no code is generated.
#[cfg(feature = "host-passthrough")]
macro_rules! host_rx_security {
    ($aps:ident, $origin:expr, $used_default:expr) => {
        $aps.host_rx.last = crate::ApsRxSecurity {
            aps_secured: $origin.is_some(),
            key_source:  crate::ApsRxKeySource::from_origin($origin, $used_default),
        }
    };
}
/// Record the APS security of the data frame being delivered upward
/// (`host-passthrough`); without the feature no code is generated.
#[cfg(not(feature = "host-passthrough"))]
macro_rules! host_rx_security {
    ($aps:ident, $origin:expr, $used_default:expr) => {};
}

/// Capacity of [`ApsFrameBuffer`].
///
/// One decrypted frame, or — with the `fragmentation` feature — the largest
/// reassembled ASDU ([`APS_MAX_FRAGMENTED_ASDU`]), so a completed fragmented
/// transaction is never truncated on delivery.
pub const APS_FRAME_BUFFER_LEN: usize = APS_MAX_FRAGMENTED_ASDU;
/// Maximum APS payload size (bytes) before fragmentation is required.
/// Accounts for APS header + APS security overhead in the NWK frame.
pub const APS_MAX_PAYLOAD: usize = 80;
/// Transport-Key descriptor destination of a network key for every device
/// (R22 §4.4.10.1.3): the all-zero address.
const BROADCAST_NETWORK_KEY_DESTINATION: IeeeAddress = [0; 8];
/// The broadcast IEEE address, which names no single device.
const BROADCAST_IEEE: IeeeAddress = [0xFF; 8];
/// Confirm-Key status that accepts the verified key (R22 Table 2-27,
/// `SUCCESS`).
const CONFIRM_KEY_SUCCESS: u8 = 0x00;
/// The Extended Nonce sub-field of the APS security control field.
const EXTENDED_NONCE: u8 = 1 << 5;
/// Position of the Key Identifier sub-field in the APS security control
/// field.
const KEY_IDENTIFIER_SHIFT: u8 = 3;
/// The highest short address of a single device; the addresses above it are
/// broadcast addresses.
const MAX_DEVICE_SHORT_ADDRESS: u16 = 0xFFF7;

/// Keys a frame of one partner is tried under: its key pairs and the default
/// global key ([`link_key_candidates`]).
const MAX_KEY_CANDIDATES: usize = MAX_KEY_PAIRS_PER_PARTNER.strict_add(1);
/// Octets of an APS command header (frame control and APS counter) and of an
/// auxiliary header with extended nonce, which every link-key secured command
/// frame starts with.
const SECURED_COMMAND_OVERHEAD: usize = 15;
/// The Security Level sub-field of the APS security control field.
const SECURITY_LEVEL_MASK: u8 = 0x07;
/// Transport-Key key type of an application link key.
const WIRE_KEY_TYPE_APPLICATION_LINK: u8 = 0x03;
/// Transport-Key key type of a (legacy) high-security network key.
const WIRE_KEY_TYPE_HIGH_SECURITY_NETWORK: u8 = 0x05;
/// Transport-Key key type of a standard network key.
const WIRE_KEY_TYPE_NETWORK: u8 = 0x01;
/// Transport-Key key type of a Trust Center link key.
const WIRE_KEY_TYPE_TC_LINK: u8 = 0x04;

/// The candidate whose key verified an incoming frame's MIC, with the replay
/// check of that candidate.
#[derive(Debug, Clone, Copy)]
struct AcceptedKey {
    /// Global link key the candidate holds, if any.
    global_link_key:  Option<GlobalLinkKey>,
    /// Key-pair entry (or global key) of the candidate.
    origin:           ApsKeyOrigin,
    /// Replay floor the frame counter sets for the candidate.
    replay:           ApsReplayCounter,
    /// Whether the counter was already durably accepted for the candidate.
    replay_duplicate: bool,
}

/// Result of the incoming APS security-decryption phase.
#[derive(Debug, Clone, Copy)]
struct ApsDecryptOutcome {
    /// APS security source IEEE (auxiliary header, or the resolved fallback).
    aps_security_source: Option<IeeeAddress>,
    /// Replay floors held until an upper-layer write is durable.
    deferred:            DeferredReplays,
    /// Global link key that verified the frame, `None` for a unique key.
    global_link_key:     Option<GlobalLinkKey>,
    /// APS key identifier that selected the decryption key.
    key_identifier:      u8,
    /// Key-pair entry (or global key) whose key verified the MIC.
    key_origin:          ApsKeyOrigin,
    /// The frame authenticated but its counter was already durably accepted.
    replay_duplicate:    bool,
}

/// Parameters for APSDE-DATA.request (Zigbee spec Table 2-2).
#[derive(Debug)]
#[non_exhaustive]
pub struct DataRequest<'payload> {
    /// Alias sequence number.
    pub alias_seq:      Option<u8>,
    /// Alias source address (for ZDP commissioning, usually not used).
    pub alias_src_addr: Option<ShortAddress>,
    /// Cluster identifier.
    pub cluster_id:     u16,
    /// Destination address mode.
    pub dst_addr_mode:  ApsAddressMode,
    /// Destination address (short, extended, or group).
    pub dst_address:    ApsAddress,
    /// Destination endpoint (0x00-0xFF).
    pub dst_endpoint:   u8,
    /// Application payload.
    pub payload:        &'payload [u8],
    /// Profile identifier.
    pub profile_id:     u16,
    /// NWK radius (0 = use NIB default).
    pub radius:         u8,
    /// Source endpoint.
    pub src_endpoint:   u8,
    /// Transmission options.
    pub tx_options:     ApsTxOptions,
}

impl<'payload> DataRequest<'payload> {
    /// A request for `payload` to `dst_address`; no TX option, the default
    /// radius (0) and no alias.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        dst_addr_mode: ApsAddressMode,
        dst_address: ApsAddress,
        dst_endpoint: u8,
        profile_id: u16,
        cluster_id: u16,
        src_endpoint: u8,
        payload: &'payload [u8],
    ) -> Self {
        Self {
            dst_addr_mode,
            dst_address,
            dst_endpoint,
            profile_id,
            cluster_id,
            src_endpoint,
            payload,
            alias_seq: None,
            alias_src_addr: None,
            radius: 0,
            tx_options: ApsTxOptions::new(),
        }
    }

    /// The same, with `alias_seq` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_alias_seq(mut self, value: Option<u8>) -> Self {
        self.alias_seq = value;
        self
    }

    /// The same, with `alias_src_addr` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_alias_src_addr(mut self, value: Option<ShortAddress>) -> Self {
        self.alias_src_addr = value;
        self
    }

    /// The same, with `radius` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_radius(mut self, value: u8) -> Self {
        self.radius = value;
        self
    }

    /// The same, with `tx_options` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_tx_options(mut self, value: ApsTxOptions) -> Self {
        self.tx_options = value;
        self
    }
}

/// Result of APSDE-DATA.request (Zigbee spec Table 2-4).
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct DataConfirm {
    /// APS counter used for this transmission.
    pub aps_counter:   u8,
    /// Destination address mode.
    pub dst_addr_mode: ApsAddressMode,
    /// Destination address.
    pub dst_address:   ApsAddress,
    /// Destination endpoint.
    pub dst_endpoint:  u8,
    /// Source endpoint.
    pub src_endpoint:  u8,
    /// Status of the transmission.
    pub status:        ApsStatus,
}

impl DataConfirm {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        aps_counter: u8,
        dst_addr_mode: ApsAddressMode,
        dst_address: ApsAddress,
        dst_endpoint: u8,
        src_endpoint: u8,
        status: ApsStatus,
    ) -> Self {
        Self { aps_counter, dst_addr_mode, dst_address, dst_endpoint, src_endpoint, status }
    }

    /// The confirm of a request the lower layer accepted with `aps_counter`.
    const fn success(req: &DataRequest<'_>, aps_counter: u8) -> Self {
        Self {
            aps_counter,
            dst_addr_mode: req.dst_addr_mode,
            dst_address: req.dst_address,
            dst_endpoint: req.dst_endpoint,
            src_endpoint: req.src_endpoint,
            status: ApsStatus::Success,
        }
    }
}

/// Received data delivered to the upper layer (Zigbee spec Table 2-5).
#[derive(Debug)]
#[non_exhaustive]
pub struct DataIndication<'payload> {
    /// APS counter.
    pub aps_counter:     u8,
    /// Cluster identifier.
    pub cluster_id:      u16,
    /// Destination address mode.
    pub dst_addr_mode:   ApsAddressMode,
    /// Destination address.
    pub dst_address:     ApsAddress,
    /// Destination endpoint.
    pub dst_endpoint:    u8,
    /// Link quality indication from the MAC/NWK layer.
    pub lqi:             u8,
    /// Application payload.
    pub payload:         &'payload [u8],
    /// Profile identifier.
    pub profile_id:      u16,
    /// Whether the frame was secured at the APS level.
    pub security_status: bool,
    /// Source address mode.
    pub src_addr_mode:   ApsAddressMode,
    /// Source address.
    pub src_address:     ApsAddress,
    /// Source endpoint.
    pub src_endpoint:    u8,
}

impl<'payload> DataIndication<'payload> {
    /// An indication of `payload` from `src_address`; the profile, cluster,
    /// counter and LQI are zero and the frame unsecured.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        dst_addr_mode: ApsAddressMode,
        dst_address: ApsAddress,
        dst_endpoint: u8,
        src_addr_mode: ApsAddressMode,
        src_address: ApsAddress,
        src_endpoint: u8,
        payload: &'payload [u8],
    ) -> Self {
        Self {
            dst_addr_mode,
            dst_address,
            dst_endpoint,
            src_addr_mode,
            src_address,
            src_endpoint,
            payload,
            aps_counter: 0,
            cluster_id: 0,
            lqi: 0,
            profile_id: 0,
            security_status: false,
        }
    }

    /// The same, with `aps_counter` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_aps_counter(mut self, value: u8) -> Self {
        self.aps_counter = value;
        self
    }

    /// The same, with `cluster_id` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_cluster_id(mut self, value: u16) -> Self {
        self.cluster_id = value;
        self
    }

    /// The same, with `lqi` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_lqi(mut self, value: u8) -> Self {
        self.lqi = value;
        self
    }

    /// The same, with `profile_id` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_profile_id(mut self, value: u16) -> Self {
        self.profile_id = value;
        self
    }

    /// The same, with `security_status` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_security_status(mut self, value: bool) -> Self {
        self.security_status = value;
        self
    }
}

/// Internal buffer that owns the payload for a parsed APS indication.
///
/// Since `DataIndication` borrows its payload, we need this to
/// hold the data while the upper layer processes it. Construct it with
/// [`ApsFrameBuffer::new`] (usable in `const` context): its capacity is
/// [`APS_FRAME_BUFFER_LEN`] and depends on the `fragmentation` feature.
#[non_exhaustive]
pub struct ApsFrameBuffer {
    /// The buffer; its first `len` octets are the payload.
    pub data: [u8; APS_FRAME_BUFFER_LEN],
    /// Length of the payload in `data`.
    pub len:  usize,
}

impl ApsFrameBuffer {
    /// Wipe the buffer (it may hold decrypted key material).
    #[inline]
    pub fn clear(&mut self) {
        crate::zeroize(&mut self.data);
        self.len = 0;
    }

    /// Copy `bytes` into the buffer, as many of them as fit.
    fn fill(&mut self, bytes: &[u8]) {
        for (slot, &byte) in self.data.iter_mut().zip(bytes) {
            *slot = byte;
        }
        self.len = bytes.len().min(self.data.len());
    }

    /// An empty buffer.
    #[inline]
    #[must_use = "the buffer is only built"]
    pub const fn new() -> Self { Self { data: [0_u8; APS_FRAME_BUFFER_LEN], len: 0 } }

    /// The payload held in the buffer.
    #[inline]
    #[must_use = "the payload is only read"]
    pub const fn payload(&self) -> &[u8] {
        // A length past the capacity names the whole buffer.
        self.data.get(..self.len).unwrap_or(&self.data)
    }
}

impl Default for ApsFrameBuffer {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// A Confirm-Key command (R21+ §4.4.10.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConfirmKeyCommand {
    /// The device whose key the command confirms.
    destination: IeeeAddress,
    /// Key type of the verified key.
    key_type:    u8,
    /// The Trust Center's verdict.
    status:      u8,
}

/// Replay floors of an incoming frame held until an upper-layer write is
/// durable, instead of committing before dispatch.
#[derive(Debug, Clone, Copy, Default)]
struct DeferredReplays {
    /// Floor of an application link key Transport-Key.
    application_key:     Option<ApsReplayCounter>,
    /// Floor of a data frame.
    data:                Option<ApsReplayCounter>,
    /// Floor of a network key Transport-Key.
    network_key:         Option<ApsReplayCounter>,
    /// Floor of a Trust Center or parent command.
    #[cfg(feature = "router")]
    security_indication: Option<ApsReplayCounter>,
}

impl DeferredReplays {
    /// Whether no floor waits, so the frame's floor commits at once.
    const fn is_empty(&self) -> bool {
        #[cfg(feature = "router")]
        let security_indication = self.security_indication.is_some();
        #[cfg(not(feature = "router"))]
        let security_indication = false;
        self.application_key.is_none() && self.data.is_none() && self.network_key.is_none() && !security_indication
    }
}

/// A global link key that verified an incoming APS frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalLinkKey {
    /// The preconfigured global Trust Center link key (`ZigBeeAlliance09`),
    /// held as the global key or still held by a key-pair entry.
    Default,
    /// The distributed-security global link key.
    Distributed,
}

/// Security of an incoming APS command, as the command handlers check it.
#[derive(Debug, Clone, Copy)]
struct IncomingCommandSecurity {
    /// Global link key that verified the APS security, `None` for a unique
    /// key and for a frame without APS security.
    aps_global_link_key: Option<GlobalLinkKey>,
    /// APS key identifier of the frame, `None` without APS security.
    aps_key_identifier:  Option<u8>,
    /// Whether the frame carried APS security.
    aps_secured:         bool,
    /// APS security source IEEE address.
    aps_source:          Option<IeeeAddress>,
    /// End-to-end originator named by the NWK header source.
    nwk_originator:      Option<IeeeAddress>,
    /// Whether the frame carried NWK security.
    nwk_secured:         bool,
    /// Last hop that applied NWK security (auxiliary header source).
    nwk_source:          Option<IeeeAddress>,
}

impl IncomingCommandSecurity {
    /// Whether the frame carried NWK security applied by an identified device.
    const fn nwk_authenticated(self) -> bool { self.nwk_secured && self.nwk_source.is_some() }

    /// Whether the preconfigured global link key verified the frame.
    const fn used_default_link_key(self) -> bool { matches!(self.aps_global_link_key, Some(GlobalLinkKey::Default)) }

    /// Whether the distributed-security global link key verified the frame.
    const fn used_distributed_link_key(self) -> bool {
        matches!(self.aps_global_link_key, Some(GlobalLinkKey::Distributed))
    }
}

/// NWK authentication metadata accompanying an APS payload.
///
/// `source` is the IEEE address from the NWK auxiliary security header:
/// the device that applied NWK security, i.e. the **last hop** (every
/// relay re-secures the frame). The end-to-end originator is identified by
/// the NWK header source; supply its IEEE address with
/// [`Self::with_originator`] when the NWK header carried the extended source
/// (R22 §3.3.1.6). Without it, APS resolves the originator from the NWK
/// source short address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IncomingNwkSecurity {
    /// IEEE address of the originator from the NWK header extended source.
    originator: Option<IeeeAddress>,
    /// Whether the frame carried NWK security.
    secured:    bool,
    /// IEEE address of the auxiliary security header (the last hop).
    source:     Option<IeeeAddress>,
}

impl IncomingNwkSecurity {
    /// NWK security of a frame, `secured` or not, applied by `source`.
    #[inline]
    #[must_use = "the security descriptor is only built"]
    pub const fn new(secured: bool, source: Option<IeeeAddress>) -> Self { Self { originator: None, secured, source } }

    /// Attach the originator's IEEE address taken from the NWK header
    /// extended source field (not the auxiliary security header).
    #[inline]
    #[must_use = "the security descriptor is only built"]
    pub const fn with_originator(mut self, originator: IeeeAddress) -> Self {
        self.originator = Some(originator);
        self
    }
}

/// One NWK data indication handed to APS: the NWK payload (the APS frame),
/// the NWK source and destination, the link quality and the NWK security the
/// frame arrived with.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct IncomingNwkFrame<'frame> {
    /// Link quality of the received frame.
    pub lqi:          u8,
    /// NWK destination address.
    pub nwk_dst:      ShortAddress,
    /// The NWK payload: the APS frame.
    pub nwk_payload:  &'frame [u8],
    /// NWK authentication metadata of the frame.
    pub nwk_security: IncomingNwkSecurity,
    /// NWK source address.
    pub nwk_src:      ShortAddress,
}

impl<'frame> IncomingNwkFrame<'frame> {
    /// The APS frame `nwk_payload` received from `nwk_src` for `nwk_dst` at
    /// link quality `lqi`, with `nwk_security`.
    #[inline]
    #[must_use = "the frame is only described"]
    pub const fn new(
        nwk_payload: &'frame [u8],
        nwk_src: ShortAddress,
        nwk_dst: ShortAddress,
        lqi: u8,
        nwk_security: IncomingNwkSecurity,
    ) -> Self {
        Self { lqi, nwk_dst, nwk_payload, nwk_security, nwk_src }
    }
}

/// A secured incoming APS frame and what the NWK layer knows about it.
#[derive(Debug, Clone, Copy)]
struct IncomingSecuredFrame<'frame> {
    /// Length of the APS header: the auxiliary header starts here.
    header_len:         usize,
    /// Whether the NWK layer holds an active network key.
    nwk_has_active_key: bool,
    /// The NWK payload: APS header, auxiliary header and ciphertext.
    nwk_payload:        &'frame [u8],
    /// IEEE address of the NWK source, if the NWK layer knows it.
    nwk_src_ieee:       Option<IeeeAddress>,
    /// The configured Trust Center address.
    tc_address:         IeeeAddress,
}

/// Link-key material reserved for one outgoing APS-secured frame.
///
/// The `origin` names the key-pair entry the counter was drawn from
/// (R22 `apsDeviceKeyPairSet`), so a retransmission can draw the *next*
/// counter from the same entry instead of repeating this one.
#[derive(Debug, Clone, Copy)]
struct OutgoingApsSecurity {
    /// The reserved outgoing frame counter.
    frame_counter: u32,
    /// The link key.
    key:           AesKey,
    /// Key-pair entry (or global key) the key and counter belong to.
    origin:        ApsKeyOrigin,
}

/// An incoming APS frame past its security phase.
#[derive(Debug, Clone, Copy)]
struct ReceivedFrame<'rx> {
    /// The frame after its APS header (still encrypted when APS-secured).
    after_header: &'rx [u8],
    /// Outcome of the APS security phase, `None` without APS security.
    aps:          Option<ApsDecryptOutcome>,
    /// The APS header.
    header:       &'rx ApsHeader,
    /// NWK security of the frame.
    nwk_security: IncomingNwkSecurity,
    /// NWK source address.
    nwk_src:      ShortAddress,
}

impl ReceivedFrame<'_> {
    /// Key-pair entry (or global key) that verified the APS security.
    fn key_origin(&self) -> Option<ApsKeyOrigin> { self.aps.map(|aps| aps.key_origin) }

    /// Whether the frame authenticated with an already accepted counter.
    fn replay_duplicate(&self) -> bool { self.aps.is_some_and(|aps| aps.replay_duplicate) }
}

/// Which verified replay floor of an incoming frame waits for a durable
/// upper-layer write instead of committing before dispatch.
#[derive(Debug, Clone, Copy)]
enum ReplayDeferral {
    /// A command frame. The floor of an application link key or network key
    /// Transport-Key waits when that persistence is enabled; on a router the
    /// floor of a Trust Center or parent command waits for its upper-layer
    /// transaction.
    Command {
        /// Whether application link key installation is persisted.
        application_key: bool,
        /// Whether network key installation is persisted.
        network_key:     bool,
    },
    /// A data frame whose floor waits for data persistence.
    Data,
    /// Nothing waits: the floor commits before dispatch.
    Immediate,
}

impl ReplayDeferral {
    /// The floors of a frame that authenticated with `replay` and decrypted
    /// to `plaintext` that wait under this deferral.
    fn deferred_replays(self, replay: ApsReplayCounter, replay_duplicate: bool, plaintext: &[u8]) -> DeferredReplays {
        if replay_duplicate {
            return DeferredReplays::default();
        }
        match self {
            Self::Command { application_key, network_key } => {
                let command = plaintext.first().copied().and_then(ApsCommandId::from_u8);
                let key_type =
                    (command == Some(ApsCommandId::TransportKey)).then(|| plaintext.get(1).copied()).flatten();
                DeferredReplays {
                    application_key: (application_key && key_type == Some(WIRE_KEY_TYPE_APPLICATION_LINK))
                        .then_some(replay),
                    data: None,
                    network_key: (network_key
                        && matches!(key_type, Some(WIRE_KEY_TYPE_NETWORK | WIRE_KEY_TYPE_HIGH_SECURITY_NETWORK)))
                    .then_some(replay),
                    #[cfg(feature = "router")]
                    security_indication: matches!(
                        command,
                        Some(
                            ApsCommandId::UpdateDevice
                                | ApsCommandId::RemoveDevice
                                | ApsCommandId::RequestKey
                                | ApsCommandId::VerifyKey
                        )
                    )
                    .then_some(replay),
                }
            },
            Self::Data => DeferredReplays { data: Some(replay), ..DeferredReplays::default() },
            Self::Immediate => DeferredReplays::default(),
        }
    }

    /// Whether a frame that `origin` verified and that decrypted to
    /// `plaintext` is checked against, and advances, the replay floor of
    /// `origin`: every frame except an Update-Device command under the
    /// preconfigured global key, which is checked against and advances its
    /// sender's own floor instead
    /// ([`crate::security::ApsReplayOrigin::PreconfiguredGlobalReport`]).
    ///
    /// That key has one floor for every sender (finding F15), and a router
    /// without a key pair of its own (a legacy router of a network this Trust
    /// Center took over, deliberately left unregistered) reports its joins,
    /// rejoins and departures under it. With two or more such routers only the
    /// one with the highest APS frame counter would get its reports through;
    /// the others' would be dropped as replays, durably, and one frame with a
    /// counter near the top, from anyone holding the network key, would shut
    /// every legacy router out for good. A floor per sender keeps each
    /// router's reports apart. It is durable like every APS floor: incoming
    /// NWK floors are RAM-only, so after a reboot the first frame of a hop
    /// passes the NWK check whatever its counter, and only this floor still
    /// drops a captured report replayed in that window. Every other command
    /// and every data frame under the global key keeps the shared floor.
    fn shares_global_floor(self, origin: ApsKeyOrigin, plaintext: &[u8]) -> bool {
        !(matches!(self, Self::Command { application_key: _, network_key: _ })
            && origin == ApsKeyOrigin::PreconfiguredGlobal
            && plaintext.first().copied().and_then(ApsCommandId::from_u8) == Some(ApsCommandId::UpdateDevice))
    }
}

/// One APS command secured with a link key and an extended nonce.
#[derive(Debug, Clone, Copy)]
struct SecuredCommand<'command> {
    /// Whether the frame requests an APS acknowledgement.
    ack_request:    bool,
    /// APS counter of the frame.
    aps_counter:    u8,
    /// The command: identifier and payload.
    command:        &'command [u8],
    /// Outgoing frame counter of the key.
    frame_counter:  u32,
    /// APS key identifier (Data, Key-Transport or Key-Load key).
    key_identifier: u8,
    /// The key that secures the command, derived for its key identifier.
    link_key:       &'command AesKey,
    /// IEEE address of this device, the nonce source.
    src_ieee:       IeeeAddress,
}

/// The secured part of an incoming APS frame and the AAD variants it is
/// tried with.
#[derive(Debug, Clone, Copy)]
struct SecuredPayload<'frame> {
    /// AAD with the actual security level patched in.
    aad:                &'frame [u8],
    /// AAD as transmitted.
    aad_raw:            &'frame [u8],
    /// The encrypted payload with its MIC.
    ciphertext:         &'frame [u8],
    /// APS key identifier of the frame.
    key_id:             u8,
    /// Whether the NWK layer holds an active network key.
    nwk_has_active_key: bool,
    /// The auxiliary header.
    security_header:    &'frame ApsSecurityHeader,
}

// The first `impl` block of `ApsLayer` (this module is declared first): the
// later blocks of the other services expect `multiple_inherent_impl`.
impl<M: MacDriver> ApsLayer<M> {
    /// Abandon the durable commit of a security indication the upper layer
    /// could not apply. Its replay floor is dropped uncommitted and its
    /// acknowledgement is not sent (while the commit was open no other frame
    /// was processed, so the pending acknowledgement is this frame's): the
    /// sender's APS retry is accepted and dispatched again, as the only way
    /// the indication can still be applied, and other frames are processed
    /// again meanwhile instead of being dropped until a reboot.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn abort_security_indication_persistence(&mut self) {
        self.pending_security_indication_replay = None;
        self.pending_security_indication_persistence = false;
        self.pending_aps_ack = None;
    }

    /// Accept an incoming data frame for delivery and queue the
    /// acknowledgement it asked for.
    ///
    /// Returns whether the ASDU is in `decrypted_buf` (an APS-secured frame or
    /// a reassembled transaction) rather than after the frame's header, `None`
    /// when the frame is dropped or its fragmented transaction is incomplete.
    fn accept_data_frame(&mut self, frame: &ReceivedFrame<'_>, decrypted_buf: &mut ApsFrameBuffer) -> Option<bool> {
        let header = frame.header;
        // R22 §2.2.4.1.2: a group-addressed frame is only for this device when
        // at least one local endpoint is a member (or the layer delivers every
        // group, `set_member_of_all_groups`).
        if header.frame_control.delivery_mode() == u8::from(ApsDeliveryMode::Group)
            && header
                .group_address
                .is_none_or(|group| !self.member_of_all_groups && self.group_table.find(group).is_none())
        {
            log::debug!("[APS] dropping group frame for non-member group {:?}", header.group_address);
            return None;
        }
        if header.extended_header.is_some_and(|ext| ext.fragmentation != FRAG_NONE) {
            // Fragment blocks share one APS counter, so duplicate rejection for
            // them is block-aware and lives in the reassembly path
            // (R22 §2.2.8.4.2 / §2.2.8.4.5.2), which also queues the windowed
            // acknowledgement and holds the rollback of the block.
            #[cfg(feature = "fragmentation")]
            {
                self.receive_fragment(frame, decrypted_buf)?;
                // The completed transaction is reassembled in `decrypted_buf`.
                return Some(true);
            }
            #[cfg(not(feature = "fragmentation"))]
            {
                log::warn!(
                    "[APS] dropping fragmented frame from 0x{:04X}: defragmentation unsupported",
                    frame.nwk_src.get()
                );
                return None;
            }
        }
        #[cfg(not(feature = "fragmentation"))]
        let _: &mut ApsFrameBuffer = decrypted_buf;
        let key_origin = frame.key_origin();
        if frame.replay_duplicate() {
            self.queue_data_ack(header, frame.nwk_src, key_origin);
            return None;
        }
        if self.is_aps_duplicate(frame.nwk_src.get(), header.aps_counter) {
            log::info!("APS duplicate rejected: src=0x{:04X} counter={}", frame.nwk_src.get(), header.aps_counter);
            // R22 §2.2.4.1.3: a duplicate is discarded *after* the
            // acknowledgement is regenerated. A duplicate only exists because
            // the sender did not see the first ACK, so answering with silence
            // guarantees it keeps retrying until its own APS retry budget runs
            // out.
            self.queue_data_ack(header, frame.nwk_src, key_origin);
            return None;
        }
        // Undone by `abort_data_persistence` if the upper layer cannot durably
        // accept this frame, so its retry is delivered rather than ACKed and
        // dropped.
        self.pending_rx_rollback =
            Some(ApsRxRollback::Duplicate { src_addr: frame.nwk_src.get(), aps_counter: header.aps_counter });
        self.queue_data_ack(header, frame.nwk_src, key_origin);
        Some(frame.aps.is_some())
    }

    /// Key that must secure an APSDE-DATA frame to `destination`.
    ///
    /// R22 §4.4.1.1: outgoing APS data security uses the
    /// `apsDeviceKeyPairSet` entry of the destination; when there is none the
    /// request fails with a security error. The only exception is the Trust
    /// Center while this device still runs on the preconfigured global key
    /// (no unique key installed yet): that key *is* its Trust Center key-pair
    /// entry. A destination whose IEEE address is unknown never falls back to
    /// a global key.
    pub(crate) fn aps_data_key_origin(
        &self,
        destination: Option<&IeeeAddress>,
        nwk_destination: ShortAddress,
    ) -> Option<ApsKeyOrigin> {
        let trust_center = centralized_trust_center(self.aib.aps_trust_center_address);
        // The centralized Trust Center sits at 0x0000; its key-pair entry is
        // usable even when no address-map entry resolves the short address.
        let resolved =
            destination.copied().or_else(|| trust_center.filter(|_| nwk_destination == ShortAddress::COORDINATOR));
        if let Some(partner) = resolved
            && let Some(entry) = self.security.find_any_key(&partner)
        {
            let key = entry.key;
            return Some(if key == *self.security.default_tc_link_key() {
                ApsKeyOrigin::PreconfiguredGlobal
            } else if self.security.distributed_security_link_key().is_some_and(|global| key == *global) {
                ApsKeyOrigin::DistributedGlobal
            } else {
                ApsKeyOrigin::KeyPair { partner, key_type: entry.key_type }
            });
        }
        let to_trust_center = trust_center.is_some() && resolved == trust_center;
        to_trust_center.then_some(ApsKeyOrigin::PreconfiguredGlobal)
    }

    /// APSDE-DATA.request — transmit application data through APS.
    ///
    /// Builds an APS header, optionally encrypts with a link key, fragments
    /// if needed, serializes into NWK NSDUs, and calls `nlde_data_request`.
    ///
    /// # Errors
    ///
    /// The APS status of a request that is invalid, that no permitted key can
    /// secure, that is too long, or that the NWK layer refuses.
    #[inline]
    pub async fn apsde_data_request(&mut self, req: &DataRequest<'_>) -> Result<DataConfirm, ApsStatus> {
        if self.nwk.nib().parent_link_provisional && req.src_endpoint != 0 {
            log::warn!("[APS] Application traffic blocked until the rejoin parent proves NWK security");
            return Err(ApsStatus::SecurityFail);
        }
        // Green Power alias transmission (GP 1.1 A.3.6.3.3) is only defined
        // for single unacknowledged NWK-secured frames: an APS ACK would be
        // addressed to the alias, and APS security/fragmentation bind the
        // frame to this device's own identity.
        #[cfg(feature = "green-power")]
        if req.alias_src_addr.is_some()
            && (req.alias_seq.is_none()
                || req.tx_options.ack_request()
                || req.tx_options.security_enabled()
                || req.payload.len() > APS_MAX_PAYLOAD)
        {
            return Err(ApsStatus::IllegalRequest);
        }
        let (nwk_dst, delivery_mode) = self.data_destination(req)?;
        let radius = if req.radius == 0 { self.default_radius() } else { req.radius };

        // APS security is end-to-end with one partner's link key: it is never
        // applied to group or broadcast frames (R22 §4.4.1.1).
        if req.tx_options.security_enabled()
            && matches!(delivery_mode, ApsDeliveryMode::Group | ApsDeliveryMode::Broadcast)
        {
            log::warn!("[APS] refusing APS security on a group/broadcast frame");
            return Err(ApsStatus::SecurityFail);
        }

        // R22 §2.2.8.4.5: an ASDU larger than one frame is fragmented when
        // the request permits it (R22 §2.2.8.4.5.1, see
        // `ApsLayer::start_fragmented_tx`). Without the `fragmentation` feature
        // it is refused with `ASDU_TOO_LONG`.
        if req.payload.len() > APS_MAX_PAYLOAD && req.tx_options.fragmentation_permitted() {
            #[cfg(feature = "fragmentation")]
            return self.start_fragmented_tx(req, nwk_dst, delivery_mode, radius).await;
            #[cfg(not(feature = "fragmentation"))]
            return Err(ApsStatus::AsduTooLong);
        }

        if req.tx_options.security_enabled() {
            return self.send_secured_data(req, nwk_dst, delivery_mode, radius).await;
        }
        self.send_plain_data(req, nwk_dst, delivery_mode, radius).await
    }

    /// Assemble one APS-secured frame: `header || auxiliary header ||
    /// CCM*(payload)`.
    ///
    /// The auxiliary header is serialized into the frame and authenticated in
    /// place, so the original send and every retransmission share a single
    /// emission of this assembly and of its CCM* call.
    #[inline(never)]
    pub(crate) fn assemble_secured_frame(
        &mut self,
        aps_header: &[u8],
        payload: &[u8],
        key: &AesKey,
        sec_hdr: &ApsSecurityHeader,
    ) -> Option<heapless::Vec<u8, 128>> {
        let mut frame = [0_u8; 128];
        if aps_header.len() >= frame.len() {
            return None;
        }
        let header_len = append(&mut frame, 0, aps_header)?;
        let sec_hdr_len = sec_hdr.serialize(frame.get_mut(header_len..)?);
        let aad_len = header_len.checked_add(sec_hdr_len)?;
        let mut authenticated_header = [0_u8; 64];
        authenticated_header.get_mut(..aad_len)?.copy_from_slice(frame.get(..aad_len)?);
        let control = authenticated_header.get_mut(header_len)?;
        *control = (*control & !SECURITY_LEVEL_MASK) | SEC_LEVEL_ENC_MIC_32;
        let encrypted = self.security.encrypt_with(
            self.nwk.mac_mut(),
            authenticated_header.get(..aad_len)?,
            payload,
            key,
            sec_hdr,
        )?;
        let len = append(&mut frame, aad_len, &encrypted)?;
        frame.get(..len)?.try_into().ok()
    }

    /// The authenticated end-to-end source of a Trust Center or parent
    /// command, `None` (and the command counted as ignored) when there is
    /// none. A command that claims this device's own address as its source
    /// is never one it sent (its own reports never go over the air): anyone
    /// holding the network key or the default global link key could forge
    /// one, so it is dropped.
    const fn authenticated_command_source(&mut self, security: IncomingCommandSecurity) -> Option<IeeeAddress> {
        // APS security authenticates the end-to-end command originator. NWK
        // security only proves that the last relay holds the network key, so
        // the auxiliary header source is a relay for any multi-hop frame; the
        // command source is the NWK header source (the originator).
        let claimed = if security.aps_secured { security.aps_source } else { security.nwk_originator };
        let Some(source) = claimed else {
            self.ignore_security_command();
            return None;
        };
        if !security.nwk_authenticated() || !is_device_ieee(source) || source == self.nwk.nib().ieee_address {
            self.ignore_security_command();
            return None;
        }
        Some(source)
    }

    /// The Trust Center a command from `src` is authenticated to come from:
    /// its APS security source, or — for a NWK-only command from 0x0000 — the
    /// configured centralized Trust Center.
    fn authenticated_trust_center_source(
        &self,
        src: ShortAddress,
        security: IncomingCommandSecurity,
    ) -> Option<IeeeAddress> {
        if security.aps_secured {
            let source = security.aps_source?;
            if let Some(configured) = centralized_trust_center(self.aib.aps_trust_center_address)
                && configured != source
            {
                return None;
            }
            return Some(source);
        }
        if src == ShortAddress::COORDINATOR && security.nwk_authenticated() {
            return centralized_trust_center(self.aib.aps_trust_center_address);
        }
        None
    }

    /// Durably commit the replay floor of a command now; a failed commit
    /// withdraws the command's acknowledgement.
    fn commit_command_replay(
        &mut self,
        replay: ApsReplayCounter,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) {
        if replay_commit(replay) {
            self.security.commit_replay_counter(replay);
        } else {
            log::error!("[APS] Durable replay-counter commit failed");
            self.pending_aps_ack = None;
        }
    }

    /// Commit the replay floor a command frame deferred past its dispatch, or
    /// hold it until the upper layer persisted the command's effect.
    ///
    /// A command defers at most one floor: an application link key and a
    /// network key Transport-Key differ in their key type, and the Trust Center
    /// and parent commands are no Transport-Key.
    fn commit_deferred_command_replays(
        &mut self,
        deferred: DeferredReplays,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) {
        if let Some(replay) = deferred.application_key {
            if self.application_key_persistence.pending {
                self.application_key_persistence.replay = Some(replay);
            } else {
                self.commit_command_replay(replay, replay_commit);
            }
        }
        if let Some(replay) = deferred.network_key {
            if self.network_key_persistence.pending {
                self.network_key_persistence.replay = Some(replay);
            } else {
                self.commit_command_replay(replay, replay_commit);
            }
        }
        #[cfg(feature = "router")]
        if let Some(replay) = deferred.security_indication {
            if self.pending_security_indication_persistence {
                self.pending_security_indication_replay = Some(replay);
            } else {
                self.commit_command_replay(replay, replay_commit);
            }
        }
    }

    /// Commit the volatile replay floor after the upper-layer journal write.
    #[cfg(feature = "router")]
    #[inline]
    pub fn complete_security_indication_persistence(&mut self) {
        if let Some(replay) = self.pending_security_indication_replay.take() {
            self.security.commit_replay_counter(replay);
        }
        self.pending_security_indication_persistence = false;
    }

    /// NWK destination and APS delivery mode of `req`.
    fn data_destination(&self, req: &DataRequest<'_>) -> Result<(ShortAddress, ApsDeliveryMode), ApsStatus> {
        match (req.dst_addr_mode, req.dst_address) {
            (ApsAddressMode::Short, ApsAddress::Short(address)) => {
                let mode = if address.get() > MAX_DEVICE_SHORT_ADDRESS {
                    ApsDeliveryMode::Broadcast
                } else {
                    ApsDeliveryMode::Unicast
                };
                Ok((address, mode))
            },
            // R22 §2.2.4.1.1: without NWK multicast a group-addressed frame is
            // a NWK broadcast to every rx-on-when-idle device (0xFFFD), not to
            // all devices including sleepy ones.
            (ApsAddressMode::Group, ApsAddress::Group(_)) => {
                Ok((ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, ApsDeliveryMode::Group))
            },
            (ApsAddressMode::Extended, ApsAddress::Extended(ieee)) => self
                .nwk
                .find_short_by_ieee(&ieee)
                .map(|short| (short, ApsDeliveryMode::Unicast))
                .ok_or(ApsStatus::NoShortAddress),
            (ApsAddressMode::Indirect, _) => {
                let ieee = self.nwk.nib().ieee_address;
                if self.binding_table.find_by_source(&ieee, req.src_endpoint, req.cluster_id).next().is_none() {
                    return Err(ApsStatus::NoBoundDevice);
                }
                Ok((ShortAddress::COORDINATOR, ApsDeliveryMode::Indirect))
            },
            (ApsAddressMode::Short | ApsAddressMode::Group | ApsAddressMode::Extended, _) => {
                Err(ApsStatus::InvalidParameter)
            },
        }
    }

    /// Run the APS security phase of an incoming frame whose APS header is
    /// the first `header_len` octets of `nwk_payload`.
    ///
    /// The decrypt, replay check and key derivation are `MacDriver`-
    /// independent, so they run in [`aps_decrypt_incoming`]. The two
    /// `NwkLayer<M>`-derived inputs are resolved here and handed in by value so
    /// the helper never sees `M`.
    fn decrypt_incoming(
        &mut self,
        nwk_payload: &[u8],
        header_len: usize,
        nwk_src: ShortAddress,
        deferral: ReplayDeferral,
        decrypted_buf: &mut ApsFrameBuffer,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) -> Option<ApsDecryptOutcome> {
        let frame = IncomingSecuredFrame {
            header_len,
            nwk_has_active_key: self.nwk.security().active_key().is_some(),
            nwk_payload,
            nwk_src_ieee: self.nwk.find_ieee_by_short(nwk_src),
            tc_address: self.aib.aps_trust_center_address,
        };
        aps_decrypt_incoming(self.nwk.mac_mut(), &mut self.security, &frame, decrypted_buf, deferral, replay_commit)
    }

    /// NWK radius of the frames this layer originates: twice the NIB maximum
    /// depth.
    const fn default_radius(&self) -> u8 { self.nwk.nib().max_depth.saturating_mul(2) }

    /// Drop a queued incoming APS acknowledgement after durable processing
    /// failed.
    #[inline]
    pub const fn discard_pending_aps_ack(&mut self) { self.pending_aps_ack = None; }

    /// Hand the APS command `cmd_id` with `cmd_data` to its handler.
    fn dispatch_command(
        &mut self,
        cmd_id: u8,
        cmd_data: &[u8],
        nwk_src: ShortAddress,
        security: IncomingCommandSecurity,
    ) {
        match ApsCommandId::from_u8(cmd_id) {
            Some(ApsCommandId::TransportKey) => self.handle_transport_key(cmd_data, nwk_src, security),
            Some(ApsCommandId::SwitchKey) => self.handle_switch_key(cmd_data, nwk_src, security),
            #[cfg(feature = "router")]
            Some(ApsCommandId::Tunnel) => self.handle_tunnel(cmd_data, nwk_src, security),
            #[cfg(feature = "router")]
            Some(ApsCommandId::UpdateDevice) => self.handle_update_device(cmd_data, nwk_src, security),
            Some(ApsCommandId::RemoveDevice) => self.handle_remove_device(cmd_data, security),
            #[cfg(feature = "router")]
            Some(ApsCommandId::RequestKey) => self.handle_request_key(cmd_data, security),
            #[cfg(feature = "router")]
            Some(ApsCommandId::VerifyKey) => self.handle_verify_key(cmd_data, security),
            Some(ApsCommandId::ConfirmKey) => self.handle_confirm_key(cmd_data, nwk_src, security),
            #[cfg(not(feature = "router"))]
            Some(
                ApsCommandId::Tunnel | ApsCommandId::UpdateDevice | ApsCommandId::RequestKey | ApsCommandId::VerifyKey,
            ) => self.ignore_security_command(),
            None => log::debug!("Unknown APS command 0x{cmd_id:02X}"),
        }
    }

    /// Whether the durable commit of an earlier frame is still open: no frame
    /// is processed until it settles.
    fn durable_commit_pending(&self) -> bool {
        if self.pending_data_replay.is_some() {
            log::error!("[APS] Dropping frame while a data-frame durable commit is pending");
            return true;
        }
        if self.application_key_persistence.replay.is_some() {
            log::error!("[APS] Dropping frame while an application-key durable commit is pending");
            return true;
        }
        if self.network_key_persistence.replay.is_some() {
            log::error!("[APS] Dropping frame while a network-key durable commit is pending");
            return true;
        }
        #[cfg(feature = "router")]
        if self.pending_security_indication_persistence {
            log::error!("[APS] Dropping frame while a security-command durable commit is pending");
            return true;
        }
        false
    }

    /// Forward a committed update to one authenticated Rx-off child.
    ///
    /// R22 §4.4.2.3 and §4.4.10: the descriptor names the Trust Center, but
    /// this parent originates the unicast using NWK security only, with APS
    /// ACK-request zero. The runtime owns durable intent and the bounded
    /// distribution window. Queue admission is not a delivery confirmation;
    /// NWK reports the tagged transaction after an actual MAC data poll.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` without a centralized Trust Center or when `child`
    /// is not an authorized Rx-off child with `child_ieee`, `SECURITY_FAIL`
    /// when no staged or active network key has `sequence`, and the APS status
    /// of a NWK failure.
    #[cfg(feature = "router")]
    #[inline]
    pub async fn forward_network_key_update(
        &mut self,
        child: ShortAddress,
        child_ieee: &IeeeAddress,
        sequence: u8,
    ) -> Result<(), ApsStatus> {
        let tc = centralized_trust_center(self.aib.aps_trust_center_address).ok_or(ApsStatus::InvalidParameter)?;
        if self.nwk.known_child_by_ieee(child_ieee) != Some(child)
            || !self.nwk.child_is_authorized(child_ieee)
            || !self
                .nwk
                .neighbor_table()
                .children()
                .any(|entry| entry.network_address == child && !entry.rx_on_when_idle)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        let key = Secret::new(
            self.nwk
                .security()
                .staged_key()
                .or_else(|| self.nwk.security().active_key())
                .filter(|entry| entry.seq_number == sequence)
                .map(|entry| entry.key)
                .ok_or(ApsStatus::SecurityFail)?,
        );
        // APS command header: unicast, unencrypted, ACK-request=0.
        let frame_control = u8::from(ApsFrameType::Command);
        let aps_counter = self.next_aps_counter();
        let mut buf = Secret::<37>::zeroed();
        // The NWK destination is this child, but R22 §4.4.2.3 preserves the
        // original zero descriptor destination and the originating TC source.
        let frame = write_parts(buf.as_mut_slice(), &[
            &[frame_control, aps_counter, u8::from(ApsCommandId::TransportKey), WIRE_KEY_TYPE_NETWORK],
            key.as_slice(),
            &[sequence],
            &BROADCAST_NETWORK_KEY_DESTINATION,
            &tc,
        ])
        .ok_or(ApsStatus::AsduTooLong)?;
        self.nwk.send_network_key_update_to_child(child, frame, sequence).await.map(|_| ()).map_err(nwk_status_to_aps)
    }

    /// Forward one tunneled APS command to its joining child.
    ///
    /// The tunneled APDU remains APS-encrypted end to end. Only the outer
    /// Tunnel command used the active network key; the child-facing NWK frame
    /// must be unsecured because the child does not know that key yet.
    ///
    /// # Errors
    ///
    /// `NO_SHORT_ADDRESS` when the destination is no child of this device, and
    /// the APS status of a NWK failure.
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub async fn forward_tunnel(&mut self, tunnel: &PendingApsTunnel) -> Result<(), ApsStatus> {
        let destination = self.nwk.known_child_by_ieee(&tunnel.destination).ok_or(ApsStatus::NoShortAddress)?;
        let radius = self.default_radius();
        self.nwk
            .nlde_data_request(destination, radius, tunnel.frame(), false, false)
            .await
            .map(|_| ())
            .map_err(nwk_status_to_aps)
    }

    /// Install the application link key `key` of an authenticated
    /// Transport-Key whose descriptor (partner IEEE address and initiator
    /// flag) is `descriptor`.
    fn handle_application_key_transport(
        &mut self,
        descriptor: &[u8],
        src: ShortAddress,
        security: IncomingCommandSecurity,
        key: &AesKey,
    ) {
        if !self.application_key_persistence.enabled {
            log::warn!("[APS] Transport-Key: application link keys require durable APS-table storage");
            return;
        }
        let Some(authenticated_tc) = self.authenticated_trust_center_source(src, security) else {
            log::warn!("[APS] rejecting unauthenticated Transport-Key command");
            return;
        };
        if !security.aps_secured
            || security.aps_key_identifier != Some(KEY_ID_KEY_LOAD)
            || centralized_trust_center(self.aib.aps_trust_center_address) != Some(authenticated_tc)
        {
            log::warn!("[APS] Transport-Key: invalid application-key protection");
            return;
        }
        let Some((&partner_ieee, &[_initiator, ..])) = descriptor.split_first_chunk::<8>() else {
            log::warn!("[APS] Transport-Key: App Link Key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        // An application link key is pairwise with a real remote device: never
        // the unassigned or broadcast IEEE address, and never this device
        // itself.
        if !is_device_ieee(partner_ieee) || partner_ieee == self.nwk.nib().ieee_address {
            log::warn!("[APS] Transport-Key: invalid application-key partner {partner_ieee:02X?}");
            self.ignore_security_command();
            return;
        }
        log::info!("[APS] Transport-Key: App Link Key from 0x{:04X}, partner={partner_ieee:02X?}", src.get());
        if self
            .security()
            .find_key(&partner_ieee, ApsKeyType::ApplicationLinkKey)
            .is_some_and(|existing| existing.key == *key)
        {
            log::info!("[APS] Duplicate application link key retained for partner {partner_ieee:02X?}");
            return;
        }
        let entry = ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: partner_ieee,
            key: *key,
            key_type: ApsKeyType::ApplicationLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        };
        if self.security_mut().add_key(entry).is_ok() {
            self.application_key_persistence.pending = true;
            log::info!("[APS] Application link key installed for partner {partner_ieee:02X?}");
        } else {
            log::error!("[APS] Application link key table full for partner {partner_ieee:02X?}");
        }
    }

    /// Handle an incoming APS Confirm-Key command (R21+ §4.7.3.6).
    ///
    /// A Confirm-Key is the Trust Center's verdict on the unique Trust Center
    /// link key, and the BDB state machine treats that verdict as a security
    /// predicate: a rejection is a hard failure that leaves the network. So
    /// only a frame that *proves* it came from the Trust Center may move any
    /// of the exchange counters. That requires all of:
    ///
    /// - APS security applied, decrypted and MIC-verified with the Data key
    ///   identifier, and **not** under the globally known `ZigBeeAlliance09`
    ///   key (a default-key Confirm-Key proves nothing and is never accepted);
    /// - the frame carried NWK security with an identified source, once a
    ///   network key is active;
    /// - the NWK source is the centralized Trust Center at 0x0000 and the APS
    ///   security source is the configured Trust Center IEEE address;
    /// - the payload parses, names the Trust Center link key type and is
    ///   addressed to this device's own IEEE address.
    ///
    /// Anything else — unsecured, forged, malformed, someone else's
    /// Confirm-Key — is counted in
    /// [`crate::ApsSecurityHandshakeStats::confirm_key_ignored`] and otherwise
    /// has no effect. Without that separation an attacker who never held the
    /// unique key could forge a rejection and force this device off the
    /// network, and could equally suppress the acknowledgement-gated
    /// compatibility path by moving `confirm_key_received`.
    fn handle_confirm_key(&mut self, data: &[u8], nwk_src: ShortAddress, security: IncomingCommandSecurity) {
        let Some(command) = parse_confirm_key_command(data) else {
            log::warn!("[APS] ignoring malformed Confirm-Key from 0x{:04X}", nwk_src.get());
            self.note_ignored_confirm_key();
            return;
        };

        let trust_center = centralized_trust_center(self.aib.aps_trust_center_address);
        let authenticated = security.aps_secured
            && !security.used_default_link_key()
            && security.aps_key_identifier == Some(KEY_ID_DATA_KEY)
            && nwk_src == ShortAddress::COORDINATOR
            // A Confirm-Key only ever arrives after the network key is in
            // place, so it must be NWK-secured by an identified sender too.
            // NWK security is hop by hop, so that sender is the last relay,
            // not necessarily the Trust Center — the APS MIC below is what
            // binds the frame to the Trust Center.
            && (security.nwk_authenticated() || self.nwk.security().active_key().is_none())
            && trust_center.is_some()
            && security.aps_source == trust_center
            && command.key_type == WIRE_KEY_TYPE_TC_LINK
            && command.destination == self.nwk.nib().ieee_address;

        if !authenticated {
            log::warn!(
                "[APS] ignoring unauthenticated Confirm-Key from 0x{:04X} (aps_secured={} default_key={} key_id={:?})",
                nwk_src.get(),
                security.aps_secured,
                security.used_default_link_key(),
                security.aps_key_identifier,
            );
            self.note_ignored_confirm_key();
            return;
        }

        let stats = &mut self.security_handshake_stats;
        stats.confirm_key_received = stats.confirm_key_received.wrapping_add(1);
        stats.last_confirm_key_source = nwk_src.get();
        stats.last_confirm_key_source_ieee = security.aps_source.unwrap_or([0_u8; 8]);
        stats.last_confirm_key_key_identifier = security.aps_key_identifier.unwrap_or(0xFF);
        stats.last_confirm_key_aps_secured = security.aps_secured;
        stats.last_confirm_key_nwk_secured = security.nwk_secured;
        stats.last_confirm_key_status = command.status;
        stats.last_confirm_key_type = command.key_type;
        stats.last_confirm_key_destination = command.destination;

        if command.status == CONFIRM_KEY_SUCCESS {
            stats.confirm_key_successes = stats.confirm_key_successes.wrapping_add(1);
            log::info!("[APS] Confirm-Key SUCCESS from the Trust Center");
        } else {
            // An authenticated refusal under the negotiated unique key stays a
            // hard failure for the BDB exchange.
            stats.confirm_key_rejections = stats.confirm_key_rejections.wrapping_add(1);
            log::warn!("[APS] Confirm-Key rejected by the Trust Center: status=0x{:02X}", command.status);
        }
    }

    /// Install the network key `key` (standard, or the unsupported legacy
    /// high-security `key_type`) of an authenticated Transport-Key whose
    /// descriptor (sequence number, destination and source IEEE addresses) is
    /// `descriptor`.
    fn handle_network_key_transport(
        &mut self,
        key_type: u8,
        descriptor: &[u8],
        src: ShortAddress,
        security: IncomingCommandSecurity,
        key: &AesKey,
    ) {
        if (security.aps_secured && security.aps_key_identifier != Some(KEY_ID_KEY_TRANSPORT))
            || (!security.aps_secured && !security.nwk_authenticated())
        {
            log::warn!("[APS] Transport-Key: invalid network-key protection");
            return;
        }
        let Some((&[key_seq], after_sequence)) = descriptor.split_first_chunk() else {
            log::warn!("[APS] Transport-Key: network-key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        let Some((&destination_ieee, after_destination)) = after_sequence.split_first_chunk::<8>() else {
            log::warn!("[APS] Transport-Key: network-key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        let Some((&tc_ieee, _)) = after_destination.split_first_chunk::<8>() else {
            log::warn!("[APS] Transport-Key: network-key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        let broadcast_update = destination_ieee == BROADCAST_NETWORK_KEY_DESTINATION;
        if destination_ieee != self.nwk.nib().ieee_address && !broadcast_update {
            log::warn!("[APS] Transport-Key: network key is for another device");
            return;
        }
        if broadcast_update && (!security.nwk_authenticated() || self.nwk.security().active_key().is_none()) {
            log::warn!("[APS] Transport-Key: broadcast network-key update lacks NWK authentication");
            return;
        }
        let initial_key = self.nwk.security().active_key().is_none();
        if initial_key && key_type == WIRE_KEY_TYPE_HIGH_SECURITY_NETWORK {
            // There is no prior forwarding transaction to supersede. An
            // unsupported initial key must not select a Trust Center or create
            // a persistence obligation.
            log::warn!("[APS] initial high-security Network Keys are unsupported");
            return;
        }
        if !initial_key && self.aib.aps_trust_center_address == BROADCAST_IEEE {
            log::warn!("[APS] Transport-Key: network-key updates are invalid in distributed security");
            return;
        }
        let Some(trust_center) = self.network_key_trust_center(tc_ieee, src, security, initial_key, broadcast_update)
        else {
            return;
        };
        self.aib_mut().aps_trust_center_address = trust_center;
        let join_method = initial_key.then_some(if trust_center == BROADCAST_IEEE {
            NetworkKeyJoinMethod::DistributedSecurityGlobal
        } else if security.used_default_link_key() {
            NetworkKeyJoinMethod::CentralizedPreconfiguredGlobal
        } else {
            NetworkKeyJoinMethod::CentralizedKeyPair
        });
        // Any later authenticated standard/high-security Network-Key transport
        // supersedes the old forwarding transaction, even if a new key cannot
        // be installed. Never treat unsupported high-security keys as standard
        // Network Keys.
        #[cfg(feature = "router")]
        {
            self.network_key_forwarding_intent = Some(NetworkKeyForwardingIntent::Stop);
            if self.network_key_persistence.enabled {
                self.network_key_persistence.pending = true;
            }
        }
        if key_type == WIRE_KEY_TYPE_HIGH_SECURITY_NETWORK {
            log::warn!("[APS] high-security Network Keys are unsupported");
            return;
        }
        self.install_network_key(key, key_seq, join_method, broadcast_update);
    }

    /// Handle an incoming APS Remove-Device command from the Trust Center.
    fn handle_remove_device(&mut self, data: &[u8], security: IncomingCommandSecurity) {
        let Some(source_address) = self.authenticated_command_source(security) else {
            return;
        };
        let Ok(child_address) = IeeeAddress::try_from(data) else {
            self.ignore_security_command();
            return;
        };
        if source_address != self.aib.aps_trust_center_address {
            self.ignore_security_command();
            return;
        }
        if !self.valid_data_key_security(source_address, security, true) {
            return;
        }
        if child_address == self.nwk.nib().ieee_address {
            self.pending_local_remove_device = true;
            return;
        }
        #[cfg(feature = "router")]
        if self.nwk.known_child_by_ieee(&child_address).is_some() {
            let _: bool = self.queue_security_indication(apsme::SecurityIndication::RemoveDevice(
                apsme::RemoveDeviceIndication { child_address, source_address },
            ));
        } else {
            self.ignore_security_command();
        }
        #[cfg(not(feature = "router"))]
        self.ignore_security_command();
    }

    /// Handle an incoming APS Request-Key command at the Trust Center.
    #[cfg(feature = "router")]
    fn handle_request_key(&mut self, data: &[u8], security: IncomingCommandSecurity) {
        if !self.is_trust_center() {
            self.ignore_security_command();
            return;
        }
        let Some(source_address) = self.authenticated_command_source(security) else {
            return;
        };
        if !self.valid_data_key_security(source_address, security, true) {
            return;
        }
        let Some((key_type, partner)) =
            data.split_first().and_then(|(&code, rest)| Some((ApsRequestKeyType::from_u8(code)?, rest)))
        else {
            self.ignore_security_command();
            return;
        };
        let requested_partner = match key_type {
            ApsRequestKeyType::TrustCenterLink => partner.is_empty().then_some(None),
            ApsRequestKeyType::ApplicationLink => {
                IeeeAddress::try_from(partner).ok().filter(|address| is_device_ieee(*address)).map(Some)
            },
        };
        let Some(partner_address) = requested_partner else {
            self.ignore_security_command();
            return;
        };
        let _: bool =
            self.queue_security_indication(apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication {
                key_type,
                partner_address,
                source_address,
            }));
    }

    /// Handle an incoming APS Switch-Key command.
    ///
    /// Activates the network key with the specified sequence number.
    fn handle_switch_key(&mut self, data: &[u8], src: ShortAddress, security: IncomingCommandSecurity) {
        let Some(&key_seq) = data.first() else {
            log::warn!("[APS] Switch-Key too short");
            return;
        };
        let authenticated = if self.aib.aps_trust_center_address == BROADCAST_IEEE || !security.nwk_authenticated() {
            None
        } else {
            self.authenticated_trust_center_source(src, security)
        };
        // R22 Table 4-6: APS encryption is not required, but extra APS
        // security is accepted only if it is a data key from the Trust Center
        // — never the well-known global key once a unique TC link key is
        // installed (the same rule as Remove-Device and Request-Key).
        let Some(trust_center) = authenticated else {
            log::warn!("[APS] rejecting unauthenticated Switch-Key command");
            self.ignore_security_command();
            return;
        };
        if !self.valid_data_key_security(trust_center, security, false) {
            log::warn!("[APS] rejecting Switch-Key secured with a non-data or global key");
            return;
        }
        if !self.nwk_mut().switch_active_network_key(key_seq) {
            log::warn!("[APS] Switch-Key references unknown network key sequence {key_seq}");
            return;
        }
        log::info!("[APS] Switch-Key: activate key seq={key_seq} from 0x{:04X}", src.get());
    }

    /// Install the Trust Center link key `key` of an authenticated
    /// Transport-Key whose descriptor (destination and Trust Center IEEE
    /// addresses) is `descriptor`.
    fn handle_tc_link_key_transport(
        &mut self,
        descriptor: &[u8],
        src: ShortAddress,
        security: IncomingCommandSecurity,
        key: &AesKey,
    ) {
        if self.aib.aps_trust_center_address == BROADCAST_IEEE {
            log::warn!("[APS] Transport-Key: Trust Center keys are invalid in distributed security");
            return;
        }
        let Some(authenticated_tc) = self.authenticated_trust_center_source(src, security) else {
            log::warn!("[APS] rejecting unauthenticated Transport-Key command");
            return;
        };
        if !security.aps_secured || security.aps_key_identifier != Some(KEY_ID_KEY_LOAD) {
            log::warn!("[APS] Transport-Key: invalid Trust Center key protection");
            return;
        }
        let Some((&destination_ieee, rest)) = descriptor.split_first_chunk::<8>() else {
            log::warn!("[APS] Transport-Key: TC Link Key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        let Some((&source_ieee, _)) = rest.split_first_chunk::<8>() else {
            log::warn!("[APS] Transport-Key: TC Link Key descriptor too short ({} bytes)", descriptor.len());
            return;
        };
        if destination_ieee != self.nwk.nib().ieee_address {
            log::warn!("[APS] Transport-Key: TC Link Key is for a different destination");
            return;
        }
        let Some(tc_ieee) = centralized_trust_center(source_ieee) else {
            log::warn!("[APS] Transport-Key: TC Link Key has no source IEEE");
            return;
        };
        if tc_ieee != authenticated_tc {
            log::warn!("[APS] Transport-Key: TC source address mismatch");
            return;
        }
        log::info!("[APS] Transport-Key: TC Link Key from 0x{:04X}, TC IEEE={tc_ieee:02X?}", src.get());
        self.aib_mut().aps_trust_center_address = tc_ieee;
        // ZHA's Ember Trust Center commonly returns its current TCLK rather
        // than generating a new key. Request-Key has already advanced the TC's
        // incoming APS counter, so restarting the replacement entry at zero
        // makes Verify-Key look like a replay. Carry the per-peer counter
        // forward across rekeys.
        let nwk_counter = self.nwk.nib().outgoing_frame_counter;
        let (
            outgoing_frame_counter,
            outgoing_frame_counter_limit,
            incoming_frame_counter,
            incoming_frame_counter_valid,
        ) = self.security.find_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey).filter(|prior| prior.key == *key).map_or(
            (nwk_counter, nwk_counter, 0, false),
            |prior| {
                (
                    prior.outgoing_frame_counter,
                    prior.outgoing_frame_counter_limit,
                    prior.incoming_frame_counter,
                    prior.incoming_frame_counter_valid,
                )
            },
        );
        let entry = ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: tc_ieee,
            key: *key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter,
            outgoing_frame_counter_limit,
            incoming_frame_counter,
            incoming_frame_counter_valid,
        };
        if self.security_mut().add_key(entry).is_err() {
            log::warn!("[APS] Transport-Key: APS key table is full");
        }
    }

    /// Handle an incoming APS Transport-Key command.
    ///
    /// Parses the key data and installs it into the appropriate security
    /// context (NWK key → `security::Context`, link key → APS security table).
    fn handle_transport_key(&mut self, data: &[u8], src: ShortAddress, security: IncomingCommandSecurity) {
        let Some((&key_type, rest)) = data.split_first() else {
            return;
        };
        let Some((&key_octets, descriptor)) = rest.split_first_chunk::<16>() else {
            return;
        };
        // Work on a local copy of the transported key that is wiped once the
        // command is handled, whichever branch returns (finding F14).
        let key = Secret::new(key_octets);
        self.handle_transport_key_with(key_type, descriptor, src, security, &key);
    }

    /// Install the key `key` of type `key_type` whose Transport-Key
    /// descriptor follows the key in `descriptor`.
    fn handle_transport_key_with(
        &mut self,
        key_type: u8,
        descriptor: &[u8],
        src: ShortAddress,
        security: IncomingCommandSecurity,
        key: &AesKey,
    ) {
        if self.nwk.security().active_key().is_some() && !security.nwk_authenticated() {
            log::warn!("[APS] rejecting Transport-Key without NWK authentication");
            return;
        }
        match key_type {
            WIRE_KEY_TYPE_NETWORK | WIRE_KEY_TYPE_HIGH_SECURITY_NETWORK => {
                self.handle_network_key_transport(key_type, descriptor, src, security, key);
            },
            WIRE_KEY_TYPE_APPLICATION_LINK => self.handle_application_key_transport(descriptor, src, security, key),
            WIRE_KEY_TYPE_TC_LINK => self.handle_tc_link_key_transport(descriptor, src, security, key),
            _ => log::debug!("[APS] Transport-Key: unknown key_type=0x{key_type:02X}"),
        }
    }

    /// Capture an APS Tunnel command from the Trust Center for hop-by-hop
    /// delivery to the joining child it names.
    #[cfg(feature = "router")]
    fn handle_tunnel(&mut self, data: &[u8], src: ShortAddress, security: IncomingCommandSecurity) {
        if !security.nwk_secured || security.aps_secured || src != ShortAddress::COORDINATOR {
            log::warn!(
                "[APS] Rejecting Tunnel from 0x{:04X}: NWK security={} APS security={}",
                src.get(),
                security.nwk_secured,
                security.aps_secured
            );
            return;
        }
        let Some((&destination, tunneled_frame)) = data.split_first_chunk::<8>() else {
            log::warn!("[APS] Tunnel payload too short: {}", data.len());
            return;
        };
        if self.nwk.known_child_by_ieee(&destination).is_none() {
            log::warn!("[APS] Tunnel destination is not a child of this device");
            return;
        }
        let Some((header, header_len)) = ApsHeader::parse(tunneled_frame) else {
            log::warn!("[APS] Tunnel contains a malformed APS frame");
            return;
        };
        if ApsFrameType::from_u8(header.frame_control.frame_type()) != Some(ApsFrameType::Command)
            || !header.frame_control.security()
        {
            log::warn!("[APS] Tunnel does not contain an APS-secured command");
            return;
        }
        let Some((security_header, security_header_len)) =
            tunneled_frame.get(header_len..).and_then(ApsSecurityHeader::parse)
        else {
            log::warn!("[APS] Tunnel contains a malformed APS security header");
            return;
        };
        let key_identifier = ApsSecurityHeader::key_identifier(security_header.security_control);
        if key_identifier != KEY_ID_KEY_TRANSPORT {
            log::warn!("[APS] Tunnel contains embedded key identifier {key_identifier}");
            return;
        }
        // At least one encrypted octet and the four-octet MIC follow the
        // auxiliary header.
        let min_len = header_len.saturating_add(security_header_len).saturating_add(5);
        if security_header.source_address != Some(self.aib.aps_trust_center_address) || min_len > tunneled_frame.len() {
            log::warn!("[APS] Tunnel command has an invalid source or encrypted payload");
            return;
        }
        if self.pending_tunnel.is_some() {
            log::warn!("[APS] Tunnel slot already occupied");
            return;
        }
        let Ok(frame) = tunneled_frame.try_into() else {
            log::warn!("[APS] Tunneled APS frame is too large");
            return;
        };
        self.pending_tunnel = Some(PendingApsTunnel { destination, frame });
    }

    /// Handle an incoming APS Update-Device command at the Trust Center.
    #[cfg(feature = "router")]
    fn handle_update_device(&mut self, data: &[u8], nwk_src: ShortAddress, security: IncomingCommandSecurity) {
        if !self.is_trust_center() {
            self.ignore_security_command();
            return;
        }
        let Some(source_address) = self.authenticated_command_source(security) else {
            return;
        };
        let aps_required = self.has_unique_trust_center_link_key(source_address);
        let valid = self.valid_data_key_security(source_address, security, aps_required);
        let fields = data.split_first_chunk::<8>().and_then(|(&device_address, rest)| {
            let [short_low, short_high, status] = <[u8; 3]>::try_from(rest).ok()?;
            Some((device_address, ShortAddress::new(u16::from_le_bytes([short_low, short_high])), status))
        });
        if fields.is_none() {
            self.ignore_security_command();
        }
        let Some((device_address, device_short_address, status_octet)) = fields.filter(|_| valid) else {
            return;
        };
        let Some(status) = ApsUpdateDeviceStatus::from_u8(status_octet) else {
            self.ignore_security_command();
            return;
        };
        if !is_device_ieee(device_address)
            || device_address == self.nwk.nib().ieee_address
            || !is_remote_device_short(device_short_address)
        {
            self.ignore_security_command();
            return;
        }
        let source_security = if !security.aps_secured {
            apsme::UpdateDeviceSecurity::NetworkOnly
        } else if security.used_default_link_key() {
            apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey
        } else {
            apsme::UpdateDeviceSecurity::LinkKey
        };
        let indication =
            apsme::UpdateDeviceIndication::new(device_address, device_short_address, source_address, status)
                .with_source(source_security, nwk_src);
        let _: bool = self.queue_security_indication(apsme::SecurityIndication::UpdateDevice(indication));
    }

    /// Handle an incoming APS Verify-Key command at the Trust Center.
    #[cfg(feature = "router")]
    fn handle_verify_key(&mut self, data: &[u8], security: IncomingCommandSecurity) {
        if !self.is_trust_center() {
            self.ignore_security_command();
            return;
        }
        let fields = data.split_first().and_then(|(&key_type, rest)| {
            let (&declared_source, hash) = rest.split_first_chunk::<8>()?;
            Some((key_type, declared_source, <[u8; 16]>::try_from(hash).ok()?))
        });
        let Some((key_type, declared_source, hash)) = fields.filter(|&(key_type, _, _)| {
            key_type == WIRE_KEY_TYPE_TC_LINK && security.nwk_authenticated() && !security.aps_secured
        }) else {
            self.ignore_security_command();
            return;
        };
        if !is_device_ieee(declared_source) || declared_source == self.nwk.nib().ieee_address {
            self.ignore_security_command();
            return;
        }
        let _: bool =
            self.queue_security_indication(apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication {
                hash,
                key_type,
                // Verify-Key is NWK-only and can arrive through a relay. The TC
                // verifies the declared peer's key hash before admission.
                source_address: declared_source,
            }));
    }

    /// Whether the Trust Center link key installed for `source` is unique,
    /// not the preconfigured global key.
    fn has_unique_trust_center_link_key(&self, source: IeeeAddress) -> bool {
        let default_key = self.security.default_tc_link_key();
        self.security.find_key(&source, ApsKeyType::TrustCenterLinkKey).is_some_and(|entry| entry.key != *default_key)
    }

    /// Count a Trust Center or parent security command that was ignored.
    const fn ignore_security_command(&mut self) {
        self.security_handshake_stats.security_commands_ignored =
            self.security_handshake_stats.security_commands_ignored.saturating_add(1);
    }

    /// Deliver an Update-Device indication locally when the Trust Center is
    /// itself the joining device's parent.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center and
    /// `device_address` and `device_short_address` name a remote device, and
    /// `TABLE_FULL` while an earlier security indication is still pending.
    #[cfg(feature = "router")]
    #[inline]
    pub fn indicate_local_update_device(
        &mut self,
        device_address: IeeeAddress,
        device_short_address: ShortAddress,
        status: ApsUpdateDeviceStatus,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center()
            || !is_device_ieee(device_address)
            || device_address == self.nwk.nib().ieee_address
            || !is_remote_device_short(device_short_address)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        let indication = apsme::SecurityIndication::UpdateDevice(
            apsme::UpdateDeviceIndication::new(
                device_address,
                device_short_address,
                self.nwk.nib().ieee_address,
                status,
            )
            .with_source(apsme::UpdateDeviceSecurity::Local, self.nwk.nib().network_address),
        );
        if self.queue_security_indication(indication) { Ok(()) } else { Err(ApsStatus::TableFull) }
    }

    /// Install an authenticated network key: the initial key when
    /// `join_method` records how this device joined, otherwise a staged
    /// update (`broadcast_update` when the Trust Center broadcast it).
    fn install_network_key(
        &mut self,
        key: &AesKey,
        key_seq: u8,
        join_method: Option<NetworkKeyJoinMethod>,
        broadcast_update: bool,
    ) {
        if join_method.is_some() {
            self.nwk_mut().security_mut().set_network_key(*key, key_seq);
            let nib = self.nwk_mut().nib_mut();
            nib.active_key_seq_number = key_seq;
            nib.security_enabled = true;
            self.network_key_join_method = join_method;
        } else if self.nwk_mut().security_mut().stage_network_key(*key, key_seq) {
            #[cfg(feature = "router")]
            if broadcast_update {
                self.network_key_forwarding_intent = Some(NetworkKeyForwardingIntent::Forward(key_seq));
            }
        } else {
            log::warn!("[APS] Transport-Key: sequence {key_seq} conflicts with the active key");
            return;
        }
        #[cfg(not(feature = "router"))]
        let _: bool = broadcast_update;
        if self.network_key_persistence.enabled {
            self.network_key_persistence.pending = true;
        }
    }

    /// Whether this device is the configured centralized Trust Center.
    #[inline]
    #[must_use = "the role is only read"]
    pub fn is_trust_center(&self) -> bool {
        centralized_trust_center(self.aib.aps_trust_center_address) == Some(self.nwk.nib().ieee_address)
    }

    /// The Trust Center a network-key Transport-Key naming `tc_ieee` as its
    /// source establishes, `None` when the command does not prove it.
    fn network_key_trust_center(
        &self,
        tc_ieee: IeeeAddress,
        src: ShortAddress,
        security: IncomingCommandSecurity,
        initial_key: bool,
        broadcast_update: bool,
    ) -> Option<IeeeAddress> {
        if tc_ieee == BROADCAST_IEEE {
            if !initial_key
                || broadcast_update
                || !security.aps_secured
                || !security.used_distributed_link_key()
                || security.used_default_link_key()
                || src != self.nwk.nib().parent_address
            {
                log::warn!("[APS] Transport-Key: invalid distributed-security key transport");
                return None;
            }
            return Some(BROADCAST_IEEE);
        }
        let Some(named_tc) = centralized_trust_center(tc_ieee) else {
            log::warn!("[APS] Transport-Key: invalid Trust Center source");
            return None;
        };
        let Some(authenticated_tc) = self.authenticated_trust_center_source(src, security).or_else(|| {
            // A parent's child-facing update is a fresh NWK unicast, not an
            // APS-authenticated TC-origin frame. Preserve the zero descriptor
            // destination. This narrow interoperability exception is only for
            // our configured parent and configured TC; arbitrary NWK origins
            // cannot claim TC authority.
            centralized_trust_center(self.aib.aps_trust_center_address).filter(|_| {
                !initial_key
                    && broadcast_update
                    && !security.aps_secured
                    && security.nwk_authenticated()
                    && src == self.nwk.nib().parent_address
                    && src.get() <= MAX_DEVICE_SHORT_ADDRESS
            })
        }) else {
            log::warn!("[APS] rejecting unauthenticated Transport-Key command");
            return None;
        };
        if security.used_distributed_link_key() || named_tc != authenticated_tc {
            log::warn!("[APS] Transport-Key: Trust Center source mismatch");
            return None;
        }
        Some(named_tc)
    }

    /// Reserve key and frame counter for an APS-secured data frame (see
    /// [`Self::aps_data_key_origin`]). `None` means no permitted key.
    fn next_aps_link_key_material(
        &mut self,
        destination: Option<&IeeeAddress>,
        nwk_destination: ShortAddress,
    ) -> Option<OutgoingApsSecurity> {
        let origin = self.aps_data_key_origin(destination, nwk_destination)?;
        let key = self.security.key_for_origin(&origin)?;
        let frame_counter = self.next_frame_counter_for(&origin)?;
        Some(OutgoingApsSecurity { frame_counter, key, origin })
    }

    /// Key and frame counter of the current Trust Center link key: the
    /// installed key-pair entry, otherwise the preconfigured global key.
    fn next_current_tc_link_key_material(&mut self) -> Option<OutgoingApsSecurity> {
        if let Some(tc_ieee) = nonzero_ieee(self.aib.aps_trust_center_address)
            && self.security.find_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey).is_some()
        {
            return self.next_key_pair_material(tc_ieee, ApsKeyType::TrustCenterLinkKey);
        }
        Some(OutgoingApsSecurity {
            frame_counter: self.next_default_tc_link_key_frame_counter()?,
            key:           *self.security.default_tc_link_key(),
            origin:        ApsKeyOrigin::PreconfiguredGlobal,
        })
    }

    /// Reserve the next outgoing frame counter of the preconfigured global
    /// Trust Center link key.
    #[cfg(not(feature = "global-aps-counter"))]
    fn next_default_tc_link_key_frame_counter(&mut self) -> Option<u32> {
        // The preconfigured global TC link key uses the same persistent
        // outgoing security counter as NWK security. This matches the Telink
        // stack and prevents Request-Key from restarting at zero after boot.
        self.nwk.nib_mut().next_frame_counter()
    }

    /// Reserve the next outgoing frame counter of the preconfigured global
    /// Trust Center link key: with `global-aps-counter` the preconfigured
    /// global keys take the one reserved APS counter instead of sharing the
    /// NWK counter.
    #[cfg(feature = "global-aps-counter")]
    fn next_default_tc_link_key_frame_counter(&mut self) -> Option<u32> { self.security.next_global_frame_counter() }

    /// Reserve the next outgoing APS frame counter of `origin`.
    ///
    /// Returns `None` when the key-pair entry is gone or its durably reserved
    /// counter range is exhausted — never a reused counter.
    pub(crate) fn next_frame_counter_for(&mut self, origin: &ApsKeyOrigin) -> Option<u32> {
        match *origin {
            ApsKeyOrigin::KeyPair { partner, key_type } => self.security.next_frame_counter(&partner, key_type),
            ApsKeyOrigin::PreconfiguredGlobal | ApsKeyOrigin::DistributedGlobal => {
                self.next_default_tc_link_key_frame_counter()
            },
        }
    }

    /// Key and frame counter of the Trust Center link key installed for
    /// `partner`; there is no fallback to a global key.
    fn next_installed_tc_link_key_material(&mut self, partner: IeeeAddress) -> Option<OutgoingApsSecurity> {
        self.next_key_pair_material(partner, ApsKeyType::TrustCenterLinkKey)
    }

    /// Key and frame counter of the `key_type` entry installed for `partner`.
    ///
    /// An entry that holds one of the global keys uses that key's shared
    /// counter.
    fn next_key_pair_material(&mut self, partner: IeeeAddress, key_type: ApsKeyType) -> Option<OutgoingApsSecurity> {
        let key = self.security.find_key(&partner, key_type)?.key;
        if key == *self.security.default_tc_link_key() {
            return Some(OutgoingApsSecurity {
                frame_counter: self.next_default_tc_link_key_frame_counter()?,
                key,
                origin: ApsKeyOrigin::PreconfiguredGlobal,
            });
        }
        if self.security.distributed_security_link_key().is_some_and(|global| key == *global) {
            return Some(OutgoingApsSecurity {
                frame_counter: self.next_default_tc_link_key_frame_counter()?,
                key,
                origin: ApsKeyOrigin::DistributedGlobal,
            });
        }
        Some(OutgoingApsSecurity {
            frame_counter: self.security.next_frame_counter(&partner, key_type)?,
            key,
            origin: ApsKeyOrigin::KeyPair { partner, key_type },
        })
    }

    /// Key and frame counter of the Trust Center link key for `partner`,
    /// falling back to the preconfigured global key.
    fn next_link_key_material_for(&mut self, partner: IeeeAddress) -> Option<OutgoingApsSecurity> {
        if self.security.find_key(&partner, ApsKeyType::TrustCenterLinkKey).is_some() {
            return self.next_key_pair_material(partner, ApsKeyType::TrustCenterLinkKey);
        }
        Some(OutgoingApsSecurity {
            frame_counter: self.next_default_tc_link_key_frame_counter()?,
            key:           *self.security.default_tc_link_key(),
            origin:        ApsKeyOrigin::PreconfiguredGlobal,
        })
    }

    /// Record a Confirm-Key that never authenticated, without touching any
    /// counter the BDB exchange reads.
    const fn note_ignored_confirm_key(&mut self) {
        let stats = &mut self.security_handshake_stats;
        stats.confirm_key_ignored = stats.confirm_key_ignored.wrapping_add(1);
    }

    /// IEEE address of the NWK originator (`nwk_src`): the NWK header
    /// extended source when supplied, otherwise the neighbour table entry for
    /// the short address, otherwise — for 0x0000 — the centralized Trust
    /// Center. `None` when the originator cannot be identified; the NWK
    /// auxiliary-header source (last hop) is never substituted.
    fn nwk_originator(&self, nwk_src: ShortAddress, nwk_security: IncomingNwkSecurity) -> Option<IeeeAddress> {
        nwk_security
            .originator
            .or_else(|| self.nwk.find_ieee_by_short(nwk_src))
            .or_else(|| {
                centralized_trust_center(self.aib.aps_trust_center_address)
                    .filter(|_| nwk_src == ShortAddress::COORDINATOR)
            })
            .and_then(nonzero_ieee)
            .filter(|address| *address != BROADCAST_IEEE)
    }

    /// The replay floor of the pending security indication, committed by
    /// [`Self::complete_security_indication_persistence`].
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the replay floor is only read"]
    pub const fn pending_security_indication_replay(&self) -> Option<ApsReplayCounter> {
        self.pending_security_indication_replay
    }

    /// Process an incoming APS frame.
    ///
    /// Parses the APS header from the NWK payload and returns an
    /// `DataIndication` for the upper layer.
    #[inline]
    pub fn process_incoming_aps_frame<'frame>(
        &mut self,
        nwk_payload: &'frame [u8],
        nwk_src: ShortAddress,
        nwk_dst: ShortAddress,
        lqi: u8,
        nwk_security: IncomingNwkSecurity,
        decrypted_buf: &'frame mut ApsFrameBuffer,
    ) -> Option<DataIndication<'frame>> {
        let mut volatile_commit = |_replay: ApsReplayCounter| true;
        self.process_incoming_aps_frame_with_replay_commit(
            IncomingNwkFrame::new(nwk_payload, nwk_src, nwk_dst, lqi, nwk_security),
            decrypted_buf,
            &mut volatile_commit,
        )
    }

    /// As [`Self::process_incoming_aps_frame_with_replay_commit`], optionally
    /// holding a data frame's verified APS replay floor.
    ///
    /// The caller must complete or abort data persistence before processing
    /// another frame and must not release the pending ACK before completion.
    #[inline]
    pub fn process_incoming_aps_frame_with_data_persistence<'frame>(
        &mut self,
        received: IncomingNwkFrame<'frame>,
        decrypted_buf: &'frame mut ApsFrameBuffer,
        defer_data_replay: bool,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) -> Option<DataIndication<'frame>> {
        let IncomingNwkFrame { lqi, nwk_dst, nwk_payload, nwk_security, nwk_src } = received;
        if self.durable_commit_pending() {
            return None;
        }
        // The previous frame's durable outcome is settled once the caller
        // hands over the next one: its reception state is final.
        self.pending_rx_rollback = None;
        #[cfg(feature = "fragmentation")]
        self.fragment_rx.finalize_delivered();

        let (header, consumed) = ApsHeader::parse(nwk_payload)?;
        let after_header = nwk_payload.get(consumed..)?;

        // Phase 1: APS security decryption.
        let aps = if header.frame_control.security() {
            let deferral = self.replay_deferral(header.frame_control.frame_type(), defer_data_replay);
            let Some(outcome) =
                self.decrypt_incoming(nwk_payload, consumed, nwk_src, deferral, decrypted_buf, replay_commit)
            else {
                self.counters.decrypt_failures = self.counters.decrypt_failures.wrapping_add(1);
                return None;
            };
            if outcome.replay_duplicate {
                self.counters.replays = self.counters.replays.wrapping_add(1);
            }
            self.pending_data_replay = outcome.deferred.data;
            Some(outcome)
        } else {
            None
        };
        let frame = ReceivedFrame { after_header, aps, header: &header, nwk_security, nwk_src };

        // Phase 2: frame type dispatch.
        match ApsFrameType::from_u8(header.frame_control.frame_type())? {
            ApsFrameType::Data => {
                let in_decrypted_buf = self.accept_data_frame(&frame, decrypted_buf)?;
                host_rx_security!(
                    self,
                    frame.key_origin(),
                    frame.aps.is_some_and(|outcome| outcome.global_link_key == Some(GlobalLinkKey::Default))
                );
                let delivered: &'frame ApsFrameBuffer = decrypted_buf;
                let payload = if in_decrypted_buf { delivered.payload() } else { after_header };
                data_indication(&frame, payload, nwk_dst, lqi)
            },
            ApsFrameType::Ack => {
                self.receive_ack_frame(&frame);
                None
            },
            ApsFrameType::Command => {
                self.receive_command_frame(&frame, decrypted_buf, replay_commit);
                None
            },
            ApsFrameType::InterPan => {
                log::debug!("Inter-PAN frame received");
                None
            },
        }
    }

    /// Process one APS frame while committing verified replay state before
    /// command dispatch, acknowledgement generation, or data delivery.
    #[inline]
    pub fn process_incoming_aps_frame_with_replay_commit<'frame>(
        &mut self,
        received: IncomingNwkFrame<'frame>,
        decrypted_buf: &'frame mut ApsFrameBuffer,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) -> Option<DataIndication<'frame>> {
        self.process_incoming_aps_frame_with_data_persistence(received, decrypted_buf, false, replay_commit)
    }

    /// Queue the data-format acknowledgement an incoming data frame asked for.
    ///
    /// Shared by the normal and duplicate reception paths so a retransmission
    /// is acknowledged exactly like the frame it repeats (R22 §2.2.4.1.3).
    /// Acknowledging is a *reception* acknowledgement, never acceptance: the
    /// frame may still be dropped as a duplicate, or fail application-level
    /// handling, after the acknowledgement is queued.
    ///
    /// An acknowledgement of an APS-secured data frame is APS-secured with the
    /// key that verified the frame (`aps_security`), so the originator can
    /// tell it apart from an acknowledgement forged by a device that only
    /// holds the network key.
    const fn queue_data_ack(&mut self, header: &ApsHeader, nwk_src: ShortAddress, aps_security: Option<ApsKeyOrigin>) {
        self.queue_data_ack_inner(header, nwk_src, aps_security, None);
    }

    /// [`Self::queue_data_ack`] with the windowed acknowledgement `fragment`
    /// of a fragmented transaction.
    const fn queue_data_ack_inner(
        &mut self,
        header: &ApsHeader,
        nwk_src: ShortAddress,
        aps_security: Option<ApsKeyOrigin>,
        fragment: Option<fragment::Ack>,
    ) {
        // Only an acknowledged unicast is ever acknowledged (R22 §2.2.4.1.3).
        if !header.frame_control.ack_request()
            || header.frame_control.delivery_mode() != u8::from(ApsDeliveryMode::Unicast)
        {
            return;
        }
        self.pending_aps_ack = Some(PendingApsAck {
            dst_addr: nwk_src,
            dst_endpoint: header.src_endpoint.unwrap_or(0),
            src_endpoint: header.dst_endpoint.unwrap_or(0),
            cluster_id: header.cluster_id.unwrap_or(0),
            profile_id: header.profile_id.unwrap_or(0),
            aps_counter: header.aps_counter,
            command: false,
            fragment,
            aps_security,
        });
    }

    /// Hold a Trust Center or parent security indication for the upper
    /// layer; returns `false` (and counts the drop) while an earlier one is
    /// still pending.
    #[cfg(feature = "router")]
    const fn queue_security_indication(&mut self, indication: apsme::SecurityIndication) -> bool {
        if self.pending_security_indication.is_some() {
            self.security_handshake_stats.security_indications_dropped =
                self.security_handshake_stats.security_indications_dropped.saturating_add(1);
            return false;
        }
        self.pending_security_indication = Some(indication);
        self.pending_security_indication_persistence = true;
        true
    }

    /// Match an incoming APS acknowledgement against the pending
    /// transactions.
    fn receive_ack_frame(&mut self, frame: &ReceivedFrame<'_>) {
        // A MIC-valid replay is still not an accepted APS frame. In
        // particular, the eight-bit APS counter may already have wrapped and
        // been reused by a newer outbound transaction; correlating this old
        // ACK would falsely complete that newer transaction. Replay acceptance
        // therefore precedes every ACK semantic or transaction-table action.
        if frame.replay_duplicate() {
            return;
        }
        let header = frame.header;
        let aps_secured = header.frame_control.security();
        if let Some(ext) = header.extended_header
            && ext.fragmentation != FRAG_NONE
        {
            #[cfg(feature = "fragmentation")]
            let _: bool = self.handle_fragment_ack(frame.nwk_src, header.aps_counter, ext, aps_secured);
            return;
        }
        if !self.confirm_ack_with_security(frame.nwk_src.get(), header.aps_counter, aps_secured) {
            log::debug!("APS ACK received (counter={}) - no matching pending", header.aps_counter);
        }
    }

    /// Acknowledge, authenticate and dispatch an incoming APS command, then
    /// commit or hold the replay floor it deferred.
    fn receive_command_frame(
        &mut self,
        frame: &ReceivedFrame<'_>,
        decrypted_buf: &mut ApsFrameBuffer,
        replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
    ) {
        let header = frame.header;
        let aps_secured = header.frame_control.security();
        log::info!("[APS RX] APS Command frame, sec={aps_secured}");
        // R22 §2.2.4.1.3/§2.2.5.1.1.5: an APS *command* frame that requests an
        // acknowledgement is acknowledged like any other APS frame, using the
        // command acknowledgement format (no endpoints and no cluster/profile
        // identifiers).
        //
        // This is generic R22 conformance, not a workaround for any particular
        // Trust Center: the 2026-08-09 ZiGate v3.23 capture shows that
        // coordinator sending every Transport-Key and Confirm-Key with
        // `ack_request = 0`, so it never waited for an acknowledgement from
        // us. Other coordinators do set the bit.
        //
        // The ACK is network-secured, so it is only queued once a network key
        // is active — the initial Transport-Key that carries that key can never
        // be acknowledged.
        if header.frame_control.ack_request()
            && header.frame_control.delivery_mode() == u8::from(ApsDeliveryMode::Unicast)
            && self.nwk.security().active_key().is_some()
        {
            self.pending_aps_ack = Some(PendingApsAck {
                dst_addr:     frame.nwk_src,
                dst_endpoint: 0,
                src_endpoint: 0,
                cluster_id:   0,
                profile_id:   0,
                aps_counter:  header.aps_counter,
                command:      true,
                fragment:     None,
                aps_security: None,
            });
        }
        if frame.replay_duplicate() {
            return;
        }
        let cmd_payload = if frame.aps.is_some() { decrypted_buf.payload() } else { frame.after_header };
        let Some((&cmd_id, cmd_data)) = cmd_payload.split_first() else {
            log::warn!("APS command frame with empty payload");
            return;
        };
        let security = IncomingCommandSecurity {
            aps_global_link_key: frame.aps.and_then(|aps| aps.global_link_key),
            aps_key_identifier: frame.aps.map(|aps| aps.key_identifier),
            aps_secured,
            aps_source: frame.aps.and_then(|aps| aps.aps_security_source),
            nwk_originator: self.nwk_originator(frame.nwk_src, frame.nwk_security),
            nwk_secured: frame.nwk_security.secured,
            nwk_source: frame.nwk_security.source,
        };
        self.dispatch_command(cmd_id, cmd_data, frame.nwk_src, security);
        if let Some(aps) = frame.aps {
            // Decrypted security commands carry key material (Transport-Key)
            // and are never delivered upward: wipe the plaintext now.
            decrypted_buf.clear();
            self.commit_deferred_command_replays(aps.deferred, replay_commit);
        }
    }

    /// Feed one received fragment into reassembly (R22 §2.2.8.4.5.2).
    ///
    /// Returns `Some(())` once the transaction is complete and the ASDU — in
    /// block order — is in `decrypted_buf`; `None` while blocks are missing or
    /// when the fragment is dropped. The windowed acknowledgement R22 asks for
    /// is queued here.
    #[cfg(feature = "fragmentation")]
    fn receive_fragment(&mut self, frame: &ReceivedFrame<'_>, decrypted_buf: &mut ApsFrameBuffer) -> Option<()> {
        let header = frame.header;
        let ext = header.extended_header?;
        // Fragmentation is only defined for acknowledged unicast
        // (R22 §2.2.8.4.5).
        if !header.frame_control.ack_request()
            || header.frame_control.delivery_mode() != u8::from(ApsDeliveryMode::Unicast)
        {
            log::warn!("[APS] dropping fragment from 0x{:04X}: not an acknowledged unicast", frame.nwk_src.get());
            return None;
        }
        // A replayed APS frame counter is never a retransmission: every
        // retransmitted block is secured again under a fresh counter.
        if frame.replay_duplicate() {
            return None;
        }
        let src = frame.nwk_src.get();
        let counter = header.aps_counter;
        let aps_security = frame.key_origin();
        if let Some(index) = self.find_duplicate(src, counter, true) {
            // The transaction was already delivered: the originator missed
            // the final acknowledgement, so repeat it (R22 §2.2.4.1.3).
            let window_start = self.dup_table.get(index).and_then(|entry| entry.fragment_window).unwrap_or(0);
            let ack = fragment::Ack { bitfield: 0xFF, fragmentation: ext.fragmentation, window_start };
            self.queue_data_ack_inner(header, frame.nwk_src, aps_security, Some(ack));
            return None;
        }

        let src_ieee = self.nwk.find_ieee_by_short(frame.nwk_src).and_then(nonzero_ieee);
        let now = self.nwk.mac().monotonic_micros();
        let window_size = self.aib.aps_max_window_size;
        let block = if ext.fragmentation == FRAG_FIRST { 0 } else { ext.block_number };
        let transaction = fragment::Transaction::new(src, src_ieee, counter);
        let block_in_decrypted_buf = frame.aps.is_some();
        let payload = if block_in_decrypted_buf { decrypted_buf.payload() } else { frame.after_header };
        let outcome =
            self.fragment_rx.insert_block(now, window_size, &transaction, ext.fragmentation, ext.block_number, payload);
        if block_in_decrypted_buf {
            // The block now lives in the reassembly session.
            decrypted_buf.clear();
        }
        let rollback = ApsRxRollback::FragmentBlock { src_addr: src, aps_counter: counter, block };
        match outcome {
            fragment::Outcome::Pending { ack, stored } => {
                if stored {
                    self.pending_rx_rollback = Some(rollback);
                }
                if ack.is_some() {
                    self.queue_data_ack_inner(header, frame.nwk_src, aps_security, ack);
                }
                None
            },
            fragment::Outcome::Complete { ack } => {
                let len = self.fragment_rx.take_reassembled(&transaction, &mut decrypted_buf.data)?;
                decrypted_buf.len = len;
                self.record_duplicate(src, counter, Some(ack.window_start));
                self.pending_rx_rollback = Some(rollback);
                self.queue_data_ack_inner(header, frame.nwk_src, aps_security, Some(ack));
                log::debug!("[APS] reassembled {len} octets from 0x{src:04X} counter={counter}");
                Some(())
            },
            fragment::Outcome::Rejected => {
                log::warn!("[APS] rejected fragment block {block} from 0x{src:04X} counter={counter}");
                None
            },
        }
    }

    /// Whether a command of `source` under the default global key is refused
    /// because `source` holds a unique Trust Center link key: not while that
    /// key is an unproven guess that keeps the global key open
    /// ([`security::Context::global_key_fallback_open`]).
    fn refuses_global_key_of(&self, source: IeeeAddress) -> bool {
        self.has_unique_trust_center_link_key(source) && !self.security.global_key_fallback_open(&source)
    }

    /// Which verified replay floor of an incoming frame of `frame_type` waits
    /// for a durable upper-layer write.
    const fn replay_deferral(&self, frame_type: u8, defer_data_replay: bool) -> ReplayDeferral {
        if frame_type == u8::from(ApsFrameType::Command) {
            ReplayDeferral::Command {
                application_key: self.application_key_persistence.enabled,
                network_key:     self.network_key_persistence.enabled,
            }
        } else if defer_data_replay && frame_type == u8::from(ApsFrameType::Data) {
            ReplayDeferral::Data
        } else {
            ReplayDeferral::Immediate
        }
    }

    /// Re-secure an APS retransmission held as `header || plaintext payload`.
    ///
    /// Every retry is encrypted again with a *fresh* frame counter of the same
    /// key-pair entry, so no nonce and no ciphertext is ever repeated
    /// (R22 §4.4.1.1) and a receiver enforcing APS replay protection accepts
    /// the retry. The APS header — hence the APS counter the acknowledgement
    /// and duplicate rejection use — is copied through unchanged.
    pub(crate) fn resecure_retransmission(
        &mut self,
        security: &PendingApsSecurity,
        plaintext_frame: &[u8],
    ) -> Option<heapless::Vec<u8, 128>> {
        // Only APSDE data registers secured retries. Security commands have
        // AR=0, so key-transport/key-load derivation cannot occur here.
        let (header, payload) = plaintext_frame.split_at_checked(usize::from(security.header_len))?;
        self.secure_with_origin(&security.origin, security.src_ieee, header, payload)
    }

    /// Secure `header || payload` with the current key of `origin` and a
    /// fresh outgoing frame counter of that key, using the default extended
    /// nonce with `src_ieee` as the auxiliary-header source address.
    ///
    /// Shared by APS retransmissions and secured APS acknowledgements.
    #[inline(never)]
    fn secure_with_origin(
        &mut self,
        origin: &ApsKeyOrigin,
        src_ieee: IeeeAddress,
        header: &[u8],
        payload: &[u8],
    ) -> Option<heapless::Vec<u8, 128>> {
        let key = self.security.key_for_origin(origin)?;
        let frame_counter = self.next_frame_counter_for(origin)?;
        let sec_hdr = ApsSecurityHeader {
            security_control: ApsSecurityHeader::APS_DEFAULT_EXT_NONCE,
            frame_counter,
            source_address: Some(src_ieee),
            key_seq_number: None,
        };
        self.assemble_secured_frame(header, payload, &key, &sec_hdr)
    }

    /// Whether an upper layer must durably apply the returned security
    /// indication before its replay floor and incoming APS ACK may commit.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn security_indication_persistence_pending(&self) -> bool { self.pending_security_indication_persistence }

    /// Transport an application link key to one endpoint of the requested
    /// pair. The descriptor names the *other* endpoint, never the Trust
    /// Center itself.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` for an invalid or identical pair,
    /// `NO_SHORT_ADDRESS` when `destination` has no known short address, and
    /// the errors of [`Self::send_application_link_key_to`].
    #[inline]
    pub async fn send_application_link_key(
        &mut self,
        destination: &IeeeAddress,
        partner: &IeeeAddress,
        key: &[u8; 16],
        initiator: bool,
    ) -> Result<(), ApsStatus> {
        if !is_device_ieee(*destination) || !is_device_ieee(*partner) || destination == partner {
            return Err(ApsStatus::InvalidParameter);
        }
        let destination_short = self.nwk.find_short_by_ieee(destination).ok_or(ApsStatus::NoShortAddress)?;
        self.send_application_link_key_to(destination_short, destination, partner, key, initiator).await
    }

    /// Address-explicit application-key transport for a restored TC record.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center and the
    /// pair and short address are valid, `SECURITY_FAIL` without an installed
    /// Trust Center link key for `destination`, and `NO_ACK` when the NWK
    /// layer refuses the frame.
    #[inline]
    pub async fn send_application_link_key_to(
        &mut self,
        destination_short: ShortAddress,
        destination: &IeeeAddress,
        partner: &IeeeAddress,
        key: &[u8; 16],
        initiator: bool,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center()
            || !is_device_ieee(*destination)
            || !is_device_ieee(*partner)
            || destination == partner
            || !is_remote_device_short(destination_short)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        let material = self.next_installed_tc_link_key_material(*destination).ok_or(ApsStatus::SecurityFail)?;
        let key_load_key =
            Secret::new(derive_key_load_key_with(self.nwk.mac_mut(), &material.key).ok_or(ApsStatus::SecurityFail)?);
        let mut buf = Secret::<27>::zeroed();
        let command = write_parts(buf.as_mut_slice(), &[
            &[u8::from(ApsCommandId::TransportKey), WIRE_KEY_TYPE_APPLICATION_LINK],
            key,
            partner,
            &[u8::from(initiator)],
        ])
        .ok_or(ApsStatus::InvalidParameter)?;
        self.send_link_key_secured_command(
            destination_short,
            &key_load_key,
            material.frame_counter,
            KEY_ID_KEY_LOAD,
            true,
            command,
        )
        .await
        .map(|_aps_counter| ())
    }

    /// Reply to Verify-Key.
    ///
    /// A successful response is protected by the verified key candidate.
    /// Failure without a matching key entry is sent APS-unencrypted, as
    /// required by R22 §4.4.8.1.3.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` for an invalid destination or a key type other
    /// than the Trust Center link key, `NO_SHORT_ADDRESS` when `destination`
    /// has no known short address, and the errors of
    /// [`Self::send_confirm_key_to`].
    #[inline]
    pub async fn send_confirm_key(
        &mut self,
        destination: &IeeeAddress,
        status: u8,
        key_type: u8,
    ) -> Result<(), ApsStatus> {
        if !is_device_ieee(*destination) || key_type != WIRE_KEY_TYPE_TC_LINK {
            return Err(ApsStatus::InvalidParameter);
        }
        let destination_short = self.nwk.find_short_by_ieee(destination).ok_or(ApsStatus::NoShortAddress)?;
        self.send_confirm_key_to(destination_short, destination, status, key_type).await
    }

    /// Address-explicit form for a restored Trust Center device record.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center and the
    /// destination, key type and short address are valid, `SECURITY_FAIL`
    /// when a success has no installed Trust Center link key to protect it,
    /// and the APS status of a NWK failure.
    #[inline]
    pub async fn send_confirm_key_to(
        &mut self,
        destination_short: ShortAddress,
        destination: &IeeeAddress,
        status: u8,
        key_type: u8,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center()
            || !is_device_ieee(*destination)
            || key_type != WIRE_KEY_TYPE_TC_LINK
            || !is_remote_device_short(destination_short)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        let mut buf = [0_u8; 11];
        let command = write_parts(&mut buf, &[&[u8::from(ApsCommandId::ConfirmKey), status, key_type], destination])
            .ok_or(ApsStatus::InvalidParameter)?;

        let result = if status == CONFIRM_KEY_SUCCESS {
            let material = self.next_installed_tc_link_key_material(*destination).ok_or(ApsStatus::SecurityFail)?;
            self.send_link_key_secured_command(
                destination_short,
                &material.key,
                material.frame_counter,
                KEY_ID_DATA_KEY,
                true,
                command,
            )
            .await
        } else {
            self.send_unsecured_aps_command(destination_short, command).await
        };

        // A floor committed under the confirmed key itself is kept: lowering
        // it would re-admit replays of frames already accepted with this key.
        // Only a floor inherited from the previous key value is reset.
        if result.is_ok() {
            self.security.reset_stale_incoming_floor(destination, ApsKeyType::TrustCenterLinkKey);
        }
        result.map(|_aps_counter| ())
    }

    /// Hand an APS data frame to the NWK layer. One that asks for an APS ACK
    /// learns its outcome end to end (the ACK, or the APS retries): it may
    /// wait in the NWK retry queue for a next hop that missed it
    /// ([`zigbee_nwk::NwkLayer::nlde_data_request_retrying`]). One without
    /// keeps the confirm of its first transmission, which its sender reports
    /// (a host's `messageSentHandler`).
    async fn send_data_frame(
        &mut self,
        dst: ShortAddress,
        radius: u8,
        frame: &[u8],
        options: ApsTxOptions,
    ) -> Result<NwkDataConfirm, NwkStatus> {
        if options.ack_request() {
            self.nwk.nlde_data_request_retrying(dst, radius, frame, options.use_nwk_key(), true).await
        } else {
            self.nwk.nlde_data_request(dst, radius, frame, options.use_nwk_key(), true).await
        }
    }

    /// Build and send an APSME-TRANSPORT-KEY command frame.
    ///
    /// A router on a distributed-security network uses the product-specific
    /// distributed global link key and names the command source as
    /// `0xffffffffffffffff`, while the APS nonce still carries the router's
    /// real IEEE address.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is a router of a
    /// distributed-security network and the child is a known, not yet
    /// authorized child, `SECURITY_FAIL` without the distributed link key or a
    /// frame counter, and `NO_ACK` when the NWK layer refuses the frame.
    #[cfg(feature = "router")]
    #[inline]
    pub async fn send_distributed_network_key(
        &mut self,
        child_short_address: ShortAddress,
        child_address: &IeeeAddress,
        network_key: &[u8; 16],
        key_sequence: u8,
    ) -> Result<(), ApsStatus> {
        if self.nwk.device_type() != DeviceType::Router
            || self.aib.aps_trust_center_address != BROADCAST_IEEE
            || !is_device_ieee(*child_address)
            || self.nwk.known_child_by_ieee(child_address) != Some(child_short_address)
            || self.nwk.child_is_authorized(child_address)
        {
            return Err(ApsStatus::InvalidParameter);
        }

        let base_key = self.security.distributed_security_link_key().copied().ok_or(ApsStatus::SecurityFail)?;
        let key_transport_key =
            derive_key_transport_key_with(self.nwk.mac_mut(), &base_key).ok_or(ApsStatus::SecurityFail)?;
        let frame_counter = self.next_default_tc_link_key_frame_counter().ok_or(ApsStatus::SecurityFail)?;

        let mut buf = Secret::<35>::zeroed();
        let command = write_parts(buf.as_mut_slice(), &[
            &[u8::from(ApsCommandId::TransportKey), WIRE_KEY_TYPE_NETWORK],
            network_key,
            &[key_sequence],
            child_address,
            &BROADCAST_IEEE,
        ])
        .ok_or(ApsStatus::InvalidParameter)?;

        self.send_link_key_secured_command(
            child_short_address,
            &key_transport_key,
            frame_counter,
            KEY_ID_KEY_TRANSPORT,
            false,
            command,
        )
        .await
        .map(|_aps_counter| ())
    }

    /// Deliver the initial network key either directly to a local child or in
    /// an APS Tunnel command through the joining child's parent.
    ///
    /// # Errors
    ///
    /// `NO_SHORT_ADDRESS` when the parent has no known short address, and the
    /// errors of [`Self::send_initial_network_key_to`].
    #[inline]
    pub async fn send_initial_network_key(
        &mut self,
        parent_address: &IeeeAddress,
        child_short_address: ShortAddress,
        child_address: &IeeeAddress,
        network_key: &[u8; 16],
        key_sequence: u8,
    ) -> Result<(), ApsStatus> {
        let local_ieee = self.nwk.nib().ieee_address;
        let parent_short = if *parent_address == local_ieee {
            ShortAddress::COORDINATOR
        } else {
            self.nwk.find_short_by_ieee(parent_address).ok_or(ApsStatus::NoShortAddress)?
        };
        self.send_initial_network_key_to(
            parent_short,
            parent_address,
            child_short_address,
            child_address,
            network_key,
            key_sequence,
        )
        .await
    }

    /// Address-explicit initial Network-Key transport for restored TC state.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center and the
    /// child and parent addresses are valid, `SECURITY_FAIL` without an
    /// installed Trust Center link key for the child, and the APS status of a
    /// NWK failure.
    #[inline]
    pub async fn send_initial_network_key_to(
        &mut self,
        parent_short: ShortAddress,
        parent_address: &IeeeAddress,
        child_short_address: ShortAddress,
        child_address: &IeeeAddress,
        network_key: &[u8; 16],
        key_sequence: u8,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center() || !is_device_ieee(*child_address) || !is_remote_device_short(child_short_address) {
            return Err(ApsStatus::InvalidParameter);
        }
        let local_ieee = self.nwk.nib().ieee_address;
        if *parent_address == local_ieee {
            return self
                .send_transport_key(
                    child_short_address,
                    child_address,
                    WIRE_KEY_TYPE_NETWORK,
                    network_key,
                    key_sequence,
                    &local_ieee,
                )
                .await;
        }

        if !is_remote_device_short(parent_short) {
            return Err(ApsStatus::InvalidParameter);
        }
        let material = self.next_installed_tc_link_key_material(*child_address).ok_or(ApsStatus::SecurityFail)?;
        let key_transport_key = Secret::new(
            derive_key_transport_key_with(self.nwk.mac_mut(), &material.key).ok_or(ApsStatus::SecurityFail)?,
        );

        let mut transport_buf = Secret::<35>::zeroed();
        let transport_command = write_parts(transport_buf.as_mut_slice(), &[
            &[u8::from(ApsCommandId::TransportKey), WIRE_KEY_TYPE_NETWORK],
            network_key,
            &[key_sequence],
            child_address,
            &local_ieee,
        ])
        .ok_or(ApsStatus::InvalidParameter)?;

        let inner_command = SecuredCommand {
            ack_request:    false,
            aps_counter:    self.next_aps_counter(),
            command:        transport_command,
            frame_counter:  material.frame_counter,
            key_identifier: KEY_ID_KEY_TRANSPORT,
            link_key:       &key_transport_key,
            src_ieee:       local_ieee,
        };
        let mut tunneled_frame = [0_u8; 64];
        let tunneled_len = build_tc_secured_command_frame_with(
            self.nwk.mac_mut(),
            &self.security,
            &inner_command,
            &mut tunneled_frame,
        )
        .ok_or(ApsStatus::SecurityFail)?;

        let mut tunnel_buf = [0_u8; 73];
        let tunnel_command = write_parts(&mut tunnel_buf, &[
            &[u8::from(ApsCommandId::Tunnel)],
            child_address,
            tunneled_frame.get(..tunneled_len).ok_or(ApsStatus::SecurityFail)?,
        ])
        .ok_or(ApsStatus::InvalidParameter)?;
        self.send_unsecured_aps_command(parent_short, tunnel_command).await.map(|_aps_counter| ())
    }

    /// Transmit an APS command secured with a link key.
    ///
    /// R22 4.4.10 security commands never request APS ACKs or register APS
    /// retransmissions. The return value identifies local submission only.
    async fn send_link_key_secured_command(
        &mut self,
        dst: ShortAddress,
        link_key: &AesKey,
        frame_counter: u32,
        key_identifier: u8,
        nwk_security: bool,
        command: &[u8],
    ) -> Result<u8, ApsStatus> {
        let secured = SecuredCommand {
            ack_request: false,
            aps_counter: self.next_aps_counter(),
            command,
            frame_counter,
            key_identifier,
            link_key,
            src_ieee: self.nwk.nib().ieee_address,
        };
        let mut buf = [0_u8; 80];
        let len = build_tc_secured_command_frame_with(self.nwk.mac_mut(), &self.security, &secured, &mut buf)
            .ok_or(ApsStatus::SecurityFail)?;
        let frame = buf.get(..len).ok_or(ApsStatus::SecurityFail)?;
        let radius = self.default_radius();
        self.nwk
            .nlde_data_request(dst, radius, frame, nwk_security, false)
            .await
            .map_err(|_status| ApsStatus::NoAck)?;
        Ok(secured.aps_counter)
    }

    /// Send a pending APS ACK if one is queued. Retain ownership on transport
    /// failure or cancellation so durable callers can retry before responding.
    ///
    /// # Errors
    ///
    /// `SECURITY_FAIL` when the acknowledgement of an APS-secured frame cannot
    /// be secured, and `NO_ACK` when the NWK layer refuses it.
    #[inline]
    pub async fn send_pending_aps_ack(&mut self) -> Result<(), ApsStatus> {
        let Some(ack_info) = self.pending_aps_ack.clone() else {
            return Ok(());
        };

        let aps_secured = ack_info.aps_security.is_some() && !ack_info.command;
        let mut buf = [0_u8; 16];
        let header_len = build_aps_ack_header(&ack_info, aps_secured).serialize(&mut buf);
        let header = buf.get(..header_len).ok_or(ApsStatus::IllegalRequest)?;
        let secured_frame = match ack_info.aps_security {
            Some(origin) if aps_secured => {
                let src_ieee = self.nwk.nib().ieee_address;
                Some(self.secure_with_origin(&origin, src_ieee, header, &[]).ok_or(ApsStatus::SecurityFail)?)
            },
            Some(_) | None => None,
        };
        let frame = secured_frame.as_deref().unwrap_or(header);

        let radius = self.default_radius();
        self.nwk
            .nlde_data_request(ack_info.dst_addr, radius, frame, true, false)
            .await
            .map_err(|_status| ApsStatus::NoAck)?;
        self.pending_aps_ack = None;

        log::debug!("[APS] Sent ACK (counter={}) to 0x{:04X}", ack_info.aps_counter, ack_info.dst_addr.get());
        Ok(())
    }

    /// Send `req` without APS security in one frame.
    async fn send_plain_data(
        &mut self,
        req: &DataRequest<'_>,
        nwk_dst: ShortAddress,
        delivery_mode: ApsDeliveryMode,
        radius: u8,
    ) -> Result<DataConfirm, ApsStatus> {
        // GP 1.1.2 A.3.6.3.3.2: an alias frame's APS counter has the same
        // value as its alias NWK sequence number, so every proxy tunnelling
        // the same GPDF sends an identical APS header; this device's own
        // counter is left untouched.
        #[cfg(feature = "green-power")]
        let aps_counter = req.alias_src_addr.and(req.alias_seq).unwrap_or_else(|| self.next_aps_counter());
        #[cfg(not(feature = "green-power"))]
        let aps_counter = self.next_aps_counter();

        let mut buf = [0_u8; 128];
        let header_len = data_header(delivery_mode, req, aps_counter, false).serialize(&mut buf);
        let total_len = append(&mut buf, header_len, req.payload).ok_or(ApsStatus::AsduTooLong)?;
        let frame = buf.get(..total_len).ok_or(ApsStatus::AsduTooLong)?;

        log::info!(
            "[APS TX] ep={}/{} cl=0x{:04X} prof=0x{:04X} cnt={} hdr={:02X?}",
            req.src_endpoint,
            req.dst_endpoint,
            req.cluster_id,
            req.profile_id,
            aps_counter,
            frame.get(..12).unwrap_or(frame),
        );

        #[cfg(feature = "green-power")]
        if let Some((alias_addr, alias_seq)) = req.alias_src_addr.zip(req.alias_seq) {
            self.nwk.set_tx_alias(alias_addr, alias_seq);
        }
        match self.send_data_frame(nwk_dst, radius, frame, req.tx_options).await {
            Ok(_confirm) => {
                if req.tx_options.ack_request() {
                    let _: Option<usize> = self.register_ack_pending(aps_counter, nwk_dst.get(), frame);
                }
                Ok(DataConfirm::success(req, aps_counter))
            },
            // An acknowledged frame the NWK layer could not keep while the
            // route discovery for its destination runs: its retransmission
            // takes the route found.
            Err(NwkStatus::RouteDiscoveryFailed)
                if req.tx_options.ack_request() && self.nwk.route_discovery_active(nwk_dst) =>
            {
                let index = self.register_ack_pending(aps_counter, nwk_dst.get(), frame);
                self.keep_ack_for_route_discovery(index);
                Ok(DataConfirm::success(req, aps_counter))
            },
            Err(nwk_err) => {
                log::warn!("APSDE-DATA.request failed: NWK error {nwk_err:?}");
                Err(nwk_status_to_aps(nwk_err))
            },
        }
    }

    /// Ask a parent/router to remove one of its children.
    ///
    /// R22 Table 4-7 requires APS encryption for Remove-Device under both
    /// unique and global Trust Center link keys.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` for an invalid parent or child, `NO_SHORT_ADDRESS`
    /// when the parent has no known short address, and the errors of
    /// [`Self::send_remove_device_to`].
    #[inline]
    pub async fn send_remove_device(
        &mut self,
        parent_address: &IeeeAddress,
        child_address: &IeeeAddress,
    ) -> Result<(), ApsStatus> {
        if !is_device_ieee(*parent_address) || !is_device_ieee(*child_address) {
            return Err(ApsStatus::InvalidParameter);
        }
        let parent_short = self.nwk.find_short_by_ieee(parent_address).ok_or(ApsStatus::NoShortAddress)?;
        self.send_remove_device_to(parent_short, parent_address, child_address).await
    }

    /// Address-explicit form used by a Trust Center restoring its durable
    /// device database before the volatile NWK address map is repopulated.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center and the
    /// addresses are valid, `SECURITY_FAIL` without an installed Trust Center
    /// link key for the parent, and `NO_ACK` when the NWK layer refuses the
    /// frame.
    #[inline]
    pub async fn send_remove_device_to(
        &mut self,
        parent_short: ShortAddress,
        parent_address: &IeeeAddress,
        child_address: &IeeeAddress,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center()
            || !is_device_ieee(*parent_address)
            || !is_device_ieee(*child_address)
            || !is_remote_device_short(parent_short)
        {
            return Err(ApsStatus::InvalidParameter);
        }
        let mut buf = [0_u8; 9];
        let command = write_parts(&mut buf, &[&[u8::from(ApsCommandId::RemoveDevice)], child_address])
            .ok_or(ApsStatus::InvalidParameter)?;
        let material = self.next_installed_tc_link_key_material(*parent_address).ok_or(ApsStatus::SecurityFail)?;
        self.send_link_key_secured_command(
            parent_short,
            &material.key,
            material.frame_counter,
            KEY_ID_DATA_KEY,
            true,
            command,
        )
        .await
        .map(|_aps_counter| ())
    }

    /// Build and send an APSME-REQUEST-KEY to the Trust Center.
    ///
    /// After receiving the NWK key via Transport-Key, the device must request
    /// a unique TC link key. Z2M requires this within ~10s of joining.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` without a centralized Trust Center,
    /// `SECURITY_FAIL` without a frame counter of the Trust Center link key,
    /// and `NO_ACK` when the NWK layer refuses the frame.
    #[inline]
    pub async fn send_request_key(&mut self, tc_addr: ShortAddress) -> Result<(), ApsStatus> {
        if centralized_trust_center(self.aib.aps_trust_center_address).is_none() {
            return Err(ApsStatus::InvalidParameter);
        }
        log::info!("[APS] Sending APSME-REQUEST-KEY to TC 0x{:04X}", tc_addr.get());
        let command = [u8::from(ApsCommandId::RequestKey), WIRE_KEY_TYPE_TC_LINK];
        let material = self.next_current_tc_link_key_material().ok_or(ApsStatus::SecurityFail)?;
        self.send_link_key_secured_command(
            tc_addr,
            &material.key,
            material.frame_counter,
            KEY_ID_DATA_KEY,
            true,
            &command,
        )
        .await
        .map(|_aps_counter| ())
    }

    /// Send `req` APS-secured with the key-pair entry of its destination in
    /// one frame.
    async fn send_secured_data(
        &mut self,
        req: &DataRequest<'_>,
        nwk_dst: ShortAddress,
        delivery_mode: ApsDeliveryMode,
        radius: u8,
    ) -> Result<DataConfirm, ApsStatus> {
        let dst_ieee = self.nwk.find_ieee_by_short(nwk_dst);
        let material = self.next_aps_link_key_material(dst_ieee.as_ref(), nwk_dst).ok_or(ApsStatus::SecurityFail)?;
        let src_ieee = self.nwk.nib().ieee_address;
        let sec_hdr = ApsSecurityHeader {
            security_control: ApsSecurityHeader::APS_DEFAULT_EXT_NONCE,
            frame_counter:    material.frame_counter,
            source_address:   Some(src_ieee),
            key_seq_number:   None,
        };
        let aps_counter = self.next_aps_counter();

        // The plaintext form — APS header followed by the payload — is both
        // what CCM* authenticates and what a retransmission has to be
        // re-secured from, so it is built once here.
        let mut buf = [0_u8; 128];
        let header_len = data_header(delivery_mode, req, aps_counter, true).serialize(&mut buf);
        let plaintext_len = append(&mut buf, header_len, req.payload).ok_or(ApsStatus::AsduTooLong)?;
        let plaintext = buf.get(..plaintext_len).ok_or(ApsStatus::AsduTooLong)?;
        let (header, payload) = plaintext.split_at_checked(header_len).ok_or(ApsStatus::AsduTooLong)?;
        let retry_security = PendingApsSecurity {
            origin: material.origin,
            src_ieee,
            header_len: u8::try_from(header_len).map_err(|_overflow| ApsStatus::AsduTooLong)?,
        };

        let Some(frame) = self.assemble_secured_frame(header, payload, &material.key, &sec_hdr) else {
            log::warn!("[APS] APS encryption failed");
            return Err(ApsStatus::SecurityFail);
        };

        match self.send_data_frame(nwk_dst, radius, &frame, req.tx_options).await {
            Ok(_confirm) => {
                if req.tx_options.ack_request() {
                    // Track the *plaintext* frame: a retry must be secured
                    // again with a fresh counter, never replayed as the same
                    // nonce and ciphertext.
                    let _: Option<usize> =
                        self.register_secured_ack_pending(aps_counter, nwk_dst.get(), plaintext, retry_security);
                }
                Ok(DataConfirm::success(req, aps_counter))
            },
            // See `send_plain_data`.
            Err(NwkStatus::RouteDiscoveryFailed)
                if req.tx_options.ack_request() && self.nwk.route_discovery_active(nwk_dst) =>
            {
                let index = self.register_secured_ack_pending(aps_counter, nwk_dst.get(), plaintext, retry_security);
                self.keep_ack_for_route_discovery(index);
                Ok(DataConfirm::success(req, aps_counter))
            },
            Err(nwk_err) => Err(nwk_status_to_aps(nwk_err)),
        }
    }

    /// Build and send an APSME-SWITCH-KEY command frame.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` unless this device is the Trust Center,
    /// `SECURITY_FAIL` without a frame counter of the destination's link key,
    /// and the APS status of a NWK failure.
    #[inline]
    pub async fn send_switch_key(
        &mut self,
        dst: ShortAddress,
        dst_ieee: &IeeeAddress,
        key_seq_number: u8,
    ) -> Result<(), ApsStatus> {
        if !self.is_trust_center() {
            return Err(ApsStatus::InvalidParameter);
        }
        log::info!("[APS] Sending Switch-Key to 0x{:04X} seq={key_seq_number}", dst.get());
        // cmd_id(1) + key_seq(1)
        let payload = [u8::from(ApsCommandId::SwitchKey), key_seq_number];
        if *dst_ieee == BROADCAST_IEEE {
            return self
                .send_unsecured_aps_command(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, &payload)
                .await
                .map(|_aps_counter| ());
        }
        let material = self.next_link_key_material_for(*dst_ieee).ok_or(ApsStatus::SecurityFail)?;
        self.send_link_key_secured_command(dst, &material.key, material.frame_counter, KEY_ID_DATA_KEY, true, &payload)
            .await
            .map(|_aps_counter| ())
    }

    /// Send APSME-VERIFY-KEY using the installed per-device Trust Center link
    /// key. BDB calls this only after Transport-Key installed that exact key;
    /// falling back here would hash with the wrong security state. The
    /// resulting Verify-Key command itself is APS-unencrypted as required by
    /// R22.
    ///
    /// # Errors
    ///
    /// `SECURITY_FAIL` without a Trust Center or its installed link key, and
    /// the errors of [`Self::send_verify_key`].
    #[inline]
    pub async fn send_tc_verify_key(&mut self, tc_addr: ShortAddress) -> Result<(), ApsStatus> {
        let local_ieee = self.nwk.nib().ieee_address;
        let tc_ieee = nonzero_ieee(self.aib.aps_trust_center_address).ok_or(ApsStatus::SecurityFail)?;
        let tc_key = self
            .security
            .find_key(&tc_ieee, ApsKeyType::TrustCenterLinkKey)
            .map(|entry| entry.key)
            .ok_or(ApsStatus::SecurityFail)?;
        let hash = derive_verify_key_hash_with(self.nwk.mac_mut(), &tc_key).ok_or(ApsStatus::SecurityFail)?;
        self.security_handshake_stats.last_verify_key_trust_center = tc_ieee;
        self.send_verify_key(tc_addr, &local_ieee, WIRE_KEY_TYPE_TC_LINK, &hash).await
    }

    /// Build and send an APSME-TRANSPORT-KEY command frame.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` for an unsupported key type or a broadcast network
    /// key from a device that is not the Trust Center, `SECURITY_FAIL` when
    /// the protecting key cannot be derived or has no frame counter, and the
    /// APS status of a NWK failure.
    #[inline]
    pub async fn send_transport_key(
        &mut self,
        dst: ShortAddress,
        dst_ieee: &IeeeAddress,
        key_type: u8,
        key: &[u8; 16],
        key_seq_number: u8,
        src_ieee: &IeeeAddress,
    ) -> Result<(), ApsStatus> {
        log::info!("[APS] Sending Transport-Key to 0x{:04X} type={key_type}", dst.get());
        let network_key = key_type == WIRE_KEY_TYPE_NETWORK;
        let broadcast_network_key = network_key && *dst_ieee == BROADCAST_IEEE;
        let header = [u8::from(ApsCommandId::TransportKey), key_type];
        let mut buf = Secret::<35>::zeroed();
        let payload = match key_type {
            WIRE_KEY_TYPE_NETWORK => {
                let destination = if broadcast_network_key { &BROADCAST_NETWORK_KEY_DESTINATION } else { dst_ieee };
                write_parts(buf.as_mut_slice(), &[&header, key, &[key_seq_number], destination, src_ieee])
            },
            WIRE_KEY_TYPE_APPLICATION_LINK => write_parts(buf.as_mut_slice(), &[&header, key, dst_ieee, &[0]]),
            WIRE_KEY_TYPE_TC_LINK => write_parts(buf.as_mut_slice(), &[&header, key, dst_ieee, src_ieee]),
            _ => return Err(ApsStatus::InvalidParameter),
        }
        .ok_or(ApsStatus::InvalidParameter)?;
        if broadcast_network_key {
            if !self.is_trust_center() {
                return Err(ApsStatus::InvalidParameter);
            }
            return self.send_unsecured_aps_command(ShortAddress::BROADCAST, payload).await.map(|_aps_counter| ());
        }

        let material = self.next_link_key_material_for(*dst_ieee).ok_or(ApsStatus::SecurityFail)?;
        let (derived_key, key_identifier) = if network_key {
            (derive_key_transport_key_with(self.nwk.mac_mut(), &material.key), KEY_ID_KEY_TRANSPORT)
        } else {
            (derive_key_load_key_with(self.nwk.mac_mut(), &material.key), KEY_ID_KEY_LOAD)
        };
        let security_key = Secret::new(derived_key.ok_or(ApsStatus::SecurityFail)?);
        let joining_child =
            network_key && self.nwk.known_child_by_ieee(dst_ieee).is_some() && !self.nwk.child_is_authorized(dst_ieee);
        self.send_link_key_secured_command(
            dst,
            &security_key,
            material.frame_counter,
            key_identifier,
            !joining_child,
            payload,
        )
        .await
        .map(|_aps_counter| ())
    }

    /// Send `cmd_payload` as an APS command without APS security and return
    /// the APS counter it used.
    async fn send_unsecured_aps_command(&mut self, dst: ShortAddress, cmd_payload: &[u8]) -> Result<u8, ApsStatus> {
        let aps_counter = self.next_aps_counter();
        let mut buf = [0_u8; 80];
        let header_len = command_header(aps_counter, false, false).serialize(&mut buf);
        let total_len = append(&mut buf, header_len, cmd_payload).ok_or(ApsStatus::IllegalRequest)?;
        let frame = buf.get(..total_len).ok_or(ApsStatus::IllegalRequest)?;
        let radius = self.default_radius();
        self.nwk.nlde_data_request(dst, radius, frame, true, false).await.map_err(nwk_status_to_aps)?;
        Ok(aps_counter)
    }

    /// Notify the centralized Trust Center that a child joined, rejoined or
    /// left.
    ///
    /// A unique Trust Center link key requires APS encryption. With the
    /// preconfigured global key, Zigbee interoperability rules permit sending
    /// both the APS-encrypted and NWK-only forms.
    /// Security commands request no APS ACK and have no APS retransmission.
    /// Success means at least one applicable copy was accepted by the lower
    /// layer, not that the Trust Center received or processed the notification.
    ///
    /// # Errors
    ///
    /// `INVALID_PARAMETER` without a Trust Center, `SECURITY_FAIL` without
    /// NWK security or a Trust Center link key frame counter, and the error of
    /// the last copy when no copy was accepted.
    #[inline]
    pub async fn send_update_device(
        &mut self,
        device_address: &IeeeAddress,
        device_short_address: ShortAddress,
        status: ApsUpdateDeviceStatus,
    ) -> Result<(), ApsStatus> {
        let trust_center = self.aib.aps_trust_center_address;
        if !is_device_ieee(trust_center) {
            return Err(ApsStatus::InvalidParameter);
        }
        if !self.nwk.nib().security_enabled {
            return Err(ApsStatus::SecurityFail);
        }

        let mut buf = [0_u8; 12];
        let command = write_parts(&mut buf, &[
            &[u8::from(ApsCommandId::UpdateDevice)],
            device_address,
            &device_short_address.get().to_le_bytes(),
            &[u8::from(status)],
        ])
        .ok_or(ApsStatus::InvalidParameter)?;

        let has_unique_key = self.has_unique_trust_center_link_key(trust_center);
        let material = self.next_current_tc_link_key_material().ok_or(ApsStatus::SecurityFail)?;
        let encrypted = self
            .send_link_key_secured_command(
                ShortAddress::COORDINATOR,
                &material.key,
                material.frame_counter,
                KEY_ID_DATA_KEY,
                true,
                command,
            )
            .await;

        if has_unique_key {
            return encrypted.map(|_aps_counter| ());
        }

        let nwk_only = self.send_unsecured_aps_command(ShortAddress::COORDINATOR, command).await;
        match (encrypted, nwk_only) {
            (Ok(_), Ok(_)) => Ok(()),
            (Ok(_), Err(error)) => {
                log::warn!("[APS] NWK-only Update-Device copy failed: {error:?}");
                Ok(())
            },
            (Err(error), Ok(_)) => {
                log::warn!("[APS] APS-secured Update-Device copy failed: {error:?}");
                Ok(())
            },
            (Err(_), Err(error)) => Err(error),
        }
    }

    /// Build and send an APSME-VERIFY-KEY command frame.
    ///
    /// # Errors
    ///
    /// The APS status of a NWK failure.
    #[inline]
    pub async fn send_verify_key(
        &mut self,
        dst: ShortAddress,
        src_ieee: &IeeeAddress,
        key_type: u8,
        hash: &[u8; 16],
    ) -> Result<(), ApsStatus> {
        log::info!("[APS] Sending Verify-Key to 0x{:04X} type={key_type}", dst.get());
        let payload = build_verify_key_command(*src_ieee, key_type, hash);
        // R22 §4.4.10 requires every APS command frame to clear ACK Request;
        // Confirm-Key, not an APS acknowledgement, carries the Trust Center's
        // verification result.
        let aps_counter = self.send_unsecured_aps_command(dst, &payload).await?;
        let stats = &mut self.security_handshake_stats;
        stats.last_verify_key_frame_counter = 0;
        stats.last_verify_key_aps_counter = aps_counter;
        stats.verify_key_sent = stats.verify_key_sent.wrapping_add(1);
        Ok(())
    }

    /// Return and clear the parsed Trust Center / parent security indication.
    #[cfg(feature = "router")]
    #[inline]
    pub const fn take_pending_security_indication(&mut self) -> Option<apsme::SecurityIndication> {
        self.pending_security_indication.take()
    }

    /// Return and clear the APS Tunnel command captured during receive.
    #[cfg(any(feature = "router", test))]
    #[inline]
    pub const fn take_pending_tunnel(&mut self) -> Option<PendingApsTunnel> { self.pending_tunnel.take() }

    /// Whether the APS security of a command from `source` is acceptable: a
    /// data key from `source` that is not the global key once a unique key is
    /// installed, or no APS security unless `aps_required`. An unacceptable
    /// command is counted as ignored.
    fn valid_data_key_security(
        &mut self,
        source: IeeeAddress,
        security: IncomingCommandSecurity,
        aps_required: bool,
    ) -> bool {
        if !security.aps_secured {
            if aps_required {
                self.ignore_security_command();
                return false;
            }
            return true;
        }
        let valid = security.aps_source == Some(source)
            && security.aps_key_identifier == Some(KEY_ID_DATA_KEY)
            && (!self.refuses_global_key_of(source) || !security.used_default_link_key());
        if !valid {
            self.ignore_security_command();
        }
        valid
    }
}

/// Copy `bytes` into `buf` at `offset` and return the end of the copy, `None`
/// when they do not fit.
const fn append(buf: &mut [u8], offset: usize, bytes: &[u8]) -> Option<usize> {
    let end = offset.checked_add(bytes.len())?;
    buf.get_mut(offset..end)?.copy_from_slice(bytes);
    Some(end)
}

/// Verify and decrypt a secured incoming APS frame into `decrypted_buf`.
///
/// This is the synchronous APS security phase, lifted out of
/// [`ApsLayer::process_incoming_aps_frame`] so its auxiliary-header parse,
/// 64-byte AAD-patch buffer, key derivation and four decrypt attempts are
/// emitted once as an `#[inline(never)]` function. Keeping that scratch and
/// control flow out of the receive method shrinks the caller's stack frame.
/// It is generic over the [`ForwardAesProvider`] so CCM* and AES-MMO key
/// derivation can use a hardware AES backend, but a firmware links exactly
/// one MAC, so it is still emitted once per image.
///
/// The two `NwkLayer<M>`-derived inputs (`nwk_src_ieee`, `nwk_has_active_key`)
/// are resolved by the caller so this helper never touches the generic NWK
/// layer; `provider` is the caller's MAC, handed in as a disjoint field
/// borrow. R22 replay ordering is preserved verbatim: the frame counter is
/// checked before any decryption and committed exactly once, only after a MIC
/// succeeds. Returns `None` to drop the frame (including on a hardware AES
/// failure — never a software fall-back).
#[inline(never)]
fn aps_decrypt_incoming<P>(
    provider: &mut P,
    security: &mut security::Context,
    frame: &IncomingSecuredFrame<'_>,
    decrypted_buf: &mut ApsFrameBuffer,
    deferral: ReplayDeferral,
    replay_commit: &mut dyn FnMut(ApsReplayCounter) -> bool,
) -> Option<ApsDecryptOutcome>
where
    P: ForwardAesProvider,
{
    let after_header = frame.nwk_payload.get(frame.header_len..)?;
    let Some((mut sec_hdr, sec_consumed)) = ApsSecurityHeader::parse(after_header) else {
        log::debug!("[APS] security header parse failed for {} bytes", after_header.len());
        return None;
    };
    if sec_hdr.source_address.is_none() {
        // A frame without an extended nonce needs the sender IEEE resolved
        // locally: it selects the link key and forms the CCM* nonce. An entry
        // that only knows a short address reports an all-zero placeholder,
        // which names no device — accepting it would pick the wrong key and
        // build a wrong nonce, so fall through to the Trust Center address.
        sec_hdr.source_address = frame.nwk_src_ieee.and_then(nonzero_ieee).or_else(|| nonzero_ieee(frame.tc_address));
    }
    let ciphertext = after_header.get(sec_consumed..)?;
    let aad_end = frame.header_len.checked_add(sec_consumed)?;
    // AAD must use the ACTUAL security level (5 = ENC-MIC-32), not the OTA
    // value (0). The sender computes CCM* with actual level, then zeroes it for
    // transmission. Copy AAD and patch the security control byte with actual
    // level.
    let mut aad_buf_patched = [0_u8; 64];
    let aad_len = aad_end.min(aad_buf_patched.len());
    aad_buf_patched.get_mut(..aad_len)?.copy_from_slice(frame.nwk_payload.get(..aad_len)?);
    // The security control byte is the first byte of the auxiliary header.
    let control = aad_buf_patched.get_mut(frame.header_len)?;
    *control = (*control & !SECURITY_LEVEL_MASK) | SEC_LEVEL_ENC_MIC_32;
    let aad = aad_buf_patched.get(..aad_len)?;

    let key_id = ApsSecurityHeader::key_identifier(sec_hdr.security_control);
    if ![KEY_ID_DATA_KEY, KEY_ID_KEY_TRANSPORT, KEY_ID_KEY_LOAD].contains(&key_id) {
        log::warn!("[APS] Unsupported key_id={key_id} in APS security");
        return None;
    }

    let source = sec_hdr.source_address?;
    let candidates = link_key_candidates(security, source);
    let payload = SecuredPayload {
        aad,
        aad_raw: frame.nwk_payload.get(..aad_end).unwrap_or(frame.nwk_payload),
        ciphertext,
        key_id,
        nwk_has_active_key: frame.nwk_has_active_key,
        security_header: &sec_hdr,
    };
    let Some(accepted) = verify_candidates(provider, security, &payload, &candidates, decrypted_buf)
        .or_else(|| verify_ezsp_hashed_key(provider, security, &payload, source, decrypted_buf))
    else {
        log::debug!("[APS] decrypt ALL FAILED key_id={key_id} ct_len={}", ciphertext.len());
        return None;
    };
    // An Update-Device under the preconfigured global key keeps out of the
    // one floor every user of that key shares and is held to its sender's
    // own floor instead: see [`ReplayDeferral::shares_global_floor`].
    let (replay, replay_duplicate) = if deferral.shares_global_floor(accepted.origin, decrypted_buf.payload()) {
        (accepted.replay, accepted.replay_duplicate)
    } else {
        let report = accepted.replay.as_global_key_report()?;
        (report, !security.check_replay_counter(&report))
    };
    if replay_duplicate {
        log::warn!("[APS] Replay detected: frame counter {} from src", sec_hdr.frame_counter);
    }
    let deferred = deferral.deferred_replays(replay, replay_duplicate, decrypted_buf.payload());
    if !replay_duplicate && deferred.is_empty() {
        if !replay_commit(replay) {
            log::error!("[APS] Durable replay-counter commit failed");
            return None;
        }
        security.commit_replay_counter(replay);
    }

    Some(ApsDecryptOutcome {
        aps_security_source: Some(source),
        deferred,
        global_link_key: accepted.global_link_key,
        key_origin: accepted.origin,
        key_identifier: key_id,
        replay_duplicate,
    })
}

/// APS acknowledgement header for a queued [`PendingApsAck`].
///
/// A command ACK carries no addressing fields and a data ACK echoes them
/// (R22 §2.2.5.1.1.5). Acknowledging a fragment adds the extended header with
/// the receive window's first block number and the ACK bitfield
/// (R22 §2.2.5.2.3).
fn build_aps_ack_header(ack: &PendingApsAck, aps_secured: bool) -> ApsHeader {
    let addressed = !ack.command;
    ApsHeader {
        aps_counter:     ack.aps_counter,
        cluster_id:      addressed.then_some(ack.cluster_id),
        dst_endpoint:    addressed.then_some(ack.dst_endpoint),
        extended_header: ack.fragment.map(|fragment| ApsExtendedHeader {
            ack_bitfield:  Some(fragment.bitfield),
            block_number:  fragment.window_start,
            fragmentation: fragment.fragmentation,
        }),
        frame_control:   ApsFrameControl::new()
            .with_ack_format(ack.command)
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_extended_header(ack.fragment.is_some())
            .with_frame_type(u8::from(ApsFrameType::Ack))
            .with_security(aps_secured),
        group_address:   None,
        profile_id:      addressed.then_some(ack.profile_id),
        src_endpoint:    addressed.then_some(ack.src_endpoint),
    }
}

/// Assemble `command` with the software AES provider (host tests); the
/// embedded send path uses [`build_tc_secured_command_frame_with`] with the
/// MAC.
#[cfg(test)]
fn build_tc_secured_command_frame(
    security: &security::Context,
    command: &SecuredCommand<'_>,
    frame: &mut [u8],
) -> Option<usize> {
    build_tc_secured_command_frame_with(&mut SoftwareAesProvider::new(), security, command, frame)
}

/// Assemble the APS frame of `command` into `frame` and return its length.
///
/// Trust Center commands carry the sender IEEE in the extended nonce so the
/// recipient can construct the CCM* nonce before authentication completes.
fn build_tc_secured_command_frame_with<P>(
    provider: &mut P,
    security: &security::Context,
    command: &SecuredCommand<'_>,
    frame: &mut [u8],
) -> Option<usize>
where
    P: ForwardAesProvider,
{
    if frame.len() < SECURED_COMMAND_OVERHEAD {
        return None;
    }
    let header = command_header(command.aps_counter, true, command.ack_request);
    let security_header = ApsSecurityHeader {
        security_control: (command.key_identifier << KEY_IDENTIFIER_SHIFT) | EXTENDED_NONCE,
        frame_counter:    command.frame_counter,
        source_address:   Some(command.src_ieee),
        key_seq_number:   None,
    };

    let header_len = header.serialize(frame);
    let security_header_len = security_header.serialize(frame.get_mut(header_len..)?);
    let aad_len = header_len.checked_add(security_header_len)?;

    // Zigbee transmits security level 0, but CCM* authenticates the actual
    // level 5 value.
    let mut authenticated_header = [0_u8; 16];
    authenticated_header.get_mut(..aad_len)?.copy_from_slice(frame.get(..aad_len)?);
    *authenticated_header.get_mut(header_len)? |= SEC_LEVEL_ENC_MIC_32;
    let encrypted = security.encrypt_with(
        provider,
        authenticated_header.get(..aad_len)?,
        command.command,
        command.link_key,
        &security_header,
    )?;
    append(frame, aad_len, &encrypted)
}

/// The Verify-Key command of `src_ieee` for a key of `key_type` with `hash`.
fn build_verify_key_command(src_ieee: IeeeAddress, key_type: u8, hash: &[u8; 16]) -> [u8; 26] {
    let mut payload = [0_u8; 26];
    for (slot, &byte) in payload
        .iter_mut()
        .zip(iter::once(&u8::from(ApsCommandId::VerifyKey)).chain(&[key_type]).chain(&src_ieee).chain(hash))
    {
        *slot = byte;
    }
    payload
}

/// `address` when it names a centralized Trust Center: neither all-zero nor
/// the broadcast address of distributed security.
fn centralized_trust_center(address: IeeeAddress) -> Option<IeeeAddress> {
    nonzero_ieee(address).filter(|trust_center| *trust_center != BROADCAST_IEEE)
}

/// Header of an unacknowledged APS command frame (no addressing fields).
const fn command_header(aps_counter: u8, security: bool, ack_request: bool) -> ApsHeader {
    ApsHeader {
        aps_counter,
        cluster_id: None,
        dst_endpoint: None,
        extended_header: None,
        frame_control: ApsFrameControl::new()
            .with_ack_request(ack_request)
            .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
            .with_frame_type(u8::from(ApsFrameType::Command))
            .with_security(security),
        group_address: None,
        profile_id: None,
        src_endpoint: None,
    }
}

/// The standard APS data header of `req`.
const fn data_header(
    delivery_mode: ApsDeliveryMode,
    req: &DataRequest<'_>,
    aps_counter: u8,
    security: bool,
) -> ApsHeader {
    ApsHeader {
        aps_counter,
        cluster_id: Some(req.cluster_id),
        dst_endpoint: matches!(delivery_mode, ApsDeliveryMode::Unicast | ApsDeliveryMode::Broadcast)
            .then_some(req.dst_endpoint),
        extended_header: None,
        frame_control: ApsFrameControl::new()
            .with_ack_request(req.tx_options.ack_request())
            .with_delivery_mode(u8::from(delivery_mode))
            .with_frame_type(u8::from(ApsFrameType::Data))
            .with_security(security),
        group_address: match (delivery_mode, req.dst_address) {
            (ApsDeliveryMode::Group, ApsAddress::Group(group)) => Some(group),
            _ => None,
        },
        profile_id: Some(req.profile_id),
        src_endpoint: Some(req.src_endpoint),
    }
}

/// The APSDE-DATA.indication of an accepted data frame with `payload`.
const fn data_indication<'payload>(
    frame: &ReceivedFrame<'_>,
    payload: &'payload [u8],
    nwk_dst: ShortAddress,
    lqi: u8,
) -> Option<DataIndication<'payload>> {
    let header = frame.header;
    let (dst_addr_mode, dst_address, dst_endpoint) =
        match ApsDeliveryMode::from_u8(header.frame_control.delivery_mode())? {
            ApsDeliveryMode::Unicast | ApsDeliveryMode::Broadcast => {
                (ApsAddressMode::Short, ApsAddress::Short(nwk_dst), header.dst_endpoint.unwrap_or(0))
            },
            ApsDeliveryMode::Group => {
                (ApsAddressMode::Group, ApsAddress::Group(header.group_address.unwrap_or(0)), BROADCAST_ENDPOINT)
            },
            ApsDeliveryMode::Indirect => {
                (ApsAddressMode::Indirect, ApsAddress::Short(nwk_dst), header.dst_endpoint.unwrap_or(0))
            },
        };
    Some(DataIndication {
        aps_counter: header.aps_counter,
        cluster_id: header.cluster_id.unwrap_or(0),
        dst_addr_mode,
        dst_address,
        dst_endpoint,
        lqi,
        payload,
        profile_id: header.profile_id.unwrap_or(0),
        security_status: frame.aps.is_some() || frame.nwk_security.secured,
        src_addr_mode: ApsAddressMode::Short,
        src_address: ApsAddress::Short(frame.nwk_src),
        src_endpoint: header.src_endpoint.unwrap_or(0),
    })
}

/// Attempt one APS CCM* decryption, copying the plaintext into `buf` on
/// success and returning whether the frame authenticated.
///
/// The incoming APS security path tries the same decryption up to four times
/// (patched vs. raw AAD × derived vs. raw Trust-Center link key). Each attempt
/// shares an identical tail — clamp the plaintext to the frame buffer, copy it
/// in and record its length. Folding that tail into one `#[inline(never)]`
/// helper emits the copy once per image instead of four times. It is generic
/// over the [`ForwardAesProvider`] (so CCM* can use a hardware AES backend)
/// but is still a single function emitted once — a firmware links exactly one
/// MAC, hence one `P`. The replay check and the single post-success
/// frame-counter commit stay with the caller, so the R22 "commit only after
/// MIC success, exactly once" ordering is untouched. A hardware AES failure
/// surfaces as a decrypt miss (returns `false`), never a software fall-back.
#[inline(never)]
fn decrypt_into<P>(
    provider: &mut P,
    security: &security::Context,
    aad: &[u8],
    ciphertext: &[u8],
    key: &AesKey,
    security_header: &ApsSecurityHeader,
    buf: &mut ApsFrameBuffer,
) -> bool
where
    P: ForwardAesProvider,
{
    let Some(plaintext) = security.decrypt_with(provider, aad, ciphertext, key, security_header) else {
        return false;
    };
    buf.fill(&plaintext);
    true
}

/// Attempt every accepted CCM* variant for one candidate link key.
///
/// The ladder is the historical one, now applied per key-pair candidate:
/// derived key × {patched AAD, raw AAD}, then — only for a key-transport frame
/// still running under a global key (`global_origin`) on a node without an
/// active network key — the raw Trust Center key × {patched AAD, raw AAD},
/// because some stacks do not derive the key-transport key. Returns whether a
/// MIC verified; the caller owns the replay check and the single post-success
/// commit.
#[inline(never)]
fn decrypt_with_link_key<P>(
    provider: &mut P,
    security: &security::Context,
    payload: &SecuredPayload<'_>,
    base_link_key: &AesKey,
    global_origin: bool,
    decrypted_buf: &mut ApsFrameBuffer,
) -> bool
where
    P: ForwardAesProvider,
{
    let derived = match payload.key_id {
        KEY_ID_KEY_TRANSPORT => derive_key_transport_key_with(provider, base_link_key),
        KEY_ID_KEY_LOAD => derive_key_load_key_with(provider, base_link_key),
        _ => Some(*base_link_key),
    };
    let Some(key) = derived else {
        return false;
    };
    let header = payload.security_header;

    // Try decrypt with patched AAD (standard: OTA level→5).
    if decrypt_into(provider, security, payload.aad, payload.ciphertext, &key, header, decrypted_buf) {
        return true;
    }

    // Fallback: try with un-patched AAD (original OTA security level)
    if decrypt_into(provider, security, payload.aad_raw, payload.ciphertext, &key, header, decrypted_buf) {
        return true;
    }

    // Fallback for key-transport: try raw TC link key (some impls don't derive)
    if payload.key_id == KEY_ID_KEY_TRANSPORT && global_origin && !payload.nwk_has_active_key {
        if decrypt_into(provider, security, payload.aad, payload.ciphertext, base_link_key, header, decrypted_buf) {
            return true;
        }
        if decrypt_into(provider, security, payload.aad_raw, payload.ciphertext, base_link_key, header, decrypted_buf) {
            return true;
        }
    }

    false
}

/// The key-pair candidate of `source` under its `EmberZNet` hashed link key
/// (the Trust Center's root, see
/// [`security::Context::set_ezsp_hashed_link_key_root`]): `None` without a
/// root, for a source that has a key-pair entry, and on an AES failure.
fn ezsp_hashed_candidate<P>(
    provider: &mut P,
    security: &security::Context,
    source: IeeeAddress,
) -> Option<(ApsKeyOrigin, AesKey)>
where
    P: ForwardAesProvider,
{
    let root = *security.ezsp_hashed_link_key_root()?;
    if !is_device_ieee(source) || !security.key_pairs_for(&source).is_empty() {
        return None;
    }
    let key = derive_ezsp_hashed_link_key_with(provider, &root, &source)?;
    Some((ApsKeyOrigin::KeyPair { partner: source, key_type: ApsKeyType::TrustCenterLinkKey }, key))
}

/// Whether `address` names one device: neither unassigned nor broadcast.
const fn is_device_ieee(address: IeeeAddress) -> bool { address != [0; 8] && address != BROADCAST_IEEE }

/// Whether `address` is the short address of one device other than the
/// coordinator.
const fn is_remote_device_short(address: ShortAddress) -> bool {
    address.get() != ShortAddress::COORDINATOR.get() && address.get() <= MAX_DEVICE_SHORT_ADDRESS
}

/// Candidate key-pair entries (R22 `apsDeviceKeyPairSet`) of `source`, most
/// specific first.
///
/// The frame does not name the entry that secured it, so each candidate
/// carries its own replay window and its own key: the counter is checked
/// against the candidate *before* decrypting with it, and committed to the
/// candidate whose MIC verified. Binding the window to a fixed key type
/// instead left an application link key with no replay protection at all
/// (the Trust Center entry it checked did not exist, so every counter was
/// accepted and every commit was a no-op).
///
/// A partner whose Trust Center link key is an unproven guess
/// ([`security::Context::global_key_fallback_open`]) is tried under the
/// default global key after its key pairs: a legacy device of a network this
/// Trust Center took over holds that key instead.
fn link_key_candidates(
    security: &security::Context,
    source: IeeeAddress,
) -> heapless::Vec<(ApsKeyOrigin, AesKey), MAX_KEY_CANDIDATES> {
    let default = (ApsKeyOrigin::PreconfiguredGlobal, *security.default_tc_link_key());
    let pairs = security.key_pairs_for(&source);
    if pairs.is_empty() {
        // Before the initial Network-Key transport the node does not know the
        // network security model, so it must be able to authenticate either
        // centralized or distributed commissioning.
        let distributed = security.distributed_security_link_key().map(|key| (ApsKeyOrigin::DistributedGlobal, *key));
        return iter::once(default).chain(distributed).collect();
    }
    let fallback = security.global_key_fallback_open(&source).then_some(default);
    pairs
        .iter()
        .map(|pair| (ApsKeyOrigin::KeyPair { partner: source, key_type: pair.key_type }, pair.key))
        .chain(fallback)
        .collect()
}

/// `address` unless it is the all-zero placeholder of an unknown device.
const fn nonzero_ieee(address: IeeeAddress) -> Option<IeeeAddress> { (address != [0_u8; 8]).then_some(address) }

/// Convert an NLDE-DATA.confirm failure to the APSDE-DATA.confirm status.
/// Route failures pass through with their NWK value (R22 2.2.4.1.2); the
/// remaining transmission failures report APS `NO_ACK`.
pub(crate) const fn nwk_status_to_aps(nwk_err: NwkStatus) -> ApsStatus {
    match nwk_err {
        NwkStatus::FrameTooLong => ApsStatus::AsduTooLong,
        NwkStatus::InvalidRequest => ApsStatus::IllegalRequest,
        NwkStatus::RouteDiscoveryFailed => ApsStatus::RouteDiscoveryFailed,
        NwkStatus::RouteError => ApsStatus::RouteError,
        NwkStatus::Success
        | NwkStatus::InvalidParameter
        | NwkStatus::NotPermitted
        | NwkStatus::StartupFailure
        | NwkStatus::AlreadyPresent
        | NwkStatus::SyncFailure
        | NwkStatus::NeighborTableFull
        | NwkStatus::UnknownDevice
        | NwkStatus::UnsupportedAttribute
        | NwkStatus::NoNetworks
        | NwkStatus::MaxFrmCounterReached
        | NwkStatus::NoKey
        | NwkStatus::BadCcmOutput
        | NwkStatus::BtTableFull
        | NwkStatus::FrameNotBuffered => ApsStatus::NoAck,
        // A transmission failure of a later NWK revision is still not an ACK.
        _unknown => ApsStatus::NoAck,
    }
}

/// The Confirm-Key command in `data`, `None` when it is too short.
const fn parse_confirm_key_command(data: &[u8]) -> Option<ConfirmKeyCommand> {
    let (&[status, key_type], rest) = data.split_first_chunk()?;
    let (&destination, _) = rest.split_first_chunk()?;
    Some(ConfirmKeyCommand { destination, key_type, status })
}

/// The Trust Center link key `security` holds for `trust_center`, or the
/// preconfigured global key.
#[cfg(test)]
fn trust_center_link_key(security: &security::Context, trust_center: IeeeAddress) -> AesKey {
    let default = *security.default_tc_link_key();
    nonzero_ieee(trust_center)
        .and_then(|address| security.find_key(&address, ApsKeyType::TrustCenterLinkKey).map(|entry| entry.key))
        .unwrap_or(default)
}

/// The first of `candidates` whose key verifies the frame, decrypted into
/// `decrypted_buf`.
fn verify_candidates<P>(
    provider: &mut P,
    security: &security::Context,
    payload: &SecuredPayload<'_>,
    candidates: &[(ApsKeyOrigin, AesKey)],
    decrypted_buf: &mut ApsFrameBuffer,
) -> Option<AcceptedKey>
where
    P: ForwardAesProvider,
{
    let source = payload.security_header.source_address?;
    let default_link_key = *security.default_tc_link_key();
    for &(origin, base_link_key) in candidates {
        let replay =
            ApsReplayCounter::from_verified(origin, source, &base_link_key, payload.security_header.frame_counter);
        let replay_duplicate = !security.check_replay_counter(&replay);
        let (global_link_key, global_origin) = match origin {
            ApsKeyOrigin::PreconfiguredGlobal => (Some(GlobalLinkKey::Default), true),
            ApsKeyOrigin::DistributedGlobal => (Some(GlobalLinkKey::Distributed), true),
            ApsKeyOrigin::KeyPair { partner: _, key_type: _ } => {
                ((base_link_key == default_link_key).then_some(GlobalLinkKey::Default), false)
            },
        };
        if decrypt_with_link_key(provider, security, payload, &base_link_key, global_origin, decrypted_buf) {
            return Some(AcceptedKey { global_link_key, origin, replay, replay_duplicate });
        }
    }
    None
}

/// Verify the frame of `source` under the key the `EmberZNet` hashed
/// link-key root derives for it ([`ezsp_hashed_candidate`]): a router of a
/// network this Trust Center took over holds it and has no key-pair entry
/// here. Tried only after the global keys. On success the key becomes the
/// source's key-pair entry (the Trust Center registers the source), so the
/// frame's replay floor and acknowledgement have an entry to use.
fn verify_ezsp_hashed_key<P>(
    provider: &mut P,
    security: &mut security::Context,
    payload: &SecuredPayload<'_>,
    source: IeeeAddress,
    decrypted_buf: &mut ApsFrameBuffer,
) -> Option<AcceptedKey>
where
    P: ForwardAesProvider,
{
    let hashed = ezsp_hashed_candidate(provider, security, source)?;
    let accepted = verify_candidates(provider, security, payload, &[hashed], decrypted_buf)?;
    let (_, key) = hashed;
    let entry = ApsLinkKeyEntry::new(0, false, key, ApsKeyType::TrustCenterLinkKey, 0, 0, source);
    if security.add_key(entry).is_err() {
        log::warn!("[APS] no key-table room for the derived link key of {source:02X?}");
        return None;
    }
    log::info!("[APS] {source:02X?} authenticated with its EZSP hashed link key");
    Some(accepted)
}

/// Copy `parts` one after another into `buf` and return the written prefix,
/// `None` when they do not fit.
fn write_parts<'buf>(buf: &'buf mut [u8], parts: &[&[u8]]) -> Option<&'buf [u8]> {
    let len = parts.iter().try_fold(0, |offset, part| append(buf, offset, part))?;
    let written: &'buf [u8] = buf;
    written.get(..len)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "router")]
    use crate::security::ApsReplayOrigin;
    #[cfg(feature = "global-aps-counter")]
    use crate::security::GlobalApsCounter;
    use crate::security::{DISTRIBUTED_SECURITY_TEST_LINK_KEY, derive_key_load_key, derive_key_transport_key};
    #[cfg(feature = "router")]
    use crate::{
        apsme::{ApsFrameCounterReservation, SwitchKeyRequest, TransportKeyRequest},
        frames::FRAG_SUBSEQUENT,
        security::derive_verify_key_hash,
    };
    #[cfg(feature = "router")]
    use core::future::Future;
    #[cfg(feature = "router")] use core::pin::pin;
    #[cfg(feature = "router")]
    use core::task::{Context, Poll, Waker};
    #[cfg(feature = "router")] use std::thread;
    #[cfg(feature = "router")]
    use zigbee_mac::CapabilityInfo;
    use zigbee_mac::mock;
    #[cfg(feature = "router")]
    use zigbee_mac::mock::TxRecord;
    #[cfg(feature = "adaptive-indirect")]
    use zigbee_nwk::poll_estimate::MAX_HOLD_SECS;
    use zigbee_nwk::{DeviceType, NwkLayer};
    #[cfg(feature = "router")]
    use zigbee_nwk::{
        frames::NwkHeader,
        security::{self as nwk_security, NwkSecurityHeader},
    };
    #[cfg(feature = "router")]
    use zigbee_types::MacAddress;
    use zigbee_types::PanId;

    const TEST_PAN: PanId = PanId::new(0x1234);
    const TEST_NETWORK_KEY: [u8; 16] = [0x31; 16];
    const LOCAL_IEEE: IeeeAddress = [0x10; 8];
    const TC_IEEE: IeeeAddress = [0x20; 8];
    #[cfg(feature = "router")]
    const CHILD_IEEE: IeeeAddress = [0x30; 8];
    const PARENT_IEEE: IeeeAddress = [0x40; 8];
    #[cfg(feature = "router")]
    const UNIQUE_TCLK: AesKey = [0x5C; 16];

    /// Several hops away, without a route.
    #[cfg(feature = "router")]
    const UNROUTED: ShortAddress = ShortAddress::new(0x7A31);
    const LOCAL_SHORT: ShortAddress = ShortAddress::new(0x1111);
    const CHILD_SHORT: ShortAddress = ShortAddress::new(0x2222);
    #[cfg(feature = "router")]
    const UPDATE_ORIGINATOR: IeeeAddress = [0x44; 8];
    #[cfg(feature = "router")]
    const UPDATE_RELAY: IeeeAddress = [0x55; 8];
    #[cfg(feature = "router")]
    const SECURED_PAYLOAD: [u8; 5] = [0x01, 0x02, 0x03, 0x04, 0x05];
    #[cfg(feature = "router")]
    const PEER_SHORT: ShortAddress = ShortAddress::new(0x3333);
    /// The legacy router with the higher APS frame counter in the
    /// Update-Device tests; [`LOW_ROUTER`] is the one with the lower.
    #[cfg(feature = "router")]
    const HIGH_ROUTER: (IeeeAddress, u16) = ([0x45; 8], 0x4456);
    /// [`UPDATE_ORIGINATOR`] at its short address.
    #[cfg(feature = "router")]
    const LOW_ROUTER: (IeeeAddress, u16) = (UPDATE_ORIGINATOR, 0x4455);

    /// The status values of Zigbee R22 Table 2-27, and the NWK route
    /// statuses an APSDE-DATA.confirm passes through (R22 2.2.4.1.2).
    #[test]
    fn aps_status_values_follow_r22_table_2_27() {
        let table = [
            (ApsStatus::Success, 0x00),
            (ApsStatus::AsduTooLong, 0xA0),
            (ApsStatus::DefragDeferred, 0xA1),
            (ApsStatus::DefragUnsupported, 0xA2),
            (ApsStatus::IllegalRequest, 0xA3),
            (ApsStatus::InvalidBinding, 0xA4),
            (ApsStatus::InvalidGroup, 0xA5),
            (ApsStatus::InvalidParameter, 0xA6),
            (ApsStatus::NoAck, 0xA7),
            (ApsStatus::NoBoundDevice, 0xA8),
            (ApsStatus::NoShortAddress, 0xA9),
            (ApsStatus::NotSupported, 0xAA),
            (ApsStatus::SecuredLinkKey, 0xAB),
            (ApsStatus::SecuredNwkKey, 0xAC),
            (ApsStatus::SecurityFail, 0xAD),
            (ApsStatus::TableFull, 0xAE),
            (ApsStatus::Unsecured, 0xAF),
            (ApsStatus::UnsupportedAttribute, 0xB0),
            (ApsStatus::RouteDiscoveryFailed, u8::from(NwkStatus::RouteDiscoveryFailed)),
            (ApsStatus::RouteError, u8::from(NwkStatus::RouteError)),
        ];
        for (status, value) in table {
            assert_eq!(u8::from(status), value, "{status:?}");
        }
    }

    #[test]
    fn nlde_failures_map_to_aps_confirm_statuses() {
        let cases = [
            (NwkStatus::RouteDiscoveryFailed, 0xD0),
            (NwkStatus::RouteError, 0xD1),
            (NwkStatus::FrameTooLong, u8::from(ApsStatus::AsduTooLong)),
            (NwkStatus::InvalidRequest, u8::from(ApsStatus::IllegalRequest)),
            (NwkStatus::FrameNotBuffered, u8::from(ApsStatus::NoAck)),
        ];
        for (nwk, aps) in cases {
            assert_eq!(u8::from(nwk_status_to_aps(nwk)), aps, "{nwk:?}");
        }
    }

    #[cfg(feature = "router")]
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

    /// Advance the mock platform's monotonic clock.
    ///
    /// `mock::Mac::delay_micros` is the mock's clock source, so this is the
    /// same time base [`ApsLayer::age_ack_table`] reads — the test never pokes
    /// a private counter.
    #[cfg(feature = "router")]
    fn advance_aps_clock(aps: &mut ApsLayer<mock::Mac>, micros: u32) {
        use zigbee_mac::PlatformServices as _;
        block_on(aps.nwk_mut().mac_mut().delay_micros(micros));
    }

    fn aps_node(device_type: DeviceType, address: ShortAddress) -> ApsLayer<mock::Mac> {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), device_type);
        nwk.set_joined(true);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = address;
            nib.parent_address = ShortAddress::COORDINATOR;
            nib.ieee_address = LOCAL_IEEE;
            nib.security_enabled = true;
            nib.active_key_seq_number = 0;
            nib.outgoing_frame_counter_limit = 0x1000;
        };
        nwk.security_mut().set_network_key(TEST_NETWORK_KEY, 0);
        #[cfg_attr(
            not(feature = "global-aps-counter"),
            expect(unused_mut, reason = "only the global APS counter reservation below mutates the layer")
        )]
        let mut aps = ApsLayer::new(nwk);
        // With `global-aps-counter` APS security needs the coordinator's
        // durable reservation; tests stand in for it.
        #[cfg(feature = "global-aps-counter")]
        assert!(aps.security_mut().set_global_outgoing_counter(0, 0x1000));
        aps
    }

    #[cfg(feature = "router")]
    fn unsecured_command_frame(command: &[u8], aps_counter: u8) -> Option<heapless::Vec<u8, 128>> {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Command))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast)),
            dst_endpoint: None,
            group_address: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter,
            extended_header: None,
        };
        let mut frame = [0_u8; 128];
        let header_len = header.serialize(&mut frame);
        let frame_len = header_len.checked_add(command.len())?;
        frame.get_mut(header_len..frame_len)?.copy_from_slice(command);
        heapless::Vec::from_slice(frame.get(..frame_len)?).ok()
    }

    #[cfg(feature = "router")]
    fn secured_command_ack_frame(
        key: &AesKey,
        source: IeeeAddress,
        aps_counter: u8,
        frame_counter: u32,
    ) -> Option<heapless::Vec<u8, 128>> {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Ack))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_ack_format(true)
                .with_security(true),
            dst_endpoint: None,
            group_address: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter,
            extended_header: None,
        };
        let security_header = ApsSecurityHeader {
            security_control: (KEY_ID_DATA_KEY << 3) | (1 << 5),
            frame_counter,
            source_address: Some(source),
            key_seq_number: None,
        };

        let mut frame = [0_u8; 128];
        let header_len = header.serialize(&mut frame);
        let security_header_len = security_header.serialize(frame.get_mut(header_len..)?);
        let aad_len = header_len.checked_add(security_header_len)?;
        let mut authenticated_header = [0_u8; 32];
        authenticated_header.get_mut(..aad_len)?.copy_from_slice(frame.get(..aad_len)?);
        *authenticated_header.get_mut(header_len)? |= SEC_LEVEL_ENC_MIC_32;
        let mic = security::Context::new().encrypt(authenticated_header.get(..aad_len)?, &[], key, &security_header)?;
        let frame_len = aad_len.checked_add(mic.len())?;
        frame.get_mut(aad_len..frame_len)?.copy_from_slice(&mic);
        heapless::Vec::from_slice(frame.get(..frame_len)?).ok()
    }

    #[cfg(feature = "router")]
    fn network_key_command(key: [u8; 16], sequence: u8, destination: IeeeAddress) -> [u8; 35] {
        network_key_command_from(key, sequence, destination, TC_IEEE)
    }

    fn network_key_command_from(
        key: [u8; 16],
        sequence: u8,
        destination: IeeeAddress,
        source: IeeeAddress,
    ) -> [u8; 35] {
        let mut command = [0_u8; 35];
        command[0] = u8::from(ApsCommandId::TransportKey);
        command[1] = 0x01;
        command[2..18].copy_from_slice(&key);
        command[18] = sequence;
        command[19..27].copy_from_slice(&destination);
        command[27..35].copy_from_slice(&source);
        command
    }

    #[cfg(feature = "router")]
    fn nwk_payload(record: &TxRecord) -> Option<heapless::Vec<u8, 128>> {
        let bytes = record.payload.as_slice();
        let (header, header_len) = NwkHeader::parse(bytes)?;
        if !header.frame_control.security() {
            return heapless::Vec::from_slice(bytes.get(header_len..)?).ok();
        }
        let (security_header, security_header_len) = NwkSecurityHeader::parse(bytes.get(header_len..)?)?;
        let aad_len = header_len.checked_add(security_header_len)?;
        let mut aad = [0_u8; 64];
        aad.get_mut(..aad_len)?.copy_from_slice(bytes.get(..aad_len)?);
        *aad.get_mut(header_len)? = (*aad.get(header_len)? & !0x07) | 0x05;
        nwk_security::Context::new().decrypt(
            aad.get(..aad_len)?,
            bytes.get(aad_len..)?,
            &TEST_NETWORK_KEY,
            &security_header,
        )
    }

    #[cfg(feature = "router")]
    fn aps_command(frame: &[u8], key: &AesKey) -> Option<heapless::Vec<u8, 128>> {
        let (header, header_len) = ApsHeader::parse(frame)?;
        assert_eq!(ApsFrameType::from_u8(header.frame_control.frame_type()), Some(ApsFrameType::Command));
        if !header.frame_control.security() {
            return heapless::Vec::from_slice(frame.get(header_len..)?).ok();
        }
        let (security_header, security_header_len) = ApsSecurityHeader::parse(frame.get(header_len..)?)?;
        let aad_len = header_len.checked_add(security_header_len)?;
        let mut aad = [0_u8; 32];
        aad.get_mut(..aad_len)?.copy_from_slice(frame.get(..aad_len)?);
        *aad.get_mut(header_len)? |= SEC_LEVEL_ENC_MIC_32;
        security::Context::new().decrypt(aad.get(..aad_len)?, frame.get(aad_len..)?, key, &security_header)
    }

    #[test]
    fn verify_key_command_uses_spec_field_order() {
        let ieee = [0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02];
        let hash = [0x1A, 0xB1, 0x28, 0xDF, 0x16, 0x39, 0xA1, 0x24, 0x6A, 0xAB, 0xA7, 0x2A, 0x6A, 0x55, 0x91, 0x24];

        assert_eq!(build_verify_key_command(ieee, 0x04, &hash), [
            0x0F, 0x04, 0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02, 0x1A, 0xB1, 0x28, 0xDF, 0x16, 0x39, 0xA1, 0x24,
            0x6A, 0xAB, 0xA7, 0x2A, 0x6A, 0x55, 0x91, 0x24,
        ]);
    }

    #[test]
    fn request_key_frame_matches_telink_data_key_security() {
        let ieee = [0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02];
        let command = [u8::from(ApsCommandId::RequestKey), 0x04];
        let security = security::Context::new();
        let mut frame = [0_u8; 80];

        let len = assert_some!(build_tc_secured_command_frame(
            &security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x5A,
                command:        &command,
                frame_counter:  0x0506_0708,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       security.default_tc_link_key(),
                src_ieee:       ieee,
            },
            &mut frame,
        ));

        assert_eq!(assert_some!(frame.get(..len)), &[
            0x21, 0x5A, 0x20, 0x08, 0x07, 0x06, 0x05, 0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02, 0x14, 0x4D, 0xE4,
            0x98, 0x93, 0x4A,
        ]);

        assert_secured_command_round_trip(
            &security,
            security.default_tc_link_key(),
            KEY_ID_DATA_KEY,
            assert_some!(frame.get(..len)),
            &command,
        );
    }

    #[test]
    fn request_key_frame_matches_key_load_security() {
        let ieee = [0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02];
        let command = [u8::from(ApsCommandId::RequestKey), 0x04];
        let security = security::Context::new();
        let key = derive_key_load_key(security.default_tc_link_key());
        let mut frame = [0_u8; 80];

        let len = assert_some!(build_tc_secured_command_frame(
            &security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x5A,
                command:        &command,
                frame_counter:  0x0506_0708,
                key_identifier: KEY_ID_KEY_LOAD,
                link_key:       &key,
                src_ieee:       ieee,
            },
            &mut frame,
        ));

        assert_eq!(assert_some!(frame.get(..len)), &[
            0x21, 0x5A, 0x38, 0x08, 0x07, 0x06, 0x05, 0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02, 0xE4, 0xCF, 0x3E,
            0x3F, 0xED, 0x1E,
        ]);

        assert_secured_command_round_trip(&security, &key, KEY_ID_KEY_LOAD, assert_some!(frame.get(..len)), &command);
    }

    #[test]
    fn request_key_frame_matches_key_transport_security() {
        let ieee = [0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02];
        let command = [u8::from(ApsCommandId::RequestKey), 0x04];
        let security = security::Context::new();
        let key = derive_key_transport_key(security.default_tc_link_key());
        let mut frame = [0_u8; 80];

        let len = assert_some!(build_tc_secured_command_frame(
            &security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x5A,
                command:        &command,
                frame_counter:  0x0506_0708,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &key,
                src_ieee:       ieee,
            },
            &mut frame,
        ));

        assert_eq!(assert_some!(frame.get(..len)), &[
            0x21, 0x5A, 0x30, 0x08, 0x07, 0x06, 0x05, 0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02, 0x8C, 0xE2, 0x6A,
            0x40, 0xE2, 0xAE,
        ]);

        assert_secured_command_round_trip(
            &security,
            &key,
            KEY_ID_KEY_TRANSPORT,
            assert_some!(frame.get(..len)),
            &command,
        );
    }

    fn assert_secured_command_round_trip(
        security: &security::Context,
        key: &AesKey,
        expected_key_identifier: u8,
        frame: &[u8],
        command: &[u8],
    ) {
        let (_, header_len) = assert_some!(ApsHeader::parse(frame));
        let (security_header, security_header_len) =
            assert_some!(ApsSecurityHeader::parse(assert_some!(frame.get(header_len..))));
        assert_eq!(ApsSecurityHeader::key_identifier(security_header.security_control), expected_key_identifier);
        assert!(security_header.source_address.is_some());

        let aad_len = assert_some!(header_len.checked_add(security_header_len));
        let mut authenticated_header = [0_u8; 16];
        assert_some!(authenticated_header.get_mut(..aad_len)).copy_from_slice(assert_some!(frame.get(..aad_len)));
        *assert_some!(authenticated_header.get_mut(header_len)) |= SEC_LEVEL_ENC_MIC_32;
        let plaintext = assert_some!(security.decrypt(
            assert_some!(authenticated_header.get(..aad_len)),
            assert_some!(frame.get(aad_len..)),
            key,
            &security_header
        ));
        assert_eq!(plaintext.as_slice(), command);
    }

    #[test]
    fn confirm_key_command_uses_spec_field_order() {
        let destination = [0x25, 0x24, 0x23, 0x22, 0x21, 0x4E, 0x55, 0x02];
        let mut command = [0_u8; 10];
        command[0] = 0x00;
        command[1] = WIRE_KEY_TYPE_TC_LINK;
        command[2..].copy_from_slice(&destination);

        assert_eq!(
            parse_confirm_key_command(&command),
            Some(ConfirmKeyCommand { status: 0x00, key_type: WIRE_KEY_TYPE_TC_LINK, destination })
        );
        assert_eq!(parse_confirm_key_command(&command[..9]), None);
    }

    #[test]
    fn unique_trust_center_link_key_replaces_global_key() {
        let trust_center = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xF0, 0x01, 0x02];
        let unique_key = [0xA5; 16];
        let mut security = security::Context::new();
        assert_ok!(security.add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: trust_center,
            key: unique_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        assert_eq!(trust_center_link_key(&security, trust_center), unique_key);
        assert_eq!(trust_center_link_key(&security, [0xBB; 8]), *security.default_tc_link_key());
    }

    #[cfg(feature = "global-aps-counter")]
    fn global_test_entry(partner: [u8; 8], key: [u8; 16]) -> ApsLinkKeyEntry {
        ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: partner,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x100,
            outgoing_frame_counter_limit: 0x500,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }
    }

    #[test]
    #[cfg(feature = "global-aps-counter")]
    fn global_aps_counter_refuses_every_secured_send_until_installed() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.security_mut().clear_global_outgoing_counter();
        aps.nwk_mut().nib_mut().set_frame_counter_reservation(0x2000, 0x2400);
        assert_ok!(aps.security_mut().add_key(global_test_entry([0x11; 8], [0xA1; 16])));
        // Neither a unique key nor the preconfigured global key may fall back
        // to a per-key or the NWK counter.
        assert!(aps.next_key_pair_material([0x11; 8], ApsKeyType::TrustCenterLinkKey).is_none());
        assert!(aps.next_default_tc_link_key_frame_counter().is_none());
        assert_eq!(aps.nwk().nib().outgoing_frame_counter, 0x2000);
    }

    #[test]
    #[cfg(feature = "global-aps-counter")]
    fn global_aps_counter_is_shared_by_every_key_and_leaves_per_key_counters_alone() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.security_mut().clear_global_outgoing_counter();
        aps.nwk_mut().nib_mut().set_frame_counter_reservation(0x2000, 0x2400);
        let default_key = *aps.security().default_tc_link_key();
        assert_ok!(aps.security_mut().add_key(global_test_entry([0x11; 8], [0xA1; 16])));
        assert_ok!(aps.security_mut().add_key(global_test_entry([0x22; 8], default_key)));
        assert!(aps.security_mut().set_global_outgoing_counter(0x9000, 0x9400));

        let unique = assert_some!(aps.next_key_pair_material([0x11; 8], ApsKeyType::TrustCenterLinkKey));
        let global = assert_some!(aps.next_key_pair_material([0x22; 8], ApsKeyType::TrustCenterLinkKey));
        let preconfigured = assert_some!(aps.next_default_tc_link_key_frame_counter());
        assert_eq!((unique.frame_counter, global.frame_counter, preconfigured), (0x9000, 0x9001, 0x9002));
        // The NWK counter and the per-key entries are untouched.
        assert_eq!(aps.nwk().nib().outgoing_frame_counter, 0x2000);
        let entry = assert_some!(aps.security().find_key(&[0x11; 8], ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.outgoing_frame_counter, 0x100);
        // A key-pair entry that does not exist still gets no counter.
        assert!(aps.next_key_pair_material([0x33; 8], ApsKeyType::TrustCenterLinkKey).is_none());
        assert_eq!(aps.security().global_outgoing_counter(), Some(GlobalApsCounter { current: 0x9003, limit: 0x9400 }));
    }

    #[test]
    #[cfg(feature = "global-aps-counter")]
    fn global_aps_counter_never_reaches_its_limit_and_only_moves_forward() {
        let mut security = security::Context::new();
        assert_ok!(security.add_key(global_test_entry([0x11; 8], [0xA1; 16])));
        assert!(security.set_global_outgoing_counter(10, 12));
        let tclk = ApsKeyType::TrustCenterLinkKey;
        assert_eq!(security.next_frame_counter(&[0x11; 8], tclk), Some(10));
        assert_eq!(security.next_frame_counter(&[0x11; 8], tclk), Some(11));
        assert_eq!(security.next_frame_counter(&[0x11; 8], tclk), None);
        // Lowering either bound is refused; extending works.
        assert!(!security.set_global_outgoing_counter(11, 0x500));
        assert!(!security.set_global_outgoing_counter(12, 11));
        assert!(!security.set_global_outgoing_counter(13, 12));
        assert!(security.set_global_outgoing_counter(12, 0x40C));
        assert_eq!(security.next_frame_counter(&[0x11; 8], tclk), Some(12));
        // Leaving the network drops the reservation.
        security.clear_keys();
        assert_eq!(security.global_outgoing_counter(), None);
        assert_eq!(security.next_global_frame_counter(), None);
    }

    #[test]
    // Per-key / NWK-shared counter semantics; `global-aps-counter` replaces
    // them (see the `global_aps_counter_*` tests).
    #[cfg(all(feature = "router", not(feature = "global-aps-counter")))]
    fn installed_default_tc_keys_share_the_durable_global_counter() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        let first = [0x11; 8];
        let second = [0x22; 8];
        let default_key = *aps.security().default_tc_link_key();
        aps.nwk_mut().nib_mut().set_frame_counter_reservation(0x2000, 0x2400);
        for partner in [first, second] {
            assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: partner,
                key: default_key,
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0x100,
                outgoing_frame_counter_limit: 0x500,
                incoming_frame_counter: 7,
                incoming_frame_counter_valid: true,
            }));
        }

        let first_material = assert_some!(aps.next_key_pair_material(first, ApsKeyType::TrustCenterLinkKey));
        let second_material = assert_some!(aps.next_key_pair_material(second, ApsKeyType::TrustCenterLinkKey));

        assert_eq!(first_material.frame_counter, 0x2000);
        assert_eq!(second_material.frame_counter, 0x2001);
        assert_eq!(first_material.origin, ApsKeyOrigin::PreconfiguredGlobal);
        assert_eq!(second_material.origin, ApsKeyOrigin::PreconfiguredGlobal);
        for partner in [first, second] {
            let entry = assert_some!(aps.security().find_key(&partner, ApsKeyType::TrustCenterLinkKey));
            assert_eq!(entry.outgoing_frame_counter, 0x100);
            assert_eq!(entry.incoming_frame_counter, 7);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn trust_center_key_install_carries_the_outgoing_counter_forward() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.nwk_mut().nib_mut().outgoing_frame_counter = 0x1234;

        let unique_key = [0xA5; 16];
        let mut transport_key = [0_u8; 33];
        transport_key[0] = WIRE_KEY_TYPE_TC_LINK;
        transport_key[1..17].copy_from_slice(&unique_key);
        transport_key[17..25].copy_from_slice(&LOCAL_IEEE);
        transport_key[25..33].copy_from_slice(&TC_IEEE);

        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: Some(GlobalLinkKey::Default),
        });

        let entry = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.key, unique_key);
        assert_eq!(entry.outgoing_frame_counter, 0x1234);
    }

    #[test]
    #[cfg(feature = "router")]
    fn trust_center_key_reinstall_never_regresses_existing_counters() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        aps.nwk_mut().nib_mut().outgoing_frame_counter = 0x1200;
        let key = [0xA5; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x1400,
            outgoing_frame_counter_limit: 0x1800,
            incoming_frame_counter: 0x2200,
            incoming_frame_counter_valid: true,
        }));

        let mut transport_key = [0_u8; 33];
        transport_key[0] = WIRE_KEY_TYPE_TC_LINK;
        transport_key[1..17].copy_from_slice(&key);
        transport_key[17..25].copy_from_slice(&LOCAL_IEEE);
        transport_key[25..33].copy_from_slice(&TC_IEEE);
        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: None,
        });

        let entry = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.outgoing_frame_counter, 0x1400);
        assert_eq!(entry.incoming_frame_counter, 0x2200);
        assert!(entry.incoming_frame_counter_valid);
    }

    #[test]
    #[cfg(feature = "router")]
    fn duplicate_application_transport_key_preserves_existing_counters() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.set_application_link_key_installation_enabled(true);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let application_key = [0xA3; 16];
        let partner = [0x44; 8];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: partner,
            key: application_key,
            key_type: ApsKeyType::ApplicationLinkKey,
            outgoing_frame_counter: 0x1800,
            outgoing_frame_counter_limit: 0x1C00,
            incoming_frame_counter: 0x2200,
            incoming_frame_counter_valid: true,
        }));
        let mut transport_key = [0_u8; 26];
        transport_key[0] = WIRE_KEY_TYPE_APPLICATION_LINK;
        transport_key[1..17].copy_from_slice(&application_key);
        transport_key[17..25].copy_from_slice(&partner);
        transport_key[25] = 1;

        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: None,
        });

        let entry = assert_some!(aps.security().find_key(&partner, ApsKeyType::ApplicationLinkKey));
        assert_eq!(entry.outgoing_frame_counter, 0x1800);
        assert_eq!(entry.outgoing_frame_counter_limit, 0x1C00);
        assert_eq!(entry.incoming_frame_counter, 0x2200);
        assert!(entry.incoming_frame_counter_valid);
        assert!(!aps.application_key_persistence_pending());
    }

    /// Finding F12: an application link key naming an unassigned,
    /// broadcast or the local IEEE address as partner is ignored.
    #[test]
    #[cfg(feature = "router")]
    fn application_transport_key_rejects_invalid_partner_addresses() {
        for partner in [[0_u8; 8], [0xFF; 8], LOCAL_IEEE] {
            let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
            aps.set_application_link_key_installation_enabled(true);
            aps.aib_mut().aps_trust_center_address = TC_IEEE;
            let mut transport_key = [0_u8; 26];
            transport_key[0] = WIRE_KEY_TYPE_APPLICATION_LINK;
            transport_key[1..17].copy_from_slice(&[0xA3; 16]);
            transport_key[17..25].copy_from_slice(&partner);
            transport_key[25] = 1;
            aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
                nwk_secured:         true,
                nwk_source:          Some(TC_IEEE),
                nwk_originator:      Some(TC_IEEE),
                aps_secured:         true,
                aps_source:          Some(TC_IEEE),
                aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
                aps_global_link_key: None,
            });
            assert!(
                aps.security().find_key(&partner, ApsKeyType::ApplicationLinkKey).is_none(),
                "partner {partner:02X?} must be rejected"
            );
            assert!(!aps.application_key_persistence_pending());
        }

        // A valid partner is still installed.
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.set_application_link_key_installation_enabled(true);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let mut transport_key = [0_u8; 26];
        transport_key[0] = WIRE_KEY_TYPE_APPLICATION_LINK;
        transport_key[1..17].copy_from_slice(&[0xA3; 16]);
        transport_key[17..25].copy_from_slice(&[0x44; 8]);
        transport_key[25] = 1;
        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: None,
        });
        assert!(aps.security().find_key(&[0x44; 8], ApsKeyType::ApplicationLinkKey).is_some());
    }

    #[test]
    #[cfg(feature = "router")]
    fn application_transport_key_is_disabled_without_durable_table_ownership() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let partner = [0x44; 8];
        let mut transport_key = [0_u8; 26];
        transport_key[0] = WIRE_KEY_TYPE_APPLICATION_LINK;
        transport_key[1..17].copy_from_slice(&[0xA3; 16]);
        transport_key[17..25].copy_from_slice(&partner);
        transport_key[25] = 1;

        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: None,
        });

        assert!(aps.security().find_key(&partner, ApsKeyType::ApplicationLinkKey).is_none());
        assert!(!aps.application_key_persistence_pending());
    }

    #[test]
    #[cfg(feature = "router")]
    fn new_application_transport_key_requires_a_durable_commit() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.set_application_link_key_installation_enabled(true);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let partner = [0x44; 8];
        let mut transport_key = [0_u8; 26];
        transport_key[0] = WIRE_KEY_TYPE_APPLICATION_LINK;
        transport_key[1..17].copy_from_slice(&[0xA3; 16]);
        transport_key[17..25].copy_from_slice(&partner);
        transport_key[25] = 1;

        aps.handle_transport_key(&transport_key, ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         true,
            nwk_source:          Some(TC_IEEE),
            nwk_originator:      Some(TC_IEEE),
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_LOAD),
            aps_global_link_key: None,
        });

        assert!(aps.application_key_persistence_pending());
        assert_eq!(assert_some!(aps.security().find_key(&partner, ApsKeyType::ApplicationLinkKey)).key, [0xA3; 16]);
        aps.complete_application_key_persistence();
        assert!(!aps.application_key_persistence_pending());
    }

    #[test]
    #[cfg(feature = "router")]
    fn tc_verify_key_is_aps_unsecured_and_does_not_consume_the_tclk_counter() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_eq!(block_on(aps.send_tc_verify_key(ShortAddress::COORDINATOR)), Err(ApsStatus::SecurityFail));
        assert!(aps.nwk().mac().tx_history().is_empty());

        let key = [0xA5; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x1234,
            // Verify-Key must still send at the limit because it has no
            // APS auxiliary security header and spends no TCLK counter.
            outgoing_frame_counter_limit: 0x1234,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        assert_ok!(block_on(aps.send_tc_verify_key(ShortAddress::COORDINATOR)));
        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let (nwk_header, _) = assert_some!(NwkHeader::parse(assert_some!(history.first()).payload.as_slice()));
        assert!(nwk_header.frame_control.security());

        let frame = assert_some!(nwk_payload(assert_some!(history.first())));
        let (header, header_len) = assert_some!(ApsHeader::parse(&frame));
        assert_eq!(header_len, 2);
        assert_eq!(*assert_some!(frame.first()), 0x01);
        assert_eq!(ApsFrameType::from_u8(header.frame_control.frame_type()), Some(ApsFrameType::Command));
        assert_eq!(ApsDeliveryMode::from_u8(header.frame_control.delivery_mode()), Some(ApsDeliveryMode::Unicast));
        assert!(!header.frame_control.security());
        assert!(!header.frame_control.ack_request());
        let hash = derive_verify_key_hash(&key);
        assert_eq!(
            assert_some!(frame.get(header_len..)),
            &build_verify_key_command(LOCAL_IEEE, WIRE_KEY_TYPE_TC_LINK, &hash)
        );
        assert_eq!(frame.len(), 28);

        let key_entry = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(key_entry.outgoing_frame_counter, 0x1234);
        assert_eq!(aps.security_handshake_stats().last_verify_key_frame_counter, 0);
        assert_eq!(aps.security_handshake_stats().last_verify_key_trust_center, TC_IEEE);
        assert_eq!(aps.security_handshake_stats().verify_key_sent, 1);
    }

    #[test]
    #[cfg(feature = "router")]
    fn network_transport_key_has_the_complete_descriptor_and_real_aps_security() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.nwk_mut().nib_mut().permit_joining = true;
        let child = assert_ok!(
            aps.nwk_mut().handle_child_association(
                CHILD_IEEE,
                CapabilityInfo::new()
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let transported_key = [0xA5; 16];

        assert_ok!(block_on(aps.send_transport_key(child, &CHILD_IEEE, 0x01, &transported_key, 7, &LOCAL_IEEE)));

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let on_air = assert_some!(history.first()).payload.as_slice();
        let (nwk_header, nwk_header_len) = assert_some!(NwkHeader::parse(on_air));
        assert!(!nwk_header.frame_control.security(), "the joining child does not know the NWK key yet");
        let aps_frame = assert_some!(on_air.get(nwk_header_len..));
        let (aps_header, aps_header_len) = assert_some!(ApsHeader::parse(aps_frame));
        assert!(!aps_header.frame_control.ack_request());
        let (security_header, _) =
            assert_some!(ApsSecurityHeader::parse(assert_some!(aps_frame.get(aps_header_len..))));
        assert_eq!(ApsSecurityHeader::key_identifier(security_header.security_control), KEY_ID_KEY_TRANSPORT);
        let transport_key = derive_key_transport_key(aps.security.default_tc_link_key());
        let command = assert_some!(aps_command(aps_frame, &transport_key));
        assert_eq!(command.len(), 35);
        assert_eq!(*assert_some!(command.first()), u8::from(ApsCommandId::TransportKey));
        assert_eq!(*assert_some!(command.get(1)), 0x01);
        assert_eq!(assert_some!(command.get(2..18)), &transported_key);
        assert_eq!(*assert_some!(command.get(18)), 7);
        assert_eq!(assert_some!(command.get(19..27)), &CHILD_IEEE);
        assert_eq!(assert_some!(command.get(27..35)), &LOCAL_IEEE);
    }

    #[test]
    #[cfg(feature = "router")]
    fn distributed_network_transport_uses_the_global_key_and_ff_source_descriptor() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = BROADCAST_IEEE;
        aps.security_mut().set_distributed_security_link_key(DISTRIBUTED_SECURITY_TEST_LINK_KEY);
        aps.nwk_mut().nib_mut().permit_joining = true;
        let child = assert_ok!(
            aps.nwk_mut().handle_child_association(
                CHILD_IEEE,
                CapabilityInfo::new()
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let transported_key = [0xD5; 16];

        assert_ok!(block_on(aps.send_distributed_network_key(child, &CHILD_IEEE, &transported_key, 3)));

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let on_air = assert_some!(history.first()).payload.as_slice();
        let (nwk_header, nwk_header_len) = assert_some!(NwkHeader::parse(on_air));
        assert!(!nwk_header.frame_control.security());
        let aps_frame = assert_some!(on_air.get(nwk_header_len..));
        let (_aps_header, aps_header_len) = assert_some!(ApsHeader::parse(aps_frame));
        let (security_header, _) =
            assert_some!(ApsSecurityHeader::parse(assert_some!(aps_frame.get(aps_header_len..))));
        assert_eq!(security_header.source_address, Some(LOCAL_IEEE));
        let transport_key = derive_key_transport_key(&DISTRIBUTED_SECURITY_TEST_LINK_KEY);
        let command = assert_some!(aps_command(aps_frame, &transport_key));
        assert_eq!(assert_some!(command.get(2..18)), &transported_key);
        assert_eq!(*assert_some!(command.get(18)), 3);
        assert_eq!(assert_some!(command.get(19..27)), &CHILD_IEEE);
        assert_eq!(assert_some!(command.get(27..35)), &BROADCAST_IEEE);
    }

    #[test]
    #[cfg(feature = "router")]
    fn remove_device_is_data_key_secured_and_names_the_target() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        let parent_short = assert_ok!(
            aps.nwk_mut().handle_child_association(
                PARENT_IEEE,
                CapabilityInfo::new()
                    .with_device_type_ffd(true)
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let parent_key = [0x6A; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: PARENT_IEEE,
            key: parent_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x1000,
            outgoing_frame_counter_limit: 0x1400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        assert_ok!(block_on(aps.send_remove_device(&PARENT_IEEE, &CHILD_IEEE)));

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let (nwk_header, _) = assert_some!(NwkHeader::parse(assert_some!(history.first()).payload.as_slice()));
        assert_eq!(nwk_header.dst_addr, parent_short);
        assert!(nwk_header.frame_control.security());
        let frame = assert_some!(nwk_payload(assert_some!(history.first())));
        let (header, header_len) = assert_some!(ApsHeader::parse(&frame));
        assert!(header.frame_control.security());
        assert!(!header.frame_control.ack_request());
        let (security_header, _) = assert_some!(ApsSecurityHeader::parse(assert_some!(frame.get(header_len..))));
        assert_eq!(ApsSecurityHeader::key_identifier(security_header.security_control), KEY_ID_DATA_KEY);
        let command = assert_some!(aps_command(&frame, &parent_key));
        assert_eq!(*assert_some!(command.first()), u8::from(ApsCommandId::RemoveDevice));
        assert_eq!(assert_some!(command.get(1..)), &CHILD_IEEE);
    }

    #[test]
    #[cfg(feature = "router")]
    fn application_key_transport_names_the_other_endpoint_and_is_not_installed_at_the_tc() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        let child_short = assert_ok!(
            aps.nwk_mut().handle_child_association(
                CHILD_IEEE,
                CapabilityInfo::new()
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let parent_short = assert_ok!(
            aps.nwk_mut().handle_child_association(
                PARENT_IEEE,
                CapabilityInfo::new()
                    .with_device_type_ffd(true)
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let child_tclk = [0x71; 16];
        let parent_tclk = [0x72; 16];
        for (address, key) in [(CHILD_IEEE, child_tclk), (PARENT_IEEE, parent_tclk)] {
            assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: address,
                key,
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0x100,
                outgoing_frame_counter_limit: 0x500,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }));
        }
        let application_key = [0xA3; 16];

        assert_ok!(block_on(aps.send_application_link_key(&CHILD_IEEE, &PARENT_IEEE, &application_key, true)));
        assert_ok!(block_on(aps.send_application_link_key(&PARENT_IEEE, &CHILD_IEEE, &application_key, false)));

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 2);
        for (record, short, base_key, partner, initiator) in [
            (assert_some!(history.first()), child_short, child_tclk, PARENT_IEEE, 1_u8),
            (assert_some!(history.get(1)), parent_short, parent_tclk, CHILD_IEEE, 0_u8),
        ] {
            let (nwk_header, _) = assert_some!(NwkHeader::parse(record.payload.as_slice()));
            assert_eq!(nwk_header.dst_addr, short);
            assert!(nwk_header.frame_control.security());
            let frame = assert_some!(nwk_payload(record));
            let (aps_header, _) = assert_some!(ApsHeader::parse(&frame));
            assert!(aps_header.frame_control.security());
            assert!(!aps_header.frame_control.ack_request());
            let key_load = derive_key_load_key(&base_key);
            let command = assert_some!(aps_command(&frame, &key_load));
            assert_eq!(*assert_some!(command.first()), u8::from(ApsCommandId::TransportKey));
            assert_eq!(*assert_some!(command.get(1)), WIRE_KEY_TYPE_APPLICATION_LINK);
            assert_eq!(assert_some!(command.get(2..18)), &application_key);
            assert_eq!(assert_some!(command.get(18..26)), &partner);
            assert_eq!(*assert_some!(command.get(26)), initiator);
        }
        assert!(aps.security().key_table().iter().all(|entry| entry.key_type != ApsKeyType::ApplicationLinkKey));
    }

    #[test]
    // Per-key / NWK-shared counter semantics; `global-aps-counter` replaces
    // them (see the `global_aps_counter_*` tests).
    #[cfg(all(feature = "router", not(feature = "global-aps-counter")))]
    fn confirm_key_success_uses_the_candidate_key_and_resets_only_a_stale_floor() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        assert_ok!(aps.nwk_mut().handle_child_association(
            CHILD_IEEE,
            CapabilityInfo::new().with_rx_on_when_idle(true).with_allocate_address(true).to_byte(),
        ));
        let candidate_key = [0x6B; 16];
        // The previous key's committed floor is carried into the candidate.
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: [0x6A; 16],
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x1000,
            outgoing_frame_counter_limit: 0x2400,
            incoming_frame_counter: 77,
            incoming_frame_counter_valid: true,
        }));
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: candidate_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x2000,
            outgoing_frame_counter_limit: 0x2400,
            incoming_frame_counter: 77,
            incoming_frame_counter_valid: true,
        }));

        assert_ok!(block_on(aps.send_confirm_key(&CHILD_IEEE, u8::from(ApsStatus::Success), WIRE_KEY_TYPE_TC_LINK)));

        let frame = assert_some!(nwk_payload(assert_some!(aps.nwk().mac().tx_history().first())));
        let (header, _) = assert_some!(ApsHeader::parse(&frame));
        assert!(header.frame_control.security());
        assert!(!header.frame_control.ack_request());
        let command = assert_some!(aps_command(&frame, &candidate_key));
        assert_eq!(command.as_slice(), &[
            u8::from(ApsCommandId::ConfirmKey),
            u8::from(ApsStatus::Success),
            WIRE_KEY_TYPE_TC_LINK,
            CHILD_IEEE[0],
            CHILD_IEEE[1],
            CHILD_IEEE[2],
            CHILD_IEEE[3],
            CHILD_IEEE[4],
            CHILD_IEEE[5],
            CHILD_IEEE[6],
            CHILD_IEEE[7],
        ]);
        let entry = assert_some!(aps.security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.outgoing_frame_counter, 0x2001);
        assert_eq!(entry.incoming_frame_counter, 0);
        assert!(!entry.incoming_frame_counter_valid);

        // Finding F9: once a frame has been verified under the confirmed
        // key, a later Confirm-Key for the same key must not lower the floor.
        aps.security_mut().commit_frame_counter(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey, 90);
        assert_ok!(block_on(aps.send_confirm_key(&CHILD_IEEE, u8::from(ApsStatus::Success), WIRE_KEY_TYPE_TC_LINK)));
        let confirmed = assert_some!(aps.security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(confirmed.incoming_frame_counter, 90);
        assert!(confirmed.incoming_frame_counter_valid);
    }

    /// Finding F9: a Confirm-Key for a key whose replay floor was committed
    /// under that same key (e.g. re-verification after a TC reboot restored
    /// the key table) keeps the floor.
    #[test]
    #[cfg(feature = "router")]
    fn confirm_key_for_an_unchanged_key_keeps_the_replay_floor() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        let key = [0x6B; 16];
        let entry = ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x2000,
            outgoing_frame_counter_limit: 0x2400,
            incoming_frame_counter: 77,
            incoming_frame_counter_valid: true,
        };
        assert_ok!(aps.security_mut().add_key(entry.clone()));
        // Re-installing the same key value does not make the floor stale.
        assert_ok!(aps.security_mut().add_key(entry));
        assert_ok!(block_on(aps.send_confirm_key_to(
            CHILD_SHORT,
            &CHILD_IEEE,
            u8::from(ApsStatus::Success),
            WIRE_KEY_TYPE_TC_LINK
        )));
        let kept = assert_some!(aps.security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(kept.incoming_frame_counter, 77);
        assert!(kept.incoming_frame_counter_valid);
    }

    #[test]
    #[cfg(feature = "router")]
    fn confirm_key_failure_without_a_key_is_aps_unsecured() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        assert_ok!(aps.nwk_mut().handle_child_association(
            CHILD_IEEE,
            CapabilityInfo::new().with_rx_on_when_idle(true).with_allocate_address(true).to_byte(),
        ));

        assert_ok!(block_on(aps.send_confirm_key(
            &CHILD_IEEE,
            u8::from(ApsStatus::SecurityFail),
            WIRE_KEY_TYPE_TC_LINK
        )));

        let frame = assert_some!(nwk_payload(assert_some!(aps.nwk().mac().tx_history().first())));
        let (header, _) = assert_some!(ApsHeader::parse(&frame));
        assert!(!header.frame_control.security());
        assert_eq!(assert_some!(aps_command(&frame, &[0_u8; 16])).as_slice(), &[
            u8::from(ApsCommandId::ConfirmKey),
            u8::from(ApsStatus::SecurityFail),
            WIRE_KEY_TYPE_TC_LINK,
            CHILD_IEEE[0],
            CHILD_IEEE[1],
            CHILD_IEEE[2],
            CHILD_IEEE[3],
            CHILD_IEEE[4],
            CHILD_IEEE[5],
            CHILD_IEEE[6],
            CHILD_IEEE[7],
        ]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn initial_network_key_is_tunneled_through_a_remote_parent() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        let parent_short = assert_ok!(
            aps.nwk_mut().handle_child_association(
                PARENT_IEEE,
                CapabilityInfo::new()
                    .with_device_type_ffd(true)
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let child_key = [0x6C; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: child_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0x3000,
            outgoing_frame_counter_limit: 0x3400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        let network_key = [0xA6; 16];

        assert_ok!(block_on(aps.send_initial_network_key(&PARENT_IEEE, CHILD_SHORT, &CHILD_IEEE, &network_key, 9)));

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let (nwk_header, _) = assert_some!(NwkHeader::parse(assert_some!(history.first()).payload.as_slice()));
        assert_eq!(nwk_header.dst_addr, parent_short);
        assert!(nwk_header.frame_control.security());
        let outer_frame = assert_some!(nwk_payload(assert_some!(history.first())));
        let (outer_header, _) = assert_some!(ApsHeader::parse(&outer_frame));
        assert!(!outer_header.frame_control.security());
        assert!(!outer_header.frame_control.ack_request());
        let outer_command = assert_some!(aps_command(&outer_frame, &[0_u8; 16]));
        assert_eq!(*assert_some!(outer_command.first()), u8::from(ApsCommandId::Tunnel));
        assert_eq!(assert_some!(outer_command.get(1..9)), &CHILD_IEEE);

        let tunneled = assert_some!(outer_command.get(9..));
        let (inner_header, _) = assert_some!(ApsHeader::parse(tunneled));
        assert!(inner_header.frame_control.security());
        assert!(!inner_header.frame_control.ack_request());
        let transport_key = derive_key_transport_key(&child_key);
        let inner_command = assert_some!(aps_command(tunneled, &transport_key));
        assert_eq!(*assert_some!(inner_command.first()), u8::from(ApsCommandId::TransportKey));
        assert_eq!(*assert_some!(inner_command.get(1)), WIRE_KEY_TYPE_NETWORK);
        assert_eq!(assert_some!(inner_command.get(2..18)), &network_key);
        assert_eq!(*assert_some!(inner_command.get(18)), 9);
        assert_eq!(assert_some!(inner_command.get(19..27)), &CHILD_IEEE);
        assert_eq!(assert_some!(inner_command.get(27..35)), &LOCAL_IEEE);
    }

    #[test]
    #[cfg(feature = "router")]
    fn apsme_link_key_transport_requires_a_durable_counter_reservation() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.nwk_mut().nib_mut().permit_joining = true;
        assert_ok!(aps.nwk_mut().handle_child_association(
            CHILD_IEEE,
            CapabilityInfo::new().with_rx_on_when_idle(true).with_allocate_address(true).to_byte(),
        ));
        let key = [0xB7; 16];

        assert_eq!(
            block_on(aps.apsme_transport_key(&TransportKeyRequest {
                dst_address: CHILD_IEEE,
                key_type: ApsKeyType::TrustCenterLinkKey,
                key,
                key_seq_number: 0,
                link_key_counter_reservation: None,
            })),
            ApsStatus::InvalidParameter
        );
        assert!(aps.nwk().mac().tx_history().is_empty());
        assert!(ApsFrameCounterReservation::new(0x2000, 0x2000).is_none());

        let reservation = assert_some!(ApsFrameCounterReservation::new(0x2000, 0x2400));
        assert_eq!(
            block_on(aps.apsme_transport_key(&TransportKeyRequest {
                dst_address: CHILD_IEEE,
                key_type: ApsKeyType::TrustCenterLinkKey,
                key,
                key_seq_number: 0,
                link_key_counter_reservation: Some(reservation),
            })),
            ApsStatus::Success
        );
        assert_eq!(aps.nwk().mac().tx_history().len(), 1);
        let entry = assert_some!(aps.security().find_key(&CHILD_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.key, key);
        assert_eq!(entry.outgoing_frame_counter, 0x2000);
        assert_eq!(entry.outgoing_frame_counter_limit, 0x2400);
    }

    #[test]
    #[cfg(feature = "router")]
    fn apsme_broadcast_key_rotation_uses_nwk_security_and_requested_sequence() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        let next_key = [0xB4; 16];
        assert_eq!(
            block_on(aps.apsme_transport_key(&TransportKeyRequest {
                dst_address: BROADCAST_IEEE,
                key_type: ApsKeyType::NetworkKey,
                key: next_key,
                key_seq_number: 7,
                link_key_counter_reservation: None,
            })),
            ApsStatus::Success
        );

        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let (nwk_header, _) = assert_some!(NwkHeader::parse(assert_some!(history.first()).payload.as_slice()));
        assert_eq!(nwk_header.dst_addr, ShortAddress::BROADCAST);
        assert!(nwk_header.frame_control.security());
        let transport = assert_some!(nwk_payload(assert_some!(history.first())));
        let command = assert_some!(aps_command(&transport, &[0; 16]));
        assert_eq!(*assert_some!(command.first()), u8::from(ApsCommandId::TransportKey));
        assert_eq!(*assert_some!(command.get(1)), 0x01);
        assert_eq!(assert_some!(command.get(2..18)), &next_key);
        assert_eq!(*assert_some!(command.get(18)), 7);
        assert_eq!(assert_some!(command.get(19..27)), &BROADCAST_NETWORK_KEY_DESTINATION);

        assert_eq!(
            block_on(aps.apsme_switch_key(&SwitchKeyRequest { dst_address: BROADCAST_IEEE, key_seq_number: 7 })),
            ApsStatus::Success
        );
        let switched = aps.nwk().mac().tx_history();
        assert_eq!(switched.len(), 2);
        let (switch_nwk_header, _) = assert_some!(NwkHeader::parse(assert_some!(switched.get(1)).payload.as_slice()));
        assert_eq!(switch_nwk_header.dst_addr, ShortAddress::BROADCAST_RX_ON_WHEN_IDLE);
        let switch = assert_some!(nwk_payload(assert_some!(switched.get(1))));
        assert_eq!(assert_some!(aps_command(&switch, &[0; 16])).as_slice(), &[u8::from(ApsCommandId::SwitchKey), 7]);
    }

    #[test]
    #[cfg(feature = "router")]
    fn unicast_switch_key_neither_requests_ack_nor_retransmits() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        let key = [0x77; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        assert_ok!(block_on(aps.send_switch_key(CHILD_SHORT, &CHILD_IEEE, 7)));
        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 1);
        let (nwk, _) = assert_some!(NwkHeader::parse(assert_some!(history.first()).payload.as_slice()));
        assert_eq!(nwk.dst_addr, CHILD_SHORT);
        assert!(nwk.frame_control.security());
        let frame = assert_some!(nwk_payload(assert_some!(history.first())));
        let (header, _) = assert_some!(ApsHeader::parse(&frame));
        assert!(header.frame_control.security());
        assert!(!header.frame_control.ack_request());
        assert_eq!(assert_some!(aps_command(&frame, &key)).as_slice(), &[u8::from(ApsCommandId::SwitchKey), 7]);
        assert!(aps.ack_handle(CHILD_SHORT.get(), header.aps_counter).is_none());
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn global_and_unique_update_device_variants_follow_security_policy() {
        let [short_low, short_high] = CHILD_SHORT.get().to_le_bytes();
        let expected = [
            u8::from(ApsCommandId::UpdateDevice),
            CHILD_IEEE[0],
            CHILD_IEEE[1],
            CHILD_IEEE[2],
            CHILD_IEEE[3],
            CHILD_IEEE[4],
            CHILD_IEEE[5],
            CHILD_IEEE[6],
            CHILD_IEEE[7],
            short_low,
            short_high,
            u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin),
        ];

        let mut global = aps_node(DeviceType::Router, LOCAL_SHORT);
        global.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_ok!(block_on(global.send_update_device(
            &CHILD_IEEE,
            CHILD_SHORT,
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
        )));
        let history = global.nwk().mac().tx_history();
        assert_eq!(history.len(), 2, "global keys send both interoperable copies");
        let encrypted = assert_some!(nwk_payload(assert_some!(history.first())));
        let plain = assert_some!(nwk_payload(assert_some!(history.get(1))));
        assert_eq!(assert_some!(aps_command(&encrypted, global.security.default_tc_link_key())).as_slice(), expected);
        assert_eq!(assert_some!(aps_command(&plain, &[0; 16])).as_slice(), expected);

        let unique_key = [0x77; 16];
        let mut unique = aps_node(DeviceType::Router, LOCAL_SHORT);
        unique.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_ok!(unique.security.add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: unique_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        assert_ok!(block_on(unique.send_update_device(
            &CHILD_IEEE,
            CHILD_SHORT,
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
        )));
        let unique_history = unique.nwk().mac().tx_history();
        assert_eq!(unique_history.len(), 1, "a unique key needs no NWK-only copy");
        assert_eq!(
            assert_some!(aps_command(&assert_some!(nwk_payload(assert_some!(unique_history.first()))), &unique_key))
                .as_slice(),
            expected
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn update_device_copies_neither_request_ack_nor_retransmit() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;

        assert_ok!(block_on(aps.send_update_device(&CHILD_IEEE, CHILD_SHORT, ApsUpdateDeviceStatus::DeviceLeft)));
        let history = aps.nwk().mac().tx_history();
        assert_eq!(history.len(), 2, "the global-key compatibility copy remains");

        let secured = assert_some!(nwk_payload(assert_some!(history.first())));
        let plain = assert_some!(nwk_payload(assert_some!(history.get(1))));
        let (secured_header, _) = assert_some!(ApsHeader::parse(&secured));
        let (plain_header, _) = assert_some!(ApsHeader::parse(&plain));
        assert!(!secured_header.frame_control.ack_request());
        assert!(!plain_header.frame_control.ack_request());
        assert!(aps.ack_handle(ShortAddress::COORDINATOR.get(), secured_header.aps_counter).is_none());
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn cancelled_ack_handle_cannot_clear_a_reused_counter_transaction() {
        let (mut aps, _) = assert_some!(secured_unicast_node(0x1000));
        let counter = assert_some!(send_secured_unicast(&mut aps));
        let stale = assert_some!(aps.ack_handle(CHILD_SHORT.get(), counter));
        aps.cancel_all_ack_tracking();
        assert_eq!(aps.ack_status(stale), None);

        aps.aps_counter = stale.aps_counter();
        let reused_counter = assert_some!(send_secured_unicast(&mut aps));
        let current = assert_some!(aps.ack_handle(CHILD_SHORT.get(), reused_counter));
        assert_eq!(current.destination(), stale.destination());
        assert_eq!(current.aps_counter(), stale.aps_counter());
        assert_ne!(current, stale);

        assert!(aps.confirm_ack_with_security(current.destination().get(), current.aps_counter(), true));
        aps.clear_ack_status(stale);
        assert_eq!(
            aps.ack_status(current),
            Some(crate::ApsAckStatus::Confirmed),
            "a stale reset-era handle must not clear the new transaction"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn replayed_secured_ack_cannot_confirm_reused_counter_after_wrap() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let link_key = [0x6C; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: link_key,
            key_type: ApsKeyType::ApplicationLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let aps_counter = 0xFE;
        let old_ack = assert_some!(secured_command_ack_frame(&link_key, CHILD_IEEE, aps_counter, 0x0000_0100));

        assert!(
            aps.register_ack_pending(aps_counter, CHILD_SHORT.get(), &[0x01]).is_some(),
            "the old transaction is tracked"
        );
        let old_handle =
            assert_some!(aps.ack_handle(CHILD_SHORT.get(), aps_counter), "the old transaction has a handle");
        let mut scratch = ApsFrameBuffer::new();
        aps.process_incoming_aps_frame(
            &old_ack,
            CHILD_SHORT,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert_eq!(aps.ack_status(old_handle), Some(crate::ApsAckStatus::Confirmed));
        aps.clear_ack_status(old_handle);

        // Advance the one-octet APS sequence through a complete wrap, then
        // reuse the same (destination, APS counter) correlation tuple.
        aps.aps_counter = aps_counter.wrapping_add(1);
        for _ in 0..u8::MAX {
            let _: u8 = aps.next_aps_counter();
        }
        let reused_counter = aps.next_aps_counter();
        assert_eq!(reused_counter, aps_counter);
        assert!(
            aps.register_ack_pending(reused_counter, CHILD_SHORT.get(), &[0x02]).is_some(),
            "the newer transaction is tracked"
        );
        let current_handle = assert_some!(
            aps.ack_handle(CHILD_SHORT.get(), reused_counter),
            "the newer transaction has a distinct handle"
        );
        assert_ne!(current_handle, old_handle);

        // Replaying the old secured ACK must stop at the replay gate. It may
        // not correlate with, confirm, or later remove the newer transaction.
        let mut replay_scratch = ApsFrameBuffer::new();
        aps.process_incoming_aps_frame(
            &old_ack,
            CHILD_SHORT,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut replay_scratch,
        );
        assert_eq!(aps.ack_status(current_handle), Some(crate::ApsAckStatus::Pending));

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let retransmissions = aps.age_ack_table();
        assert_eq!(retransmissions.len(), 1, "the replayed ACK must not remove the newer transaction");

        let fresh_ack = assert_some!(secured_command_ack_frame(&link_key, CHILD_IEEE, reused_counter, 0x0000_0101));
        let mut fresh_scratch = ApsFrameBuffer::new();
        aps.process_incoming_aps_frame(
            &fresh_ack,
            CHILD_SHORT,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut fresh_scratch,
        );
        assert_eq!(
            aps.ack_status(current_handle),
            Some(crate::ApsAckStatus::Confirmed),
            "a fresh accepted secured ACK still completes the transaction"
        );
    }

    /// Finding F5: a NWK-only-secured Update-Device relayed over several hops
    /// carries the relay's IEEE address in the NWK auxiliary header. The
    /// reported source must be the originating router named by the NWK
    /// header source, never the last hop; an unidentifiable originator is
    /// ignored rather than attributed to the relay.
    #[test]
    #[cfg(feature = "router")]
    fn nwk_only_update_device_source_is_the_nwk_originator_not_the_last_hop() {
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let expected = |source_address| {
            Some(apsme::SecurityIndication::UpdateDevice(
                apsme::UpdateDeviceIndication::new(
                    CHILD_IEEE,
                    CHILD_SHORT,
                    source_address,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                )
                .with_source(apsme::UpdateDeviceSecurity::NetworkOnly, ShortAddress::new(0x4455)),
            ))
        };
        let tc = || {
            let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
            aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
            aps
        };
        let mut scratch = ApsFrameBuffer::new();

        // Originator unknown: the relay must not be blamed or trusted.
        let mut aps = tc();
        aps.nwk_mut().update_neighbor_address(ShortAddress::new(0x6677), UPDATE_RELAY);
        aps.process_incoming_aps_frame(
            &assert_some!(unsecured_command_frame(&command, 1)),
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
            &mut scratch,
        );
        assert_eq!(aps.take_pending_security_indication(), None);

        // Originator resolved from the NWK source short address.
        let mut resolved = tc();
        resolved.nwk_mut().update_neighbor_address(ShortAddress::new(0x4455), UPDATE_ORIGINATOR);
        resolved.process_incoming_aps_frame(
            &assert_some!(unsecured_command_frame(&command, 1)),
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
            &mut scratch,
        );
        assert_eq!(resolved.take_pending_security_indication(), expected(UPDATE_ORIGINATOR));

        // Originator supplied from the NWK header extended source.
        let mut supplied = tc();
        supplied.process_incoming_aps_frame(
            &assert_some!(unsecured_command_frame(&command, 1)),
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)).with_originator(UPDATE_ORIGINATOR),
            &mut scratch,
        );
        assert_eq!(supplied.take_pending_security_indication(), expected(UPDATE_ORIGINATOR));
    }

    /// An indication whose durable commit is open blocks every later frame;
    /// abandoning it (the upper layer could not apply it) clears the block
    /// and its acknowledgement, so the next frame is dispatched again.
    #[test]
    #[cfg(feature = "router")]
    fn an_abandoned_security_indication_unblocks_reception() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().update_neighbor_address(ShortAddress::new(0x4455), UPDATE_ORIGINATOR);
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let mut scratch = ApsFrameBuffer::new();
        let first = assert_some!(unsecured_command_frame(&command, 1));
        let second = assert_some!(unsecured_command_frame(&command, 2));
        let third = assert_some!(unsecured_command_frame(&command, 3));
        let mut receive = |layer: &mut ApsLayer<_>, frame: &[u8]| {
            layer.process_incoming_aps_frame(
                frame,
                ShortAddress::new(0x4455),
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
                &mut scratch,
            );
            layer.take_pending_security_indication().is_some()
        };

        assert!(receive(&mut aps, &first));
        assert!(aps.security_indication_persistence_pending());
        assert!(!receive(&mut aps, &second), "a frame is taken while the commit is open");
        aps.abort_security_indication_persistence();
        assert!(!aps.security_indication_persistence_pending());
        assert!(aps.pending_aps_ack.is_none(), "an abandoned indication is acknowledged");
        assert!(receive(&mut aps, &third), "reception stays blocked after the abandon");
    }

    #[test]
    #[cfg(feature = "router")]
    fn update_device_indication_rejects_reserved_status_and_own_identity() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().update_neighbor_address(ShortAddress::new(0x4455), UPDATE_ORIGINATOR);
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let mut scratch = ApsFrameBuffer::new();

        let frame = assert_some!(unsecured_command_frame(&command, 1));
        aps.process_incoming_aps_frame(
            &frame,
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
            &mut scratch,
        );
        assert_eq!(
            aps.take_pending_security_indication(),
            Some(apsme::SecurityIndication::UpdateDevice(
                apsme::UpdateDeviceIndication::new(
                    CHILD_IEEE,
                    CHILD_SHORT,
                    UPDATE_ORIGINATOR,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                )
                .with_source(apsme::UpdateDeviceSecurity::NetworkOnly, ShortAddress::new(0x4455)),
            ))
        );
        aps.complete_security_indication_persistence();

        command[11] = 0x05;
        let reserved_status = assert_some!(unsecured_command_frame(&command, 2));
        aps.process_incoming_aps_frame(
            &reserved_status,
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
            &mut scratch,
        );
        assert!(aps.take_pending_security_indication().is_none());

        command[1..9].copy_from_slice(&LOCAL_IEEE);
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let own_identity = assert_some!(unsecured_command_frame(&command, 3));
        aps.process_incoming_aps_frame(
            &own_identity,
            ShortAddress::new(0x4455),
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(UPDATE_RELAY)),
            &mut scratch,
        );
        assert!(aps.take_pending_security_indication().is_none());
        assert_eq!(aps.security_handshake_stats().security_commands_ignored, 2);
    }

    #[test]
    #[cfg(feature = "router")]
    fn request_key_requires_aps_data_key_security_and_valid_type() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        let command = [u8::from(ApsCommandId::RequestKey), 0x04];
        let mut scratch = ApsFrameBuffer::new();

        let frame = assert_some!(unsecured_command_frame(&command, 1));
        aps.process_incoming_aps_frame(
            &frame,
            CHILD_SHORT,
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert!(aps.take_pending_security_indication().is_none());

        let mut secured = [0_u8; 80];
        let secured_len = assert_some!(build_tc_secured_command_frame(
            aps.security(),
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    2,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       aps.security().default_tc_link_key(),
                src_ieee:       CHILD_IEEE,
            },
            &mut secured,
        ));
        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..secured_len)),
            CHILD_SHORT,
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert_eq!(
            aps.take_pending_security_indication(),
            Some(apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication {
                source_address:  CHILD_IEEE,
                key_type:        ApsRequestKeyType::TrustCenterLink,
                partner_address: None,
            }))
        );

        let invalid = [u8::from(ApsCommandId::RequestKey), 0x01];
        let invalid_len = assert_some!(build_tc_secured_command_frame(
            aps.security(),
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    3,
                command:        &invalid,
                frame_counter:  2,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       aps.security().default_tc_link_key(),
                src_ieee:       CHILD_IEEE,
            },
            &mut secured,
        ));
        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..invalid_len)),
            CHILD_SHORT,
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert!(aps.take_pending_security_indication().is_none());
    }

    /// A router of a network taken over from an `EmberZNet` Trust Center in
    /// hashed link-key mode has no key-pair entry here: its Update-Device,
    /// secured with the key derived from the root, authenticates once the
    /// root is installed, the key becomes its entry, and the indication names
    /// how the router authenticated. A legacy router's global-key Update-Device
    /// is reported as such; without the root the derived key is not tried.
    #[test]
    #[cfg(feature = "router")]
    fn update_device_under_the_ezsp_hashed_key_of_an_unknown_router_authenticates() {
        const ROUTER_SHORT: ShortAddress = ShortAddress::new(0x4455);
        let root = [0x5A; 16];
        let derived = security::derive_ezsp_hashed_link_key(&root, &UPDATE_ORIGINATOR);
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let secured = |aps: &ApsLayer<mock::Mac>, key: &AesKey, frame_counter: u32| {
            let mut frame = [0_u8; 80];
            let written = build_tc_secured_command_frame(
                aps.security(),
                &SecuredCommand {
                    ack_request: false,
                    aps_counter: 3,
                    command: &command,
                    frame_counter,
                    key_identifier: KEY_ID_DATA_KEY,
                    link_key: key,
                    src_ieee: UPDATE_ORIGINATOR,
                },
                &mut frame,
            );
            written.and_then(|len| frame.get(..len)).map(<[u8]>::to_vec)
        };
        let receive = |aps: &mut ApsLayer<mock::Mac>, frame: &[u8]| {
            let mut scratch = ApsFrameBuffer::new();
            aps.process_incoming_aps_frame(
                frame,
                ROUTER_SHORT,
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(UPDATE_ORIGINATOR)),
                &mut scratch,
            );
            let indication = aps.take_pending_security_indication();
            aps.complete_security_indication_persistence();
            indication
        };
        let tc = || {
            let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
            aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
            aps
        };
        let expected = |security| {
            Some(apsme::SecurityIndication::UpdateDevice(
                apsme::UpdateDeviceIndication::new(
                    CHILD_IEEE,
                    CHILD_SHORT,
                    UPDATE_ORIGINATOR,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                )
                .with_source(security, ROUTER_SHORT),
            ))
        };

        // Without the root the derived key is nobody's key.
        let mut plain = tc();
        let unknown = assert_some!(secured(&plain, &derived, 10));
        assert_eq!(receive(&mut plain, &unknown), None);
        assert!(plain.security().find_key(&UPDATE_ORIGINATOR, ApsKeyType::TrustCenterLinkKey).is_none());

        let mut hashed = tc();
        hashed.security_mut().set_ezsp_hashed_link_key_root(Some(root));
        let frame = assert_some!(secured(&hashed, &derived, 10));
        assert_eq!(receive(&mut hashed, &frame), expected(apsme::UpdateDeviceSecurity::LinkKey));
        let entry = assert_some!(hashed.security().find_key(&UPDATE_ORIGINATOR, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.key, derived);
        assert!(entry.incoming_frame_counter_valid && entry.incoming_frame_counter == 10);
        // The same frame again is a replay of the new entry.
        assert_eq!(receive(&mut hashed, &frame), None);

        // A legacy router keeps the global key: reported as such, no entry.
        let mut legacy = tc();
        legacy.security_mut().set_ezsp_hashed_link_key_root(Some(root));
        let global = *legacy.security().default_tc_link_key();
        let global_frame = assert_some!(secured(&legacy, &global, 11));
        assert_eq!(receive(&mut legacy, &global_frame), expected(apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey));
        assert!(legacy.security().find_key(&UPDATE_ORIGINATOR, ApsKeyType::TrustCenterLinkKey).is_none());

        // `clear_keys` (the network is left) forgets the root.
        hashed.security_mut().clear_keys();
        assert!(hashed.security().ezsp_hashed_link_key_root().is_none());
    }

    /// An Update-Device of [`CHILD_IEEE`] with `status`.
    #[cfg(feature = "router")]
    fn legacy_update_command(status: ApsUpdateDeviceStatus) -> [u8; 12] {
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(status);
        command
    }

    /// `command` from `source` under the default global key with
    /// `frame_counter`, as a legacy router sends it.
    #[cfg(feature = "router")]
    fn legacy_global_frame(
        aps: &ApsLayer<mock::Mac>,
        source: IeeeAddress,
        command: &[u8],
        frame_counter: u32,
    ) -> Option<heapless::Vec<u8, 80>> {
        let global = *aps.security().default_tc_link_key();
        let mut frame = [0_u8; 80];
        let written = build_tc_secured_command_frame(
            aps.security(),
            &SecuredCommand {
                ack_request: false,
                aps_counter: 3,
                command,
                frame_counter,
                key_identifier: KEY_ID_DATA_KEY,
                link_key: &global,
                src_ieee: source,
            },
            &mut frame,
        );
        let bytes = frame.get(..written?)?;
        heapless::Vec::from_slice(bytes).ok()
    }

    /// The security indication of `frame` from `source` at `short`, handled
    /// as the runtime does: the floor it defers is pushed onto `journal` (the
    /// security journal) and then committed. Returns `None` for a frame
    /// dropped; floors committed before dispatch count in `durable`.
    #[cfg(feature = "router")]
    fn legacy_receive(
        aps: &mut ApsLayer<mock::Mac>,
        (source, short): (IeeeAddress, u16),
        frame: &[u8],
        journal: &mut heapless::Vec<ApsReplayCounter, 8>,
        durable: &mut usize,
    ) -> Option<apsme::SecurityIndication> {
        let mut scratch = ApsFrameBuffer::new();
        let mut commit = |_replay: ApsReplayCounter| {
            *durable = durable.saturating_add(1);
            true
        };
        aps.process_incoming_aps_frame_with_replay_commit(
            IncomingNwkFrame::new(
                frame,
                ShortAddress::new(short),
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(source)),
            ),
            &mut scratch,
            &mut commit,
        );
        let indication = aps.take_pending_security_indication();
        if let Some(replay) = aps.pending_security_indication_replay() {
            assert!(journal.push(replay).is_ok(), "room for {replay:?}");
        }
        aps.complete_security_indication_persistence();
        indication
    }

    /// Legacy routers of a network this Trust Center took over report under
    /// the preconfigured global key without a key pair of their own. Their
    /// Update-Devices keep out of the one replay floor that key has for every
    /// sender and are held to a floor of their sender's own: a router with a
    /// lower APS frame counter than another is still heard, while every
    /// other command under the global key keeps the shared floor.
    #[test]
    #[cfg(feature = "router")]
    fn update_devices_of_legacy_routers_keep_a_replay_floor_each() {
        let mut journal = heapless::Vec::new();
        let mut durable = 0;
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;

        // The router with the higher counter reports first, then the one
        // with the lower counter: both are heard.
        let join = legacy_update_command(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let high = assert_some!(legacy_global_frame(&aps, HIGH_ROUTER.0, &join, 0xFFFF_FFF0));
        let indication = assert_some!(legacy_receive(&mut aps, HIGH_ROUTER, &high, &mut journal, &mut durable));
        assert!(matches!(indication, apsme::SecurityIndication::UpdateDevice(report)
            if report.source_address == HIGH_ROUTER.0
                && report.source_security == apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey));
        for (counter, status) in
            [(10, ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin), (11, ApsUpdateDeviceStatus::DeviceLeft)]
        {
            let low = assert_some!(legacy_global_frame(&aps, LOW_ROUTER.0, &legacy_update_command(status), counter));
            let heard = assert_some!(legacy_receive(&mut aps, LOW_ROUTER, &low, &mut journal, &mut durable));
            assert!(
                matches!(heard, apsme::SecurityIndication::UpdateDevice(report)
                    if report.source_address == LOW_ROUTER.0 && report.status == status),
                "the lower counter of another legacy router is no replay: {heard:?}"
            );
        }
        assert_eq!(durable, 0, "an Update-Device's floor waits for its indication to be handled");
        let probe = ApsReplayCounter::from_verified(
            ApsKeyOrigin::PreconfiguredGlobal,
            LOW_ROUTER.0,
            aps.security().default_tc_link_key(),
            1,
        );
        assert!(aps.security().check_replay_counter(&probe), "the shared floor did not move");
        let expected = [(HIGH_ROUTER.0, 0xFFFF_FFF0), (LOW_ROUTER.0, 10), (LOW_ROUTER.0, 11)];
        assert_eq!(journal.len(), expected.len(), "each report advances its sender's floor: {journal:?}");
        for (floor, (source, counter)) in journal.iter().zip(expected) {
            assert_eq!(floor.origin, ApsReplayOrigin::PreconfiguredGlobalReport { source });
            assert_eq!(floor.counter, counter);
        }

        // Every other command under the global key keeps the shared floor.
        let request = [u8::from(ApsCommandId::RequestKey), 0x04];
        let first = assert_some!(legacy_global_frame(&aps, HIGH_ROUTER.0, &request, 500));
        assert!(legacy_receive(&mut aps, HIGH_ROUTER, &first, &mut journal, &mut durable).is_some());
        let older = assert_some!(legacy_global_frame(&aps, LOW_ROUTER.0, &request, 400));
        assert_eq!(
            legacy_receive(&mut aps, LOW_ROUTER, &older, &mut journal, &mut durable),
            None,
            "a Request-Key below the shared floor"
        );
        assert!(
            !aps.security().check_replay_counter(&probe),
            "a Request-Key under the global key moved the shared floor"
        );
    }

    /// A legacy router's captured report replayed is dropped by that
    /// router's own floor, also after a reboot: a fresh layer (no NWK floor
    /// of the hop yet, so only the APS floor guards it) with the floors
    /// restored as the runtime restores them from the security journal. A
    /// newer report of the router is heard.
    #[test]
    #[cfg(feature = "router")]
    fn a_legacy_routers_report_replayed_after_a_reboot_is_dropped() {
        let mut journal = heapless::Vec::new();
        let mut durable = 0;
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        let join = legacy_update_command(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let left = legacy_update_command(ApsUpdateDeviceStatus::DeviceLeft);
        let high = assert_some!(legacy_global_frame(&aps, HIGH_ROUTER.0, &join, 0xFFFF_FFF0));
        let low = assert_some!(legacy_global_frame(&aps, LOW_ROUTER.0, &left, 11));
        assert!(legacy_receive(&mut aps, HIGH_ROUTER, &high, &mut journal, &mut durable).is_some());
        assert!(legacy_receive(&mut aps, LOW_ROUTER, &low, &mut journal, &mut durable).is_some());
        assert_eq!(legacy_receive(&mut aps, LOW_ROUTER, &low, &mut journal, &mut durable), None, "a replay");
        assert_eq!(legacy_receive(&mut aps, HIGH_ROUTER, &high, &mut journal, &mut durable), None, "a replay");
        assert_eq!(journal.len(), 2, "a replay commits no floor: {journal:?}");

        let mut rebooted = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        rebooted.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        for floor in journal.clone() {
            assert!(rebooted.security_mut().restore_replay_counter(floor), "{floor:?} restored");
        }
        for (router, frame) in [(LOW_ROUTER, &low), (HIGH_ROUTER, &high)] {
            assert_eq!(
                legacy_receive(&mut rebooted, router, frame, &mut journal, &mut durable),
                None,
                "replayed after a reboot"
            );
        }
        let rejoin = legacy_update_command(ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin);
        let newer = assert_some!(legacy_global_frame(&rebooted, LOW_ROUTER.0, &rejoin, 12));
        assert!(
            legacy_receive(&mut rebooted, LOW_ROUTER, &newer, &mut journal, &mut durable).is_some(),
            "a newer report is heard"
        );
        assert_eq!(durable, 0, "an Update-Device's floor waits for its indication to be handled");
    }

    /// A legacy router of a network this Trust Center took over holds the
    /// default global key, while the Trust Center registered the key the
    /// taken-over root derives for it (a secured rejoin): while that key is
    /// an unproven guess marked for the global-key fallback, the router's
    /// Update-Device under the global key still authenticates and is reported
    /// as such. Without the mark, or once a frame proved the derived key, a
    /// device with a key of its own gets no global-key fallback.
    #[test]
    #[cfg(feature = "router")]
    fn unproven_derived_key_keeps_the_global_key_of_a_legacy_router() {
        const ROUTER_SHORT: ShortAddress = ShortAddress::new(0x4455);
        assert_eq!(size_of::<ApsLinkKeyEntry>(), 40, "the fallback mark fits the entry's padding");
        let derived = [0x6D; 16];
        let mut command = [0_u8; 12];
        command[0] = u8::from(ApsCommandId::UpdateDevice);
        command[1..9].copy_from_slice(&CHILD_IEEE);
        command[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        command[11] = u8::from(ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        let secured = |aps: &ApsLayer<mock::Mac>, key: &AesKey, frame_counter: u32| {
            let mut frame = [0_u8; 80];
            let written = build_tc_secured_command_frame(
                aps.security(),
                &SecuredCommand {
                    ack_request: false,
                    aps_counter: 3,
                    command: &command,
                    frame_counter,
                    key_identifier: KEY_ID_DATA_KEY,
                    link_key: key,
                    src_ieee: UPDATE_ORIGINATOR,
                },
                &mut frame,
            );
            written.and_then(|len| frame.get(..len)).map(<[u8]>::to_vec)
        };
        let receive = |aps: &mut ApsLayer<mock::Mac>, frame: &[u8]| {
            let mut scratch = ApsFrameBuffer::new();
            aps.process_incoming_aps_frame(
                frame,
                ROUTER_SHORT,
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(UPDATE_ORIGINATOR)),
                &mut scratch,
            );
            let indication = aps.take_pending_security_indication();
            aps.complete_security_indication_persistence();
            if let apsme::SecurityIndication::UpdateDevice(update) = indication? {
                Some(update.source_security)
            } else {
                None
            }
        };
        let tc = |fallback: bool| {
            let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
            aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
            let entry =
                ApsLinkKeyEntry::new(0, false, derived, ApsKeyType::TrustCenterLinkKey, 0, 0x400, UPDATE_ORIGINATOR)
                    .with_global_key_fallback(fallback);
            let added = aps.security_mut().add_key(entry);
            assert!(added.is_ok(), "{added:?}");
            aps
        };

        // Not marked: a device with a key of its own is not heard under the
        // global key.
        let mut strict = tc(false);
        let global = *strict.security().default_tc_link_key();
        let strict_frame = assert_some!(secured(&strict, &global, 20));
        assert_eq!(receive(&mut strict, &strict_frame), None);

        // Marked and unproven: the global key is tried after the key pair.
        let mut legacy = tc(true);
        assert!(legacy.security().global_key_fallback_open(&UPDATE_ORIGINATOR));
        let legacy_frame = assert_some!(secured(&legacy, &global, 21));
        assert_eq!(receive(&mut legacy, &legacy_frame), Some(apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey));
        let unproven = assert_some!(legacy.security().find_key(&UPDATE_ORIGINATOR, ApsKeyType::TrustCenterLinkKey));
        assert!(!unproven.incoming_frame_counter_valid, "a global-key frame proves nothing of the derived key");

        // A frame under the derived key proves it: the fallback closes.
        let mut proven = tc(true);
        let derived_frame = assert_some!(secured(&proven, &derived, 22));
        assert_eq!(receive(&mut proven, &derived_frame), Some(apsme::UpdateDeviceSecurity::LinkKey));
        assert!(!proven.security().global_key_fallback_open(&UPDATE_ORIGINATOR));
        let late_frame = assert_some!(secured(&proven, &global, 23));
        assert_eq!(receive(&mut proven, &late_frame), None);
    }

    /// A security command that names this Trust Center's own address as
    /// its source is a forgery (its own reports never go over the air):
    /// under the default global key or NWK security alone it produces no
    /// indication, and a Remove-Device naming the coordinator itself does
    /// not make it leave.
    #[test]
    #[cfg(feature = "router")]
    fn security_commands_from_the_own_address_are_dropped() {
        const ROUTER_SHORT: ShortAddress = ShortAddress::new(0x4455);
        let mut update = [0_u8; 12];
        update[0] = u8::from(ApsCommandId::UpdateDevice);
        update[1..9].copy_from_slice(&CHILD_IEEE);
        update[9..11].copy_from_slice(&CHILD_SHORT.get().to_le_bytes());
        update[11] = u8::from(ApsUpdateDeviceStatus::DeviceLeft);
        let request = [u8::from(ApsCommandId::RequestKey), 0x04];
        let mut remove = [0_u8; 9];
        remove[0] = u8::from(ApsCommandId::RemoveDevice);
        remove[1..9].copy_from_slice(&LOCAL_IEEE);
        for command in [&update[..], &request[..], &remove[..]] {
            let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
            aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
            let global = *aps.security().default_tc_link_key();
            let mut frame = [0_u8; 80];
            let written = assert_some!(build_tc_secured_command_frame(
                aps.security(),
                &SecuredCommand {
                    ack_request: false,
                    aps_counter: 3,
                    command,
                    frame_counter: 10,
                    key_identifier: KEY_ID_DATA_KEY,
                    link_key: &global,
                    src_ieee: LOCAL_IEEE,
                },
                &mut frame,
            ));
            let ignored = aps.security_handshake_stats().security_commands_ignored;
            let mut scratch = ApsFrameBuffer::new();
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..written)),
                ROUTER_SHORT,
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(LOCAL_IEEE)),
                &mut scratch,
            );
            assert!(aps.take_pending_security_indication().is_none());
            assert!(!aps.take_local_remove_device());
            assert_eq!(aps.security_handshake_stats().security_commands_ignored, ignored + 1);

            // NWK security alone, from a frame whose NWK source claims it.
            let plain = assert_some!(unsecured_command_frame(command, 4));
            aps.process_incoming_aps_frame(
                &plain,
                ROUTER_SHORT,
                ShortAddress::COORDINATOR,
                200,
                IncomingNwkSecurity::new(true, Some(LOCAL_IEEE)),
                &mut scratch,
            );
            assert!(aps.take_pending_security_indication().is_none());
            assert!(!aps.take_local_remove_device());
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn verify_key_must_be_aps_unsecured_and_bind_its_declared_source() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        let hash = [0xA5; 16];
        let command = build_verify_key_command(CHILD_IEEE, WIRE_KEY_TYPE_TC_LINK, &hash);
        let mut scratch = ApsFrameBuffer::new();

        let frame = assert_some!(unsecured_command_frame(&command, 1));
        aps.process_incoming_aps_frame(
            &frame,
            CHILD_SHORT,
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert_eq!(
            aps.take_pending_security_indication(),
            Some(apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication {
                source_address: CHILD_IEEE,
                key_type: WIRE_KEY_TYPE_TC_LINK,
                hash,
            }))
        );

        let mut secured = [0_u8; 80];
        let secured_len = assert_some!(build_tc_secured_command_frame(
            aps.security(),
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    2,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       aps.security().default_tc_link_key(),
                src_ieee:       CHILD_IEEE,
            },
            &mut secured,
        ));
        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..secured_len)),
            CHILD_SHORT,
            ShortAddress::COORDINATOR,
            200,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut scratch,
        );
        assert!(aps.take_pending_security_indication().is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn coordinator_handles_its_child_update_locally_without_air_traffic() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;

        assert_ok!(aps.indicate_local_update_device(
            CHILD_IEEE,
            CHILD_SHORT,
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
        ));

        assert!(aps.nwk().mac().tx_history().is_empty());
        assert_eq!(
            aps.take_pending_security_indication(),
            Some(apsme::SecurityIndication::UpdateDevice(
                apsme::UpdateDeviceIndication::new(
                    CHILD_IEEE,
                    CHILD_SHORT,
                    LOCAL_IEEE,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                )
                .with_source(apsme::UpdateDeviceSecurity::Local, ShortAddress::COORDINATOR),
            ))
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn tunneled_aps_frame_is_forwarded_unchanged_and_without_nwk_security() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::Router);
        nwk.set_joined(true);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = LOCAL_SHORT;
            nib.ieee_address = LOCAL_IEEE;
            nib.permit_joining = true;
        };
        let child = assert_ok!(nwk.handle_child_association(
            CHILD_IEEE,
            CapabilityInfo::new().with_security_capable(true).with_allocate_address(true).to_byte(),
        ));
        let mut aps = ApsLayer::new(nwk);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;

        let command = [u8::from(ApsCommandId::TransportKey), 0x01, 0xA5];
        let transport_key = derive_key_transport_key(aps.security.default_tc_link_key());
        let mut embedded = [0_u8; 80];
        let embedded_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    1,
                command:        &command,
                frame_counter:  2,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &transport_key,
                src_ieee:       TC_IEEE,
            },
            &mut embedded,
        ));
        let mut tunnel_data = [0_u8; 88];
        tunnel_data[..8].copy_from_slice(&CHILD_IEEE);
        assert_some!(tunnel_data.get_mut(8..8 + embedded_len))
            .copy_from_slice(assert_some!(embedded.get(..embedded_len)));

        aps.handle_tunnel(
            assert_some!(tunnel_data.get(..8 + embedded_len)),
            ShortAddress::COORDINATOR,
            IncomingCommandSecurity {
                aps_global_link_key: None,
                aps_key_identifier:  None,
                aps_secured:         false,
                aps_source:          None,
                nwk_originator:      Some(TC_IEEE),
                nwk_secured:         true,
                nwk_source:          Some(TC_IEEE),
            },
        );
        let tunnel = assert_some!(aps.take_pending_tunnel(), "the Tunnel is accepted");
        assert_eq!(tunnel.frame(), assert_some!(embedded.get(..embedded_len)));
        assert_ok!(block_on(aps.forward_tunnel(&tunnel)));
        assert!(aps.nwk().indirect_queue().has_pending(child));

        assert_ok!(block_on(aps.nwk_mut().service_child_data_request(MacAddress::Short(TEST_PAN, child))));
        let record = assert_some!(aps.nwk().mac().tx_history().first());
        let bytes = record.payload.as_slice();
        let (nwk_header, nwk_header_len) = assert_some!(NwkHeader::parse(bytes));
        assert!(!nwk_header.frame_control.security());
        assert_eq!(assert_some!(bytes.get(nwk_header_len..)), assert_some!(embedded.get(..embedded_len)));
    }

    #[test]
    #[cfg(feature = "router")]
    fn transport_key_requires_authenticated_trust_center_security() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::EndDevice);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = LOCAL_SHORT;
            nib.parent_address = ShortAddress::COORDINATOR;
            nib.ieee_address = LOCAL_IEEE;
        };
        let mut aps = ApsLayer::new(nwk);
        let transported_key = [0xA5; 16];
        let command = network_key_command(transported_key, 7, LOCAL_IEEE);
        let unsecured = assert_some!(unsecured_command_frame(&command, 1));
        let mut decrypted = ApsFrameBuffer::new();

        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &unsecured,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );
        assert!(aps.nwk().security().active_key().is_none());

        let transport_key = derive_key_transport_key(aps.security.default_tc_link_key());
        let mut secured = [0_u8; 80];
        let secured_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    2,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &transport_key,
                src_ieee:       TC_IEEE,
            },
            &mut secured,
        ));
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(secured.get(..secured_len)),
            CHILD_SHORT,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );

        let active = assert_some!(aps.nwk().security().active_key());
        assert_eq!(active.key, transported_key);
        assert_eq!(active.seq_number, 7);
        assert_eq!(aps.aib().aps_trust_center_address, TC_IEEE);
        assert_eq!(
            aps.take_network_key_join_method(),
            Some(crate::NetworkKeyJoinMethod::CentralizedPreconfiguredGlobal)
        );
    }

    #[test]
    fn distributed_network_key_is_accepted_only_from_the_associated_parent() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::EndDevice);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = LOCAL_SHORT;
            nib.parent_address = CHILD_SHORT;
            nib.ieee_address = LOCAL_IEEE;
        };
        let mut aps = ApsLayer::new(nwk);
        aps.security_mut().set_distributed_security_link_key(DISTRIBUTED_SECURITY_TEST_LINK_KEY);
        let transported_key = [0xD7; 16];
        let command = network_key_command_from(transported_key, 4, LOCAL_IEEE, BROADCAST_IEEE);
        let transport_key = derive_key_transport_key(&DISTRIBUTED_SECURITY_TEST_LINK_KEY);
        let mut secured = [0_u8; 80];
        let secured_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    2,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &transport_key,
                src_ieee:       PARENT_IEEE,
            },
            &mut secured,
        ));
        let mut decrypted = ApsFrameBuffer::new();

        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..secured_len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );
        assert!(aps.nwk().security().active_key().is_none());

        let from_child_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    3,
                command:        &command,
                frame_counter:  2,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &transport_key,
                src_ieee:       PARENT_IEEE,
            },
            &mut secured,
        ));
        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..from_child_len)),
            CHILD_SHORT,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );
        assert_eq!(aps.nwk().security().active_key().map(|entry| entry.key), Some(transported_key));
        assert_eq!(aps.aib().aps_trust_center_address, BROADCAST_IEEE);
        assert_eq!(aps.take_network_key_join_method(), Some(crate::NetworkKeyJoinMethod::DistributedSecurityGlobal));
    }

    #[test]
    fn distributed_network_key_rejects_transport_under_the_wrong_global_key() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::EndDevice);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = LOCAL_SHORT;
            nib.parent_address = CHILD_SHORT;
            nib.ieee_address = LOCAL_IEEE;
        };
        let mut aps = ApsLayer::new(nwk);
        aps.security_mut().set_distributed_security_link_key(DISTRIBUTED_SECURITY_TEST_LINK_KEY);
        let transported_key = [0xD8; 16];
        let command = network_key_command_from(transported_key, 5, LOCAL_IEEE, BROADCAST_IEEE);
        let wrong_transport_key = derive_key_transport_key(aps.security.default_tc_link_key());
        let mut secured = [0_u8; 80];
        let secured_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    2,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &wrong_transport_key,
                src_ieee:       PARENT_IEEE,
            },
            &mut secured,
        ));
        let mut decrypted = ApsFrameBuffer::new();

        aps.process_incoming_aps_frame(
            assert_some!(secured.get(..secured_len)),
            CHILD_SHORT,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );

        assert!(aps.nwk().security().active_key().is_none());
        assert!(aps.take_network_key_join_method().is_none());
        assert_ne!(aps.aib().aps_trust_center_address, BROADCAST_IEEE);
    }

    #[test]
    #[cfg(feature = "router")]
    fn distributed_network_rejects_network_key_update_and_switch_key() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = BROADCAST_IEEE;
        let update = assert_some!(unsecured_command_frame(
            &network_key_command([0xC8; 16], 1, BROADCAST_NETWORK_KEY_DESTINATION),
            3
        ));
        let mut decrypted = ApsFrameBuffer::new();

        aps.process_incoming_aps_frame(
            &update,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some(PARENT_IEEE)),
            &mut decrypted,
        );
        assert!(aps.nwk().security().key_by_seq(1).is_none());

        aps.nwk_mut().security_mut().stage_network_key([0xB9; 16], 1);
        let switch = assert_some!(unsecured_command_frame(&[u8::from(ApsCommandId::SwitchKey), 1], 4));
        aps.process_incoming_aps_frame(
            &switch,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some(PARENT_IEEE)),
            &mut decrypted,
        );
        assert_eq!(assert_some!(aps.nwk().security().active_key()).seq_number, 0);
        assert_eq!(aps.nwk().nib().active_key_seq_number, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn distributed_network_rejects_trust_center_key_management_commands() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = BROADCAST_IEEE;
        let mut decrypted = ApsFrameBuffer::new();

        let request = assert_some!(unsecured_command_frame(
            &[u8::from(ApsCommandId::RequestKey), u8::from(ApsRequestKeyType::TrustCenterLink)],
            5,
        ));
        aps.process_incoming_aps_frame(
            &request,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut decrypted,
        );

        let mut transport_key = [0_u8; 34];
        transport_key[0] = u8::from(ApsCommandId::TransportKey);
        transport_key[1] = WIRE_KEY_TYPE_TC_LINK;
        transport_key[2..18].copy_from_slice(&[0xA7; 16]);
        transport_key[18..26].copy_from_slice(&LOCAL_IEEE);
        transport_key[26..34].copy_from_slice(&TC_IEEE);
        let transport = assert_some!(unsecured_command_frame(&transport_key, 6));
        aps.process_incoming_aps_frame(
            &transport,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut decrypted,
        );

        assert!(aps.take_pending_security_indication().is_none());
        assert!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey).is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn public_default_key_cannot_override_an_installed_unique_tc_key() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let public_key = *aps.security.default_tc_link_key();
        assert_ok!(aps.security.add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: [0x77; 16],
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x400,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let command = network_key_command([0xE8; 16], 9, LOCAL_IEEE);
        let mut forged = [0_u8; 80];
        let forged_len = assert_some!(build_tc_secured_command_frame(
            &aps.security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    6,
                command:        &command,
                frame_counter:  1,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &public_key,
                src_ieee:       TC_IEEE,
            },
            &mut forged,
        ));
        let mut decrypted = ApsFrameBuffer::new();
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(forged.get(..forged_len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );

        assert!(aps.nwk().security().key_by_seq(9).is_none());
        assert_eq!(assert_some!(aps.nwk().security().active_key()).seq_number, 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn authenticated_broadcast_network_key_is_staged_until_switch_key() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let next_key = [0xB6; 16];
        let transport = assert_some!(unsecured_command_frame(
            &network_key_command(next_key, 1, BROADCAST_NETWORK_KEY_DESTINATION),
            3
        ));
        let mut decrypted = ApsFrameBuffer::new();

        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &transport,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some([0x44; 8])),
            &mut decrypted,
        );
        assert_eq!(assert_some!(aps.nwk().security().active_key()).seq_number, 0);
        assert_eq!(assert_some!(aps.nwk().security().key_by_seq(1)).key, next_key);

        let forged = assert_some!(unsecured_command_frame(
            &network_key_command([0xC7; 16], 2, BROADCAST_NETWORK_KEY_DESTINATION),
            4
        ));
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &forged,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );
        assert!(aps.nwk().security().key_by_seq(2).is_none());

        let switch = assert_some!(unsecured_command_frame(&[u8::from(ApsCommandId::SwitchKey), 1], 5));
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &switch,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(false, None),
            &mut decrypted,
        );
        assert_eq!(assert_some!(aps.nwk().security().active_key()).seq_number, 0);

        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &switch,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some([0x44; 8])),
            &mut decrypted,
        );
        assert_eq!(assert_some!(aps.nwk().security().active_key()).seq_number, 1);
        assert_eq!(aps.nwk().nib().active_key_seq_number, 1);
    }

    /// Finding F11: once a unique Trust Center link key is installed, a
    /// Switch-Key APS-secured with the well-known global key must be
    /// rejected; the same command under the unique key, or NWK-only
    /// secured from the Trust Center, is accepted.
    #[test]
    #[cfg(feature = "router")]
    fn switch_key_secured_with_the_global_key_is_rejected_after_unique_key() {
        let security = |aps_secured: bool, default_key: bool| IncomingCommandSecurity {
            nwk_secured: true,
            nwk_source: Some(TC_IEEE),
            nwk_originator: Some(TC_IEEE),
            aps_secured,
            aps_source: aps_secured.then_some(TC_IEEE),
            aps_key_identifier: aps_secured.then_some(KEY_ID_DATA_KEY),
            aps_global_link_key: default_key.then_some(GlobalLinkKey::Default),
        };
        // (APS-secured, under the global key, active key sequence after it)
        for (aps_secured, default_key, active_seq) in [(true, true, 0), (true, false, 1), (false, false, 1)] {
            let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
            aps.aib_mut().aps_trust_center_address = TC_IEEE;
            assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: TC_IEEE,
                key: [0x5A; 16],
                key_type: ApsKeyType::TrustCenterLinkKey,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: 0x400,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }));
            assert!(aps.nwk_mut().security_mut().stage_network_key([0xB6; 16], 1));
            aps.handle_switch_key(&[1], ShortAddress::COORDINATOR, security(aps_secured, default_key));
            assert_eq!(
                assert_some!(aps.nwk().security().active_key()).seq_number,
                active_seq,
                "APS-secured {aps_secured}, global key {default_key}"
            );
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_network_key_copy_preserves_zero_destination_and_tc_source() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        aps.nwk_mut().nib_mut().permit_joining = true;
        let child = assert_ok!(aps.nwk_mut().handle_child_association(
            CHILD_IEEE,
            CapabilityInfo::new().with_security_capable(true).with_allocate_address(true).to_byte(),
        ));
        assert!(aps.nwk_mut().authorize_child(child));
        assert!(aps.nwk_mut().security_mut().stage_network_key([0xB6; 16], 1));
        assert_ok!(block_on(aps.forward_network_key_update(child, &CHILD_IEEE, 1)));
        assert!(aps.nwk().mac().tx_history().is_empty(), "enqueue is not delivery");
        assert!(matches!(
            block_on(aps.nwk_mut().service_child_data_request(zigbee_types::MacAddress::Short(TEST_PAN, child))),
            Ok(zigbee_nwk::ChildPollOutcome::Delivered {
                kind:         zigbee_nwk::IndirectFrameKind::NetworkKeyUpdate(1),
                child:        _,
                more_pending: _,
            })
        ));
        let tx = assert_some!(aps.nwk().mac().tx_history().last());
        let (nwk_header, len) = assert_some!(NwkHeader::parse(tx.payload.as_slice()));
        assert_eq!(nwk_header.src_addr, LOCAL_SHORT);
        assert_eq!(nwk_header.dst_addr, child);
        let (aux, _) = assert_some!(NwkSecurityHeader::parse(assert_some!(tx.payload.as_slice().get(len..))));
        assert_eq!(aux.source_address, LOCAL_IEEE);
        assert_eq!(aux.key_seq_number, 0);
        let frame = assert_some!(nwk_payload(tx));
        let (header, header_len) = assert_some!(ApsHeader::parse(&frame));
        assert!(!header.frame_control.security());
        assert!(!header.frame_control.ack_request());
        assert_eq!(
            assert_some!(frame.get(header_len..)),
            &network_key_command([0xB6; 16], 1, BROADCAST_NETWORK_KEY_DESTINATION)
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_network_key_receive_exception_is_zero_destination_and_parent_only() {
        let parent = ShortAddress::new(0x1122);
        for (src, destination, tc, authenticated, accepted) in [
            (parent, [0; 8], TC_IEEE, true, true),
            (ShortAddress::new(0x1123), [0; 8], TC_IEEE, true, false),
            (parent, LOCAL_IEEE, TC_IEEE, true, false),
            (parent, [0; 8], [0x99; 8], true, false),
            (parent, [0; 8], TC_IEEE, false, false),
            (parent, [0xFF; 8], TC_IEEE, true, false),
        ] {
            let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
            aps.aib_mut().aps_trust_center_address = TC_IEEE;
            aps.nwk_mut().nib_mut().parent_address = parent;
            let frame =
                assert_some!(unsecured_command_frame(&network_key_command_from([0xB6; 16], 1, destination, tc), 1));
            let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
                &frame,
                src,
                LOCAL_SHORT,
                100,
                IncomingNwkSecurity::new(authenticated, authenticated.then_some([0x44; 8])),
                &mut ApsFrameBuffer::new(),
            );
            assert_eq!(aps.nwk().security().staged_key().is_some(), accepted);
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn unsupported_initial_high_security_key_leaves_join_state_unchanged() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::Router);
        nwk.nib_mut().ieee_address = LOCAL_IEEE;
        let mut aps = ApsLayer::new(nwk);
        let original_tc = aps.aib().aps_trust_center_address;
        aps.network_key_persistence.enabled = true;
        let mut transport = network_key_command([0xC7; 16], 1, LOCAL_IEEE);
        transport[1] = 0x05;
        aps.handle_transport_key(&transport[1..], ShortAddress::COORDINATOR, IncomingCommandSecurity {
            nwk_secured:         false,
            nwk_source:          None,
            nwk_originator:      None,
            aps_secured:         true,
            aps_source:          Some(TC_IEEE),
            aps_key_identifier:  Some(KEY_ID_KEY_TRANSPORT),
            aps_global_link_key: Some(GlobalLinkKey::Default),
        });
        assert_eq!(aps.aib().aps_trust_center_address, original_tc);
        assert!(aps.nwk().security().active_key().is_none());
        assert!(aps.nwk().security().staged_key().is_none());
        assert!(aps.network_key_join_method.is_none());
        assert!(aps.network_key_forwarding_intent().is_none());
        assert!(!aps.network_key_persistence.pending);
    }

    #[test]
    #[cfg(feature = "router")]
    fn later_network_key_transport_supersedes_only_after_descriptor_authentication() {
        for (key_type, destination, authenticated, expected) in [
            (1, LOCAL_IEEE, true, crate::NetworkKeyForwardingIntent::Stop),
            (1, [0; 8], true, crate::NetworkKeyForwardingIntent::Forward(2)),
            (5, [0; 8], true, crate::NetworkKeyForwardingIntent::Stop),
            (5, [0; 8], false, crate::NetworkKeyForwardingIntent::Forward(1)),
        ] {
            let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
            aps.aib_mut().aps_trust_center_address = TC_IEEE;
            let first = network_key_command([0xB6; 16], 1, [0; 8]);
            let mut security = IncomingCommandSecurity {
                nwk_secured:         true,
                nwk_source:          Some(TC_IEEE),
                nwk_originator:      Some(TC_IEEE),
                aps_secured:         false,
                aps_source:          None,
                aps_key_identifier:  None,
                aps_global_link_key: None,
            };
            aps.handle_transport_key(&first[1..], ShortAddress::COORDINATOR, security);
            assert_eq!(aps.network_key_forwarding_intent(), Some(crate::NetworkKeyForwardingIntent::Forward(1)));
            let mut later = network_key_command([0xC7; 16], 2, destination);
            later[1] = key_type;
            security.nwk_secured = authenticated;
            aps.handle_transport_key(&later[1..], ShortAddress::COORDINATOR, security);
            assert_eq!(aps.network_key_forwarding_intent(), Some(expected));
            if key_type == 5 {
                assert!(
                    aps.nwk().security().key_by_seq(2).is_none(),
                    "unsupported high-security keys must not be installed as standard keys"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "router")]
    fn all_ones_network_key_destination_is_not_a_broadcast_update() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let transport = assert_some!(unsecured_command_frame(&network_key_command([0xC7; 16], 2, BROADCAST_IEEE), 4));
        let mut decrypted = ApsFrameBuffer::new();

        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            &transport,
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            42,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut decrypted,
        );

        assert!(aps.nwk().security().key_by_seq(2).is_none());
    }

    /// R21+ §4.7.3.6: a Confirm-Key only proves possession of the **unique**
    /// Trust Center link key. A Confirm-Key secured with the global
    /// `ZigBeeAlliance09` key — which every Zigbee device on earth knows —
    /// proves nothing, so it must not be accepted *and* must not be counted as
    /// a rejection either: the BDB exchange reads the rejection counter as a
    /// hard failure that leaves the network, and anyone could forge this frame.
    #[test]
    #[cfg(feature = "router")]
    fn confirm_key_secured_with_the_global_key_is_ignored() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let global_key = *aps.security().default_tc_link_key();
        // Even if the global key has been materialized as a per-TC table entry
        // (for example by a pre-R21 compatibility path), it is not unique and
        // must never authenticate Confirm-Key.
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: global_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let tc_security = security::Context::new();
        let mut confirm_key = [0_u8; 11];
        confirm_key[0] = u8::from(ApsCommandId::ConfirmKey);
        confirm_key[1] = 0x00;
        confirm_key[2] = WIRE_KEY_TYPE_TC_LINK;
        confirm_key[3..11].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x21,
                command:        &confirm_key,
                frame_counter:  0x0000_0300,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &global_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_none()
        );
        let stats = aps.security_handshake_stats();
        assert_eq!(stats.confirm_key_successes, 0, "a global-key Confirm-Key must never be accepted");
        assert_eq!(stats.confirm_key_received, 0, "and it is not part of the exchange at all");
        assert_eq!(stats.confirm_key_rejections, 0, "counting it as a rejection would let anyone force a leave");
        assert_eq!(stats.confirm_key_ignored, 1, "it is visible as ignored");
    }

    /// A forged Confirm-Key with no APS security at all must be inert. Before
    /// the authentication gate it incremented both `confirm_key_received` and
    /// `confirm_key_rejections`, which the BDB exchange reads as "the Trust
    /// Center refused the key" — a hard failure that leaves the network.
    #[test]
    #[cfg(feature = "router")]
    fn an_unauthenticated_confirm_key_cannot_move_the_exchange_counters() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: UNIQUE_TCLK,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let mut command = [0_u8; 11];
        command[0] = u8::from(ApsCommandId::ConfirmKey);
        command[1] = 0x01; // a refusal — the dangerous one to forge
        command[2] = WIRE_KEY_TYPE_TC_LINK;
        command[3..11].copy_from_slice(&LOCAL_IEEE);
        let frame = assert_some!(unsecured_command_frame(&command, 0x51));

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                &frame,
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_none()
        );
        let stats = aps.security_handshake_stats();
        assert_eq!(stats.confirm_key_received, 0);
        assert_eq!(stats.confirm_key_rejections, 0);
        assert_eq!(stats.confirm_key_successes, 0);
        assert_eq!(stats.confirm_key_ignored, 1);
    }

    /// A malformed Confirm-Key is equally inert, and a well-formed one for
    /// *another* device is not this device's business either.
    #[test]
    #[cfg(feature = "router")]
    fn a_malformed_or_foreign_confirm_key_is_ignored() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: UNIQUE_TCLK,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        let tc_security = security::Context::new();

        // Truncated payload.
        let truncated = [u8::from(ApsCommandId::ConfirmKey), 0x00, WIRE_KEY_TYPE_TC_LINK];
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x31,
                command:        &truncated,
                frame_counter:  0x0000_0500,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &UNIQUE_TCLK,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));
        let mut buf = ApsFrameBuffer::new();
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(frame.get(..len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut buf,
        );

        // Well-formed, authenticated, but confirming somebody else's key.
        let mut foreign = [0_u8; 11];
        foreign[0] = u8::from(ApsCommandId::ConfirmKey);
        foreign[1] = 0x00;
        foreign[2] = WIRE_KEY_TYPE_TC_LINK;
        foreign[3..11].copy_from_slice(&CHILD_IEEE);
        let mut foreign_frame = [0_u8; 64];
        let foreign_len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x32,
                command:        &foreign,
                frame_counter:  0x0000_0600,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &UNIQUE_TCLK,
                src_ieee:       TC_IEEE,
            },
            &mut foreign_frame,
        ));
        let mut foreign_buf = ApsFrameBuffer::new();
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(foreign_frame.get(..foreign_len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut foreign_buf,
        );

        let stats = aps.security_handshake_stats();
        assert_eq!(stats.confirm_key_received, 0);
        assert_eq!(stats.confirm_key_rejections, 0);
        assert_eq!(stats.confirm_key_successes, 0);
        assert_eq!(stats.confirm_key_ignored, 2);
    }

    /// The other half of the gate: an **authenticated** refusal under the
    /// negotiated unique Trust Center link key is still a real rejection, and
    /// still reaches the BDB exchange's hard-failure path.
    #[test]
    #[cfg(feature = "router")]
    fn an_authenticated_unique_key_confirm_key_rejection_is_counted() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: UNIQUE_TCLK,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let tc_security = security::Context::new();
        let mut confirm_key = [0_u8; 11];
        confirm_key[0] = u8::from(ApsCommandId::ConfirmKey);
        confirm_key[1] = 0xAD; // an explicit refusal
        confirm_key[2] = WIRE_KEY_TYPE_TC_LINK;
        confirm_key[3..11].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x41,
                command:        &confirm_key,
                frame_counter:  0x0000_0700,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &UNIQUE_TCLK,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_none()
        );
        let stats = aps.security_handshake_stats();
        assert_eq!(stats.confirm_key_received, 1);
        assert_eq!(stats.confirm_key_rejections, 1);
        assert_eq!(stats.confirm_key_successes, 0);
        assert_eq!(stats.confirm_key_ignored, 0);
        assert_eq!(stats.last_confirm_key_status, 0xAD);
    }

    /// R22 §2.2.4.1.3 and §2.2.5.1.1.5: an APS *command* frame that requests an
    /// acknowledgement is acknowledged like any other APS frame, and the ACK
    /// uses the command format — no endpoints, cluster or profile identifier.
    ///
    /// Generic R22 conformance, not a workaround: in the 2026-08-09 `ZiGate`
    /// v3.23 capture every Transport-Key and Confirm-Key carries
    /// `ack_request = 0`, so that coordinator never waited on this ACK. Other
    /// coordinators do set the bit.
    #[test]
    #[cfg(feature = "router")]
    fn an_acknowledged_aps_command_queues_a_command_format_ack() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let global_key = *aps.security().default_tc_link_key();

        let tc_security = security::Context::new();
        let mut confirm_key = [0_u8; 11];
        confirm_key[0] = u8::from(ApsCommandId::ConfirmKey);
        confirm_key[1] = 0x00;
        confirm_key[2] = WIRE_KEY_TYPE_TC_LINK;
        confirm_key[3..11].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    true,
                aps_counter:    0x21,
                command:        &confirm_key,
                frame_counter:  0x0000_0300,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &global_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_none()
        );

        let pending =
            assert_some!(aps.pending_aps_ack.clone(), "an APS command frame that requests an ACK must be acknowledged");
        assert!(pending.command, "the ACK for a command frame uses the command acknowledgement format");
        assert_eq!(pending.dst_addr, ShortAddress::COORDINATOR);
        assert_eq!(pending.aps_counter, 0x21);

        // …and it is actually put on the air, clearing the pending slot.
        aps.nwk_mut().mac_mut().clear_tx_history();
        assert_ok!(block_on(aps.send_pending_aps_ack()));
        assert!(aps.pending_aps_ack.is_none());
        assert_eq!(aps.nwk().mac().tx_history().len(), 1, "the command acknowledgement must be transmitted");
    }

    /// An APS command frame that does not request an acknowledgement must not
    /// generate one — the extra unicast would be pure air time.
    #[test]
    #[cfg(feature = "router")]
    fn an_unacknowledged_aps_command_queues_no_ack() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let global_key = *aps.security().default_tc_link_key();

        let tc_security = security::Context::new();
        let mut confirm_key = [0_u8; 11];
        confirm_key[0] = u8::from(ApsCommandId::ConfirmKey);
        confirm_key[1] = 0x00;
        confirm_key[2] = WIRE_KEY_TYPE_TC_LINK;
        confirm_key[3..11].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x22,
                command:        &confirm_key,
                frame_counter:  0x0000_0400,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &global_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(frame.get(..len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(TC_IEEE)),
            &mut buf,
        );
        assert!(aps.pending_aps_ack.is_none());
    }

    /// The acknowledgement is network-secured, so it cannot be produced before
    /// a network key is active. The Transport-Key that delivers that very key
    /// must therefore never leave a pending ACK behind for a later frame to
    /// flush with a stale APS counter.
    #[test]
    #[cfg(feature = "router")]
    fn an_aps_command_before_the_network_key_queues_no_ack() {
        let mut nwk = NwkLayer::new(mock::Mac::new(LOCAL_IEEE), DeviceType::EndDevice);
        nwk.set_joined(true);
        {
            let nib = nwk.nib_mut();
            nib.pan_id = TEST_PAN;
            nib.network_address = LOCAL_SHORT;
            nib.parent_address = ShortAddress::COORDINATOR;
            nib.ieee_address = LOCAL_IEEE;
        };
        let mut aps = ApsLayer::new(nwk);
        assert!(aps.nwk().security().active_key().is_none());

        let tc_security = security::Context::new();
        let transport_key_key = derive_key_transport_key(aps.security().default_tc_link_key());
        let mut transport_key = [0_u8; 35];
        transport_key[0] = u8::from(ApsCommandId::TransportKey);
        transport_key[1] = 0x01;
        transport_key[2..18].copy_from_slice(&TEST_NETWORK_KEY);
        transport_key[18] = 0;
        transport_key[19..27].copy_from_slice(&LOCAL_IEEE);
        transport_key[27..35].copy_from_slice(&TC_IEEE);
        let mut frame = [0_u8; 96];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    true,
                aps_counter:    0x07,
                command:        &transport_key,
                frame_counter:  0x0000_0100,
                key_identifier: KEY_ID_KEY_TRANSPORT,
                link_key:       &transport_key_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        let _: Option<DataIndication<'_>> = aps.process_incoming_aps_frame(
            assert_some!(frame.get(..len)),
            ShortAddress::COORDINATOR,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(false, None),
            &mut buf,
        );
        assert!(aps.pending_aps_ack.is_none(), "an ACK that cannot be network-secured must not be queued");
    }

    /// R22 §2.2.4.1.3: a duplicate unicast data frame is discarded *after* its
    /// acknowledgement is regenerated. A duplicate only exists because the
    /// sender did not see the first ACK, so answering with silence keeps it
    /// retransmitting until its own budget runs out.
    #[test]
    #[cfg(feature = "router")]
    fn a_duplicate_data_frame_is_still_acknowledged() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        let header = ApsHeader {
            frame_control:   ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_ack_request(true),
            dst_endpoint:    Some(0x00),
            group_address:   None,
            cluster_id:      Some(0x0004),
            profile_id:      Some(0x0000),
            src_endpoint:    Some(0x00),
            aps_counter:     0x77,
            extended_header: None,
        };
        let mut frame = [0_u8; 32];
        let header_len = header.serialize(&mut frame);
        assert_some!(frame.get_mut(header_len..header_len + 4)).copy_from_slice(&[0x11, 0x11, 0x11, 0x01]);
        let len = header_len + 4;

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_some(),
            "the first copy is dispatched"
        );
        let first = assert_some!(aps.pending_aps_ack.clone(), "first copy is acked");
        assert_eq!(first.aps_counter, 0x77);
        assert!(!first.command);
        aps.pending_aps_ack = None;

        let mut duplicate_buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut duplicate_buf,
            )
            .is_none(),
            "a duplicate is not dispatched a second time"
        );
        let repeat = assert_some!(aps.pending_aps_ack.clone(), "a duplicate must still be acknowledged");
        assert_eq!(repeat.aps_counter, 0x77);
        assert_eq!(repeat.dst_addr, ShortAddress::COORDINATOR);
        assert!(!repeat.command);
    }

    /// An APS retransmission repeats the original *unicast* (R22 §2.2.5.2.2):
    /// the destination travels with the frame so a retry can never be turned
    /// into a network-wide broadcast.
    #[test]
    #[cfg(feature = "router")]
    fn an_aps_retransmission_keeps_its_unicast_destination() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        assert!(aps.register_ack_pending(0x42, 0x1234, &[0xAA, 0xBB, 0xCC]).is_some(), "a free ACK slot");

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let retransmissions = aps.age_ack_table();
        assert_eq!(retransmissions.len(), 1);
        assert_eq!(assert_some!(retransmissions.first()).dst_addr, ShortAddress::new(0x1234));
        assert_eq!(assert_some!(retransmissions.first()).frame.as_slice(), &[0xAA, 0xBB, 0xCC]);
        assert_eq!(aps.counters().tx_retries, 1);
    }

    /// `adaptive-indirect`: an acknowledged unicast to a sleepy child waits
    /// for the child's indirect hold plus `apscAckWaitDuration` before the
    /// retry, so a retry never sits in the indirect queue beside the copy the
    /// child has not polled yet. Mains destinations keep the plain window.
    #[test]
    #[cfg(feature = "adaptive-indirect")]
    fn a_sleepy_child_gets_its_indirect_hold_added_to_the_ack_wait() {
        const CHILD: ShortAddress = ShortAddress::new(0x3D7A);
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        assert!(aps.nwk_mut().restore_child([0x60; 8], CHILD, false, true, false, 8));
        // A child restored after a reboot is held at the conservative bound
        // (its End Device Timeout, capped) until its long poll is relearned.
        let hold_us = assert_some!(aps.nwk().sleepy_child_hold_ms(CHILD)) * 1_000;
        assert_eq!(hold_us, u32::from(MAX_HOLD_SECS) * 1_000_000);
        assert!(aps.register_ack_pending(0x42, CHILD.get(), &[0xAA]).is_some(), "a free ACK slot");
        assert!(aps.register_ack_pending(0x43, 0x1234, &[0xBB]).is_some(), "a free ACK slot");

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let due = aps.age_ack_table();
        assert_eq!(due.len(), 1, "only the mains destination is due");
        assert_eq!(assert_some!(due.first()).dst_addr, ShortAddress::new(0x1234));

        // The mains retry restarts its own 1.5 s windows meanwhile.
        let due_for =
            |layer: &mut ApsLayer<mock::Mac>, dst| layer.age_ack_table().iter().any(|retry| retry.dst_addr == dst);
        advance_aps_clock(&mut aps, hold_us - 1);
        assert!(!due_for(&mut aps, CHILD));
        advance_aps_clock(&mut aps, 1);
        assert!(due_for(&mut aps, CHILD));
    }

    /// `adaptive-indirect`: an extended-timeout send (ZRHP `tx_options` bit5)
    /// to a sleepy device behind another parent waits that parent's default
    /// 7.68 s transaction lifetime longer; the flag covers one transaction.
    #[test]
    #[cfg(feature = "adaptive-indirect")]
    fn an_extended_timeout_send_waits_for_the_remote_parent_hold() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.set_extended_timeout(true);
        assert!(aps.register_ack_pending(0x42, 0x4444, &[0xAA]).is_some(), "a free ACK slot");
        assert!(aps.register_ack_pending(0x43, 0x5555, &[0xBB]).is_some(), "a free ACK slot");

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let due = aps.age_ack_table();
        assert_eq!(due.len(), 1, "the flag applied to the first send only");
        assert_eq!(assert_some!(due.first()).dst_addr, ShortAddress::new(0x5555));
        let due_for = |layer: &mut ApsLayer<mock::Mac>, dst| {
            layer.age_ack_table().iter().any(|retry| retry.dst_addr == ShortAddress::new(dst))
        };
        advance_aps_clock(&mut aps, crate::REMOTE_INDIRECT_HOLD_US - 1);
        assert!(!due_for(&mut aps, 0x4444));
        advance_aps_clock(&mut aps, 1);
        assert!(due_for(&mut aps, 0x4444));
    }

    /// `adaptive-policy`: no destination is ever retried before
    /// `apscAckWaitDuration` has passed (R22 §2.2.8.4.4), however quickly its
    /// earlier ACKs came back, and every retry gets a full window again.
    #[test]
    #[cfg(feature = "adaptive-policy")]
    fn no_retry_goes_out_before_the_ack_wait_duration() {
        const QUICK: u16 = 0x4444;
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        for counter in 0x41..0x49_u8 {
            assert!(aps.register_ack_pending(counter, QUICK, &[0xAA]).is_some(), "a free ACK slot");
            advance_aps_clock(&mut aps, 40_000);
            assert!(aps.confirm_ack(QUICK, counter), "answered within 40 ms");
            assert!(aps.age_ack_table().is_empty());
        }

        assert!(aps.register_ack_pending(0x50, QUICK, &[0xAA]).is_some(), "a free ACK slot");
        let mut retries = 0_u32;
        for _ in 0..crate::APS_ACK_RETRIES {
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US - 1);
            assert!(aps.age_ack_table().is_empty(), "not before apscAckWaitDuration");
            advance_aps_clock(&mut aps, 1);
            let due = aps.age_ack_table();
            assert_eq!(due.len(), 1, "retried after apscAckWaitDuration");
            retries += 1;
        }
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty(), "no fourth retry");
        assert_eq!(retries, 3);
        assert_eq!(aps.consecutive_ack_failures(), 1);
    }

    /// `adaptive-policy`: an acknowledged unicast that runs out of retries
    /// is a delivery failure of the concentrator, which then sends its next
    /// many-to-one Route Request early (bellows asks for one failure, at
    /// least 10 s after the last request).
    #[test]
    #[cfg(feature = "adaptive-policy")]
    fn an_exhausted_retry_brings_the_many_to_one_request_forward() {
        use zigbee_nwk::{adaptive::ConcentratorPolicy, routing::ConcentratorType};
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.nwk_mut().nib_mut().parent_address = ShortAddress::BROADCAST;
        aps.nwk_mut().start_concentrator_with_policy(
            ConcentratorType::HighRam,
            ConcentratorPolicy::new(10, 60, 3, 1),
            5,
        );
        block_on(aps.nwk_mut().process_pending_routing());
        let after_start = aps.nwk().mac().tx_history().len();
        assert_eq!(after_start, 1, "the start-up request");

        assert!(aps.register_ack_pending(0x42, 0x4444, &[0xAA]).is_some(), "a free ACK slot");
        for _ in 0..4_u8 {
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
            let _retries = aps.age_ack_table();
        }
        assert_eq!(aps.consecutive_ack_failures(), 1);
        aps.nwk_mut().tick_router_maintenance(9);
        block_on(aps.nwk_mut().process_pending_routing());
        assert_eq!(aps.nwk().mac().tx_history().len(), after_start, "not within the least interval");
        aps.nwk_mut().tick_router_maintenance(1);
        block_on(aps.nwk_mut().process_pending_routing());
        assert_eq!(aps.nwk().mac().tx_history().len(), after_start + 1, "an early request 10 s after the last");
    }

    /// A burst of acknowledged unicasts — a ZDO interview answers several in a
    /// row — must not lose retry tracking for the newest frame just because
    /// older transmissions are still inside their acknowledgement window.
    #[test]
    #[cfg(feature = "router")]
    fn a_full_ack_table_reuses_the_longest_waiting_slot() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        let capacity = assert_ok!(u8::try_from(crate::APS_ACK_TABLE_SIZE));

        // Fill the table, each entry 100 ms apart and all still well inside
        // their window.
        for slot in 0..capacity {
            assert_eq!(aps.register_ack_pending(slot, ack_peer(slot), &[slot]), Some(usize::from(slot)));
            advance_aps_clock(&mut aps, 100_000);
        }

        // One more: it takes the oldest slot, and the oldest frame is gone.
        let reused =
            assert_some!(aps.register_ack_pending(0xEE, 0x2222, &[0xEE]), "the newest transmission is always tracked");
        assert_eq!(reused, 0, "the longest-waiting entry is the one reused");
        assert!(!aps.confirm_ack(0x1000, 0), "the evicted transmission is no longer tracked");
        assert!(aps.confirm_ack(0x2222, 0xEE), "the newest transmission is tracked");
        let newest = capacity.saturating_sub(1);
        assert!(aps.confirm_ack(ack_peer(newest), newest), "the other in-flight transmissions are untouched");
    }

    /// The NWK destination of the acknowledged unicast in ACK-table slot
    /// `slot`.
    #[cfg(feature = "router")]
    const fn ack_peer(slot: u8) -> u16 { u16::from_be_bytes([0x10, slot]) }

    /// A pinned entry (a host's acknowledged unicast) is never evicted: the
    /// host would hear `NOT_DELIVERED` for a frame that may still arrive. With
    /// every entry pinned, a further transaction is left untracked instead.
    #[test]
    #[cfg(feature = "router")]
    fn pinned_entries_are_never_evicted() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let capacity = crate::APS_ACK_TABLE_SIZE;
        let pinned = assert_ok!(u8::try_from(capacity.saturating_sub(1)));
        aps.set_pin_next_ack(true);
        for slot in 0..pinned {
            assert!(aps.register_ack_pending(slot, ack_peer(slot), &[slot]).is_some(), "room");
            advance_aps_clock(&mut aps, 1_000);
        }
        aps.set_pin_next_ack(false);
        // The last entry is the stack's own, and the newest.
        assert_some!(aps.register_ack_pending(0xE0, 0x2000, &[0xE0]), "room");
        assert_eq!(aps.ack_slots_free(), 0);
        // Full: the stack's own frame is evicted, although the pinned ones
        // waited longer.
        let reused = assert_some!(aps.register_ack_pending(0xE1, 0x2001, &[0xE1]));
        assert_eq!(reused, usize::from(pinned));
        assert!(!aps.confirm_ack(0x2000, 0xE0), "the unpinned entry went");
        // Every entry pinned: nothing is evicted, the newcomer is untracked.
        aps.set_pin_next_ack(true);
        assert!(aps.confirm_ack(0x2001, 0xE1), "acknowledged: its slot is free");
        assert!(aps.register_ack_pending(0xE2, 0x2002, &[0xE2]).is_some(), "free slot");
        aps.set_pin_next_ack(false);
        assert_eq!(aps.register_ack_pending(0xE3, 0x2003, &[0xE3]), None);
        aps.set_pin_next_ack(true);
        assert_eq!(aps.register_ack_pending(0xE4, 0x2004, &[0xE4]), None);
        aps.set_pin_next_ack(false);
        for slot in 0..pinned {
            assert!(aps.confirm_ack(ack_peer(slot), slot), "pinned entry {slot} kept");
        }
        assert!(aps.confirm_ack(0x2002, 0xE2));
    }

    /// `ack_slots_free` counts the transactions still waiting for an ACK; an
    /// acknowledged one frees its slot at once, and reusing that slot keeps
    /// its handle answerable.
    #[test]
    #[cfg(feature = "router")]
    fn acknowledged_entries_free_their_slot_at_once() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let capacity = crate::APS_ACK_TABLE_SIZE;
        assert_eq!(aps.ack_slots_free(), capacity);
        let slots = assert_ok!(u8::try_from(capacity));
        for slot in 0..slots {
            assert!(aps.register_ack_pending(slot, ack_peer(slot), &[slot]).is_some(), "room");
        }
        assert_eq!(aps.ack_slots_free(), 0);
        let handle = assert_some!(aps.ack_handle(0x1000, 0));
        assert!(aps.confirm_ack(0x1000, 0));
        assert_eq!(aps.ack_slots_free(), 1);
        // The confirmed slot is reused before any maintenance pass, without
        // evicting a waiting transaction.
        assert_eq!(aps.register_ack_pending(0xEE, 0x2222, &[0xEE]), Some(0));
        assert_eq!(aps.ack_status(handle), Some(crate::ApsAckStatus::Confirmed));
        for slot in 1..slots {
            assert!(aps.confirm_ack(ack_peer(slot), slot));
        }
        assert!(aps.confirm_ack(0x2222, 0xEE));
    }

    /// Router builds track eight acknowledged unicasts. If all eight become
    /// due in the same maintenance pass, every one must be returned without
    /// silently consuming retry budgets for entries beyond a smaller output
    /// queue.
    #[test]
    #[cfg(feature = "router")]
    fn every_due_ack_entry_is_returned_for_retransmission() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let capacity = crate::APS_ACK_TABLE_SIZE;

        for slot in 0..assert_ok!(u8::try_from(capacity)) {
            assert!(aps.register_ack_pending(slot, ack_peer(slot), &[slot]).is_some(), "the router ACK table has room");
        }

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let retransmissions = aps.age_ack_table();
        assert_eq!(retransmissions.len(), capacity);
        for (slot, retransmission) in (0_u8..).zip(retransmissions.iter()) {
            assert_eq!(retransmission.dst_addr, ShortAddress::new(ack_peer(slot)));
            assert_eq!(retransmission.frame.as_slice(), &[slot]);
        }
    }

    /// `apscAckWaitDuration` (R22 Table 2-24) is a *time*, not a call count.
    /// Maintenance runs far more often than once per acknowledgement window —
    /// on a sleepy build it can run every few milliseconds — and every one of
    /// those calls used to consume a retry, so a single unicast put four
    /// copies on the air back to back and then gave up within tens of
    /// milliseconds, long before any acknowledgement could arrive.
    #[test]
    #[cfg(feature = "router")]
    fn no_retransmission_happens_before_the_ack_wait_duration() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        assert!(aps.register_ack_pending(0x42, 0x1234, &[0xAA, 0xBB, 0xCC]).is_some(), "a free ACK slot");

        // 20 ms of maintenance ticks all the way up to the window edge.
        let mut elapsed = 0_u32;
        while elapsed + 20_000 < crate::APS_ACK_WAIT_DURATION_US {
            assert!(
                aps.age_ack_table().is_empty(),
                "no retry may be sent {elapsed} us into the acknowledgement window"
            );
            advance_aps_clock(&mut aps, 20_000);
            elapsed += 20_000;
        }
        // Still one tick short of the full window.
        assert!(aps.age_ack_table().is_empty());

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US - elapsed);
        assert_eq!(aps.age_ack_table().len(), 1, "exactly one retry is due once the full window has elapsed");
    }

    /// Each successive retry gets its own full `apscAckWaitDuration`, and the
    /// entry is only abandoned one further window after the last retry. With
    /// `apscMaxFrameRetries = 3` that is four windows of tracking in total.
    #[test]
    #[cfg(feature = "router")]
    fn successive_retransmissions_each_wait_a_full_ack_window() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        assert!(aps.register_ack_pending(0x42, 0x1234, &[0xAA, 0xBB, 0xCC]).is_some(), "a free ACK slot");

        for retry in 1..=3_u8 {
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US - 1);
            assert!(aps.age_ack_table().is_empty(), "retry {retry} must not start before its own full window");
            advance_aps_clock(&mut aps, 1);
            let retransmissions = aps.age_ack_table();
            assert_eq!(retransmissions.len(), 1, "retry {retry} is due exactly once");
            assert_eq!(assert_some!(retransmissions.first()).dst_addr, ShortAddress::new(0x1234));
        }

        // The retry budget is spent; the entry still waits one last window
        // before it is abandoned.
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US - 1);
        assert!(aps.age_ack_table().is_empty());
        advance_aps_clock(&mut aps, 1);
        assert!(aps.age_ack_table().is_empty(), "an exhausted entry times out instead of retransmitting again");
        assert!(aps.take_ack_status(0x42).is_none(), "the timed-out entry has been released");
    }

    /// Unicasts that exhaust every retry count as end-to-end failures until
    /// an APS ACK proves delivery again (parent-loss evidence for a SED).
    #[test]
    #[cfg(feature = "router")]
    fn exhausted_acknowledged_unicasts_count_until_an_ack_arrives() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        for counter in [0x40, 0x41] {
            assert!(aps.register_ack_pending(counter, 0x0000, &[0xAA]).is_some(), "a free ACK slot");
            for _ in 0..=3_u8 {
                advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
                let _: heapless::Vec<crate::ApsRetransmission, { crate::APS_ACK_TABLE_SIZE }> = aps.age_ack_table();
            }
        }
        assert_eq!(aps.consecutive_ack_failures(), 2);

        assert!(aps.register_ack_pending(0x42, 0x0000, &[0xAA]).is_some(), "a free ACK slot");
        assert!(aps.confirm_ack(0x0000, 0x42));
        assert_eq!(aps.consecutive_ack_failures(), 0);

        assert!(aps.register_ack_pending(0x43, 0x0000, &[0xAA]).is_some(), "a free ACK slot");
        for _ in 0..=3_u8 {
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
            let _: heapless::Vec<crate::ApsRetransmission, { crate::APS_ACK_TABLE_SIZE }> = aps.age_ack_table();
        }
        assert_eq!(aps.consecutive_ack_failures(), 1);
        aps.clear_ack_failures();
        assert_eq!(aps.consecutive_ack_failures(), 0);
    }

    /// An acknowledgement that arrives inside the wait window ends the
    /// transmission: no retry is ever put on the air and the slot is freed.
    #[test]
    #[cfg(feature = "router")]
    fn an_acknowledgement_inside_the_window_cancels_the_retransmission() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        assert!(aps.register_ack_pending(0x42, 0x1234, &[0xAA, 0xBB, 0xCC]).is_some(), "a free ACK slot");

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US.div_euclid(2));
        assert!(aps.confirm_ack(0x1234, 0x42));

        assert!(aps.age_ack_table().is_empty(), "an acknowledged frame is never retransmitted");
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US * 4);
        assert!(aps.age_ack_table().is_empty(), "and it stays silent once the window it would have used has passed");
        assert!(aps.take_ack_status(0x42).is_none(), "the acknowledged entry has been released");
    }

    /// A confirmed transmission must free its ACK-table slot. The table holds
    /// four entries on a sensor build, so leaving confirmed entries active
    /// would permanently exhaust it after the first handful of acknowledged
    /// unicasts and silently stop tracking everything sent afterwards.
    #[test]
    #[cfg(feature = "router")]
    fn a_confirmed_transmission_frees_its_ack_slot() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        let capacity = crate::APS_ACK_TABLE_SIZE;

        for counter in 0..assert_ok!(u8::try_from(capacity.saturating_mul(3))) {
            assert!(
                aps.register_ack_pending(counter, 0x0000, &[0xDE, 0xAD]).is_some(),
                "slot {counter} must be available once earlier transmissions are confirmed"
            );
            assert!(aps.confirm_ack(0x0000, counter));
            assert!(aps.age_ack_table().is_empty(), "a confirmed transmission is never retransmitted");
        }
    }

    /// End-to-end cover for the extracted `aps_decrypt_incoming` /
    /// `decrypt_into` phase: a real CCM*-secured APS command must decrypt and
    /// be acted on exactly once, and its frame counter must be committed only
    /// after the MIC verifies so an identical replay is refused before any
    /// second decryption. This pins the R22 "replay-check before decrypt,
    /// commit once after MIC" ordering that the phase extraction must preserve.
    #[test]
    #[cfg(feature = "router")]
    fn secured_aps_command_decrypts_once_then_rejects_the_replay() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let link_key = [0x7A; 16];
        let tc_entry = ApsLinkKeyEntry::new(0, false, link_key, ApsKeyType::TrustCenterLinkKey, 0, 0x1000, TC_IEEE);
        assert_ok!(aps.security_mut().add_key(tc_entry));

        // The Trust Center encrypts a Confirm-Key command (status SUCCESS,
        // TC-link key type, addressed to us) with the shared link key.
        let tc_security = security::Context::new();
        let mut confirm_key = [0_u8; 11];
        confirm_key[0] = u8::from(ApsCommandId::ConfirmKey);
        confirm_key[1] = 0x00;
        confirm_key[2] = WIRE_KEY_TYPE_TC_LINK;
        confirm_key[3..11].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x11,
                command:        &confirm_key,
                frame_counter:  0x0000_0100,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &link_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));
        let nwk_security = IncomingNwkSecurity::new(true, Some(TC_IEEE));

        // First delivery decrypts, dispatches Confirm-Key and commits 0x100.
        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                nwk_security,
                &mut buf,
            )
            .is_none()
        );
        assert_eq!(aps.security_handshake_stats().confirm_key_received, 1);
        assert_eq!(aps.security_handshake_stats().confirm_key_successes, 1);
        // Finding F14: the decrypted command plaintext is wiped after use.
        assert_eq!(buf.len, 0);
        assert!(buf.data.iter().all(|byte| *byte == 0));
        let entry = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert!(entry.incoming_frame_counter_valid);
        assert_eq!(entry.incoming_frame_counter, 0x0000_0100);

        // The identical frame replays counter 0x100: the pre-decrypt replay
        // check drops it, so Confirm-Key is not processed a second time and the
        // committed counter is untouched.
        let mut replay_buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                nwk_security,
                &mut replay_buf,
            )
            .is_none()
        );
        assert_eq!(aps.security_handshake_stats().confirm_key_received, 1);
        let after = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(after.incoming_frame_counter, 0x0000_0100);

        // A forged frame at a higher counter but with a corrupted MIC must fail
        // the MIC and must NOT advance the committed counter.
        let mut forged = [0_u8; 64];
        let forged_len = assert_some!(build_tc_secured_command_frame(
            &tc_security,
            &SecuredCommand {
                ack_request:    false,
                aps_counter:    0x12,
                command:        &confirm_key,
                frame_counter:  0x0000_0200,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &link_key,
                src_ieee:       TC_IEEE,
            },
            &mut forged,
        ));
        *assert_some!(forged.get_mut(forged_len - 1)) ^= 0xFF;
        let mut forged_buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(forged.get(..forged_len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                nwk_security,
                &mut forged_buf,
            )
            .is_none()
        );
        assert_eq!(aps.security_handshake_stats().confirm_key_received, 1);
        let unchanged = assert_some!(aps.security().find_key(&TC_IEEE, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(unchanged.incoming_frame_counter, 0x0000_0100);
        // The replay and the forgery are both counted.
        assert_eq!((aps.counters().replays, aps.counters().decrypt_failures), (1, 1), "{:?}", aps.counters());
        aps.clear_counters();
        assert_eq!(aps.counters(), crate::ApsCounters::default());
    }

    #[test]
    fn authenticated_remove_device_targeting_self_is_role_independent() {
        let mut aps = aps_node(DeviceType::EndDevice, LOCAL_SHORT);
        aps.aib_mut().aps_trust_center_address = TC_IEEE;
        let link_key = [0x6A; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: TC_IEEE,
            key: link_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let mut command = [0_u8; 9];
        command[0] = u8::from(ApsCommandId::RemoveDevice);
        command[1..].copy_from_slice(&LOCAL_IEEE);
        let mut frame = [0_u8; 64];
        let len = assert_some!(build_tc_secured_command_frame(
            &security::Context::new(),
            &SecuredCommand {
                ack_request:    true,
                aps_counter:    0x21,
                command:        &command,
                frame_counter:  0x100,
                key_identifier: KEY_ID_DATA_KEY,
                link_key:       &link_key,
                src_ieee:       TC_IEEE,
            },
            &mut frame,
        ));

        let mut buf = ApsFrameBuffer::new();
        assert!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..len)),
                ShortAddress::COORDINATOR,
                LOCAL_SHORT,
                180,
                IncomingNwkSecurity::new(true, Some(TC_IEEE)),
                &mut buf,
            )
            .is_none()
        );
        assert!(aps.take_local_remove_device());
        assert!(!aps.take_local_remove_device(), "the request is consumed once");
    }

    // ── APS replay scoping and secured-retry re-encryption ─────────

    /// Build an APS-secured *data* frame as a peer would send it, with an
    /// extended nonce carrying `src_ieee` (R22 §4.5.1) so the receiver can
    /// resolve the key-pair entry without a neighbour lookup.
    #[cfg(feature = "router")]
    fn secured_data_frame(
        key: &AesKey,
        src_ieee: IeeeAddress,
        aps_counter: u8,
        frame_counter: u32,
        payload: &[u8],
    ) -> Option<heapless::Vec<u8, 128>> {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_security(true),
            dst_endpoint: Some(0x01),
            group_address: None,
            cluster_id: Some(0x0402),
            profile_id: Some(0x0104),
            src_endpoint: Some(0x01),
            aps_counter,
            extended_header: None,
        };
        let security_header = ApsSecurityHeader {
            security_control: ApsSecurityHeader::APS_DEFAULT_EXT_NONCE,
            frame_counter,
            source_address: Some(src_ieee),
            key_seq_number: None,
        };

        let mut frame = [0_u8; 128];
        let header_len = header.serialize(&mut frame);
        let security_header_len = security_header.serialize(frame.get_mut(header_len..)?);
        let aad_len = header_len.checked_add(security_header_len)?;
        let encrypted = security::Context::new().encrypt(frame.get(..aad_len)?, payload, key, &security_header)?;
        let frame_len = aad_len.checked_add(encrypted.len())?;
        frame.get_mut(aad_len..frame_len)?.copy_from_slice(&encrypted);
        heapless::Vec::from_slice(frame.get(..frame_len)?).ok()
    }

    #[cfg(feature = "router")]
    fn deliver_secured_data(aps: &mut ApsLayer<mock::Mac>, frame: &[u8]) -> bool {
        let mut buf = ApsFrameBuffer::new();
        aps.process_incoming_aps_frame(
            frame,
            CHILD_SHORT,
            LOCAL_SHORT,
            180,
            IncomingNwkSecurity::new(true, Some(CHILD_IEEE)),
            &mut buf,
        )
        .is_some()
    }

    #[cfg(feature = "router")]
    fn incoming_counter(aps: &ApsLayer<mock::Mac>, key_type: ApsKeyType) -> Option<(u32, bool)> {
        let entry = aps.security().find_key(&CHILD_IEEE, key_type)?;
        Some((entry.incoming_frame_counter, entry.incoming_frame_counter_valid))
    }

    /// R22 §4.4.1: the incoming (replay) frame counter belongs to the
    /// *key-pair entry*, not to the peer. A partner that holds only an
    /// application link key used to be checked against a Trust Center entry
    /// that does not exist, so every counter was accepted and every commit was
    /// a no-op — the frames had no replay protection at all.
    #[test]
    #[cfg(feature = "router")]
    fn an_application_link_key_has_its_own_replay_window() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let app_key = [0xB2; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: app_key,
            key_type: ApsKeyType::ApplicationLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));

        let payload = [0x18, 0x07, 0x0B];
        assert!(
            deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x01, 0x0000_0100, &payload)),
            ),
            "a frame secured with the installed application link key is accepted"
        );
        assert_eq!(
            assert_some!(incoming_counter(&aps, ApsKeyType::ApplicationLinkKey)),
            (0x0000_0100, true),
            "the counter is committed to the application key-pair entry"
        );

        // A replayed security counter under a *fresh* APS counter bypasses
        // duplicate rejection, so only the key-pair replay window can stop it.
        assert!(
            !deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x02, 0x0000_0100, &payload)),
            ),
            "a replayed APS frame counter is rejected"
        );
        assert!(
            !deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x03, 0x0000_0050, &payload)),
            ),
            "an older APS frame counter is rejected"
        );
        assert_eq!(
            assert_some!(incoming_counter(&aps, ApsKeyType::ApplicationLinkKey)),
            (0x0000_0100, true),
            "a rejected replay never advances the window"
        );

        assert!(
            deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x04, 0x0000_0101, &payload)),
            ),
            "forward progress is still accepted"
        );
        assert_eq!(assert_some!(incoming_counter(&aps, ApsKeyType::ApplicationLinkKey)), (0x0000_0101, true));
    }

    /// Two key-pair entries for the same partner are two security contexts
    /// with two independent counter spaces. Advancing one must neither admit
    /// a replay under the other nor suppress its legitimate lower counters.
    #[test]
    #[cfg(feature = "router")]
    fn distinct_key_pair_entries_keep_independent_replay_windows() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let tc_key = [0xA1; 16];
        let app_key = [0xB2; 16];
        for (key, key_type) in [(tc_key, ApsKeyType::TrustCenterLinkKey), (app_key, ApsKeyType::ApplicationLinkKey)] {
            assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: CHILD_IEEE,
                key,
                key_type,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: 0x1000,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            }));
        }

        let payload = [0x18, 0x07, 0x0B];
        assert!(
            deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x01, 0x0000_0200, &payload)),
            ),
            "the application link key decrypts even though the TC entry is tried first"
        );
        assert_eq!(assert_some!(incoming_counter(&aps, ApsKeyType::ApplicationLinkKey)), (0x0000_0200, true));
        assert_eq!(
            assert_some!(incoming_counter(&aps, ApsKeyType::TrustCenterLinkKey)),
            (0, false),
            "the Trust Center window is untouched by application-key traffic"
        );

        // Far below the application key's window, yet perfectly valid for the
        // Trust Center key-pair entry's own window.
        assert!(
            deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&tc_key, CHILD_IEEE, 0x02, 0x0000_0010, &payload)),
            ),
            "the Trust Center key has an independent counter space"
        );
        assert_eq!(assert_some!(incoming_counter(&aps, ApsKeyType::TrustCenterLinkKey)), (0x0000_0010, true));
        assert_eq!(
            assert_some!(incoming_counter(&aps, ApsKeyType::ApplicationLinkKey)),
            (0x0000_0200, true),
            "and committing it leaves the application window alone"
        );

        assert!(
            !deliver_secured_data(
                &mut aps,
                &assert_some!(secured_data_frame(&tc_key, CHILD_IEEE, 0x03, 0x0000_0010, &payload)),
            ),
            "the Trust Center window still rejects its own replay"
        );
        assert_eq!(assert_some!(incoming_counter(&aps, ApsKeyType::TrustCenterLinkKey)), (0x0000_0010, true));
    }

    /// Send one APS-secured, acknowledged unicast and return the layer plus
    /// the plaintext payload used.
    #[cfg(feature = "router")]
    fn secured_unicast_node(limit: u32) -> Option<(ApsLayer<mock::Mac>, AesKey)> {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let link_key = [0xC3; 16];
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        aps.security_mut()
            .add_key(ApsLinkKeyEntry {
                global_key_fallback: false,
                partner_address: CHILD_IEEE,
                key: link_key,
                key_type: ApsKeyType::ApplicationLinkKey,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: limit,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
            })
            .ok()?;
        Some((aps, link_key))
    }

    #[cfg(feature = "router")]
    fn send_secured_unicast(aps: &mut ApsLayer<mock::Mac>) -> Option<u8> {
        let request = DataRequest {
            dst_addr_mode:  ApsAddressMode::Short,
            dst_address:    ApsAddress::Short(CHILD_SHORT),
            dst_endpoint:   0x01,
            profile_id:     0x0104,
            cluster_id:     0x0006,
            src_endpoint:   0x01,
            payload:        &SECURED_PAYLOAD,
            tx_options:     ApsTxOptions::new()
                .with_security_enabled(true)
                .with_use_nwk_key(true)
                .with_ack_request(true)
                .with_include_extended_nonce(true),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        };
        Some(block_on(aps.apsde_data_request(&request)).ok()?.aps_counter)
    }

    #[cfg(feature = "router")]
    fn secured_request(mode: ApsAddressMode, address: ApsAddress, payload: &[u8]) -> DataRequest<'_> {
        DataRequest {
            dst_addr_mode: mode,
            dst_address: address,
            dst_endpoint: 0x01,
            profile_id: 0x0104,
            cluster_id: 0x0006,
            src_endpoint: 0x01,
            payload,
            tx_options: ApsTxOptions::new()
                .with_security_enabled(true)
                .with_use_nwk_key(true)
                .with_ack_request(true)
                .with_include_extended_nonce(true),
            radius: 0,
            alias_src_addr: None,
            alias_seq: None,
        }
    }

    /// Finding F8: an APS-secured unicast to a device without a key-pair
    /// entry must fail instead of silently using the well-known
    /// preconfigured global key ("`ZigBeeAlliance09`"), which offers no
    /// confidentiality.
    #[test]
    #[cfg(feature = "router")]
    fn secured_unicast_without_link_key_fails_instead_of_using_the_global_key() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.aib.aps_trust_center_address = [0x11; 8];
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        let request = secured_request(ApsAddressMode::Short, ApsAddress::Short(CHILD_SHORT), &SECURED_PAYLOAD);
        let result = block_on(aps.apsde_data_request(&request));
        assert_eq!(result.err(), Some(ApsStatus::SecurityFail));
        assert!(aps.nwk().mac().tx_history().is_empty());

        // Unknown IEEE address: no key can be selected either.
        let unknown_request =
            secured_request(ApsAddressMode::Short, ApsAddress::Short(ShortAddress::new(0x4321)), &SECURED_PAYLOAD);
        let unknown_result = block_on(aps.apsde_data_request(&unknown_request));
        assert_eq!(unknown_result.err(), Some(ApsStatus::SecurityFail));
        assert!(aps.nwk().mac().tx_history().is_empty());
    }

    /// R22 §2.2.4.1.1: a group-addressed APS frame is carried as a NWK
    /// broadcast to the rx-on-when-idle devices (0xFFFD), never to 0xFFFF.
    #[test]
    #[cfg(feature = "router")]
    fn group_frames_are_nwk_broadcast_to_rx_on_when_idle_devices() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let request = DataRequest {
            dst_addr_mode:  ApsAddressMode::Group,
            dst_address:    ApsAddress::Group(0x0B84),
            dst_endpoint:   0xFF,
            profile_id:     0x0104,
            cluster_id:     0x0006,
            src_endpoint:   0x01,
            payload:        &[0x01, 0x00, 0x02],
            tx_options:     ApsTxOptions::new().with_use_nwk_key(true),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        };
        assert_ok!(block_on(aps.apsde_data_request(&request)));
        let sent = assert_some!(aps.nwk().mac().tx_history().first());
        let frame = sent.payload.as_slice();
        assert_eq!(
            u16::from_le_bytes([*assert_some!(frame.get(2)), *assert_some!(frame.get(3))]),
            ShortAddress::BROADCAST_RX_ON_WHEN_IDLE.get(),
            "NWK destination"
        );
        assert_eq!(u16::from_le_bytes([*assert_some!(frame.get(4)), *assert_some!(frame.get(5))]), LOCAL_SHORT.get());
    }

    /// An 82-byte ASDU fills a NWK-secured unicast's MAC frame. A group
    /// frame's APS header is one byte longer, and APS security adds its
    /// auxiliary header and MIC, so the same ASDU does not fit those: they
    /// are refused with `ASDU_TOO_LONG` and nothing goes on air.
    #[test]
    #[cfg(feature = "router")]
    fn an_asdu_too_long_for_its_frame_is_refused() {
        let (mut aps, _) = assert_some!(secured_unicast_node(0x1000));
        let asdu = [0x5A_u8; 82];
        let plain = |mode, address, dst_endpoint| DataRequest {
            dst_addr_mode: mode,
            dst_address: address,
            dst_endpoint,
            profile_id: 0x0104,
            cluster_id: 0x0006,
            src_endpoint: 0x01,
            payload: &asdu,
            tx_options: ApsTxOptions::new().with_use_nwk_key(true),
            radius: 0,
            alias_src_addr: None,
            alias_seq: None,
        };
        let unicast = plain(ApsAddressMode::Short, ApsAddress::Short(CHILD_SHORT), 0x01);
        assert_ok!(block_on(aps.apsde_data_request(&unicast)));
        assert_eq!(assert_some!(aps.nwk().mac().tx_history().first()).payload.len(), 116, "a full MAC frame");

        let group = plain(ApsAddressMode::Group, ApsAddress::Group(0x0B84), 0xFF);
        assert_eq!(block_on(aps.apsde_data_request(&group)).err(), Some(ApsStatus::AsduTooLong));
        let secured = secured_request(ApsAddressMode::Short, ApsAddress::Short(CHILD_SHORT), &asdu);
        assert_eq!(block_on(aps.apsde_data_request(&secured)).err(), Some(ApsStatus::AsduTooLong));
        assert_eq!(aps.nwk().mac().tx_history().len(), 1, "nothing more on air");
    }

    /// Finding F8: APS security is end-to-end with a pairwise key and is
    /// never applied to group or broadcast frames (R22 §4.4.1).
    #[test]
    #[cfg(feature = "router")]
    fn secured_group_and_broadcast_requests_are_rejected() {
        let (mut aps, _) = assert_some!(secured_unicast_node(0x1000));
        for (mode, address) in [
            (ApsAddressMode::Group, ApsAddress::Group(0x0001)),
            (ApsAddressMode::Short, ApsAddress::Short(ShortAddress::new(0xFFFD))),
        ] {
            let request = secured_request(mode, address, &SECURED_PAYLOAD);
            let result = block_on(aps.apsde_data_request(&request));
            assert_eq!(result.err(), Some(ApsStatus::SecurityFail));
        }
        assert!(aps.nwk().mac().tx_history().is_empty());
    }

    #[test]
    #[cfg(feature = "router")]
    fn provisional_parent_blocks_application_traffic_but_allows_zdo_proof() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.nwk_mut().nib_mut().parent_link_provisional = true;

        let application = DataRequest {
            dst_addr_mode:  ApsAddressMode::Short,
            dst_address:    ApsAddress::Short(ShortAddress::COORDINATOR),
            dst_endpoint:   1,
            profile_id:     0x0104,
            cluster_id:     0x0006,
            src_endpoint:   1,
            payload:        &[0x01],
            tx_options:     ApsTxOptions::default(),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        };
        assert!(matches!(block_on(aps.apsde_data_request(&application)), Err(ApsStatus::SecurityFail)));
        assert!(aps.nwk().mac().tx_history().is_empty());

        let zdo = DataRequest {
            dst_addr_mode:  ApsAddressMode::Short,
            dst_address:    ApsAddress::Short(ShortAddress::COORDINATOR),
            dst_endpoint:   0,
            profile_id:     0x0000,
            cluster_id:     0x0002,
            src_endpoint:   0,
            payload:        &[0x42],
            tx_options:     ApsTxOptions::new().with_use_nwk_key(true),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        };
        assert_ok!(block_on(aps.apsde_data_request(&zdo)));
        assert_eq!(aps.nwk().mac().tx_history().len(), 1);
    }

    #[cfg(all(feature = "router", feature = "green-power"))]
    fn gp_alias_request(mode: ApsAddressMode, address: ApsAddress, tx_options: ApsTxOptions) -> DataRequest<'static> {
        DataRequest {
            dst_addr_mode: mode,
            dst_address: address,
            dst_endpoint: 242,
            profile_id: 0xA1E0,
            cluster_id: 0x0021,
            src_endpoint: 242,
            payload: &[0x19, 0x01, 0x00, 0x08, 0x00],
            tx_options,
            radius: 0,
            alias_src_addr: Some(ShortAddress::new(0x5AA5)),
            alias_seq: Some(0x37),
        }
    }

    /// GP 1.1 A.3.6.3.3: a GP Notification tunnelled with an alias carries
    /// the alias as NWK source address and sequence number, while this
    /// device's NIB address and sequence counter are left untouched and the
    /// alias is consumed by that one frame.
    #[test]
    #[cfg(all(feature = "router", feature = "green-power"))]
    fn gp_alias_replaces_nwk_source_and_sequence_for_one_frame() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.nwk_mut().nib_mut().sequence_number = 0x10;
        let request = gp_alias_request(
            ApsAddressMode::Group,
            ApsAddress::Group(0x0B84),
            ApsTxOptions::new().with_use_nwk_key(true),
        );
        let aps_counter_before = aps.aps_counter;
        let confirm = assert_ok!(block_on(aps.apsde_data_request(&request)));
        let frame = assert_some!(aps.nwk().mac().tx_history().first()).payload.as_slice();
        assert_eq!(u16::from_le_bytes([*assert_some!(frame.get(4)), *assert_some!(frame.get(5))]), 0x5AA5);
        assert_eq!(*assert_some!(frame.get(7)), 0x37);
        assert_eq!(aps.nwk().nib().network_address, LOCAL_SHORT);
        assert_eq!(aps.nwk().nib().sequence_number, 0x10);
        // GP 1.1.2 A.3.6.3.3.2: the APS counter equals the alias sequence
        // number and this device's own APS counter is not consumed.
        assert_eq!(confirm.aps_counter, 0x37);
        assert_eq!(aps.aps_counter, aps_counter_before);

        // The next ordinary frame uses this device's own identity again.
        let mut plain = gp_alias_request(
            ApsAddressMode::Group,
            ApsAddress::Group(0x0B84),
            ApsTxOptions::new().with_use_nwk_key(true),
        );
        plain.alias_src_addr = None;
        plain.alias_seq = None;
        let plain_confirm = assert_ok!(block_on(aps.apsde_data_request(&plain)));
        assert_eq!(plain_confirm.aps_counter, aps_counter_before);
        let plain_frame = assert_some!(aps.nwk().mac().tx_history().get(1)).payload.as_slice();
        assert_eq!(
            u16::from_le_bytes([*assert_some!(plain_frame.get(4)), *assert_some!(plain_frame.get(5))]),
            LOCAL_SHORT.get()
        );
        assert_eq!(*assert_some!(plain_frame.get(7)), 0x10);
        assert_eq!(aps.nwk().nib().sequence_number, 0x11);
    }

    /// An alias may not be combined with APS ACK, APS security or a missing
    /// alias sequence: those would bind the frame to an identity the alias
    /// does not own.
    #[test]
    #[cfg(all(feature = "router", feature = "green-power"))]
    fn gp_alias_rejects_ack_security_and_partial_alias() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let unicast = (ApsAddressMode::Short, ApsAddress::Short(ShortAddress::new(0x0000)));
        for options in [ApsTxOptions::new().with_ack_request(true), ApsTxOptions::new().with_security_enabled(true)] {
            let request = gp_alias_request(unicast.0, unicast.1, options);
            assert_eq!(block_on(aps.apsde_data_request(&request)).err(), Some(ApsStatus::IllegalRequest));
        }
        let mut partial = gp_alias_request(unicast.0, unicast.1, ApsTxOptions::default());
        partial.alias_seq = None;
        assert_eq!(block_on(aps.apsde_data_request(&partial)).err(), Some(ApsStatus::IllegalRequest));
        assert!(aps.nwk().mac().tx_history().is_empty());
    }

    /// Split a secured APS frame into (header bytes, security header,
    /// decrypted payload), verifying the MIC with `key`.
    #[cfg(feature = "router")]
    fn secured_data_parts(
        frame: &[u8],
        key: &AesKey,
    ) -> Option<(heapless::Vec<u8, 32>, ApsSecurityHeader, heapless::Vec<u8, 128>)> {
        let (header, header_len) = ApsHeader::parse(frame)?;
        assert!(header.frame_control.security(), "the frame is APS-secured");
        let (security_header, security_header_len) = ApsSecurityHeader::parse(frame.get(header_len..)?)?;
        let aad_len = header_len.checked_add(security_header_len)?;
        let payload =
            security::Context::new().decrypt(frame.get(..aad_len)?, frame.get(aad_len..)?, key, &security_header)?;
        Some((heapless::Vec::from_slice(frame.get(..header_len)?).ok()?, security_header, payload))
    }

    #[cfg(feature = "router")]
    fn secured_command_parts(
        frame: &[u8],
        key: &AesKey,
    ) -> Option<(heapless::Vec<u8, 32>, ApsSecurityHeader, heapless::Vec<u8, 128>)> {
        let (header, header_len) = ApsHeader::parse(frame)?;
        assert_eq!(header.frame_control.frame_type(), u8::from(ApsFrameType::Command));
        let (security_header, security_header_len) = ApsSecurityHeader::parse(frame.get(header_len..)?)?;
        let aad_len = header_len.checked_add(security_header_len)?;
        let mut aad = [0_u8; 32];
        aad.get_mut(..aad_len)?.copy_from_slice(frame.get(..aad_len)?);
        *aad.get_mut(header_len)? |= SEC_LEVEL_ENC_MIC_32;
        let payload =
            security::Context::new().decrypt(aad.get(..aad_len)?, frame.get(aad_len..)?, key, &security_header)?;
        Some((heapless::Vec::from_slice(frame.get(..header_len)?).ok()?, security_header, payload))
    }

    /// R22 §4.4.1.1 forbids reusing an APS frame counter with the same key,
    /// and this stack's own receive path (and any conformant peer) drops a
    /// repeated one as a replay. A secured unicast that lost its first copy
    /// therefore could never be acknowledged while the retry replayed the
    /// stored ciphertext. Every retry must instead be encrypted again under
    /// the next counter of the same key-pair entry, with the APS header — and
    /// with it the APS counter the acknowledgement is keyed on — unchanged.
    #[test]
    #[cfg(feature = "router")]
    fn every_secured_retransmission_uses_a_fresh_frame_counter() {
        let (mut aps, link_key) = assert_some!(secured_unicast_node(0x1000));
        let aps_counter = assert_some!(send_secured_unicast(&mut aps));

        let original = assert_some!(nwk_payload(assert_some!(aps.nwk().mac().tx_history().first())));
        let (original_header, original_security, original_payload) =
            assert_some!(secured_data_parts(&original, &link_key));
        assert_eq!(original_payload.as_slice(), &SECURED_PAYLOAD);
        let mut previous_frame = original;

        for retry in 1..=3_u32 {
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
            let retransmissions = aps.age_ack_table();
            assert_eq!(retransmissions.len(), 1, "retry {retry} is due");
            assert_eq!(assert_some!(retransmissions.first()).dst_addr, CHILD_SHORT);

            let frame = assert_some!(retransmissions.first()).frame.clone();
            let (header, security_header, payload) = assert_some!(secured_data_parts(&frame, &link_key));
            assert_eq!(
                header, original_header,
                "retry {retry} repeats the original APS header, including its APS counter"
            );
            assert_eq!(
                security_header.frame_counter,
                original_security.frame_counter + retry,
                "retry {retry} draws a fresh APS frame counter"
            );
            assert_eq!(
                security_header.source_address, original_security.source_address,
                "the CCM* nonce source is unchanged"
            );
            assert_eq!(
                payload.as_slice(),
                &SECURED_PAYLOAD,
                "retry {retry} re-encrypts the same plaintext with a valid MIC"
            );
            assert_ne!(
                frame.as_slice(),
                previous_frame.as_slice(),
                "retry {retry} must not put the same nonce and ciphertext on the air again"
            );
            previous_frame = frame;
        }

        assert!(
            !aps.confirm_ack(CHILD_SHORT.get(), aps_counter),
            "an unsecured ACK cannot complete an APS-secured transmission"
        );
        assert!(
            aps.confirm_ack_with_security(CHILD_SHORT.get(), aps_counter, true),
            "the retries stay part of the same APS transaction"
        );
    }

    /// A retry can only be re-secured while the key-pair entry still exists
    /// and its durably reserved counter range still has room. Neither may
    /// degrade into replaying the previous ciphertext: the retry is dropped
    /// and the transaction released instead.
    #[test]
    // Per-key / NWK-shared counter semantics; `global-aps-counter` replaces
    // them (see the `global_aps_counter_*` tests).
    #[cfg(all(feature = "router", not(feature = "global-aps-counter")))]
    fn a_retransmission_is_dropped_when_no_fresh_counter_can_be_reserved() {
        // Reservation of exactly one counter: the original send consumes it.
        let (mut aps, _link_key) = assert_some!(secured_unicast_node(1));
        let aps_counter = assert_some!(send_secured_unicast(&mut aps));

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty(), "an exhausted counter reservation must not replay the secured frame");
        assert!(
            aps.take_ack_status(aps_counter).is_none(),
            "the transaction is released instead of retrying with stale security"
        );

        // Same for a key-pair entry that disappeared (Remove-Device, re-key).
        let (mut removed, _) = assert_some!(secured_unicast_node(0x1000));
        let removed_counter = assert_some!(send_secured_unicast(&mut removed));
        assert!(removed.security_mut().remove_key(&CHILD_IEEE, ApsKeyType::ApplicationLinkKey));
        advance_aps_clock(&mut removed, crate::APS_ACK_WAIT_DURATION_US);
        assert!(removed.age_ack_table().is_empty(), "a removed key-pair entry must not fall back to another key");
        assert!(removed.take_ack_status(removed_counter).is_none());
    }

    #[test]
    #[cfg(feature = "router")]
    fn application_key_load_uses_derived_key_without_ack_or_retransmission() {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.aib_mut().aps_trust_center_address = LOCAL_IEEE;
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        let tclk = [0xD4; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: tclk,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        let application_key = [0xE5; 16];
        let partner = [0xA7; 8];

        assert_ok!(block_on(aps.send_application_link_key_to(
            CHILD_SHORT,
            &CHILD_IEEE,
            &partner,
            &application_key,
            true
        )));

        let derived = derive_key_load_key(&tclk);
        let original = assert_some!(nwk_payload(assert_some!(aps.nwk().mac().tx_history().first())));
        let (original_header_octets, _, original_payload) = assert_some!(secured_command_parts(&original, &derived));
        let (original_header, _) = assert_some!(ApsHeader::parse(&original_header_octets));
        assert!(!original_header.frame_control.ack_request());
        assert_eq!(*assert_some!(original_payload.first()), u8::from(ApsCommandId::TransportKey));

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        assert!(aps.age_ack_table().is_empty());
        assert!(aps.ack_handle(CHILD_SHORT.get(), original_header.aps_counter).is_none());
    }

    // ── Fragmentation, duplicate rejection and group filtering ──────────

    /// Unsecured unicast data frame, optionally a fragment.
    #[cfg(feature = "router")]
    fn data_frame(
        aps_counter: u8,
        fragment: Option<(u8, u8)>,
        ack_request: bool,
        payload: &[u8],
    ) -> Option<heapless::Vec<u8, 128>> {
        let header = ApsHeader {
            frame_control: ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast))
                .with_ack_request(ack_request)
                .with_extended_header(fragment.is_some()),
            dst_endpoint: Some(0x01),
            group_address: None,
            cluster_id: Some(0x0006),
            profile_id: Some(0x0104),
            src_endpoint: Some(0x02),
            aps_counter,
            extended_header: fragment.map(|(fragmentation, block_number)| ApsExtendedHeader {
                fragmentation,
                block_number,
                ack_bitfield: None,
            }),
        };
        let mut frame = [0_u8; 128];
        let header_len = header.serialize(&mut frame);
        let frame_len = header_len.checked_add(payload.len())?;
        frame.get_mut(header_len..frame_len)?.copy_from_slice(payload);
        heapless::Vec::from_slice(frame.get(..frame_len)?).ok()
    }

    /// Feed a frame and return the delivered payload, if any.
    #[cfg(feature = "router")]
    fn deliver(aps: &mut ApsLayer<mock::Mac>, frame: &[u8]) -> Option<heapless::Vec<u8, 256>> {
        let mut buf = ApsFrameBuffer::new();
        let indication = aps.process_incoming_aps_frame(
            frame,
            PEER_SHORT,
            LOCAL_SHORT,
            200,
            IncomingNwkSecurity::new(true, Some(PARENT_IEEE)),
            &mut buf,
        )?;
        heapless::Vec::from_slice(indication.payload).ok()
    }

    /// R22 §2.2.8.4.5.2: every block of a fragmented transaction carries the
    /// same APS counter, so blocks after the first must not be discarded as
    /// duplicates, and blocks are placed by number, not by arrival order.
    #[test]
    #[cfg(feature = "router")]
    fn fragments_sharing_one_counter_reassemble_in_block_order() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        // The ACK is unicast back to the sender; a router only transmits to a
        // known next hop (R22 §3.6.3.3), so the sender must be a neighbour.
        aps.nwk_mut().update_neighbor_address(PEER_SHORT, [0x33; 8]);
        let counter = 0x42;
        assert!(
            deliver(&mut aps, &assert_some!(data_frame(counter, Some((FRAG_SUBSEQUENT, 2)), true, b"CC"))).is_none()
        );
        assert!(aps.pending_aps_ack.is_none(), "block 2 of an unknown-size window is not ACKed yet");
        assert!(
            deliver(&mut aps, &assert_some!(data_frame(counter, Some((FRAG_SUBSEQUENT, 1)), true, b"BBB"))).is_none()
        );
        let asdu = assert_some!(
            deliver(&mut aps, &assert_some!(data_frame(counter, Some((FRAG_FIRST, 3)), true, b"A"))),
            "the final block delivers the ASDU"
        );
        assert_eq!(asdu.as_slice(), b"ABBBCC");

        let ack = assert_some!(aps.pending_aps_ack.clone(), "the transaction is acknowledged");
        assert_eq!(ack.aps_counter, counter);
        assert_eq!(ack.fragment, Some(fragment::Ack { fragmentation: FRAG_FIRST, window_start: 0, bitfield: 0xFF }));

        // On air: ACK frame with extended header, block number and bitfield.
        assert_ok!(block_on(aps.send_pending_aps_ack()));
        let history = aps.nwk().mac().tx_history();
        let frame = assert_some!(nwk_payload(assert_some!(history.last())));
        assert_eq!(
            frame.as_slice(),
            &[0x82, 0x02, 0x06, 0x00, 0x04, 0x01, 0x01, 0x42, 0x01, 0x00, 0xFF],
            "ACK: FC(ack|ext) dst-ep cluster profile src-ep counter | ext-FC block bitfield"
        );
    }

    /// A block retransmitted after the transaction completed (its final ACK
    /// was lost) is acknowledged again — never delivered twice.
    #[test]
    #[cfg(feature = "router")]
    fn a_block_repeated_after_completion_is_reacknowledged_not_redelivered() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        assert!(deliver(&mut aps, &assert_some!(data_frame(9, Some((FRAG_FIRST, 2)), true, b"A"))).is_none());
        let last = assert_some!(data_frame(9, Some((FRAG_SUBSEQUENT, 1)), true, b"B"));
        assert_eq!(assert_some!(deliver(&mut aps, &last)).as_slice(), b"AB");
        aps.complete_data_persistence();
        aps.pending_aps_ack = None;

        assert!(deliver(&mut aps, &last).is_none());
        let ack = assert_some!(aps.pending_aps_ack.clone(), "the repeat is re-acknowledged");
        assert_eq!(ack.fragment.map(|fragment| fragment.bitfield), Some(0xFF));
        assert!(deliver(&mut aps, &assert_some!(data_frame(9, Some((FRAG_FIRST, 2)), true, b"A"))).is_none());
    }

    /// A fragment that is not an acknowledged unicast is dropped.
    #[test]
    #[cfg(feature = "router")]
    fn unacknowledged_fragments_are_dropped() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        assert!(deliver(&mut aps, &assert_some!(data_frame(3, Some((FRAG_FIRST, 2)), false, b"A"))).is_none());
        assert!(deliver(&mut aps, &assert_some!(data_frame(3, Some((FRAG_SUBSEQUENT, 1)), false, b"B"))).is_none());
        assert_eq!(aps.fragment_rx().active_sessions(), 0);
    }

    /// A frame whose durable commit was aborted must be accepted when the
    /// sender retries it — not `ACKed` and dropped as a duplicate.
    #[test]
    #[cfg(feature = "router")]
    fn an_aborted_data_frame_is_accepted_on_retry() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let frame = assert_some!(data_frame(0x55, None, true, b"payload"));
        assert!(deliver(&mut aps, &frame).is_some());
        aps.abort_data_persistence();
        assert!(deliver(&mut aps, &frame).is_some(), "the retry is delivered");
        aps.complete_data_persistence();
        assert!(deliver(&mut aps, &frame).is_none(), "now it is a duplicate");
    }

    /// The same for the block that completed a fragmented transaction.
    #[test]
    #[cfg(feature = "router")]
    fn an_aborted_final_fragment_is_accepted_on_retry() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        assert!(deliver(&mut aps, &assert_some!(data_frame(7, Some((FRAG_FIRST, 2)), true, b"A"))).is_none());
        aps.complete_data_persistence();
        let last = assert_some!(data_frame(7, Some((FRAG_SUBSEQUENT, 1)), true, b"B"));
        assert!(deliver(&mut aps, &last).is_some());
        aps.abort_data_persistence();
        assert_eq!(assert_some!(deliver(&mut aps, &last)).as_slice(), b"AB");
        aps.complete_data_persistence();
        assert!(deliver(&mut aps, &last).is_none());
    }

    /// `apsDuplicateRejectionTimeout` is in milliseconds of real time: no
    /// number of maintenance calls expires an entry early, and the entry
    /// expires after the timeout even without any maintenance call.
    #[test]
    #[cfg(feature = "router")]
    fn duplicate_rejection_expires_by_elapsed_time_not_call_count() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let timeout_ms = u32::from(aps.aib().aps_duplicate_rejection_timeout);
        assert!(!aps.is_aps_duplicate(0x1234, 1));
        for _ in 0..10_000_u32 {
            aps.age_dup_table();
        }
        assert!(aps.is_aps_duplicate(0x1234, 1));
        advance_aps_clock(&mut aps, timeout_ms * 1000 - 1);
        assert!(aps.is_aps_duplicate(0x1234, 1));
        advance_aps_clock(&mut aps, 1);
        assert!(!aps.is_aps_duplicate(0x1234, 1), "expired without age_dup_table");
    }

    /// Every slot of the duplicate-rejection table holds a transaction until
    /// it expires: the first of `APS_DUP_TABLE_CAPACITY` accepted
    /// transactions is still rejected as a duplicate after all the others,
    /// and one more evicts the oldest (64 on the coordinator NCP, as the
    /// stock `EmberZNet` NCP).
    #[test]
    #[cfg(feature = "router")]
    fn duplicate_table_remembers_its_full_capacity() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        #[cfg(all(feature = "ncp-capacity", not(feature = "ncp-capacity-compact")))]
        assert_eq!(crate::APS_DUP_TABLE_CAPACITY, 64);
        let capacity = (0x1000_u16..).take(crate::APS_DUP_TABLE_CAPACITY);
        for (source, counter) in capacity.clone().zip(0_u8..) {
            assert!(!aps.is_aps_duplicate(source, counter));
            advance_aps_clock(&mut aps, 1);
        }
        for (source, counter) in capacity.zip(0_u8..) {
            assert!(aps.is_aps_duplicate(source, counter), "0x{source:04X} is remembered");
        }
        let next = assert_ok!(u16::try_from(crate::APS_DUP_TABLE_CAPACITY));
        assert!(!aps.is_aps_duplicate(0x1000 + next, 0xEE), "a new transaction");
        assert!(!aps.is_aps_duplicate(0x1000, 0), "the oldest entry made room");
    }

    /// R22 §2.2.4.1.2: a group-addressed frame is discarded unless a local
    /// endpoint is a member; members are reported for fan-out.
    #[test]
    #[cfg(feature = "router")]
    fn group_frames_require_local_membership() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        let header = ApsHeader {
            frame_control:   ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Group)),
            dst_endpoint:    None,
            group_address:   Some(0x4321),
            cluster_id:      Some(0x0006),
            profile_id:      Some(0x0104),
            src_endpoint:    Some(0x01),
            aps_counter:     1,
            extended_header: None,
        };
        let mut frame = [0_u8; 16];
        let len = header.serialize(&mut frame);
        *assert_some!(frame.get_mut(len)) = 0x01;
        assert!(deliver(&mut aps, assert_some!(frame.get(..=len))).is_none(), "not a member");
        assert_eq!(aps.group_member_endpoints(0x4321), []);

        aps.group_table_mut().add_group(0x4321, 3);
        aps.group_table_mut().add_group(0x4321, 5);
        *assert_some!(frame.get_mut(len - 1)) = 2; // fresh APS counter
        let mut buf = ApsFrameBuffer::new();
        let indication = assert_some!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..=len)),
                PEER_SHORT,
                ShortAddress::new(0xFFFF),
                200,
                IncomingNwkSecurity::new(true, Some(PARENT_IEEE)),
                &mut buf,
            ),
            "member group frame is delivered"
        );
        assert_eq!(indication.dst_address, ApsAddress::Group(0x4321));
        assert_eq!(indication.dst_endpoint, 0xFF);
        assert_eq!(aps.group_member_endpoints(0x4321), &[3, 5]);
    }

    /// With `set_member_of_all_groups` a frame for a group no local endpoint
    /// is a member of is delivered to the broadcast endpoint; turned off
    /// again, membership counts again.
    #[test]
    #[cfg(feature = "router")]
    fn member_of_all_groups_delivers_every_group_frame() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        assert!(!aps.member_of_all_groups(), "off by default");
        let frame_for = |group: u16, counter: u8| {
            let header = ApsHeader {
                frame_control:   ApsFrameControl::new()
                    .with_frame_type(u8::from(ApsFrameType::Data))
                    .with_delivery_mode(u8::from(ApsDeliveryMode::Group)),
                dst_endpoint:    None,
                group_address:   Some(group),
                cluster_id:      Some(0x0006),
                profile_id:      Some(0x0104),
                src_endpoint:    Some(0x01),
                aps_counter:     counter,
                extended_header: None,
            };
            let mut frame = [0_u8; 16];
            let len = header.serialize(&mut frame);
            if let Some(payload) = frame.get_mut(len) {
                *payload = 0x01;
            }
            (frame, len)
        };
        aps.set_member_of_all_groups(true);
        assert!(aps.member_of_all_groups());
        let (frame, len) = frame_for(0x7777, 1);
        let mut buf = ApsFrameBuffer::new();
        let indication = assert_some!(
            aps.process_incoming_aps_frame(
                assert_some!(frame.get(..=len)),
                PEER_SHORT,
                ShortAddress::new(0xFFFF),
                200,
                IncomingNwkSecurity::new(true, Some(PARENT_IEEE)),
                &mut buf,
            ),
            "a frame for any group is delivered"
        );
        assert_eq!(indication.dst_address, ApsAddress::Group(0x7777));
        assert_eq!(indication.dst_endpoint, 0xFF);
        assert_eq!(aps.group_member_endpoints(0x7777), []);

        aps.set_member_of_all_groups(false);
        let (other, other_len) = frame_for(0x7778, 2);
        assert!(deliver(&mut aps, assert_some!(other.get(..=other_len))).is_none(), "not a member again");
    }

    // ── Network co-processor receive metadata (`host-passthrough`) ─────

    /// The host learns whether a data frame was APS-secured, and with which
    /// kind of link key, separately from NWK security.
    #[test]
    #[cfg(all(feature = "router", feature = "host-passthrough"))]
    fn last_rx_security_reports_aps_security_and_the_key_source() {
        use crate::{ApsRxKeySource, ApsRxSecurity};
        let (mut aps, app_key) = assert_some!(secured_unicast_node(0x1000));
        assert_eq!(aps.last_rx_security(), ApsRxSecurity::default());

        let payload = [0x18, 0x07, 0x0B];
        assert!(deliver_secured_data(
            &mut aps,
            &assert_some!(secured_data_frame(&app_key, CHILD_IEEE, 0x01, 0x100, &payload)),
        ));
        assert_eq!(aps.last_rx_security(), ApsRxSecurity {
            aps_secured: true,
            key_source:  ApsRxKeySource::Application,
        });

        let tc_key = [0xD4; 16];
        assert_ok!(aps.security_mut().add_key(ApsLinkKeyEntry {
            global_key_fallback: false,
            partner_address: CHILD_IEEE,
            key: tc_key,
            key_type: ApsKeyType::TrustCenterLinkKey,
            outgoing_frame_counter: 0,
            outgoing_frame_counter_limit: 0x1000,
            incoming_frame_counter: 0,
            incoming_frame_counter_valid: false,
        }));
        assert!(deliver_secured_data(
            &mut aps,
            &assert_some!(secured_data_frame(&tc_key, CHILD_IEEE, 0x02, 0x200, &payload)),
        ));
        assert_eq!(aps.last_rx_security().key_source, ApsRxKeySource::UniqueTrustCenter);

        // NWK-only security: not APS-secured, no key source.
        let header = ApsHeader {
            frame_control:   ApsFrameControl::new()
                .with_frame_type(u8::from(ApsFrameType::Data))
                .with_delivery_mode(u8::from(ApsDeliveryMode::Unicast)),
            dst_endpoint:    Some(0x01),
            group_address:   None,
            cluster_id:      Some(0x0006),
            profile_id:      Some(0x0104),
            src_endpoint:    Some(0x01),
            aps_counter:     0x03,
            extended_header: None,
        };
        let mut frame = [0_u8; 32];
        let len = header.serialize(&mut frame);
        *assert_some!(frame.get_mut(len)) = 0x42;
        assert!(deliver_secured_data(&mut aps, assert_some!(frame.get(..=len))));
        assert_eq!(aps.last_rx_security(), ApsRxSecurity::default());

        assert_eq!(
            ApsRxKeySource::from_origin(Some(ApsKeyOrigin::PreconfiguredGlobal), false),
            ApsRxKeySource::GlobalTrustCenter
        );
        assert_eq!(
            ApsRxKeySource::from_origin(
                Some(ApsKeyOrigin::KeyPair { partner: CHILD_IEEE, key_type: ApsKeyType::TrustCenterLinkKey }),
                true
            ),
            ApsRxKeySource::GlobalTrustCenter,
            "a key-pair partner verified with the default key is global"
        );
    }

    /// The handle of an acknowledged unicast resolves to `Confirmed` when the
    /// APS ACK arrives, and to `None` once its retries are exhausted.
    #[test]
    #[cfg(all(feature = "router", feature = "host-passthrough"))]
    fn last_ack_handle_tracks_the_ack_outcome_of_the_last_request() {
        let (mut aps, _) = assert_some!(secured_unicast_node(0x1000));
        assert_eq!(aps.last_ack_handle(), None);

        let acked = assert_some!(send_secured_unicast(&mut aps));
        let handle = assert_some!(aps.last_ack_handle(), "tracked");
        assert_eq!((handle.destination(), handle.aps_counter()), (CHILD_SHORT, acked));
        assert_eq!(aps.ack_status(handle), Some(crate::ApsAckStatus::Pending));
        assert!(aps.confirm_ack_with_security(CHILD_SHORT.get(), acked, true));
        assert_eq!(aps.ack_status(handle), Some(crate::ApsAckStatus::Confirmed));
        aps.clear_ack_status(handle);
        assert_eq!(aps.ack_status(handle), None);

        let lost = assert_some!(send_secured_unicast(&mut aps));
        let lost_handle = assert_some!(aps.last_ack_handle(), "tracked");
        assert_eq!(lost_handle.aps_counter(), lost);
        // apscMaxFrameRetries (3) retries, then one more window.
        for _ in 0..4_u8 {
            assert_eq!(aps.ack_status(lost_handle), Some(crate::ApsAckStatus::Pending));
            advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
            let _: heapless::Vec<crate::ApsRetransmission, { crate::APS_ACK_TABLE_SIZE }> = aps.age_ack_table();
        }
        assert_eq!(aps.ack_status(lost_handle), None, "retries exhausted");
        assert_eq!(aps.last_ack_handle(), None);
    }

    /// An acknowledged unicast to `destination` from the coordinator.
    #[cfg(feature = "router")]
    fn acknowledged_unicast(destination: ShortAddress) -> DataRequest<'static> {
        DataRequest {
            dst_addr_mode:  ApsAddressMode::Short,
            dst_address:    ApsAddress::Short(destination),
            dst_endpoint:   0x01,
            profile_id:     0x0104,
            cluster_id:     0x0006,
            src_endpoint:   0x01,
            payload:        &[0x01, 0x02],
            tx_options:     ApsTxOptions::new().with_ack_request(true),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        }
    }

    /// A coordinator that has no route to anything.
    #[cfg(feature = "router")]
    fn routeless_coordinator() -> ApsLayer<mock::Mac> {
        let mut aps = aps_node(DeviceType::Coordinator, ShortAddress::COORDINATOR);
        aps.nwk_mut().nib_mut().parent_address = ShortAddress::BROADCAST;
        aps
    }

    /// An ASDU too long for its frame is refused with `ASDU_TOO_LONG` even
    /// when its destination has no route: no Route Request goes on air and
    /// no ACK is awaited for a frame that could never be sent. The longest
    /// ASDU that fits (82 bytes in a NWK-secured unicast) still waits for
    /// the discovery.
    #[test]
    #[cfg(feature = "router")]
    fn an_asdu_too_long_for_its_frame_starts_no_route_discovery() {
        let mut aps = routeless_coordinator();
        let free = aps.ack_slots_free();
        let asdu = [0x5A_u8; 83];
        let request = |payload| DataRequest {
            payload,
            tx_options: ApsTxOptions::new().with_ack_request(true).with_use_nwk_key(true),
            ..acknowledged_unicast(UNROUTED)
        };

        assert_eq!(block_on(aps.apsde_data_request(&request(&asdu))).err(), Some(ApsStatus::AsduTooLong));
        assert!(aps.nwk().mac().tx_history().is_empty(), "no Route Request on air");
        assert!(!aps.nwk().route_discovery_active(UNROUTED));
        assert_eq!(aps.ack_slots_free(), free, "no ACK awaited");

        assert_ok!(block_on(aps.apsde_data_request(&request(&[0x5A; 82]))));
        assert!(aps.nwk().route_discovery_active(UNROUTED), "the frame that fits starts the discovery");
    }

    /// The field failure: an acknowledged unicast to a device without a
    /// route failed at once while the discovery ran. Now it waits for the
    /// route (`ncp-capacity`: in the NWK route wait queue), and its
    /// acknowledgement wait counts from the transmission over the route
    /// found.
    #[test]
    #[cfg(feature = "ncp-capacity")]
    fn an_acknowledged_unicast_waits_for_its_route_and_then_for_its_ack() {
        let mut aps = routeless_coordinator();
        let free = aps.ack_slots_free();
        assert_ok!(block_on(aps.apsde_data_request(&acknowledged_unicast(UNROUTED))), "accepted");
        assert_eq!(aps.ack_slots_free(), free.saturating_sub(1));
        assert!(aps.nwk().holds_frame_for_route(UNROUTED));

        // The discovery takes longer than an ACK window: no retry meanwhile.
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US.saturating_mul(2));
        assert!(aps.age_ack_table().is_empty(), "nothing went out yet");

        assert_ok!(aps.nwk_mut().restore_route(UNROUTED, ShortAddress::new(0x1001), 2));
        block_on(aps.nwk_mut().process_pending_routing());
        assert!(!aps.nwk().holds_frame_for_route(UNROUTED), "sent over the route found");
        let _: heapless::Vec<crate::ApsRetransmission, { crate::APS_ACK_TABLE_SIZE }> = aps.age_ack_table();
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US - 1);
        assert!(aps.age_ack_table().is_empty(), "a full window from the transmission");
        advance_aps_clock(&mut aps, 1);
        assert_eq!(aps.age_ack_table().len(), 1, "then the retry");
    }

    /// A frame whose route is not found in time fails its APS transaction at
    /// once, instead of retrying through further discoveries.
    #[test]
    #[cfg(feature = "ncp-capacity")]
    fn an_acknowledged_unicast_without_a_route_fails_cleanly() {
        use zigbee_nwk::route_wait::ROUTE_WAIT_MAX_US;
        let mut aps = routeless_coordinator();
        let free = aps.ack_slots_free();
        assert_ok!(block_on(aps.apsde_data_request(&acknowledged_unicast(UNROUTED))));
        advance_aps_clock(&mut aps, ROUTE_WAIT_MAX_US);
        block_on(aps.nwk_mut().process_pending_routing());
        assert!(aps.age_ack_table().is_empty(), "no retransmission");
        assert_eq!(aps.ack_slots_free(), free, "the transaction ended");
        assert_eq!(aps.consecutive_ack_failures(), 1, "as a delivery failure");
    }

    /// A frame the NWK layer cannot keep (its route wait queue is full, or a
    /// router image has none) while the discovery for its destination runs
    /// keeps its APS transaction: the acknowledgement wait starts when the
    /// discovery ends, and the retransmission takes the route found.
    #[test]
    #[cfg(feature = "router")]
    fn an_acknowledged_unicast_refused_during_discovery_keeps_its_transaction() {
        use zigbee_nwk::{route_wait::MAX_ROUTE_WAITS, routing::ROUTE_DISCOVERY_TIMEOUT_US};
        let mut aps = routeless_coordinator();
        for offset in (0_u16..).take(MAX_ROUTE_WAITS) {
            let other = ShortAddress::new(0x6000 + offset);
            assert_ok!(block_on(aps.apsde_data_request(&acknowledged_unicast(other))));
        }
        let free = aps.ack_slots_free();
        assert_ok!(block_on(aps.apsde_data_request(&acknowledged_unicast(UNROUTED))), "kept");
        assert!(!aps.nwk().holds_frame_for_route(UNROUTED), "not in the NWK queue");
        assert!(aps.nwk().route_discovery_active(UNROUTED));
        assert_eq!(aps.ack_slots_free(), free.saturating_sub(1), "its APS ACK is waited for");

        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US * 2);
        assert!(aps.age_ack_table().iter().all(|due| due.dst_addr != UNROUTED), "held while the discovery runs");
        assert_ok!(aps.nwk_mut().restore_route(UNROUTED, ShortAddress::new(0x1001), 2));
        advance_aps_clock(&mut aps, ROUTE_DISCOVERY_TIMEOUT_US);
        aps.nwk_mut().tick_router_maintenance(1);
        assert!(!aps.nwk().route_discovery_active(UNROUTED), "the discovery ended");
        let _: heapless::Vec<crate::ApsRetransmission, { crate::APS_ACK_TABLE_SIZE }> = aps.age_ack_table();
        advance_aps_clock(&mut aps, crate::APS_ACK_WAIT_DURATION_US);
        let due = aps.age_ack_table();
        assert!(due.iter().any(|retry| retry.dst_addr == UNROUTED), "retransmitted after the discovery");
    }

    /// With the coordinator NCP's NWK retry queue (`ncp-capacity`), a
    /// unicast that asks for an APS ACK and whose next hop missed it is
    /// accepted: it waits for a NWK retransmission and its APS ACK. One
    /// without an APS ACK keeps the confirm of its first transmission.
    #[test]
    #[cfg(feature = "ncp-capacity")]
    fn an_acknowledged_unicast_waits_for_a_nwk_retransmission() {
        let mut aps = aps_node(DeviceType::Router, LOCAL_SHORT);
        aps.nwk_mut().update_neighbor_address(CHILD_SHORT, CHILD_IEEE);
        let unicast = |ack: bool| DataRequest {
            dst_addr_mode:  ApsAddressMode::Short,
            dst_address:    ApsAddress::Short(CHILD_SHORT),
            dst_endpoint:   0x01,
            profile_id:     0x0104,
            cluster_id:     0x0006,
            src_endpoint:   0x01,
            payload:        &SECURED_PAYLOAD,
            tx_options:     ApsTxOptions::new().with_use_nwk_key(true).with_ack_request(ack),
            radius:         0,
            alias_src_addr: None,
            alias_seq:      None,
        };
        let free = aps.ack_slots_free();

        aps.nwk_mut().mac_mut().set_tx_failures(1);
        assert_ok!(block_on(aps.apsde_data_request(&unicast(true))), "accepted");
        assert_eq!(aps.ack_slots_free(), free.saturating_sub(1), "its APS ACK is waited for");

        aps.nwk_mut().mac_mut().set_tx_failures(1);
        assert!(block_on(aps.apsde_data_request(&unicast(false))).is_err(), "failed at once");
    }
}
