//! MLME and MCPS primitive request/confirm/indication types.
//!
//! These structs map to IEEE 802.15.4 MAC service primitives as required
//! by a Zigbee PRO R22 stack. Each primitive follows the pattern:
//!   - Request:    parameters the upper layer sends DOWN to MAC
//!   - Confirm:    result MAC sends UP after completing the request
//!   - Indication: unsolicited event MAC sends UP (e.g. received frame)

#[cfg(feature = "rx-rssi")]
use crate::RSSI_UNKNOWN_DBM;
use crate::{MacError, pib::PibPayload};
use heapless::Vec;
use zigbee_types::{ChannelMask, IeeeAddress, MacAddress, PanId, ShortAddress};

/// Capability Information bit 7: the device wants a short address.
const CAPABILITY_ALLOCATE_ADDRESS: u8 = 0x80;
/// Capability Information bit 1: the device is an FFD.
const CAPABILITY_FFD: u8 = 0x02;
/// Capability Information bit 2: the device is mains-powered.
const CAPABILITY_MAINS_POWERED: u8 = 0x04;
/// Capability Information bit 3: the receiver is on when idle.
const CAPABILITY_RX_ON_WHEN_IDLE: u8 = 0x08;
/// Capability Information bit 6: the device can do MAC-level security.
const CAPABILITY_SECURITY: u8 = 0x40;
/// Maximum number of pending short or extended addresses encodable in one
/// IEEE 802.15.4 beacon Pending Address Specification field.
pub const MAX_BEACON_PENDING_ADDRESSES: usize = 7;
/// Capacity of an [`EdList`].
pub const MAX_ED_VALUES: usize = 16;
/// Maximum MAC payload size (127 - MHR overhead ≈ 102 bytes typical).
pub const MAX_MAC_PAYLOAD: usize = 127;
/// Capacity of a [`PanDescriptorList`].
pub const MAX_PAN_DESCRIPTORS: usize = 16;

/// Address mode (how source/destination are encoded).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum AddressMode {
    /// 64-bit extended address.
    Extended = 0x03,
    /// No address.
    None     = 0x00,
    /// 16-bit short address.
    Short    = 0x02,
}

/// Association status returned by coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum AssociationStatus {
    /// The PAN has no room for another device.
    PanAtCapacity   = 0x01,
    /// The coordinator denied the association.
    PanAccessDenied = 0x02,
    /// The device is associated.
    Success         = 0x00,
}

/// Pending short addresses of a beacon.
pub type BeaconPendingShortList = Vec<ShortAddress, MAX_BEACON_PENDING_ADDRESSES>;

/// Pending extended addresses of a beacon.
pub type BeaconPendingExtendedList = Vec<IeeeAddress, MAX_BEACON_PENDING_ADDRESSES>;

/// Device capability info (sent in Association Request).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    clippy::struct_excessive_bools,
    reason = "zigbee-nwk, zigbee-aps, zigbee-runtime and kufuchs1/pmg24_rust build and read it field by field; a \
              constructor belongs to the integration step"
)]
pub struct CapabilityInfo {
    /// Device wants a short address from coordinator.
    pub allocate_address: bool,
    /// Device is an FFD (Full Function Device).
    pub device_type_ffd:  bool,
    /// Device is mains-powered.
    pub mains_powered:    bool,
    /// RX is on when idle (not sleepy).
    pub rx_on_when_idle:  bool,
    /// Device can do MAC-level security.
    pub security_capable: bool,
}

impl CapabilityInfo {
    /// The capabilities of a Capability Information octet.
    #[inline]
    #[must_use = "the capabilities are only decoded"]
    pub const fn from_byte(byte: u8) -> Self {
        Self {
            allocate_address: byte & CAPABILITY_ALLOCATE_ADDRESS != 0,
            device_type_ffd:  byte & CAPABILITY_FFD != 0,
            mains_powered:    byte & CAPABILITY_MAINS_POWERED != 0,
            rx_on_when_idle:  byte & CAPABILITY_RX_ON_WHEN_IDLE != 0,
            security_capable: byte & CAPABILITY_SECURITY != 0,
        }
    }

    /// The Capability Information octet of these capabilities.
    #[inline]
    #[must_use = "the octet is only encoded"]
    pub const fn to_byte(self) -> u8 {
        let mut byte = 0;
        if self.device_type_ffd {
            byte |= CAPABILITY_FFD;
        }
        if self.mains_powered {
            byte |= CAPABILITY_MAINS_POWERED;
        }
        if self.rx_on_when_idle {
            byte |= CAPABILITY_RX_ON_WHEN_IDLE;
        }
        if self.security_capable {
            byte |= CAPABILITY_SECURITY;
        }
        if self.allocate_address {
            byte |= CAPABILITY_ALLOCATE_ADDRESS;
        }
        byte
    }
}

/// Disassociation reason codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum DisassociateReason {
    /// Coordinator wishes device to leave.
    CoordinatorLeave = 0x01,
    /// Device wishes to leave.
    DeviceLeave      = 0x02,
}

/// Fixed-capacity list of ED values.
pub type EdList = Vec<EdValue, MAX_ED_VALUES>;

/// Energy Detection result for a single channel.
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, router-app and kufuchs1/pmg24_rust build it with a struct literal; a constructor \
              belongs to the integration step"
)]
pub struct EdValue {
    /// The measured channel.
    pub channel: u8,
    /// Energy level (0-255, higher = more noise).
    pub energy:  u8,
}

/// Received MAC frame data (fixed buffer, no heap).
#[derive(Debug, Default)]
pub struct MacFrame {
    /// The received MAC payload.
    bytes:        Vec<u8, MAX_MAC_PAYLOAD>,
    /// MAC sequence number: the unsecured-GPDF replay counter (GP A.3.6.1.3).
    #[cfg(feature = "green-power")]
    mac_sequence: u8 = 0,
    /// Received signal strength in dBm (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    rssi_dbm:     i8 = RSSI_UNKNOWN_DBM,
    /// End-of-frame receive time (`timed-tx`), see `PhyRxFrame::rx_end_us`.
    #[cfg(feature = "timed-tx")]
    rx_end_us:    u32 = 0,
}

impl MacFrame {
    /// The received MAC payload.
    #[inline]
    #[must_use = "the payload is only read"]
    pub fn as_slice(&self) -> &[u8] { &self.bytes }

    /// A frame holding `data`, or `None` when `data` is longer than
    /// [`MAX_MAC_PAYLOAD`].
    #[inline]
    #[must_use = "the frame is only built"]
    pub fn from_slice(data: &[u8]) -> Option<Self> { Vec::from_slice(data).ok().map(|bytes| Self { bytes, .. }) }

    /// Whether the frame holds no byte.
    #[inline]
    #[must_use = "the length is only read"]
    pub const fn is_empty(&self) -> bool { self.bytes.is_empty() }

    /// Number of payload bytes.
    #[inline]
    #[must_use = "the length is only read"]
    pub const fn len(&self) -> usize { self.bytes.len() }

    /// MAC sequence number of the received frame (0 when not recorded).
    #[cfg(feature = "green-power")]
    #[inline]
    #[must_use = "the sequence number is only read"]
    pub const fn mac_sequence(&self) -> u8 { self.mac_sequence }

    /// An empty frame.
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn new() -> Self { Self { bytes: Vec::new(), .. } }

    /// RSSI of the received frame in dBm (last hop), or
    /// [`crate::RSSI_UNKNOWN_DBM`] when the PHY does not measure it
    /// (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    #[inline]
    #[must_use = "the RSSI is only read"]
    pub const fn rssi_dbm(&self) -> i8 { self.rssi_dbm }

    /// [`crate::PlatformServices::monotonic_micros`] at the end of the
    /// received frame; 0 when not time-stamped (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the time is only read"]
    pub const fn rx_end_us(&self) -> u32 { self.rx_end_us }

    /// Record the RSSI of a received frame (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    pub(crate) const fn set_rssi_dbm(&mut self, rssi_dbm: i8) { self.rssi_dbm = rssi_dbm; }

    /// Record the MAC sequence number of the received frame.
    #[cfg(feature = "green-power")]
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn with_mac_sequence(mut self, sequence: u8) -> Self {
        self.mac_sequence = sequence;
        self
    }

    /// Record the RSSI of the received frame (`rx-rssi`).
    #[cfg(feature = "rx-rssi")]
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn with_rssi_dbm(mut self, rssi_dbm: i8) -> Self {
        self.rssi_dbm = rssi_dbm;
        self
    }

    /// Record the end-of-frame receive time (`timed-tx`).
    #[cfg(feature = "timed-tx")]
    #[inline]
    #[must_use = "the frame is only built"]
    pub const fn with_rx_end_us(mut self, rx_end_us: u32) -> Self {
        self.rx_end_us = rx_end_us;
        self
    }
}

/// MAC management/command event delivered independently of MCPS data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime matches every event; the wildcard arm belongs to the integration step"
)]
pub enum MacCommandEvent {
    /// An Association Request command arrived.
    AssociationRequest(MlmeAssociateIndication),
    /// A deferred Association Response transaction completed.
    AssociationResponseDelivery(MlmeAssociateResponseDelivery),
    /// A Beacon Request command arrived.
    BeaconRequest(MlmeBeaconRequestIndication),
    /// A Data Request command (a poll) arrived.
    DataRequest(MlmeDataRequestIndication),
    /// An Orphan Notification command arrived.
    OrphanNotification(MlmeOrphanIndication),
}

/// MCPS-DATA.confirm — transmit result.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct McpsDataConfirm {
    /// Handle of the confirmed request.
    pub msdu_handle: u8,
    /// Transmission time, where the MAC records it.
    pub timestamp:   Option<u32>,
}

impl McpsDataConfirm {
    /// The confirm of the request `msdu_handle`, without timestamp.
    #[inline]
    #[must_use = "the confirm is only built"]
    pub const fn new(msdu_handle: u8) -> Self { Self { msdu_handle, timestamp: None } }
}

/// MCPS-DATA.indication — received frame.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk, zigbee-bdb, zigbee-runtime, router-app and kufuchs1/pmg24_rust build it with a struct \
              literal; a constructor belongs to the integration step"
)]
pub struct McpsDataIndication {
    /// Destination address of the frame.
    pub dst_address:  MacAddress,
    /// Link quality of the frame, `0..=255`.
    pub lqi:          u8,
    /// The MAC payload.
    pub payload:      MacFrame,
    /// Whether MAC security was enabled on the frame.
    pub security_use: bool,
    /// Source address of the frame.
    pub src_address:  MacAddress,
}

/// MCPS-DATA.request — transmit a MAC frame.
#[derive(Debug)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk, zigbee-bdb and zigbee-tests build it with a struct literal; a constructor belongs to the \
              integration step"
)]
pub struct McpsDataRequest<'payload> {
    /// Destination address.
    pub dst_address:   MacAddress,
    /// Handle the confirm carries back.
    pub msdu_handle:   u8,
    /// The MAC payload.
    pub payload:       &'payload [u8],
    /// Source addressing mode.
    pub src_addr_mode: AddressMode,
    /// Transmit options.
    pub tx_options:    TxOptions,
}

/// MLME-ASSOCIATE.confirm — result of association attempt.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-bdb, zigbee-runtime, router-app and zigbee-tests build it with a struct literal; a constructor \
              belongs to the integration step"
)]
pub struct MlmeAssociateConfirm {
    /// Short address assigned by coordinator (0xFFFF/0xFFFE on failure).
    pub short_address: ShortAddress,
    /// The coordinator's answer.
    pub status:        AssociationStatus,
}

/// MLME-ASSOCIATE.indication — coordinator received association request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and kufuchs1/pmg24_rust build it with a struct literal; a constructor belongs to the \
              integration step"
)]
pub struct MlmeAssociateIndication {
    /// The requesting device's capabilities.
    pub capability_info:     CapabilityInfo,
    /// Address of the coordinator/router targeted by the request.
    pub coordinator_address: MacAddress,
    /// Extended address of the requesting device.
    pub device_address:      IeeeAddress,
    /// Link quality of the command, `0..=255`.
    pub lqi:                 u8,
    /// Whether MAC security was enabled on the received command.
    pub security_use:        bool,
}

/// MLME-ASSOCIATE.request parameters.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk and zigbee-tests build it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeAssociateRequest {
    /// Our capability information.
    pub capability_info: CapabilityInfo,
    /// Channel to associate on.
    pub channel:         u8,
    /// Coordinator address.
    pub coord_address:   MacAddress,
}

/// MLME-ASSOCIATE.response — coordinator's reply to association request.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeAssociateResponse {
    /// Extended address of the requesting device.
    pub device_address: IeeeAddress,
    /// Short address to assign (or 0xFFFE to deny).
    pub short_address:  ShortAddress,
    /// The answer to the request.
    pub status:         AssociationStatus,
}

/// Completion of a deferred MLME-ASSOCIATE.response transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeAssociateResponseDelivery {
    /// Extended address of the device the response was for.
    pub device_address: IeeeAddress,
    /// `Ok(())` means the Association Response was acknowledged over the air.
    pub result:         Result<(), MacError>,
    /// The short address the response assigned.
    pub short_address:  ShortAddress,
    /// The answer the response carried.
    pub status:         AssociationStatus,
}

/// A coordinator/router received a Beacon Request command.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeBeaconRequestIndication {
    /// Broadcast destination carried by the request.
    pub destination_address: MacAddress,
    /// Link quality of the command, `0..=255`.
    pub lqi:                 u8,
    /// Whether MAC security was enabled on the received command.
    pub security_use:        bool,
}

/// Parameters for an on-demand beacon response in Zigbee non-beacon mode.
///
/// Beacon/superframe orders are fixed to 15, the GTS specification is empty,
/// and the bounded pending-address lists are encoded in the MAC beacon.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MlmeBeaconResponse {
    /// Association Permit bit of the superframe specification.
    pub association_permit:         bool,
    /// The NWK beacon payload.
    pub beacon_payload:             PibPayload,
    /// PAN Coordinator bit of the superframe specification.
    pub pan_coordinator:            bool,
    /// Extended addresses with pending data.
    pub pending_extended_addresses: BeaconPendingExtendedList,
    /// Short addresses with pending data.
    pub pending_short_addresses:    BeaconPendingShortList,
}

impl MlmeBeaconResponse {
    /// A response carrying `beacon_payload`, with no bit set and no pending
    /// address.
    #[inline]
    #[must_use = "the response is only built"]
    pub const fn new(beacon_payload: PibPayload) -> Self {
        Self {
            association_permit: false,
            beacon_payload,
            pan_coordinator: false,
            pending_extended_addresses: BeaconPendingExtendedList::new(),
            pending_short_addresses: BeaconPendingShortList::new(),
        }
    }
}

/// A coordinator/router received a Data Request command.
///
/// `source_address` is deliberately a full [`MacAddress`]: associated
/// children normally poll with a short address, while a device waiting for
/// its Association Response polls with its extended address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime, router-app and kufuchs1/pmg24_rust build it with a struct literal; a constructor \
              belongs to the integration step"
)]
pub struct MlmeDataRequestIndication {
    /// Frame Pending of the ACK to this poll as the MAC knows it exactly:
    /// `Some(false)` FP = 0, `Some(true)` FP = 1, `None` when not reported
    /// exactly. Known for every poll on the software ACK path; with
    /// `hardware_auto_ack`, as far as the PHY's
    /// [`crate::RadioPhy::POLL_ACK_REPORT`] makes its marks exact. It is the
    /// decision the parent built the ACK with, whether or not that ACK got
    /// on air (the child repeats an unacknowledged poll).
    pub ack_frame_pending: Option<bool>,
    /// The ACK to this Data Request carried Frame Pending = 0, so the child
    /// turned its receiver off (IEEE 802.15.4-2015 6.7.3): the parent must
    /// not answer this poll with data, even data queued after the ACK was
    /// sent; it stays queued, Frame Pending armed, for the next poll. Set
    /// for every poll by the software ACK path and by `hardware_auto_ack`
    /// PHYs that report their decision per frame
    /// ([`crate::PhyRxFrame::acked_without_frame_pending`]); `false` when the
    /// ACK carried Frame Pending = 1 or the backend does not report it.
    pub acked_without_frame_pending: bool,
    /// Destination address of the command.
    pub destination_address: MacAddress,
    /// Link quality of the command, `0..=255`.
    pub lqi: u8,
    /// Whether MAC security was enabled on the received command.
    pub security_use: bool,
    /// Source address of the polling device.
    pub source_address: MacAddress,
}

/// MLME-DISASSOCIATE.request.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeDisassociateRequest {
    /// The device to disassociate.
    pub device_address: MacAddress,
    /// Why it leaves.
    pub reason:         DisassociateReason,
    /// If true, send via indirect transmission.
    pub tx_indirect:    bool,
}

/// A coordinator/router received an Orphan Notification command.
///
/// The command carries no payload beyond the orphan's extended address, which
/// is the only identity a parent may use to decide whether the device is its
/// child (R22 §3.6.1.4.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeOrphanIndication {
    /// Broadcast destination carried by the notification.
    pub destination_address: MacAddress,
    /// Link quality of the command, `0..=255`.
    pub lqi:                 u8,
    /// Extended address of the orphaned device.
    pub orphan_address:      IeeeAddress,
    /// Whether MAC security was enabled on the received command.
    pub security_use:        bool,
}

/// MLME-ORPHAN.response — a parent's answer to an orphan notification.
///
/// `associated_member == false` terminates the procedure without transmitting
/// anything (R22 §3.6.1.4.3.2: "the procedure shall be terminated without
/// indication to the higher layer"); it exists so a backend can distinguish an
/// explicit "not my child" decision from a dropped event.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds it with a struct literal; a constructor belongs to the integration step"
)]
pub struct MlmeOrphanResponse {
    /// Whether the orphan is a child of this device.
    pub associated_member: bool,
    /// Extended address of the orphaned device.
    pub orphan_address:    IeeeAddress,
    /// Network address this parent already holds for the orphan; sent in the
    /// Coordinator Realignment `Short Address` field.
    pub short_address:     ShortAddress,
}

/// MLME-SCAN.confirm — result of a scan operation.
#[derive(Debug)]
#[non_exhaustive]
pub struct MlmeScanConfirm {
    /// Energy measurements (ED scan) — one per scanned channel.
    pub energy_list:     EdList,
    /// Discovered PANs (Active/Passive scan) — max 27 entries.
    pub pan_descriptors: PanDescriptorList,
    /// The scan performed.
    pub scan_type:       ScanType,
}

impl MlmeScanConfirm {
    /// The confirm of an ED scan with the energy of each channel.
    #[inline]
    #[must_use = "the confirm is only built"]
    pub const fn energy(energy_list: EdList) -> Self {
        Self { energy_list, pan_descriptors: PanDescriptorList::new(), scan_type: ScanType::Ed }
    }

    /// The confirm of a `scan_type` scan that found `pan_descriptors`.
    #[inline]
    #[must_use = "the confirm is only built"]
    pub const fn pans(scan_type: ScanType, pan_descriptors: PanDescriptorList) -> Self {
        Self { energy_list: EdList::new(), pan_descriptors, scan_type }
    }
}

/// MLME-SCAN.request parameters.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk, zigbee-tests and kufuchs1/pmg24_rust build it with a struct literal; a constructor belongs \
              to the integration step"
)]
pub struct MlmeScanRequest {
    /// Bitmask of channels to scan (bits 11-26 for 2.4 GHz).
    pub channel_mask:  ChannelMask,
    /// Scan duration exponent: scan time = aBaseSuperframeDuration ×
    /// (2^n + 1). Range 0-14. Typical: 3 (~138 ms/ch) for fast, 5
    /// (~530 ms/ch) for thorough.
    pub scan_duration: u8,
    /// The scan to perform.
    pub scan_type:     ScanType,
}

/// MLME-START.request — start or configure a PAN.
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-nwk and zigbee-runtime build it with a struct literal; a constructor belongs to the integration \
              step"
)]
pub struct MlmeStartRequest {
    /// Whether to accept battery life extension.
    pub battery_life_ext: bool,
    /// `macBeaconOrder` (15: non-beacon mode).
    pub beacon_order:     u8,
    /// The channel to start on.
    pub channel:          u8,
    /// True if this device is the PAN coordinator.
    pub pan_coordinator:  bool,
    /// The PAN ID to start.
    pub pan_id:           PanId,
    /// `macSuperframeOrder` (15: non-beacon mode).
    pub superframe_order: u8,
}

/// Descriptor for a discovered PAN (from beacon).
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-bdb, zigbee-runtime, router-app, zigbee-tests and kufuchs1/pmg24_rust build it with a struct \
              literal; a constructor belongs to the integration step"
)]
pub struct PanDescriptor {
    /// Channel on which the beacon was received.
    pub channel:         u8,
    /// Coordinator address (short or extended).
    pub coord_address:   MacAddress,
    /// IEEE 802.15.4 Link Quality Indicator, normalized to `0..=255` (larger
    /// is better).
    ///
    /// NWK link cost (R22 §3.6.3.1) and rejoin parent selection are derived
    /// from this value, so backends must normalize a raw hardware reading
    /// before it reaches here; see [`crate::lqi`].
    pub lqi:             u8,
    /// Whether the beacon had security enabled.
    pub security_use:    bool,
    /// Superframe specification from the beacon.
    pub superframe_spec: SuperframeSpec,
    /// Zigbee-specific beacon payload.
    pub zigbee_beacon:   ZigbeeBeaconPayload,
}

/// Fixed-capacity list of PAN descriptors (no heap allocation).
pub type PanDescriptorList = Vec<PanDescriptor, MAX_PAN_DESCRIPTORS>;

/// Type of MAC scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ScanType {
    /// Active — send beacon requests, collect responses.
    Active  = 0x01,
    /// Energy Detection — measure noise on each channel.
    Ed      = 0x00,
    /// Orphan — search for coordinator after losing sync.
    Orphan  = 0x03,
    /// Passive — listen for beacons without transmitting.
    Passive = 0x02,
}

/// IEEE 802.15.4 Superframe Specification (decoded from 16-bit field).
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-bdb, zigbee-runtime, router-app, zigbee-tests and kufuchs1/pmg24_rust build it with a struct \
              literal; a constructor belongs to the integration step"
)]
pub struct SuperframeSpec {
    /// Association Permit (bit 15).
    pub association_permit: bool,
    /// Battery Life Extension (bit 12).
    pub battery_life_ext:   bool,
    /// Beacon Order (bits 0-3).
    pub beacon_order:       u8,
    /// Final CAP Slot (bits 8-11).
    pub final_cap_slot:     u8,
    /// PAN Coordinator (bit 14).
    pub pan_coordinator:    bool,
    /// Superframe Order (bits 4-7).
    pub superframe_order:   u8,
}

impl SuperframeSpec {
    /// The fields of the 16-bit Superframe Specification `raw`.
    #[inline]
    #[must_use = "the specification is only decoded"]
    pub const fn from_raw(raw: u16) -> Self {
        Self {
            association_permit: raw & 0x8000 != 0,
            battery_life_ext:   raw & 0x1000 != 0,
            beacon_order:       (raw & 0x000F).truncate(),
            final_cap_slot:     (raw.unbounded_shr(8) & 0x000F).truncate(),
            pan_coordinator:    raw & 0x4000 != 0,
            superframe_order:   (raw.unbounded_shr(4) & 0x000F).truncate(),
        }
    }
}

/// Transmit options for MCPS-DATA.
#[derive(Debug, Clone, Copy, Default)]
#[expect(
    clippy::exhaustive_structs,
    clippy::struct_excessive_bools,
    reason = "zigbee-nwk, zigbee-gp and kufuchs1/pmg24_rust build it field by field; a constructor belongs to the \
              integration step"
)]
pub struct TxOptions {
    /// Request MAC-level acknowledgement.
    pub ack_tx:           bool,
    /// Advertise that another indirect transaction remains queued.
    pub frame_pending:    bool,
    /// Use indirect transmission (coordinator → sleepy device).
    pub indirect:         bool,
    /// Apply MAC-level security.
    pub security_enabled: bool,
}

/// Zigbee beacon payload (appended after IEEE 802.15.4 beacon).
#[derive(Debug, Clone)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-bdb, zigbee-runtime, router-app, zigbee-tests and kufuchs1/pmg24_rust build it with a struct \
              literal; a constructor belongs to the integration step"
)]
pub struct ZigbeeBeaconPayload {
    /// Device depth in network tree.
    pub device_depth:        u8,
    /// End device capacity available.
    pub end_device_capacity: bool,
    /// Extended PAN ID (64-bit).
    pub extended_pan_id:     IeeeAddress,
    /// Must be 0x00 for Zigbee.
    pub protocol_id:         u8,
    /// Protocol version.
    pub protocol_version:    u8,
    /// Router capacity available.
    pub router_capacity:     bool,
    /// Stack profile (1 = `ZigBee`, 2 = `ZigBee` PRO).
    pub stack_profile:       u8,
    /// TX offset (24-bit, for beacon scheduling).
    pub tx_offset:           [u8; 3],
    /// Network update ID.
    pub update_id:           u8,
}

/// The MLME-START.request outcome for a backend that does **not** implement the
/// sealed [`ParentMacDriver`](crate::ParentMacDriver) parent primitives.
///
/// Starting a PAN — as coordinator or as router — is an assertion that the
/// device will answer Beacon Requests, admit children and deliver indirect
/// transactions. A backend that retains the `Unsupported`/`NoData`
/// [`MacDriver`](crate::MacDriver) defaults for those primitives can do none of
/// that, so it must fail explicitly instead of returning `Ok(())` after merely
/// retuning its channel and PAN ID: a silent success makes the NWK layer
/// believe a router started, which is exactly the dishonest capability claim
/// the `ParentMacDriver` seal exists to prevent.
///
/// When a backend gains real parent primitives (and therefore
/// `ParentMacDriver`), replace the call with [`validate_router_start`] plus
/// the platform's own radio configuration.
///
/// # Errors
///
/// Always: malformed requests are still reported as
/// [`MacError::InvalidParameter`] so a caller can distinguish a programming
/// error from a missing capability, every other request as
/// [`MacError::Unsupported`].
#[inline]
pub fn start_requires_parent_capability(req: &MlmeStartRequest) -> Result<(), MacError> {
    validate_router_start(req)?;
    Err(MacError::Unsupported)
}

/// MLME-START validation for a parent-capable soft MAC.
///
/// Without the `pan-coordinator` feature this is exactly
/// [`validate_router_start`]. With it, a PAN-coordinator start is accepted
/// too: a Zigbee coordinator differs from a router at the MAC only in the
/// PAN Coordinator beacon bit (supplied by the NWK beacon response) and its
/// fixed short address `0x0000`, which must already be programmed.
#[inline]
pub(crate) fn validate_parent_start(req: &MlmeStartRequest, short_address: ShortAddress) -> Result<(), MacError> {
    if cfg!(feature = "pan-coordinator") && req.pan_coordinator {
        if short_address.0 != 0x0000 {
            return Err(MacError::InvalidParameter);
        }
        return validate_router_start(&MlmeStartRequest { pan_coordinator: false, ..*req });
    }
    validate_router_start(req)
}

/// Validate an MLME-START.request that a **parent-capable** backend is willing
/// to honour as a Zigbee non-beacon *router* start.
///
/// Zigbee PRO R22 operates exclusively in non-beacon mode, so the only start a
/// router accepts has `beacon_order == superframe_order == 15` and
/// `pan_coordinator == false`. A PAN-coordinator start is a *separate*
/// capability ([`MacCapabilities::coordinator`](crate::MacCapabilities)) that no
/// in-tree backend implements yet, so it is rejected here rather than silently
/// treated as a router start.
///
/// Shared by every backend that accepts MLME-START so the accepted parameter
/// shape is identical across platforms and host-testable in one place.
///
/// # Errors
///
/// - [`MacError::Unsupported`] — a PAN-coordinator start, or beacon mode.
/// - [`MacError::InvalidParameter`] — channel outside the 2.4 GHz O-QPSK page-0
///   range 11..=26, or the broadcast PAN ID `0xFFFF`.
#[inline]
pub fn validate_router_start(req: &MlmeStartRequest) -> Result<(), MacError> {
    if req.pan_coordinator {
        return Err(MacError::Unsupported);
    }
    if req.beacon_order != 15 || req.superframe_order != 15 {
        return Err(MacError::Unsupported);
    }
    if !(11..=26).contains(&req.channel) {
        return Err(MacError::InvalidParameter);
    }
    if req.pan_id.0 == 0xFFFF {
        return Err(MacError::InvalidParameter);
    }
    Ok(())
}

#[cfg(test)]
mod start_validation_tests {
    use super::*;

    const fn router_start() -> MlmeStartRequest {
        MlmeStartRequest {
            battery_life_ext: false,
            beacon_order:     15,
            channel:          15,
            pan_coordinator:  false,
            pan_id:           PanId(0x1A62),
            superframe_order: 15,
        }
    }

    #[test]
    fn well_formed_router_start_is_accepted() {
        assert_eq!(validate_router_start(&router_start()), Ok(()));
    }

    #[test]
    fn pan_coordinator_start_is_unsupported() {
        let req = MlmeStartRequest { pan_coordinator: true, ..router_start() };
        assert_eq!(validate_router_start(&req), Err(MacError::Unsupported));
    }

    #[test]
    fn beacon_mode_start_is_unsupported() {
        let beacon_order = MlmeStartRequest { beacon_order: 8, ..router_start() };
        assert_eq!(validate_router_start(&beacon_order), Err(MacError::Unsupported));

        let superframe_order = MlmeStartRequest { superframe_order: 8, ..router_start() };
        assert_eq!(validate_router_start(&superframe_order), Err(MacError::Unsupported));
    }

    #[test]
    fn channel_outside_page_zero_is_invalid() {
        for channel in [0_u8, 10, 27, 255] {
            let req = MlmeStartRequest { channel, ..router_start() };
            assert_eq!(
                validate_router_start(&req),
                Err(MacError::InvalidParameter),
                "channel {channel} must be rejected"
            );
        }
        for channel in 11..=26_u8 {
            let req = MlmeStartRequest { channel, ..router_start() };
            assert_eq!(validate_router_start(&req), Ok(()));
        }
    }

    #[test]
    fn broadcast_pan_id_is_invalid() {
        let req = MlmeStartRequest { pan_id: PanId(0xFFFF), ..router_start() };
        assert_eq!(validate_router_start(&req), Err(MacError::InvalidParameter));
    }

    // ── Non-parent backends ──────────────────────────────────────

    #[test]
    fn non_parent_backend_never_starts_a_pan() {
        // Even a perfectly well-formed router start must fail: the backend
        // cannot answer Beacon Requests or serve children.
        assert_eq!(start_requires_parent_capability(&router_start()), Err(MacError::Unsupported));
    }

    #[test]
    fn non_parent_backend_rejects_coordinator_start() {
        let req = MlmeStartRequest { pan_coordinator: true, ..router_start() };
        assert_eq!(start_requires_parent_capability(&req), Err(MacError::Unsupported));
    }

    #[test]
    fn non_parent_backend_reports_malformed_requests_distinctly() {
        // A missing capability and a programming error must stay
        // distinguishable at the call site.
        let req = MlmeStartRequest { channel: 99, ..router_start() };
        assert_eq!(start_requires_parent_capability(&req), Err(MacError::InvalidParameter));
    }

    // ── Parent backends ──────────────────────────────────────────

    /// A router start of a parent MAC is the plain router start.
    #[test]
    fn parent_router_start_is_the_router_start() {
        assert_eq!(validate_parent_start(&router_start(), ShortAddress(1)), Ok(()));
        let req = MlmeStartRequest { channel: 27, ..router_start() };
        assert_eq!(validate_parent_start(&req, ShortAddress(1)), Err(MacError::InvalidParameter));
    }

    #[cfg(feature = "pan-coordinator")]
    #[test]
    fn coordinator_start_requires_short_address_zero() {
        let coordinator = MlmeStartRequest { pan_coordinator: true, ..router_start() };
        assert_eq!(validate_parent_start(&coordinator, ShortAddress(0)), Ok(()));
        assert_eq!(validate_parent_start(&coordinator, ShortAddress(1)), Err(MacError::InvalidParameter));
        let beacon = MlmeStartRequest { beacon_order: 14, ..coordinator };
        assert_eq!(validate_parent_start(&beacon, ShortAddress(0)), Err(MacError::Unsupported));
    }

    /// Without `pan-coordinator` a parent MAC starts no PAN as coordinator.
    #[cfg(not(feature = "pan-coordinator"))]
    #[test]
    fn coordinator_start_needs_the_feature() {
        let coordinator = MlmeStartRequest { pan_coordinator: true, ..router_start() };
        assert_eq!(validate_parent_start(&coordinator, ShortAddress(0)), Err(MacError::Unsupported));
    }

    #[test]
    fn capability_information_round_trips() {
        let router = CapabilityInfo {
            allocate_address: true,
            device_type_ffd:  true,
            mains_powered:    true,
            rx_on_when_idle:  true,
            security_capable: false,
        };
        assert_eq!(router.to_byte(), 0x8E);
        assert_eq!(CapabilityInfo::from_byte(0x8E), router);
        assert_eq!(CapabilityInfo::from_byte(0xCE).to_byte(), 0xCE);
        assert_eq!(CapabilityInfo::from_byte(0x00), CapabilityInfo::default());
    }

    #[test]
    fn superframe_specification_is_decoded() {
        let spec = SuperframeSpec::from_raw(0xCF8F);
        assert_eq!(
            (spec.beacon_order, spec.superframe_order, spec.final_cap_slot),
            (15, 8, 15),
            "orders and final CAP slot"
        );
        assert!(spec.association_permit && spec.pan_coordinator && !spec.battery_life_ext);
    }
}

#[cfg(test)]
mod parent_capability_tests {
    use crate::{MacCapabilities, TxPower};

    /// Every in-tree non-parent backend routes its descriptor through
    /// `MacCapabilities::non_parent`. Exercising the exact argument sets used
    /// by nRF, ESP32, EFR32MG1, EFR32MG21, BL702, CC2340 and `PHY62x2` pins the
    /// invariant for all of them: a backend that keeps the `MacDriver`
    /// parent-primitive defaults can never advertise a routing or
    /// coordinating capability.
    #[test]
    fn non_parent_backends_never_claim_router_or_coordinator() {
        let backends = [
            ("nrf", 102_u16, TxPower(-20), TxPower(8)),
            ("esp", 102, TxPower(-24), TxPower(21)),
            ("efr32", 102, TxPower(-20), TxPower(19)),
            ("efr32s2", 102, TxPower(-20), TxPower(19)),
            ("bl702", 102, TxPower(-21), TxPower(14)),
            ("cc2340", 116, TxPower(-20), TxPower(8)),
            ("phy6222", 102, TxPower(0), TxPower(10)),
        ];

        for (name, payload, min, max) in backends {
            let capabilities = MacCapabilities::non_parent(payload, min, max);
            assert!(!capabilities.router, "{name} must not advertise router capability without ParentMacDriver");
            assert!(
                !capabilities.coordinator,
                "{name} must not advertise coordinator capability without ParentMacDriver"
            );
            assert!(!capabilities.hardware_security, "{name} performs Zigbee CCM* in the Rust stack");
            assert_eq!(capabilities.max_payload, payload);
            assert_eq!(capabilities.tx_power_min.0, min.0);
            assert_eq!(capabilities.tx_power_max.0, max.0);
        }
    }

    /// The runtime arms parent servicing from `capabilities().router` and
    /// `zigbee-bdb` gates network formation on `.coordinator`, so a genuine
    /// parent backend must still be able to claim both. This guards against
    /// "fix" attempts that force every backend to `false`.
    #[cfg(feature = "mock")]
    #[test]
    fn a_sealed_parent_backend_can_still_claim_parent_capability() {
        use crate::{ParentMacDriver, mock::MockMac};

        // Only type-checks because `MockMac` implements the sealed trait.
        fn requires_parent_mac<M>(mac: &M) -> MacCapabilities
        where
            M: ParentMacDriver,
        {
            mac.capabilities()
        }

        let mac = MockMac::new([0x11; 8]);
        let capabilities = requires_parent_mac(&mac);
        assert!(capabilities.router);
        assert!(capabilities.coordinator);
    }
}
