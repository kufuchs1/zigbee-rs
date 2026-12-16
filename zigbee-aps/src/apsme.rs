//! APSME — APS Management Entity.
//!
//! Provides management services for the APS layer (Zigbee spec 2.2.6):
//! - Key management: TRANSPORT-KEY, UPDATE-DEVICE, REMOVE-DEVICE, REQUEST-KEY,
//!   SWITCH-KEY, VERIFY-KEY, CONFIRM-KEY
//! - Binding: BIND / UNBIND
//! - Group management: ADD-GROUP / REMOVE-GROUP / REMOVE-ALL-GROUPS
//! - Attribute access: GET / SET

use crate::{
    ApsLayer,
    ApsStatus,
    aib::Attribute,
    binding,
    security::{ApsKeyType, ApsLinkKeyEntry, derive_verify_key_hash_with},
};
use zigbee_mac::MacDriver;
use zigbee_types::{IeeeAddress, ShortAddress};

/// The IEEE address that stands for every device of the network: a key
/// command addressed to it is broadcast.
const BROADCAST_IEEE: IeeeAddress = [0xFF; 8];

/// Key type octet of a Transport-Key or Verify-Key command carrying a Trust
/// Center link key (R22 Table 4-11).
const KEY_TYPE_TRUST_CENTER_LINK: u8 = 0x04;

// ════════════════════════════════════════════════════════════════
// Key Management Primitives
// ════════════════════════════════════════════════════════════════

/// Durably reserved outgoing APS frame-counter range for a new link key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApsFrameCounterReservation {
    /// First frame counter of the range, the next one the key uses.
    current: u32,
    /// Exclusive end of the range.
    limit:   u32,
}

impl ApsFrameCounterReservation {
    /// First frame counter of the range, the next one the key uses.
    #[inline]
    #[must_use = "the reservation is only read"]
    pub const fn current(self) -> u32 { self.current }

    /// Exclusive end of the range.
    #[inline]
    #[must_use = "the reservation is only read"]
    pub const fn limit(self) -> u32 { self.limit }

    /// Create a non-empty `[current, limit)` reservation.
    #[inline]
    #[must_use = "the reservation is only built"]
    pub const fn new(current: u32, limit: u32) -> Option<Self> {
        if current < limit { Some(Self { current, limit }) } else { None }
    }
}

/// APSME-TRANSPORT-KEY.request — distribute a key to a device.
#[derive(Debug)]
#[non_exhaustive]
pub struct TransportKeyRequest {
    /// Destination IEEE address.
    pub dst_address: IeeeAddress,
    /// The key material (128-bit).
    pub key: [u8; 16],
    /// Network-key sequence number; ignored for link-key types.
    pub key_seq_number: u8,
    /// Type of key being transported.
    pub key_type: ApsKeyType,
    /// Durable outgoing-counter reservation for a transported Trust Center or
    /// application link key. Network-key transport does not create an APS
    /// key-pair entry and therefore uses `None`.
    pub link_key_counter_reservation: Option<ApsFrameCounterReservation>,
}

impl TransportKeyRequest {
    /// Transport the link key `key` of type `key_type` to `dst_address`,
    /// which then secures its frames with the counters of `reservation`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn link_key(
        dst_address: IeeeAddress,
        key_type: ApsKeyType,
        key: [u8; 16],
        reservation: ApsFrameCounterReservation,
    ) -> Self {
        Self { dst_address, key, key_seq_number: 0, key_type, link_key_counter_reservation: Some(reservation) }
    }

    /// Transport the network key `key` with the sequence number
    /// `key_seq_number` to `dst_address`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn network_key(dst_address: IeeeAddress, key: [u8; 16], key_seq_number: u8) -> Self {
        Self { dst_address, key, key_seq_number, key_type: ApsKeyType::NetworkKey, link_key_counter_reservation: None }
    }
}

/// APSME-REQUEST-KEY.request — request a key from the Trust Center.
#[derive(Debug)]
#[non_exhaustive]
pub struct RequestKeyRequest {
    /// Trust Center address.
    pub dst_address:     IeeeAddress,
    /// Key type being requested.
    pub key_type:        ApsKeyType,
    /// Partner address (for application link key requests).
    pub partner_address: Option<IeeeAddress>,
}

impl RequestKeyRequest {
    /// Request a key of type `key_type` from the Trust Center
    /// `dst_address`, for the partner `partner_address` of an application
    /// link key.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn new(dst_address: IeeeAddress, key_type: ApsKeyType, partner_address: Option<IeeeAddress>) -> Self {
        Self { dst_address, key_type, partner_address }
    }
}

/// APSME-SWITCH-KEY.request — command devices to switch to a new network key.
#[derive(Debug)]
#[non_exhaustive]
pub struct SwitchKeyRequest {
    /// Destination address (broadcast or unicast).
    pub dst_address:    IeeeAddress,
    /// Key sequence number of the new key to switch to.
    pub key_seq_number: u8,
}

impl SwitchKeyRequest {
    /// Command `dst_address` (or every device, with the broadcast address)
    /// to switch to the network key `key_seq_number`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn new(dst_address: IeeeAddress, key_seq_number: u8) -> Self { Self { dst_address, key_seq_number } }
}

/// APSME-VERIFY-KEY.request — verify a Trust Center link key.
#[derive(Debug)]
#[non_exhaustive]
pub struct VerifyKeyRequest {
    /// Trust Center address.
    pub dst_address: IeeeAddress,
    /// Key type to verify.
    pub key_type:    ApsKeyType,
}

impl VerifyKeyRequest {
    /// Verify the key of type `key_type` shared with the Trust Center
    /// `dst_address`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn new(dst_address: IeeeAddress, key_type: ApsKeyType) -> Self { Self { dst_address, key_type } }
}

/// Status carried by an APS Update-Device command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsUpdateDeviceStatus {
    /// Standard device secured rejoin.
    StandardDeviceSecuredRejoin = 0x00,
    /// Standard device unsecured join.
    StandardDeviceUnsecuredJoin = 0x01,
    /// Device left.
    DeviceLeft = 0x02,
    /// Standard device Trust Center rejoin.
    StandardDeviceTrustCenterRejoin = 0x03,
}

impl ApsUpdateDeviceStatus {
    /// The status with the code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::StandardDeviceSecuredRejoin),
            0x01 => Some(Self::StandardDeviceUnsecuredJoin),
            0x02 => Some(Self::DeviceLeft),
            0x03 => Some(Self::StandardDeviceTrustCenterRejoin),
            _ => None,
        }
    }
}

impl From<ApsUpdateDeviceStatus> for u8 {
    /// The status octet of an Update-Device command on the wire.
    #[inline]
    fn from(status: ApsUpdateDeviceStatus) -> Self {
        match status {
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin => 0x00,
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin => 0x01,
            ApsUpdateDeviceStatus::DeviceLeft => 0x02,
            ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin => 0x03,
        }
    }
}

/// Key type accepted in an APS Request-Key command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApsRequestKeyType {
    /// Application link key.
    ApplicationLink = 0x02,
    /// Trust Center link key.
    TrustCenterLink = 0x04,
}

impl ApsRequestKeyType {
    /// The key type with the code `value`, if it is one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x02 => Some(Self::ApplicationLink),
            0x04 => Some(Self::TrustCenterLink),
            _ => None,
        }
    }
}

impl From<ApsRequestKeyType> for u8 {
    /// The key type octet of a Request-Key command on the wire.
    #[inline]
    fn from(key_type: ApsRequestKeyType) -> Self {
        match key_type {
            ApsRequestKeyType::ApplicationLink => 0x02,
            ApsRequestKeyType::TrustCenterLink => 0x04,
        }
    }
}

/// How an Update-Device authenticated the router that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpdateDeviceSecurity {
    /// APS-secured with the default global Trust Center link key
    /// (`ZigBeeAlliance09`): a router that holds the network key and no key
    /// of its own (a legacy router, or one that never asked for one).
    DefaultGlobalLinkKey,
    /// APS-secured with the router's own key-pair entry.
    LinkKey,
    /// This Trust Center's own report about its child.
    Local,
    /// NWK security only.
    NetworkOnly,
}

/// APSME-UPDATE-DEVICE.indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UpdateDeviceIndication {
    /// IEEE address of the device whose status changed.
    pub device_address:       IeeeAddress,
    /// Network address of the device whose status changed.
    pub device_short_address: ShortAddress,
    /// IEEE address of the router that sent the command.
    pub source_address:       IeeeAddress,
    /// How the command authenticated [`Self::source_address`].
    pub source_security:      UpdateDeviceSecurity,
    /// Network address of the router that sent the command (`0xFFFF` when
    /// not known).
    pub source_short_address: ShortAddress,
    /// The device's new status.
    pub status:               ApsUpdateDeviceStatus,
}

impl UpdateDeviceIndication {
    /// Build it from its fields, as this Trust Center's own report
    /// ([`UpdateDeviceSecurity::Local`], the source's network address not
    /// known); [`Self::with_source`] sets both.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        device_address: IeeeAddress,
        device_short_address: ShortAddress,
        source_address: IeeeAddress,
        status: ApsUpdateDeviceStatus,
    ) -> Self {
        Self {
            device_address,
            device_short_address,
            source_address,
            source_security: UpdateDeviceSecurity::Local,
            source_short_address: ShortAddress::new(0xFFFF),
            status,
        }
    }

    /// It with the sending router's authentication and network address.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_source(self, security: UpdateDeviceSecurity, short_address: ShortAddress) -> Self {
        Self { source_security: security, source_short_address: short_address, ..self }
    }
}

/// APSME-REMOVE-DEVICE.indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemoveDeviceIndication {
    /// IEEE address of the device to remove.
    pub child_address:  IeeeAddress,
    /// IEEE address of the Trust Center that sent the command.
    pub source_address: IeeeAddress,
}

impl RemoveDeviceIndication {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(child_address: IeeeAddress, source_address: IeeeAddress) -> Self {
        Self { child_address, source_address }
    }
}

/// APSME-REQUEST-KEY.indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestKeyIndication {
    /// Key type requested.
    pub key_type:        ApsRequestKeyType,
    /// Partner of a requested application link key.
    pub partner_address: Option<IeeeAddress>,
    /// IEEE address of the requesting device.
    pub source_address:  IeeeAddress,
}

impl RequestKeyIndication {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        key_type: ApsRequestKeyType,
        partner_address: Option<IeeeAddress>,
        source_address: IeeeAddress,
    ) -> Self {
        Self { key_type, partner_address, source_address }
    }
}

/// APSME-VERIFY-KEY.indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyKeyIndication {
    /// Keyed hash the device computed over its link key.
    pub hash:           [u8; 16],
    /// Key type octet of the command.
    pub key_type:       u8,
    /// IEEE address of the verifying device.
    pub source_address: IeeeAddress,
}

impl VerifyKeyIndication {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(hash: [u8; 16], key_type: u8, source_address: IeeeAddress) -> Self {
        Self { hash, key_type, source_address }
    }
}

/// A security indication the APSME hands to the Trust Center.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SecurityIndication {
    /// APSME-REMOVE-DEVICE.indication.
    RemoveDevice(RemoveDeviceIndication),
    /// APSME-REQUEST-KEY.indication.
    RequestKey(RequestKeyIndication),
    /// APSME-UPDATE-DEVICE.indication.
    UpdateDevice(UpdateDeviceIndication),
    /// APSME-VERIFY-KEY.indication.
    VerifyKey(VerifyKeyIndication),
}

// ════════════════════════════════════════════════════════════════
// Binding Management
// ════════════════════════════════════════════════════════════════

/// APSME-BIND.request parameters.
#[derive(Debug)]
#[non_exhaustive]
pub struct BindRequest {
    /// Cluster identifier.
    pub cluster_id:    u16,
    /// Destination address (IEEE or group).
    pub dst_addr:      IeeeAddress,
    /// Destination address mode.
    pub dst_addr_mode: binding::DestinationMode,
    /// Destination endpoint (for unicast; ignored for group).
    pub dst_endpoint:  u8,
    /// Group address (for group binding).
    pub group_address: u16,
    /// Source IEEE address.
    pub src_addr:      IeeeAddress,
    /// Source endpoint (1-240).
    pub src_endpoint:  u8,
}

impl BindRequest {
    /// Bind the cluster `cluster_id` of the source endpoint `src_endpoint` of
    /// `src_addr` to the group `group_address`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn group(src_addr: IeeeAddress, src_endpoint: u8, cluster_id: u16, group_address: u16) -> Self {
        Self {
            cluster_id,
            dst_addr: [0; 8],
            dst_addr_mode: binding::DestinationMode::Group,
            dst_endpoint: 0,
            group_address,
            src_addr,
            src_endpoint,
        }
    }

    /// Bind the cluster `cluster_id` of the source endpoint `src_endpoint` of
    /// `src_addr` to the endpoint `dst_endpoint` of `dst_addr`.
    #[inline]
    #[must_use = "the request is only built"]
    pub const fn unicast(
        src_addr: IeeeAddress,
        src_endpoint: u8,
        cluster_id: u16,
        dst_addr: IeeeAddress,
        dst_endpoint: u8,
    ) -> Self {
        Self {
            cluster_id,
            dst_addr,
            dst_addr_mode: binding::DestinationMode::Extended,
            dst_endpoint,
            group_address: 0,
            src_addr,
            src_endpoint,
        }
    }
}

/// APSME-BIND.confirm / APSME-UNBIND.confirm.
#[derive(Debug)]
#[non_exhaustive]
pub struct BindConfirm {
    /// Cluster identifier of the request.
    pub cluster_id:   u16,
    /// Source IEEE address of the request.
    pub src_addr:     IeeeAddress,
    /// Source endpoint of the request.
    pub src_endpoint: u8,
    /// Result of the request.
    pub status:       ApsStatus,
}

// ════════════════════════════════════════════════════════════════
// Group Management
// ════════════════════════════════════════════════════════════════

/// APSME-ADD-GROUP.request.
#[derive(Debug)]
#[non_exhaustive]
pub struct AddGroupRequest {
    /// Endpoint to add to the group.
    pub endpoint:      u8,
    /// Group address to add.
    pub group_address: u16,
}

impl AddGroupRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(endpoint: u8, group_address: u16) -> Self { Self { endpoint, group_address } }
}

/// APSME-ADD-GROUP.confirm.
#[derive(Debug)]
#[non_exhaustive]
pub struct AddGroupConfirm {
    /// Endpoint of the request.
    pub endpoint:      u8,
    /// Group address of the request.
    pub group_address: u16,
    /// Result of the request.
    pub status:        ApsStatus,
}

/// APSME-REMOVE-GROUP.request.
#[derive(Debug)]
#[non_exhaustive]
pub struct RemoveGroupRequest {
    /// Endpoint to remove from the group.
    pub endpoint:      u8,
    /// Group address to remove the endpoint from.
    pub group_address: u16,
}

impl RemoveGroupRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(endpoint: u8, group_address: u16) -> Self { Self { endpoint, group_address } }
}

/// APSME-REMOVE-GROUP.confirm.
#[derive(Debug)]
#[non_exhaustive]
pub struct RemoveGroupConfirm {
    /// Endpoint of the request.
    pub endpoint:      u8,
    /// Group address of the request.
    pub group_address: u16,
    /// Result of the request.
    pub status:        ApsStatus,
}

/// APSME-REMOVE-ALL-GROUPS.request.
#[derive(Debug)]
#[non_exhaustive]
pub struct RemoveAllGroupsRequest {
    /// Endpoint to remove from every group.
    pub endpoint: u8,
}

impl RemoveAllGroupsRequest {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(endpoint: u8) -> Self { Self { endpoint } }
}

/// APSME-REMOVE-ALL-GROUPS.confirm.
#[derive(Debug)]
#[non_exhaustive]
pub struct RemoveAllGroupsConfirm {
    /// Endpoint of the request.
    pub endpoint: u8,
    /// Result of the request.
    pub status:   ApsStatus,
}

// ════════════════════════════════════════════════════════════════
// Implementation
// ════════════════════════════════════════════════════════════════

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the APS layer's services live in one module each (APSDE, APSME, fragmentation)"
)]
impl<M: MacDriver> ApsLayer<M> {
    /// APSME-ADD-GROUP.request — add an endpoint to a group.
    #[inline]
    pub fn apsme_add_group(&mut self, req: &AddGroupRequest) -> AddGroupConfirm {
        let added = self.group_table.add_group(req.group_address, req.endpoint);
        AddGroupConfirm {
            status:        if added { ApsStatus::Success } else { ApsStatus::TableFull },
            group_address: req.group_address,
            endpoint:      req.endpoint,
        }
    }

    /// APSME-BIND.request — add a binding table entry.
    #[inline]
    pub fn apsme_bind(&mut self, req: &BindRequest) -> BindConfirm {
        let entry = match req.dst_addr_mode {
            binding::DestinationMode::Group => {
                binding::Entry::group(req.src_addr, req.src_endpoint, req.cluster_id, req.group_address)
            },
            binding::DestinationMode::Extended => {
                binding::Entry::unicast(req.src_addr, req.src_endpoint, req.cluster_id, req.dst_addr, req.dst_endpoint)
            },
        };

        let status = if self.binding_table.add(entry).is_ok() {
            ApsStatus::Success
        } else if self.binding_table.is_full() {
            ApsStatus::TableFull
        } else {
            ApsStatus::IllegalRequest
        };

        BindConfirm { status, src_addr: req.src_addr, src_endpoint: req.src_endpoint, cluster_id: req.cluster_id }
    }

    /// APSME-GET.request — read a boolean AIB attribute.
    ///
    /// # Errors
    ///
    /// `UnsupportedAttribute` when `attr` is not a boolean attribute.
    #[inline]
    pub const fn apsme_get_bool(&self, attr: Attribute) -> Result<bool, ApsStatus> {
        match attr {
            Attribute::ApsDesignatedCoordinator => Ok(self.aib.aps_designated_coordinator),
            Attribute::ApsUseInsecureJoin => Ok(self.aib.aps_use_insecure_join),
            Attribute::ApsSecurityEnabled => Ok(self.aib.aps_security_enabled),
            Attribute::ApsChannelMaskList
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsInterframeDelay
            | Attribute::ApsLastChannelEnergy
            | Attribute::ApsLastChannelFailureRate
            | Attribute::ApsChannelTimer
            | Attribute::ApsMaxWindowSize
            | Attribute::ApsTrustCenterAddress => Err(ApsStatus::UnsupportedAttribute),
        }
    }

    /// APSME-GET.request — read a u32 AIB attribute.
    ///
    /// # Errors
    ///
    /// `UnsupportedAttribute` when `attr` is not a u32 attribute.
    #[inline]
    pub const fn apsme_get_u32(&self, attr: Attribute) -> Result<u32, ApsStatus> {
        match attr {
            Attribute::ApsChannelMaskList => Ok(self.aib.aps_channel_mask),
            Attribute::ApsChannelTimer => Ok(self.aib.aps_channel_timer),
            Attribute::ApsDesignatedCoordinator
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsUseInsecureJoin
            | Attribute::ApsInterframeDelay
            | Attribute::ApsLastChannelEnergy
            | Attribute::ApsLastChannelFailureRate
            | Attribute::ApsMaxWindowSize
            | Attribute::ApsTrustCenterAddress
            | Attribute::ApsSecurityEnabled => Err(ApsStatus::UnsupportedAttribute),
        }
    }

    /// APSME-GET.request — read a u8 AIB attribute.
    ///
    /// # Errors
    ///
    /// `UnsupportedAttribute` when `attr` is not a u8 attribute.
    #[inline]
    pub const fn apsme_get_u8(&self, attr: Attribute) -> Result<u8, ApsStatus> {
        match attr {
            Attribute::ApsInterframeDelay => Ok(self.aib.aps_interframe_delay),
            Attribute::ApsLastChannelEnergy => Ok(self.aib.aps_last_channel_energy),
            Attribute::ApsLastChannelFailureRate => Ok(self.aib.aps_last_channel_failure_rate),
            Attribute::ApsMaxWindowSize => Ok(self.aib.aps_max_window_size),
            Attribute::ApsDesignatedCoordinator
            | Attribute::ApsChannelMaskList
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsUseInsecureJoin
            | Attribute::ApsChannelTimer
            | Attribute::ApsTrustCenterAddress
            | Attribute::ApsSecurityEnabled => Err(ApsStatus::UnsupportedAttribute),
        }
    }

    /// APSME-REMOVE-ALL-GROUPS.request — remove an endpoint from all groups.
    #[inline]
    pub fn apsme_remove_all_groups(&mut self, req: &RemoveAllGroupsRequest) -> RemoveAllGroupsConfirm {
        self.group_table.remove_all_groups(req.endpoint);
        RemoveAllGroupsConfirm { status: ApsStatus::Success, endpoint: req.endpoint }
    }

    /// APSME-REMOVE-GROUP.request — remove an endpoint from a group.
    #[inline]
    pub fn apsme_remove_group(&mut self, req: &RemoveGroupRequest) -> RemoveGroupConfirm {
        let removed = self.group_table.remove_group(req.group_address, req.endpoint);
        RemoveGroupConfirm {
            status:        if removed { ApsStatus::Success } else { ApsStatus::InvalidParameter },
            group_address: req.group_address,
            endpoint:      req.endpoint,
        }
    }

    /// APSME-REQUEST-KEY.request — request a key from the Trust Center.
    #[inline]
    pub async fn apsme_request_key(&mut self, req: &RequestKeyRequest) -> ApsStatus {
        let Some(dst_short) = self.short_address_of("APSME-REQUEST-KEY", req.dst_address) else {
            return ApsStatus::IllegalRequest;
        };
        match self.send_request_key(dst_short).await {
            Ok(()) => ApsStatus::Success,
            Err(error) => {
                log::warn!("APSME-REQUEST-KEY: send failed: {error:?}");
                ApsStatus::IllegalRequest
            },
        }
    }

    /// APSME-SET.request — write a boolean AIB attribute.
    #[inline]
    pub const fn apsme_set_bool(&mut self, attr: Attribute, value: bool) -> ApsStatus {
        match attr {
            Attribute::ApsDesignatedCoordinator => self.aib.aps_designated_coordinator = value,
            Attribute::ApsUseInsecureJoin => self.aib.aps_use_insecure_join = value,
            Attribute::ApsSecurityEnabled => self.aib.aps_security_enabled = value,
            Attribute::ApsChannelMaskList
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsInterframeDelay
            | Attribute::ApsLastChannelEnergy
            | Attribute::ApsLastChannelFailureRate
            | Attribute::ApsChannelTimer
            | Attribute::ApsMaxWindowSize
            | Attribute::ApsTrustCenterAddress => return ApsStatus::UnsupportedAttribute,
        }
        ApsStatus::Success
    }

    /// APSME-SET.request — write a u32 AIB attribute.
    #[inline]
    pub const fn apsme_set_u32(&mut self, attr: Attribute, value: u32) -> ApsStatus {
        match attr {
            Attribute::ApsChannelMaskList => self.aib.aps_channel_mask = value,
            Attribute::ApsChannelTimer => self.aib.aps_channel_timer = value,
            Attribute::ApsDesignatedCoordinator
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsUseInsecureJoin
            | Attribute::ApsInterframeDelay
            | Attribute::ApsLastChannelEnergy
            | Attribute::ApsLastChannelFailureRate
            | Attribute::ApsMaxWindowSize
            | Attribute::ApsTrustCenterAddress
            | Attribute::ApsSecurityEnabled => return ApsStatus::UnsupportedAttribute,
        }
        ApsStatus::Success
    }

    /// APSME-SET.request — write a u8 AIB attribute.
    #[inline]
    pub const fn apsme_set_u8(&mut self, attr: Attribute, value: u8) -> ApsStatus {
        match attr {
            Attribute::ApsInterframeDelay => self.aib.aps_interframe_delay = value,
            Attribute::ApsLastChannelEnergy => self.aib.aps_last_channel_energy = value,
            Attribute::ApsLastChannelFailureRate => self.aib.aps_last_channel_failure_rate = value,
            Attribute::ApsMaxWindowSize => self.aib.aps_max_window_size = value,
            Attribute::ApsDesignatedCoordinator
            | Attribute::ApsChannelMaskList
            | Attribute::ApsUseExtendedPanId
            | Attribute::ApsGroupTable
            | Attribute::ApsUseInsecureJoin
            | Attribute::ApsChannelTimer
            | Attribute::ApsTrustCenterAddress
            | Attribute::ApsSecurityEnabled => return ApsStatus::UnsupportedAttribute,
        }
        ApsStatus::Success
    }

    /// APSME-SWITCH-KEY.request — switch to a new active network key.
    #[inline]
    pub async fn apsme_switch_key(&mut self, req: &SwitchKeyRequest) -> ApsStatus {
        let dst_short = if req.dst_address == BROADCAST_IEEE {
            ShortAddress::BROADCAST
        } else {
            let Some(dst_short) = self.short_address_of("APSME-SWITCH-KEY", req.dst_address) else {
                return ApsStatus::IllegalRequest;
            };
            dst_short
        };
        match self.send_switch_key(dst_short, &req.dst_address, req.key_seq_number).await {
            Ok(()) => ApsStatus::Success,
            Err(error) => {
                log::warn!("APSME-SWITCH-KEY: send failed: {error:?}");
                ApsStatus::IllegalRequest
            },
        }
    }

    /// APSME-TRANSPORT-KEY.request — distribute a key.
    ///
    /// Stores the key locally and sends an APS Transport Key command frame.
    #[inline]
    pub async fn apsme_transport_key(&mut self, req: &TransportKeyRequest) -> ApsStatus {
        // Keep the old link key installed until after the command is secured:
        // a newly transported TC link key must be encrypted with the previous
        // key-load key, not with the key contained in its own payload.
        let pending_entry = match req.key_type {
            ApsKeyType::TrustCenterLinkKey | ApsKeyType::ApplicationLinkKey => {
                let Some(reservation) = req.link_key_counter_reservation else {
                    log::error!("APSME-TRANSPORT-KEY: link key has no durable counter reservation");
                    return ApsStatus::InvalidParameter;
                };
                Some(ApsLinkKeyEntry {
                    global_key_fallback: false,
                    partner_address: req.dst_address,
                    key: req.key,
                    key_type: req.key_type,
                    outgoing_frame_counter: reservation.current(),
                    outgoing_frame_counter_limit: reservation.limit(),
                    incoming_frame_counter: 0,
                    incoming_frame_counter_valid: false,
                })
            },
            ApsKeyType::NetworkKey | ApsKeyType::TrustCenterMasterKey => None,
        };

        let dst_short = if req.dst_address == BROADCAST_IEEE {
            ShortAddress::BROADCAST
        } else {
            let Some(dst_short) = self.short_address_of("APSME-TRANSPORT-KEY", req.dst_address) else {
                return ApsStatus::NoShortAddress;
            };
            dst_short
        };
        let local_ieee = self.nwk.nib().ieee_address;
        let key_type_byte = match req.key_type {
            ApsKeyType::NetworkKey => 0x01,
            ApsKeyType::ApplicationLinkKey => 0x03,
            ApsKeyType::TrustCenterLinkKey => KEY_TYPE_TRUST_CENTER_LINK,
            ApsKeyType::TrustCenterMasterKey => return ApsStatus::IllegalRequest,
        };
        if let Err(error) = self
            .send_transport_key(dst_short, &req.dst_address, key_type_byte, &req.key, req.key_seq_number, &local_ieee)
            .await
        {
            log::warn!("APSME-TRANSPORT-KEY: send failed: {error:?}");
            return error;
        }
        if let Some(entry) = pending_entry
            && self.security.add_key(entry).is_err()
        {
            return ApsStatus::TableFull;
        }
        ApsStatus::Success
    }

    /// APSME-UNBIND.request — remove a binding table entry.
    #[inline]
    pub fn apsme_unbind(&mut self, req: &BindRequest) -> BindConfirm {
        let dst = match req.dst_addr_mode {
            binding::DestinationMode::Group => binding::Destination::Group(req.group_address),
            binding::DestinationMode::Extended => {
                binding::Destination::Unicast { dst_addr: req.dst_addr, dst_endpoint: req.dst_endpoint }
            },
        };

        let removed = self.binding_table.remove(&req.src_addr, req.src_endpoint, req.cluster_id, &dst);

        BindConfirm {
            status:       if removed { ApsStatus::Success } else { ApsStatus::InvalidBinding },
            src_addr:     req.src_addr,
            src_endpoint: req.src_endpoint,
            cluster_id:   req.cluster_id,
        }
    }

    /// APSME-VERIFY-KEY.request — initiate key verification with TC.
    #[inline]
    pub async fn apsme_verify_key(&mut self, req: &VerifyKeyRequest) -> ApsStatus {
        let Some(dst_short) = self.short_address_of("APSME-VERIFY-KEY", req.dst_address) else {
            return ApsStatus::IllegalRequest;
        };
        // APSME-VERIFY-KEY uses the B.1.4 keyed hash with input 0x03.
        let key = match req.key_type {
            ApsKeyType::TrustCenterLinkKey => self
                .security
                .find_key(&req.dst_address, req.key_type)
                .map_or_else(|| *self.security.default_tc_link_key(), |entry| entry.key),
            ApsKeyType::TrustCenterMasterKey | ApsKeyType::NetworkKey | ApsKeyType::ApplicationLinkKey => {
                log::warn!("APSME-VERIFY-KEY: unsupported key type {:?}", req.key_type);
                return ApsStatus::IllegalRequest;
            },
        };
        let local_ieee = self.nwk.nib().ieee_address;
        let Some(hash) = derive_verify_key_hash_with(self.nwk.mac_mut(), &key) else {
            log::warn!("APSME-VERIFY-KEY: hardware AES failed deriving verify-key hash");
            return ApsStatus::SecurityFail;
        };
        match self.send_verify_key(dst_short, &local_ieee, KEY_TYPE_TRUST_CENTER_LINK, &hash).await {
            Ok(()) => ApsStatus::Success,
            Err(error) => {
                log::warn!("APSME-VERIFY-KEY: send failed: {error:?}");
                ApsStatus::IllegalRequest
            },
        }
    }

    /// The network address of `ieee`, if the NWK layer knows it; a warning of
    /// the primitive `primitive` names the device otherwise.
    fn short_address_of(&self, primitive: &str, ieee: IeeeAddress) -> Option<ShortAddress> {
        let short = self.nwk.find_short_by_ieee(&ieee);
        if short.is_none() {
            log::warn!("{primitive}: no short address for {ieee:02X?}");
        }
        short
    }
}
