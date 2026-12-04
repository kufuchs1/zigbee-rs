//! BDB attributes (BDB v3.0.1 spec Table 5).
//!
//! These attributes control the behavior of the BDB commissioning
//! procedures and are persisted across resets via NV storage.

use crate::state_machine::CommissioningMode;
use zigbee_types::{ChannelMask, IeeeAddress};

// ── BDB channel defaults ────────────────────────────────────

/// BDB primary channel set: channels 11, 15, 20, 25.
///
/// These are scanned first during network steering / formation.
pub const BDB_PRIMARY_CHANNEL_SET: ChannelMask = ChannelMask::new((1 << 11) | (1 << 15) | (1 << 20) | (1 << 25)); // 0x0210_8800

/// BDB secondary channel set: all 2.4 GHz channels except the primary set.
pub const BDB_SECONDARY_CHANNEL_SET: ChannelMask =
    ChannelMask::new(ChannelMask::ALL_2_4GHZ.bits() & !BDB_PRIMARY_CHANNEL_SET.bits()); // 0x05EF_7000

/// Common low-interference Zigbee channels, including channel 15.
///
/// Steering gives channel 15 its own first scan, then scans the remaining
/// channels in this set before falling back to the rest of the 2.4 GHz band.
pub const BDB_POPULAR_CHANNEL_SET: ChannelMask =
    ChannelMask::new((1 << 11) | (1 << 14) | (1 << 15) | (1 << 19) | (1 << 20) | (1 << 24) | (1 << 25) | (1 << 26));

/// All 2.4 GHz channels not included in [`BDB_POPULAR_CHANNEL_SET`].
pub const BDB_POPULAR_CHANNEL_FALLBACK_SET: ChannelMask =
    ChannelMask::new(ChannelMask::ALL_2_4GHZ.bits() & !BDB_POPULAR_CHANNEL_SET.bits());

/// BDB minimum commissioning time for Finding & Binding (seconds).
pub const BDB_MIN_COMMISSIONING_TIME: u16 = 180;

// ── Node join link key type ─────────────────────────────────

/// How the joining node's network key was protected (BDB v3.0.1 Table 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum NodeJoinLinkKeyType {
    /// Centralized network using the default global Trust Center link key.
    #[default]
    DefaultGlobalTrustCenterLinkKey = 0x00,
    /// Distributed network using the distributed-security global link key.
    DistributedSecurityGlobalLinkKey = 0x01,
    /// Centralized network using an install-code-derived preconfigured link
    /// key.
    InstallCodeDerivedPreconfiguredLinkKey = 0x02,
    /// Distributed network joined with the touchlink preconfigured link key.
    TouchlinkPreconfiguredLinkKey = 0x03,
}

impl From<NodeJoinLinkKeyType> for u8 {
    /// The `bdbNodeJoinLinkKeyType` value of BDB v3.0.1 Table 6.
    #[inline]
    fn from(value: NodeJoinLinkKeyType) -> Self {
        match value {
            NodeJoinLinkKeyType::DefaultGlobalTrustCenterLinkKey => 0x00,
            NodeJoinLinkKeyType::DistributedSecurityGlobalLinkKey => 0x01,
            NodeJoinLinkKeyType::InstallCodeDerivedPreconfiguredLinkKey => 0x02,
            NodeJoinLinkKeyType::TouchlinkPreconfiguredLinkKey => 0x03,
        }
    }
}

impl NodeJoinLinkKeyType {
    /// The link-key type of the persisted code `value`, if it names one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::DefaultGlobalTrustCenterLinkKey),
            0x01 => Some(Self::DistributedSecurityGlobalLinkKey),
            0x02 => Some(Self::InstallCodeDerivedPreconfiguredLinkKey),
            0x03 => Some(Self::TouchlinkPreconfiguredLinkKey),
            _ => None,
        }
    }

    /// Whether the node joined a distributed-security network.
    #[inline]
    #[must_use = "the link-key type is only read"]
    pub const fn is_distributed(self) -> bool {
        matches!(self, Self::DistributedSecurityGlobalLinkKey | Self::TouchlinkPreconfiguredLinkKey)
    }
}

/// Method used to replace the initial Trust Center link key after joining.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum TcLinkKeyExchangeMethod {
    /// APS Request-Key / Transport-Key / Verify-Key / Confirm-Key exchange.
    #[default]
    ApsRequestKey = 0x00,
    /// Certificate-Based Key Establishment.
    CertificateBasedKeyExchange = 0x01,
}

/// Trust Center install-code admission policy (R22 Table 4-33).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum TrustCenterInstallCodePolicy {
    Unsupported = 0x00,
    #[default]
    Supported   = 0x01,
    Required    = 0x02,
}

/// Trust Center policy for requests to replace a Trust Center link key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum TrustCenterLinkKeyRequestPolicy {
    Never           = 0x00,
    AnyDevice       = 0x01,
    #[default]
    ProvisionalOnly = 0x02,
}

/// Trust Center policy for application link-key requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum ApplicationLinkKeyRequestPolicy {
    Never         = 0x00,
    #[default]
    AnyPair       = 0x01,
    AllowListOnly = 0x02,
}

/// Network-key update transport selected by the Trust Center.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum NetworkKeyUpdateMethod {
    #[default]
    Broadcast = 0x00,
    Unicast   = 0x01,
}

impl From<NetworkKeyUpdateMethod> for u8 {
    /// The update method's code.
    #[inline]
    fn from(value: NetworkKeyUpdateMethod) -> Self {
        match value {
            NetworkKeyUpdateMethod::Broadcast => 0x00,
            NetworkKeyUpdateMethod::Unicast => 0x01,
        }
    }
}

impl NetworkKeyUpdateMethod {
    /// The update method of the code `value`, if it names one.
    #[inline]
    #[must_use = "the code is only decoded"]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Broadcast),
            0x01 => Some(Self::Unicast),
            _ => None,
        }
    }
}

// ── BDB commissioning status ────────────────────────────────

/// Status of the last commissioning attempt (BDB spec Table 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum BdbCommissioningStatus {
    #[default]
    Success          = 0x00,
    InProgress       = 0x01,
    NotAaCapable     = 0x02,
    NoNetwork        = 0x03,
    TargetFailure    = 0x04,
    FormationFailure = 0x05,
    NoIdentifyQueryResponse = 0x06,
    BindingTableFull = 0x07,
    NoScanResponse   = 0x08,
    NotPermitted     = 0x09,
    TcLinkKeyExchangeFailure = 0x0A,
    NotOnANetwork    = 0x0B,
    OnANetwork       = 0x0C,
}

impl From<BdbCommissioningStatus> for u8 {
    /// The `bdbCommissioningStatus` value of BDB v3.0.1 Table 4.
    #[inline]
    fn from(value: BdbCommissioningStatus) -> Self {
        match value {
            BdbCommissioningStatus::Success => 0x00,
            BdbCommissioningStatus::InProgress => 0x01,
            BdbCommissioningStatus::NotAaCapable => 0x02,
            BdbCommissioningStatus::NoNetwork => 0x03,
            BdbCommissioningStatus::TargetFailure => 0x04,
            BdbCommissioningStatus::FormationFailure => 0x05,
            BdbCommissioningStatus::NoIdentifyQueryResponse => 0x06,
            BdbCommissioningStatus::BindingTableFull => 0x07,
            BdbCommissioningStatus::NoScanResponse => 0x08,
            BdbCommissioningStatus::NotPermitted => 0x09,
            BdbCommissioningStatus::TcLinkKeyExchangeFailure => 0x0A,
            BdbCommissioningStatus::NotOnANetwork => 0x0B,
            BdbCommissioningStatus::OnANetwork => 0x0C,
        }
    }
}

// ── BDB attributes ──────────────────────────────────────────

/// BDB attributes and implementation-owned commissioning state.
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "re-exported at the crate root under this name, which zigbee-runtime and the stack tests use"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "BDB v3.0.1 Table 5 defines these as independent boolean attributes, which zigbee-runtime and the \
              router application read and write as public fields"
)]
pub struct BdbAttributes {
    /// Group ID used for group bindings during Finding & Binding.
    /// 0xFFFF means no group binding.
    pub commissioning_group_id: u16,

    /// Bitmask of commissioning modes the application requests.
    /// See [`CommissioningMode`] for bit definitions.
    pub commissioning_mode: CommissioningMode,

    /// Status of the most recent commissioning attempt.
    pub commissioning_status: BdbCommissioningStatus,

    /// `bdbJoinUsesInstallCodeKey` — Trust Center policy (BDB v3.0.1
    /// Table 5): whether the Trust Center admits only nodes provisioned with
    /// install codes. When `true`, `TrustCenterPolicy::from_attributes`
    /// (feature `trust-center`) forces
    /// [`TrustCenterInstallCodePolicy::Required`].
    ///
    /// This is *not* a joiner setting: a joiner reports the key it actually
    /// used in [`Self::node_join_link_key_type`]. To join with an install
    /// code, provision it with `BdbLayer::set_install_code`.
    pub join_uses_install_code_key: bool,

    /// EUI-64 of the most recent device that joined through this node.
    ///
    /// Trust Center bookkeeping: maintained by the Trust Center runtime that
    /// owns the APS key table, not by joiner steering.
    pub joining_node_eui64: IeeeAddress,

    /// New Trust Center link key for the most recent joining device.
    ///
    /// Trust Center bookkeeping, like [`Self::joining_node_eui64`].
    pub joining_node_new_tc_link_key: [u8; 16],

    /// Bitmask indicating which commissioning modes this device supports
    /// (based on hardware and device type).
    pub node_commissioning_capability: CommissioningMode,

    /// Whether this node is currently part of a Zigbee network.
    pub node_is_on_a_network: bool,

    /// How this node's link key was obtained when it joined.
    pub node_join_link_key_type: NodeJoinLinkKeyType,

    /// Primary channel set — scanned first during steering/formation.
    pub primary_channel_set: ChannelMask,

    /// IEEE 802.15.4 scan-duration exponent used by BDB discovery and
    /// formation.
    pub scan_duration: u8,

    /// Secondary channel set — scanned if primary yields no results.
    pub secondary_channel_set: ChannelMask,

    /// Number of steering attempts remaining.
    pub steering_attempts_remaining: u8,

    /// Key-establishment attempts made in the current Trust Center link-key
    /// exchange (APS Request-Key transmissions, BDB v3.0.1 §10.2.5).
    ///
    /// Updated by the unique-TCLK exchange on every step; reset when an
    /// exchange is armed.
    pub tc_link_key_exchange_attempts: u8,

    /// Maximum attempts for each Trust Center link-key exchange stage.
    ///
    /// Applied when an exchange is armed and clamped to `1..=3` so the strict
    /// overall exchange deadline always fits every permitted attempt.
    pub tc_link_key_exchange_attempts_max: u8,

    /// Trust Center link-key exchange mechanism selected by the application.
    ///
    /// Only [`TcLinkKeyExchangeMethod::ApsRequestKey`] is implemented;
    /// steering refuses to start (status `TcLinkKeyExchangeFailure`) when
    /// Certificate-Based Key Establishment is selected rather than silently
    /// using the APS Request-Key method.
    pub tc_link_key_exchange_method: TcLinkKeyExchangeMethod,

    /// Whether a secured rejoin of a device the Trust Center has not
    /// admitted is accepted (the device proved the current network key);
    /// see `TrustCenterPolicy::admit_secured_rejoins`. Not a BDB attribute.
    pub trust_center_admit_secured_rejoins: bool,

    /// Whether the Trust Center accepts previously unknown devices.
    pub trust_center_allow_joins: bool,

    /// Whether well-known/default-key rejoins are accepted.
    pub trust_center_allow_rejoins: bool,

    /// Whether a remote `Mgmt_Permit_Joining_req` may alter TC policy.
    pub trust_center_allow_remote_policy_change: bool,

    /// Policy for application link-key requests.
    pub trust_center_application_key_request_policy: ApplicationLinkKeyRequestPolicy,

    /// Install-code support/requirement policy.
    pub trust_center_install_code_policy: TrustCenterInstallCodePolicy,

    /// Policy for Trust Center link-key replacement requests.
    pub trust_center_link_key_request_policy: TrustCenterLinkKeyRequestPolicy,

    /// Broadcast or per-device unicast network-key update.
    pub trust_center_network_key_update_method: NetworkKeyUpdateMethod,

    /// Periodic network-key update interval in minutes; zero disables it.
    pub trust_center_network_key_update_period: u32,

    /// Timeout (seconds) for a joining node to complete TC link key exchange.
    pub trust_center_node_join_timeout: u8,

    /// `bdbTrustCenterRequireKeyExchange` (BDB 3.0.1 Table 5, default TRUE):
    /// whether the Trust Center requires a joining device to complete a
    /// Trust Center link key exchange within
    /// [`Self::trust_center_node_join_timeout`]. TRUE removes a device that
    /// does not (the BDB behaviour certification tests expect, kept as the
    /// default for every role). FALSE admits it on the key it joined with:
    /// legacy (pre-R21, HA 1.2) devices never request a key, so a hub
    /// coordinator must not require one. The ZRHP coordinator NCP sets FALSE
    /// (host config `tc_require_key_exchange`), as `EmberZNet` and Z-Stack
    /// coordinators under `Zigbee2MQTT`/`ZHA` do. A device that starts the
    /// exchange still gets and verifies a unique key either way.
    pub trust_center_require_key_exchange: bool,

    /// Whether only devices already present in the key table may join/rejoin.
    pub trust_center_use_whitelist: bool,
}

impl Default for BdbAttributes {
    #[inline]
    fn default() -> Self {
        Self {
            commissioning_group_id: 0xFFFF,
            commissioning_mode: CommissioningMode::STEERING,
            commissioning_status: BdbCommissioningStatus::Success,
            join_uses_install_code_key: false,
            joining_node_eui64: [0_u8; 8],
            joining_node_new_tc_link_key: [0_u8; 16],
            node_commissioning_capability: CommissioningMode::STEERING,
            node_is_on_a_network: false,
            node_join_link_key_type: NodeJoinLinkKeyType::default(),
            primary_channel_set: BDB_PRIMARY_CHANNEL_SET,
            scan_duration: 3,
            secondary_channel_set: BDB_SECONDARY_CHANNEL_SET,
            steering_attempts_remaining: 5,
            tc_link_key_exchange_attempts: 0,
            tc_link_key_exchange_attempts_max: 3,
            tc_link_key_exchange_method: TcLinkKeyExchangeMethod::ApsRequestKey,
            trust_center_admit_secured_rejoins: true,
            trust_center_allow_joins: true,
            trust_center_allow_rejoins: false,
            trust_center_allow_remote_policy_change: false,
            trust_center_application_key_request_policy: ApplicationLinkKeyRequestPolicy::AnyPair,
            trust_center_install_code_policy: TrustCenterInstallCodePolicy::Supported,
            trust_center_link_key_request_policy: TrustCenterLinkKeyRequestPolicy::ProvisionalOnly,
            trust_center_network_key_update_method: NetworkKeyUpdateMethod::Broadcast,
            trust_center_network_key_update_period: 0,
            trust_center_node_join_timeout: 15,
            // BDB default; the coordinator NCP overrides it (see the field).
            trust_center_require_key_exchange: true,
            trust_center_use_whitelist: false,
        }
    }
}
