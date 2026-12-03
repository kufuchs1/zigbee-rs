//! Green Power cluster (0x0021).
//!
//! Enables energy-harvesting devices (e.g. EnOcean switches) that send
//! single-frame Green Power Data Frames (GPDFs) without joining the network.
//! Supports Proxy (router), Sink (coordinator), and Combined roles.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

// ---------------------------------------------------------------------------
// Proxy-side attribute IDs
// ---------------------------------------------------------------------------
pub const ATTR_GPP_MAX_PROXY_TABLE_ENTRIES: AttributeId = AttributeId(0x0010);
pub const ATTR_PROXY_TABLE: AttributeId = AttributeId(0x0011);
pub const ATTR_GPP_NOTIFICATION_RETRY_NUMBER: AttributeId = AttributeId(0x0012);
pub const ATTR_GPP_NOTIFICATION_RETRY_TIMER: AttributeId = AttributeId(0x0013);
pub const ATTR_GPP_MAX_SEARCH_COUNTER: AttributeId = AttributeId(0x0014);
pub const ATTR_GPP_BLOCKED_GPD_ID: AttributeId = AttributeId(0x0015);
pub const ATTR_GPP_FUNCTIONALITY: AttributeId = AttributeId(0x0016);
pub const ATTR_GPP_ACTIVE_FUNCTIONALITY: AttributeId = AttributeId(0x0017);

// ---------------------------------------------------------------------------
// Sink-side attribute IDs
// ---------------------------------------------------------------------------
pub const ATTR_GPS_SINK_TABLE: AttributeId = AttributeId(0x0000);
pub const ATTR_GPS_COMMUNICATION_MODE: AttributeId = AttributeId(0x0001);
pub const ATTR_GPS_COMMISSIONING_EXIT_MODE: AttributeId = AttributeId(0x0002);
pub const ATTR_GPS_COMMISSIONING_WINDOW: AttributeId = AttributeId(0x0003);
pub const ATTR_GPS_SECURITY_LEVEL: AttributeId = AttributeId(0x0004);
pub const ATTR_GPS_FUNCTIONALITY: AttributeId = AttributeId(0x0005);
pub const ATTR_GPS_ACTIVE_FUNCTIONALITY: AttributeId = AttributeId(0x0006);

// ---------------------------------------------------------------------------
// Client → Server commands (GP Proxy → Sink)
// ---------------------------------------------------------------------------
pub const CMD_GP_NOTIFICATION: CommandId = CommandId(0x00);
pub const CMD_GP_PAIRING_SEARCH: CommandId = CommandId(0x01);
pub const CMD_GP_TUNNELING_STOP: CommandId = CommandId(0x03);
pub const CMD_GP_COMMISSIONING_NOTIFICATION: CommandId = CommandId(0x04);
pub const CMD_GP_TRANSLATION_TABLE_UPDATE: CommandId = CommandId(0x07);
pub const CMD_GP_TRANSLATION_TABLE_REQUEST: CommandId = CommandId(0x08);
pub const CMD_GP_PAIRING_CONFIGURATION: CommandId = CommandId(0x09);
pub const CMD_GP_SINK_TABLE_REQUEST: CommandId = CommandId(0x0A);
pub const CMD_GP_PROXY_TABLE_RESPONSE: CommandId = CommandId(0x0B);

// ---------------------------------------------------------------------------
// Server → Client commands (GP Sink → Proxy)
// ---------------------------------------------------------------------------
pub const CMD_GP_PAIRING: CommandId = CommandId(0x01);
pub const CMD_GP_PROXY_COMMISSIONING_MODE: CommandId = CommandId(0x02);
pub const CMD_GP_RESPONSE: CommandId = CommandId(0x06);
pub const CMD_GP_SINK_TABLE_RESPONSE: CommandId = CommandId(0x0A);
pub const CMD_GP_PROXY_TABLE_REQUEST: CommandId = CommandId(0x0B);

// ---------------------------------------------------------------------------
// Green Power Device ID types
// ---------------------------------------------------------------------------
pub const GPD_DEVICE_ID_GP_ON_OFF_SWITCH: u8 = 0x02;
pub const GPD_DEVICE_ID_GP_LEVEL_CONTROL_SWITCH: u8 = 0x03;
pub const GPD_DEVICE_ID_GP_ADVANCED_GENERIC_SWITCH: u8 = 0x04;
pub const GPD_DEVICE_ID_GP_COLOR_DIMMER_SWITCH: u8 = 0x05;
pub const GPD_DEVICE_ID_GP_LIGHT_SENSOR: u8 = 0x06;
pub const GPD_DEVICE_ID_GP_SIMPLE_SENSOR: u8 = 0x07;
pub const GPD_DEVICE_ID_GP_OCCUPANCY_SENSOR: u8 = 0x08;
pub const GPD_DEVICE_ID_GP_DOOR_LOCK_CONTROLLER: u8 = 0x09;
pub const GPD_DEVICE_ID_GP_TEMPERATURE_SENSOR: u8 = 0x30;
pub const GPD_DEVICE_ID_GP_HUMIDITY_SENSOR: u8 = 0x31;

// ---------------------------------------------------------------------------
// Security levels
// ---------------------------------------------------------------------------
pub const GP_SECURITY_LEVEL_NONE: u8 = 0x00;
pub const GP_SECURITY_LEVEL_RESERVED: u8 = 0x01;
pub const GP_SECURITY_LEVEL_FC_MIC_32: u8 = 0x02;
pub const GP_SECURITY_LEVEL_FC_MIC_ENC_32: u8 = 0x03;

// ---------------------------------------------------------------------------
// GP Device Entry
// ---------------------------------------------------------------------------

/// Describes a paired Green Power Device.
#[non_exhaustive]
pub struct GpDeviceEntry {
    /// Alias the sink assigned to the device.
    pub assigned_alias: u16,
    /// The GPD's `DeviceID`.
    pub device_id:      u8,
    /// The GPD's endpoint (Application ID 0b010).
    pub endpoint:       u8,
    /// The GPD's source ID (Application ID 0b000).
    pub gpd_id:         u32,
    /// The GPD's IEEE address (Application ID 0b010).
    pub gpd_ieee:       [u8; 8],
    /// The GPD's security key.
    pub security_key:   [u8; 16],
    /// The GPD's security level.
    pub security_level: u8,
}

// ---------------------------------------------------------------------------
// GP Role
// ---------------------------------------------------------------------------

/// Operational role of the Green Power cluster instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GpRole {
    /// Device implementing both Proxy and Sink.
    Combined,
    /// Router acting as a GP Proxy.
    Proxy,
    /// Coordinator acting as a GP Sink.
    Sink,
}

// ---------------------------------------------------------------------------
// Cluster struct
// ---------------------------------------------------------------------------

/// Green Power cluster implementation.
///
/// The attribute set depends on the selected [`GpRole`]:
/// - `Proxy` registers only proxy-side attributes.
/// - `Sink` registers only sink-side attributes.
/// - `Combined` registers both.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct GreenPowerCluster {
    /// The role whose attributes the store holds.
    role:  GpRole,
    /// The cluster's attributes.
    store: AttributeStore<16>,
}

impl GreenPowerCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(role: GpRole) -> Self {
        let mut store = AttributeStore::new();

        if matches!(role, GpRole::Proxy | GpRole::Combined) {
            Self::register_proxy_attributes(&mut store);
        }
        if matches!(role, GpRole::Sink | GpRole::Combined) {
            Self::register_sink_attributes(&mut store);
        }

        Self { role, store }
    }

    /// Register the Proxy attributes in `store`.
    fn register_proxy_attributes(store: &mut AttributeStore<16>) {
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_MAX_PROXY_TABLE_ENTRIES,
                ZclDataType::U8,
                AttributeAccess::ReadOnly,
                "GppMaxProxyTableEntries",
            ),
            ZclValue::U8(5),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_PROXY_TABLE,
                ZclDataType::OctetString,
                AttributeAccess::ReadOnly,
                "ProxyTable",
            ),
            ZclValue::OctetString(heapless::Vec::new()),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_NOTIFICATION_RETRY_NUMBER,
                ZclDataType::U8,
                AttributeAccess::ReadOnly,
                "GppNotificationRetryNumber",
            ),
            ZclValue::U8(2),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_NOTIFICATION_RETRY_TIMER,
                ZclDataType::U8,
                AttributeAccess::ReadOnly,
                "GppNotificationRetryTimer",
            ),
            ZclValue::U8(100),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_MAX_SEARCH_COUNTER,
                ZclDataType::U8,
                AttributeAccess::ReadOnly,
                "GppMaxSearchCounter",
            ),
            ZclValue::U8(10),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_BLOCKED_GPD_ID,
                ZclDataType::OctetString,
                AttributeAccess::ReadOnly,
                "GppBlockedGPDID",
            ),
            ZclValue::OctetString(heapless::Vec::new()),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_FUNCTIONALITY,
                ZclDataType::Bitmap32,
                AttributeAccess::ReadOnly,
                "GppFunctionality",
            ),
            ZclValue::Bitmap32(0x00FF_FFFF),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPP_ACTIVE_FUNCTIONALITY,
                ZclDataType::Bitmap32,
                AttributeAccess::ReadOnly,
                "GppActiveFunctionality",
            ),
            ZclValue::Bitmap32(0x00FF_FFFF),
        );
    }

    /// Register the Sink attributes in `store`.
    fn register_sink_attributes(store: &mut AttributeStore<16>) {
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_SINK_TABLE,
                ZclDataType::OctetString,
                AttributeAccess::ReadOnly,
                "GpsSinkTable",
            ),
            ZclValue::OctetString(heapless::Vec::new()),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_COMMUNICATION_MODE,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadWrite,
                "GpsCommunicationMode",
            ),
            ZclValue::Bitmap8(0x01),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_COMMISSIONING_EXIT_MODE,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadWrite,
                "GpsCommissioningExitMode",
            ),
            ZclValue::Bitmap8(0x01),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_COMMISSIONING_WINDOW,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "GpsCommissioningWindow",
            ),
            ZclValue::U16(180),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_SECURITY_LEVEL,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadWrite,
                "GpsSecurityLevel",
            ),
            ZclValue::Bitmap8(0x06),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_FUNCTIONALITY,
                ZclDataType::Bitmap32,
                AttributeAccess::ReadOnly,
                "GpsFunctionality",
            ),
            ZclValue::Bitmap32(0x00FF_FFFF),
        );
        register(
            store,
            AttributeDefinition::new(
                ATTR_GPS_ACTIVE_FUNCTIONALITY,
                ZclDataType::Bitmap32,
                AttributeAccess::ReadOnly,
                "GpsActiveFunctionality",
            ),
            ZclValue::Bitmap32(0x00FF_FFFF),
        );
    }

    /// The role this instance was created with.
    #[inline]
    #[must_use = "the role is only read"]
    pub const fn role(&self) -> GpRole { self.role }
}

impl Cluster for GreenPowerCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::GREEN_POWER }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_GP_NOTIFICATION => {
                // Minimum payload: options (u16) + GPD SrcID (u32) = 6 bytes
                if payload.len() < 6 {
                    return Err(ZclStatus::MalformedCommand);
                }
                // Forwarded to sink processing (application layer).
                Ok(heapless::Vec::new())
            },
            CMD_GP_COMMISSIONING_NOTIFICATION => {
                // Minimum payload: options (u16) + GPD SrcID (u32) + security
                // frame counter (u32) = 10
                if payload.len() < 10 {
                    return Err(ZclStatus::MalformedCommand);
                }
                Ok(heapless::Vec::new())
            },
            CMD_GP_PAIRING_SEARCH
            | CMD_GP_TUNNELING_STOP
            | CMD_GP_TRANSLATION_TABLE_UPDATE
            | CMD_GP_TRANSLATION_TABLE_REQUEST
            | CMD_GP_PAIRING_CONFIGURATION
            | CMD_GP_SINK_TABLE_REQUEST
            | CMD_GP_PROXY_TABLE_RESPONSE => {
                // These commands require full GP infrastructure; accept but
                // no-op.
                Ok(heapless::Vec::new())
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
    }

    #[inline]
    fn handle_command_from(
        &mut self,
        _src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command(cmd_id, payload)
    }

    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    /// Every Proxy-side attribute is read-only capability/statistics.
    /// Sink-side pairing/security-window configuration is reset to its
    /// spec defaults; the sink/proxy tables themselves hold no GPD pairing
    /// state in this implementation (always empty placeholders) so there is
    /// nothing security-sensitive to clear.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        if matches!(self.role, GpRole::Sink | GpRole::Combined) {
            self.store.update(ATTR_GPS_COMMUNICATION_MODE, ZclValue::Bitmap8(0x01));
            self.store.update(ATTR_GPS_COMMISSIONING_EXIT_MODE, ZclValue::Bitmap8(0x01));
            self.store.update(ATTR_GPS_COMMISSIONING_WINDOW, ZclValue::U16(180));
            self.store.update(ATTR_GPS_SECURITY_LEVEL, ZclValue::Bitmap8(0x06));
        }
    }
}
