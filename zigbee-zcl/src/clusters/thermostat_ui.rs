//! Thermostat User Interface Configuration cluster (0x0204).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_TEMPERATURE_DISPLAY_MODE: AttributeId = AttributeId(0x0000);
pub const ATTR_KEYPAD_LOCKOUT: AttributeId = AttributeId(0x0001);
pub const ATTR_SCHEDULE_PROGRAMMING_VISIBILITY: AttributeId = AttributeId(0x0002);

// TemperatureDisplayMode values
pub const DISPLAY_CELSIUS: u8 = 0x00;
pub const DISPLAY_FAHRENHEIT: u8 = 0x01;

// KeypadLockout values
pub const KEYPAD_NO_LOCKOUT: u8 = 0x00;
pub const KEYPAD_LEVEL1: u8 = 0x01;
pub const KEYPAD_LEVEL2: u8 = 0x02;
pub const KEYPAD_LEVEL3: u8 = 0x03;
pub const KEYPAD_LEVEL4: u8 = 0x04;
pub const KEYPAD_LEVEL5: u8 = 0x05;

// ScheduleProgrammingVisibility values
pub const SCHEDULE_ENABLED: u8 = 0x00;
pub const SCHEDULE_DISABLED: u8 = 0x01;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 3] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_TEMPERATURE_DISPLAY_MODE,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "TemperatureDisplayMode",
        ),
        value:      ZclValue::Enum8(DISPLAY_CELSIUS),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_KEYPAD_LOCKOUT,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "KeypadLockout",
        ),
        value:      ZclValue::Enum8(KEYPAD_NO_LOCKOUT),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SCHEDULE_PROGRAMMING_VISIBILITY,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "ScheduleProgrammingVisibility",
        ),
        value:      ZclValue::Enum8(SCHEDULE_ENABLED),
    },
];

/// Thermostat User Interface Configuration cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::thermostat_ui::ThermostatUiCluster`); the rename belongs to the \
              integration step"
)]
pub struct ThermostatUiCluster {
    /// The cluster's attributes.
    store: AttributeStore<3>,
}

impl Default for ThermostatUiCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ThermostatUiCluster {
    /// Get current temperature display mode.
    #[inline]
    #[must_use = "the display mode is only read"]
    pub fn display_mode(&self) -> u8 { self.enum8(ATTR_TEMPERATURE_DISPLAY_MODE, DISPLAY_CELSIUS) }

    /// The value of the 8-bit enumeration attribute `id`, `default` when
    /// unset.
    fn enum8(&self, id: AttributeId, default: u8) -> u8 {
        match self.store.get(id) {
            Some(&ZclValue::Enum8(value)) => value,
            _ => default,
        }
    }

    /// Get current keypad lockout level.
    #[inline]
    #[must_use = "the keypad lockout level is only read"]
    pub fn keypad_lockout(&self) -> u8 { self.enum8(ATTR_KEYPAD_LOCKOUT, KEYPAD_NO_LOCKOUT) }

    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Set temperature display mode.
    #[inline]
    pub fn set_display_mode(&mut self, mode: u8) {
        self.store.update(ATTR_TEMPERATURE_DISPLAY_MODE, ZclValue::Enum8(mode));
    }

    /// Set keypad lockout level.
    #[inline]
    pub fn set_keypad_lockout(&mut self, level: u8) { self.store.update(ATTR_KEYPAD_LOCKOUT, ZclValue::Enum8(level)); }
}

impl Cluster for ThermostatUiCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::THERMOSTAT_UI }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, _cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        Err(ZclStatus::UnsupClusterCommand)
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

    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        self.store.update(ATTR_TEMPERATURE_DISPLAY_MODE, ZclValue::Enum8(DISPLAY_CELSIUS));
        self.store.update(ATTR_KEYPAD_LOCKOUT, ZclValue::Enum8(KEYPAD_NO_LOCKOUT));
        self.store.update(ATTR_SCHEDULE_PROGRAMMING_VISIBILITY, ZclValue::Enum8(SCHEDULE_ENABLED));
    }
}
