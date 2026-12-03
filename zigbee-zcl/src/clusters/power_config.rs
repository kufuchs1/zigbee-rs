//! Power Configuration cluster (0x0001).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs (battery information set)
pub const ATTR_BATTERY_VOLTAGE: AttributeId = AttributeId(0x0020);
pub const ATTR_BATTERY_PERCENTAGE_REMAINING: AttributeId = AttributeId(0x0021);
pub const ATTR_BATTERY_ALARM_MASK: AttributeId = AttributeId(0x0035);
pub const ATTR_BATTERY_VOLTAGE_MIN_THRESHOLD: AttributeId = AttributeId(0x0036);
pub const ATTR_BATTERY_SIZE: AttributeId = AttributeId(0x0031);
pub const ATTR_BATTERY_QUANTITY: AttributeId = AttributeId(0x0033);
pub const ATTR_BATTERY_RATED_VOLTAGE: AttributeId = AttributeId(0x0034);
pub const ATTR_BATTERY_ALARM_STATE: AttributeId = AttributeId(0x003E);

/// `BatterySize` value of an unknown battery.
const BATTERY_SIZE_UNKNOWN: u8 = 0xFF;

/// `BatteryAlarmMask` and `BatteryAlarmState` bit 0: the battery voltage is
/// below `BatteryVoltageMinThreshold`.
const ALARM_VOLTAGE_MIN_THRESHOLD: u8 = 0x01;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 8] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_VOLTAGE,
            ZclDataType::U8,
            AttributeAccess::Reportable,
            "BatteryVoltage",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_PERCENTAGE_REMAINING,
            ZclDataType::U8,
            AttributeAccess::Reportable,
            "BatteryPercentageRemaining",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_SIZE,
            ZclDataType::Enum8,
            AttributeAccess::ReadWrite,
            "BatterySize",
        ),
        value:      ZclValue::Enum8(BATTERY_SIZE_UNKNOWN),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_QUANTITY,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "BatteryQuantity",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_RATED_VOLTAGE,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "BatteryRatedVoltage",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_ALARM_MASK,
            ZclDataType::Bitmap8,
            AttributeAccess::ReadWrite,
            "BatteryAlarmMask",
        ),
        value:      ZclValue::Bitmap8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_VOLTAGE_MIN_THRESHOLD,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "BatteryVoltageMinThreshold",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BATTERY_ALARM_STATE,
            ZclDataType::Bitmap32,
            AttributeAccess::ReadOnly,
            "BatteryAlarmState",
        ),
        value:      ZclValue::Bitmap32(0),
    },
];

/// Power Configuration cluster (battery subset).
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::power_config::PowerConfigCluster`; the rename belongs to the integration \
              step"
)]
pub struct PowerConfigCluster {
    /// The cluster's attributes.
    store: AttributeStore<8>,
}

impl Default for PowerConfigCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl PowerConfigCluster {
    /// The value of the 8-bit unsigned attribute `id` (0 when unset).
    fn get_u8(&self, id: AttributeId) -> u8 {
        match self.store.get(id) {
            Some(&(ZclValue::U8(value) | ZclValue::Bitmap8(value))) => value,
            _ => 0,
        }
    }

    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Update battery percentage (in 0.5% units, e.g. 200 = 100%).
    #[inline]
    pub fn set_battery_percentage(&mut self, half_percent: u8) {
        self.store.update(ATTR_BATTERY_PERCENTAGE_REMAINING, ZclValue::U8(half_percent));
    }

    /// Set number of battery cells.
    #[inline]
    pub fn set_battery_quantity(&mut self, qty: u8) { self.store.update(ATTR_BATTERY_QUANTITY, ZclValue::U8(qty)); }

    /// Set battery rated voltage (in 100 mV units, e.g. 12 = 1.2 V for `NiMH`).
    #[inline]
    pub fn set_battery_rated_voltage(&mut self, voltage_100mv: u8) {
        self.store.update(ATTR_BATTERY_RATED_VOLTAGE, ZclValue::U8(voltage_100mv));
    }

    /// Set battery size (ZCL Enum8: 0=NoBattery, 1=Built-in, 2=Other, 3=AA,
    /// 4=AAA, …, 0xFF=Unknown).
    #[inline]
    pub fn set_battery_size(&mut self, size: u8) { self.store.update(ATTR_BATTERY_SIZE, ZclValue::Enum8(size)); }

    /// Update battery voltage (in 100 mV units, e.g. 33 = 3.3 V).
    #[inline]
    pub fn set_battery_voltage(&mut self, voltage_100mv: u8) {
        self.store.update(ATTR_BATTERY_VOLTAGE, ZclValue::U8(voltage_100mv));
    }

    /// Set minimum battery voltage threshold (100 mV units) for alarm.
    #[inline]
    pub fn set_battery_voltage_min_threshold(&mut self, voltage_100mv: u8) {
        self.store.update(ATTR_BATTERY_VOLTAGE_MIN_THRESHOLD, ZclValue::U8(voltage_100mv));
    }

    /// Recalculate `BatteryAlarmState` from current voltage vs threshold.
    ///
    /// Call this after updating the battery voltage. Sets bit 0 of
    /// `BatteryAlarmState` if voltage < min threshold (and alarm mask allows
    /// it).
    #[inline]
    pub fn update_alarm_state(&mut self) {
        let voltage = self.get_u8(ATTR_BATTERY_VOLTAGE);
        let threshold = self.get_u8(ATTR_BATTERY_VOLTAGE_MIN_THRESHOLD);
        let alarm_mask = self.get_u8(ATTR_BATTERY_ALARM_MASK);

        let below_threshold = threshold > 0 && voltage < threshold && (alarm_mask & ALARM_VOLTAGE_MIN_THRESHOLD) != 0;
        let alarm_state = if below_threshold { u32::from(ALARM_VOLTAGE_MIN_THRESHOLD) } else { 0 };
        self.store.update(ATTR_BATTERY_ALARM_STATE, ZclValue::Bitmap32(alarm_state));
    }
}

impl Cluster for PowerConfigCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::POWER_CONFIG }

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
        // BatteryVoltage/BatteryPercentageRemaining are live sensor readings
        // fed by the driver via `set_battery_voltage`/`set_battery_percentage`
        // and are preserved.
        self.store.update(ATTR_BATTERY_SIZE, ZclValue::Enum8(BATTERY_SIZE_UNKNOWN));
        self.store.update(ATTR_BATTERY_QUANTITY, ZclValue::U8(0));
        self.store.update(ATTR_BATTERY_RATED_VOLTAGE, ZclValue::U8(0));
        self.store.update(ATTR_BATTERY_ALARM_MASK, ZclValue::Bitmap8(0));
        self.store.update(ATTR_BATTERY_VOLTAGE_MIN_THRESHOLD, ZclValue::U8(0));
        // Recompute BatteryAlarmState now that the mask/threshold above have
        // been reset (the threshold-disabled case clears it to 0).
        self.update_alarm_state();
    }
}
