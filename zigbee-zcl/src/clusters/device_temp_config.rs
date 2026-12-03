//! Device Temperature Configuration cluster (0x0002).
//!
//! The ZCL specification defines `CurrentTemperature` (0x0000) in whole
//! degrees Celsius. ZHA exposes this cluster as a diagnostic temperature
//! entity with a divisor of 100, so this implementation intentionally stores
//! current/min/max values and thresholds in centi-degrees for ZHA
//! interoperability (2500 = 25.00 °C).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_CURRENT_TEMPERATURE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_TEMP_EXPERIENCED: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_TEMP_EXPERIENCED: AttributeId = AttributeId(0x0002);
pub const ATTR_OVER_TEMP_TOTAL_DWELL: AttributeId = AttributeId(0x0003);
pub const ATTR_DEVICE_TEMP_ALARM_MASK: AttributeId = AttributeId(0x0010);
pub const ATTR_LOW_TEMP_THRESHOLD: AttributeId = AttributeId(0x0011);
pub const ATTR_HIGH_TEMP_THRESHOLD: AttributeId = AttributeId(0x0012);
pub const ATTR_LOW_TEMP_DWELL_TRIP_POINT: AttributeId = AttributeId(0x0013);
pub const ATTR_HIGH_TEMP_DWELL_TRIP_POINT: AttributeId = AttributeId(0x0014);
pub const TEMPERATURE_UNAVAILABLE: i16 = i16::MIN;

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 9] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_CURRENT_TEMPERATURE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "CurrentTemperature",
        ),
        value:      ZclValue::I16(TEMPERATURE_UNAVAILABLE),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_TEMP_EXPERIENCED,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MinTempExperienced",
        ),
        value:      ZclValue::I16(TEMPERATURE_UNAVAILABLE),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_TEMP_EXPERIENCED,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MaxTempExperienced",
        ),
        value:      ZclValue::I16(TEMPERATURE_UNAVAILABLE),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OVER_TEMP_TOTAL_DWELL,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "OverTempTotalDwell",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DEVICE_TEMP_ALARM_MASK,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "DeviceTempAlarmMask",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LOW_TEMP_THRESHOLD,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "LowTempThreshold",
        ),
        value:      ZclValue::I16(-4000),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_HIGH_TEMP_THRESHOLD,
            ZclDataType::I16,
            AttributeAccess::ReadWrite,
            "HighTempThreshold",
        ),
        value:      ZclValue::I16(8500),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LOW_TEMP_DWELL_TRIP_POINT,
            ZclDataType::U24,
            AttributeAccess::ReadWrite,
            "LowTempDwellTripPoint",
        ),
        value:      ZclValue::U32(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_HIGH_TEMP_DWELL_TRIP_POINT,
            ZclDataType::U24,
            AttributeAccess::ReadWrite,
            "HighTempDwellTripPoint",
        ),
        value:      ZclValue::U32(1),
    },
];

/// Device Temperature Configuration cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::device_temp_config::DeviceTempConfigCluster`); the rename belongs \
              to the integration step"
)]
pub struct DeviceTempConfigCluster {
    /// The cluster's attributes.
    store: AttributeStore<9>,
}

impl Default for DeviceTempConfigCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl DeviceTempConfigCluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Update the current device temperature in **centi-degrees Celsius**
    /// (e.g., pass 2500 for 25.00 °C).  Also updates `MinTempExperienced`
    /// and `MaxTempExperienced` when the new value extends the observed range.
    #[inline]
    pub fn set_temperature(&mut self, temp_centi_c: i16) {
        let initialized =
            !matches!(self.store.get(ATTR_CURRENT_TEMPERATURE), Some(ZclValue::I16(TEMPERATURE_UNAVAILABLE)));

        self.store.update(ATTR_CURRENT_TEMPERATURE, ZclValue::I16(temp_centi_c));

        if !initialized {
            self.store.update(ATTR_MIN_TEMP_EXPERIENCED, ZclValue::I16(temp_centi_c));
            self.store.update(ATTR_MAX_TEMP_EXPERIENCED, ZclValue::I16(temp_centi_c));
            return;
        }

        let current_min = match self.store.get(ATTR_MIN_TEMP_EXPERIENCED) {
            Some(&ZclValue::I16(value)) => value,
            _ => i16::MAX,
        };
        if temp_centi_c < current_min {
            self.store.update(ATTR_MIN_TEMP_EXPERIENCED, ZclValue::I16(temp_centi_c));
        }

        let current_max = match self.store.get(ATTR_MAX_TEMP_EXPERIENCED) {
            Some(&ZclValue::I16(value)) => value,
            _ => i16::MIN,
        };
        if temp_centi_c > current_max {
            self.store.update(ATTR_MAX_TEMP_EXPERIENCED, ZclValue::I16(temp_centi_c));
        }
    }
}

impl Cluster for DeviceTempConfigCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::DEVICE_TEMP_CONFIG }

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
        // CurrentTemperature/MinTempExperienced/MaxTempExperienced/
        // OverTempTotalDwell are read-only history fed by the driver via
        // `set_temperature` and are preserved.
        self.store.update(ATTR_DEVICE_TEMP_ALARM_MASK, ZclValue::U8(0));
        self.store.update(ATTR_LOW_TEMP_THRESHOLD, ZclValue::I16(-4000));
        self.store.update(ATTR_HIGH_TEMP_THRESHOLD, ZclValue::I16(8500));
        self.store.update(ATTR_LOW_TEMP_DWELL_TRIP_POINT, ZclValue::U32(1));
        self.store.update(ATTR_HIGH_TEMP_DWELL_TRIP_POINT, ZclValue::U32(1));
    }
}
