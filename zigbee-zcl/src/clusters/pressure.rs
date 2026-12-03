//! Pressure Measurement cluster (0x0403).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs — values in 0.1 kPa (i.e. 1 hPa = 10 units).
pub const ATTR_MEASURED_VALUE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_MEASURED_VALUE: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_MEASURED_VALUE: AttributeId = AttributeId(0x0002);
pub const ATTR_TOLERANCE: AttributeId = AttributeId(0x0003);
pub const ATTR_SCALED_VALUE: AttributeId = AttributeId(0x0010);
pub const ATTR_MIN_SCALED_VALUE: AttributeId = AttributeId(0x0011);
pub const ATTR_MAX_SCALED_VALUE: AttributeId = AttributeId(0x0012);
pub const ATTR_SCALED_TOLERANCE: AttributeId = AttributeId(0x0013);
pub const ATTR_SCALE: AttributeId = AttributeId(0x0014);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 9] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MEASURED_VALUE,
            ZclDataType::I16,
            AttributeAccess::Reportable,
            "MeasuredValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_MEASURED_VALUE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MinMeasuredValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_MEASURED_VALUE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MaxMeasuredValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_TOLERANCE, ZclDataType::U16, AttributeAccess::ReadOnly, "Tolerance"),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SCALED_VALUE,
            ZclDataType::I16,
            AttributeAccess::Reportable,
            "ScaledValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_SCALED_VALUE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MinScaledValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_SCALED_VALUE,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "MaxScaledValue",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SCALED_TOLERANCE,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ScaledTolerance",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_SCALE, ZclDataType::I8, AttributeAccess::ReadOnly, "Scale"),
        value:      ZclValue::I8(0),
    },
];

/// Pressure Measurement cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::pressure::PressureCluster`; the rename belongs to the integration step"
)]
pub struct PressureCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl PressureCluster {
    /// A cluster measuring from `min_tenth_kpa` to `max_tenth_kpa` (in
    /// 0.1 kPa units), both measured and scaled.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(min_tenth_kpa: i16, max_tenth_kpa: i16) -> Self {
        let mut store = AttributeStore::from_array(ATTRIBUTES);
        store.update(ATTR_MIN_MEASURED_VALUE, ZclValue::I16(min_tenth_kpa));
        store.update(ATTR_MAX_MEASURED_VALUE, ZclValue::I16(max_tenth_kpa));
        store.update(ATTR_MIN_SCALED_VALUE, ZclValue::I16(min_tenth_kpa));
        store.update(ATTR_MAX_SCALED_VALUE, ZclValue::I16(max_tenth_kpa));
        Self { store }
    }

    /// Update the measured pressure (in 0.1 kPa units, e.g. 10132 = 1013.2
    /// hPa).
    #[inline]
    pub fn set_pressure(&mut self, tenth_kpa: i16) { self.store.update(ATTR_MEASURED_VALUE, ZclValue::I16(tenth_kpa)); }
}

impl Cluster for PressureCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::PRESSURE }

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

    /// No writable attributes: `MeasuredValue`/`ScaledValue` are live sensor
    /// readings fed by the driver, and the remaining attributes are fixed
    /// physical-range/scaling configuration supplied at construction.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}
