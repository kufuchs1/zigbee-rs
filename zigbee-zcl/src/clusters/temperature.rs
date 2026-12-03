//! Temperature Measurement cluster (0x0402).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs — values in 0.01°C units.
pub const ATTR_MEASURED_VALUE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_MEASURED_VALUE: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_MEASURED_VALUE: AttributeId = AttributeId(0x0002);
pub const ATTR_TOLERANCE: AttributeId = AttributeId(0x0003);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 4] = [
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
];

/// Temperature Measurement cluster (server, read-only).
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::temperature::TemperatureCluster`; the rename belongs to the integration step"
)]
pub struct TemperatureCluster {
    /// The cluster's attributes.
    store: AttributeStore<4>,
}

impl TemperatureCluster {
    /// A cluster measuring from `min_hundredths` to `max_hundredths` (in
    /// 0.01°C units).
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(min_hundredths: i16, max_hundredths: i16) -> Self {
        let mut store = AttributeStore::from_array(ATTRIBUTES);
        store.update(ATTR_MIN_MEASURED_VALUE, ZclValue::I16(min_hundredths));
        store.update(ATTR_MAX_MEASURED_VALUE, ZclValue::I16(max_hundredths));
        Self { store }
    }

    /// Update the measured temperature (in 0.01°C units).
    #[inline]
    pub fn set_temperature(&mut self, hundredths: i16) {
        self.store.update(ATTR_MEASURED_VALUE, ZclValue::I16(hundredths));
    }
}

impl Cluster for TemperatureCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::TEMPERATURE }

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

    /// No writable attributes: `MeasuredValue` is a live sensor reading fed
    /// by the driver, and `MinMeasuredValue`/`MaxMeasuredValue`/`Tolerance`
    /// are fixed physical-range configuration supplied at construction.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}
