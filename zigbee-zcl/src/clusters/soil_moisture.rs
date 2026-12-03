//! Soil Moisture Measurement cluster (0x0408).
//!
//! Reports relative soil moisture in hundredths of percent (0–10000 = 0–100%).
//! Used by garden/agriculture sensors.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_MEASURED_VALUE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_MEASURED_VALUE: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_MEASURED_VALUE: AttributeId = AttributeId(0x0002);
pub const ATTR_TOLERANCE: AttributeId = AttributeId(0x0003);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 4] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MEASURED_VALUE,
            ZclDataType::U16,
            AttributeAccess::Reportable,
            "MeasuredValue",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_MEASURED_VALUE,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "MinMeasuredValue",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_MEASURED_VALUE,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "MaxMeasuredValue",
        ),
        value:      ZclValue::U16(10_000),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_TOLERANCE, ZclDataType::U16, AttributeAccess::ReadOnly, "Tolerance"),
        value:      ZclValue::U16(0),
    },
];

/// Soil Moisture Measurement cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::soil_moisture::SoilMoistureCluster`; the rename belongs to the integration step"
)]
pub struct SoilMoistureCluster {
    /// The cluster's attributes.
    store: AttributeStore<4>,
}

impl Default for SoilMoistureCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl SoilMoistureCluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Set soil moisture in hundredths of percent (e.g. 5000 = 50.00%).
    #[inline]
    pub fn set_moisture(&mut self, hundredths_pct: u16) {
        self.store.update(ATTR_MEASURED_VALUE, ZclValue::U16(hundredths_pct));
    }
}

impl Cluster for SoilMoistureCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::SOIL_MOISTURE }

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
