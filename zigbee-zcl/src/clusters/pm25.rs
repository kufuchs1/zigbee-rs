//! PM2.5 Measurement cluster (0x042A).
//!
//! Reports particulate matter (≤2.5µm) concentration in µg/m³.
//! Used by air quality sensors.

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
            ZclDataType::Float32,
            AttributeAccess::Reportable,
            "MeasuredValue",
        ),
        value:      ZclValue::Float32(0.0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_MEASURED_VALUE,
            ZclDataType::Float32,
            AttributeAccess::ReadOnly,
            "MinMeasuredValue",
        ),
        value:      ZclValue::Float32(0.0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_MEASURED_VALUE,
            ZclDataType::Float32,
            AttributeAccess::ReadOnly,
            "MaxMeasuredValue",
        ),
        value:      ZclValue::Float32(999.0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_TOLERANCE,
            ZclDataType::Float32,
            AttributeAccess::ReadOnly,
            "Tolerance",
        ),
        value:      ZclValue::Float32(0.0),
    },
];

/// PM2.5 Measurement cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::pm25::Pm25Cluster`); the rename belongs to the integration step"
)]
pub struct Pm25Cluster {
    /// The cluster's attributes.
    store: AttributeStore<4>,
}

impl Default for Pm25Cluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl Pm25Cluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Set the PM2.5 concentration in µg/m³.
    #[inline]
    pub fn set_pm25(&mut self, ug_per_m3: f32) { self.store.update(ATTR_MEASURED_VALUE, ZclValue::Float32(ug_per_m3)); }
}

impl Cluster for Pm25Cluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::PM25_MEASUREMENT }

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
