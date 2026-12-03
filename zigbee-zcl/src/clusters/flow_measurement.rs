//! Flow Measurement cluster (0x0404).
//!
//! Reports fluid flow rate in units of 0.1 m³/h. Same attribute
//! pattern as Temperature / Pressure / Humidity measurement clusters.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_MEASURED_VALUE: AttributeId = AttributeId(0x0000);
pub const ATTR_MIN_MEASURED_VALUE: AttributeId = AttributeId(0x0001);
pub const ATTR_MAX_MEASURED_VALUE: AttributeId = AttributeId(0x0002);
pub const ATTR_TOLERANCE: AttributeId = AttributeId(0x0003);

/// Flow Measurement cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct FlowMeasurementCluster {
    /// The cluster's attributes.
    store: AttributeStore<4>,
}

impl FlowMeasurementCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(min: u16, max: u16) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::Reportable,
                "MeasuredValue",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MIN_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "MinMeasuredValue",
            ),
            ZclValue::U16(min),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_MAX_MEASURED_VALUE,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "MaxMeasuredValue",
            ),
            ZclValue::U16(max),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_TOLERANCE, ZclDataType::U16, AttributeAccess::ReadOnly, "Tolerance"),
            ZclValue::U16(0),
        );
        Self { store }
    }

    /// Update the measured flow value (in units of 0.1 m³/h).
    #[inline]
    pub fn set_flow(&mut self, value: u16) { self.store.update(ATTR_MEASURED_VALUE, ZclValue::U16(value)); }
}

impl Cluster for FlowMeasurementCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0404) }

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
