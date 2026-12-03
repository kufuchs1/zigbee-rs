//! Illuminance Level Sensing cluster (0x0401).
//!
//! Provides threshold-based illuminance level (dark/bright/etc.) as opposed to
//! the raw lux value from the Illuminance Measurement cluster (0x0400).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, register},
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_LEVEL_STATUS: AttributeId = AttributeId(0x0000);
pub const ATTR_LIGHT_SENSOR_TYPE: AttributeId = AttributeId(0x0001);
pub const ATTR_ILLUMINANCE_TARGET_LEVEL: AttributeId = AttributeId(0x0010);

/// Level status values.
pub const LEVEL_ON_TARGET: u8 = 0x00;
pub const LEVEL_BELOW_TARGET: u8 = 0x01;
pub const LEVEL_ABOVE_TARGET: u8 = 0x02;

/// Illuminance Level Sensing cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-tests names `illuminance_level::IlluminanceLevelCluster`; the rename of the cluster servers \
              belongs to the integration step"
)]
pub struct IlluminanceLevelCluster {
    /// The cluster's attributes.
    store: AttributeStore<3>,
}

impl Default for IlluminanceLevelCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl IlluminanceLevelCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_LEVEL_STATUS, ZclDataType::U8, AttributeAccess::Reportable, "LevelStatus"),
            ZclValue::U8(LEVEL_ON_TARGET),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_LIGHT_SENSOR_TYPE,
                ZclDataType::U8,
                AttributeAccess::ReadOnly,
                "LightSensorType",
            ),
            ZclValue::U8(0xFF), // unknown
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_ILLUMINANCE_TARGET_LEVEL,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "IlluminanceTargetLevel",
            ),
            ZclValue::U16(0),
        );
        Self { store }
    }

    /// Set the level status.
    #[inline]
    pub fn set_level_status(&mut self, status: u8) { self.store.update(ATTR_LEVEL_STATUS, ZclValue::U8(status)); }
}

impl Cluster for IlluminanceLevelCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ILLUMINANCE_LEVEL_SENSING }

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
        self.store.update(ATTR_ILLUMINANCE_TARGET_LEVEL, ZclValue::U16(0));
        // LevelStatus is a live threshold-comparison output fed by the
        // driver via `set_level_status`, not a client-writable attribute.
    }
}
