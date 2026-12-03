//! Occupancy Sensing cluster (0x0406).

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
pub const ATTR_OCCUPANCY: AttributeId = AttributeId(0x0000);
pub const ATTR_OCCUPANCY_SENSOR_TYPE: AttributeId = AttributeId(0x0001);
pub const ATTR_OCCUPANCY_SENSOR_TYPE_BITMAP: AttributeId = AttributeId(0x0002);
pub const ATTR_PIR_O_TO_U_DELAY: AttributeId = AttributeId(0x0010);
pub const ATTR_PIR_U_TO_O_DELAY: AttributeId = AttributeId(0x0011);
pub const ATTR_PIR_U_TO_O_THRESHOLD: AttributeId = AttributeId(0x0012);
pub const ATTR_ULTRASONIC_O_TO_U_DELAY: AttributeId = AttributeId(0x0020);
pub const ATTR_ULTRASONIC_U_TO_O_DELAY: AttributeId = AttributeId(0x0021);

// Sensor type values
pub const SENSOR_TYPE_PIR: u8 = 0x00;
pub const SENSOR_TYPE_ULTRASONIC: u8 = 0x01;
pub const SENSOR_TYPE_PIR_AND_ULTRASONIC: u8 = 0x02;
pub const SENSOR_TYPE_PHYSICAL_CONTACT: u8 = 0x03;

/// Occupancy Sensing cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `occupancy::OccupancyCluster`; the rename of the cluster servers belongs to the \
              integration step"
)]
pub struct OccupancyCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl OccupancyCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(sensor_type: u8) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_OCCUPANCY, ZclDataType::Bitmap8, AttributeAccess::Reportable, "Occupancy"),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_OCCUPANCY_SENSOR_TYPE,
                ZclDataType::Enum8,
                AttributeAccess::ReadOnly,
                "OccupancySensorType",
            ),
            ZclValue::Enum8(sensor_type),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_OCCUPANCY_SENSOR_TYPE_BITMAP,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadOnly,
                "OccupancySensorTypeBitmap",
            ),
            ZclValue::Bitmap8(1 << sensor_type),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_PIR_O_TO_U_DELAY,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "PIROccupiedToUnoccupiedDelay",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_PIR_U_TO_O_DELAY,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "PIRUnoccupiedToOccupiedDelay",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_PIR_U_TO_O_THRESHOLD,
                ZclDataType::U8,
                AttributeAccess::ReadWrite,
                "PIRUnoccupiedToOccupiedThreshold",
            ),
            ZclValue::U8(1),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_ULTRASONIC_O_TO_U_DELAY,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "UltrasonicOccupiedToUnoccupiedDelay",
            ),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_ULTRASONIC_U_TO_O_DELAY,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "UltrasonicUnoccupiedToOccupiedDelay",
            ),
            ZclValue::U16(0),
        );
        Self { store }
    }

    /// Set the occupancy state (bit 0 = occupied).
    #[inline]
    pub fn set_occupied(&mut self, occupied: bool) {
        self.store.update(ATTR_OCCUPANCY, ZclValue::Bitmap8(u8::from(occupied)));
    }
}

impl Cluster for OccupancyCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::OCCUPANCY }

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
        // OccupancySensorType/Bitmap are physical-capability constructor
        // parameters and are preserved. Occupancy itself is a live sensor
        // reading fed by the driver via `set_occupied`.
        self.store.update(ATTR_PIR_O_TO_U_DELAY, ZclValue::U16(0));
        self.store.update(ATTR_PIR_U_TO_O_DELAY, ZclValue::U16(0));
        self.store.update(ATTR_PIR_U_TO_O_THRESHOLD, ZclValue::U8(1));
        self.store.update(ATTR_ULTRASONIC_O_TO_U_DELAY, ZclValue::U16(0));
        self.store.update(ATTR_ULTRASONIC_U_TO_O_DELAY, ZclValue::U16(0));
    }
}
