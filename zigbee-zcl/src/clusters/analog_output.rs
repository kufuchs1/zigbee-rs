//! Analog Output cluster (0x000D).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_DESCRIPTION: AttributeId = AttributeId(0x001C);
pub const ATTR_MAX_PRESENT_VALUE: AttributeId = AttributeId(0x0041);
pub const ATTR_MIN_PRESENT_VALUE: AttributeId = AttributeId(0x0045);
pub const ATTR_OUT_OF_SERVICE: AttributeId = AttributeId(0x0051);
pub const ATTR_PRESENT_VALUE: AttributeId = AttributeId(0x0055);
pub const ATTR_RELIABILITY: AttributeId = AttributeId(0x0067);
pub const ATTR_RELINQUISH_DEFAULT: AttributeId = AttributeId(0x0068);
pub const ATTR_RESOLUTION: AttributeId = AttributeId(0x006A);
pub const ATTR_STATUS_FLAGS: AttributeId = AttributeId(0x006F);
pub const ATTR_ENGINEERING_UNITS: AttributeId = AttributeId(0x0075);
pub const ATTR_APPLICATION_TYPE: AttributeId = AttributeId(0x0100);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 10] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_OUT_OF_SERVICE,
            ZclDataType::Bool,
            AttributeAccess::ReadWrite,
            "OutOfService",
        ),
        value:      ZclValue::Bool(false),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_PRESENT_VALUE,
            ZclDataType::Float32,
            AttributeAccess::ReadWrite,
            "PresentValue",
        ),
        value:      ZclValue::Float32(0.0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_STATUS_FLAGS,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "StatusFlags",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAX_PRESENT_VALUE,
            ZclDataType::Float32,
            AttributeAccess::ReadWrite,
            "MaxPresentValue",
        ),
        value:      ZclValue::Float32(f32::MAX),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MIN_PRESENT_VALUE,
            ZclDataType::Float32,
            AttributeAccess::ReadWrite,
            "MinPresentValue",
        ),
        value:      ZclValue::Float32(f32::MIN),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_RELIABILITY,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "Reliability",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_RELINQUISH_DEFAULT,
            ZclDataType::Float32,
            AttributeAccess::ReadWrite,
            "RelinquishDefault",
        ),
        value:      ZclValue::Float32(0.0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_RESOLUTION,
            ZclDataType::Float32,
            AttributeAccess::ReadOnly,
            "Resolution",
        ),
        value:      ZclValue::Float32(0.1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ENGINEERING_UNITS,
            ZclDataType::U16,
            AttributeAccess::ReadWrite,
            "EngineeringUnits",
        ),
        value:      ZclValue::U16(95),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APPLICATION_TYPE,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "ApplicationType",
        ),
        value:      ZclValue::U32(0),
    },
];

/// Analog Output cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::analog_output::AnalogOutputCluster`); the rename belongs to the \
              integration step"
)]
pub struct AnalogOutputCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl Default for AnalogOutputCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl AnalogOutputCluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Set the output value.
    #[inline]
    pub fn set_present_value(&mut self, val: f32) { self.store.update(ATTR_PRESENT_VALUE, ZclValue::Float32(val)); }
}

impl Cluster for AnalogOutputCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ANALOG_OUTPUT }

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
        self.store.update(ATTR_OUT_OF_SERVICE, ZclValue::Bool(false));
        self.store.update(ATTR_PRESENT_VALUE, ZclValue::Float32(0.0));
        self.store.update(ATTR_MAX_PRESENT_VALUE, ZclValue::Float32(f32::MAX));
        self.store.update(ATTR_MIN_PRESENT_VALUE, ZclValue::Float32(f32::MIN));
        self.store.update(ATTR_RELIABILITY, ZclValue::U8(0));
        self.store.update(ATTR_RELINQUISH_DEFAULT, ZclValue::Float32(0.0));
        self.store.update(ATTR_ENGINEERING_UNITS, ZclValue::U16(95));
    }
}
