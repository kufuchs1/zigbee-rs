//! Binary Output cluster (0x0010).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

pub const ATTR_ACTIVE_TEXT: AttributeId = AttributeId(0x0004);
pub const ATTR_DESCRIPTION: AttributeId = AttributeId(0x001C);
pub const ATTR_INACTIVE_TEXT: AttributeId = AttributeId(0x002E);
pub const ATTR_MIN_OFF_TIME: AttributeId = AttributeId(0x0042);
pub const ATTR_MIN_ON_TIME: AttributeId = AttributeId(0x0043);
pub const ATTR_OUT_OF_SERVICE: AttributeId = AttributeId(0x0051);
pub const ATTR_POLARITY: AttributeId = AttributeId(0x0054);
pub const ATTR_PRESENT_VALUE: AttributeId = AttributeId(0x0055);
pub const ATTR_RELIABILITY: AttributeId = AttributeId(0x0067);
pub const ATTR_RELINQUISH_DEFAULT: AttributeId = AttributeId(0x0068);
pub const ATTR_STATUS_FLAGS: AttributeId = AttributeId(0x006F);
pub const ATTR_APPLICATION_TYPE: AttributeId = AttributeId(0x0100);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 7] = [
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
            ZclDataType::Bool,
            AttributeAccess::ReadWrite,
            "PresentValue",
        ),
        value:      ZclValue::Bool(false),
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
        definition: AttributeDefinition::new(ATTR_POLARITY, ZclDataType::U8, AttributeAccess::ReadOnly, "Polarity"),
        value:      ZclValue::U8(0),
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
            ZclDataType::Bool,
            AttributeAccess::ReadWrite,
            "RelinquishDefault",
        ),
        value:      ZclValue::Bool(false),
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

/// Binary Output cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::binary_output::BinaryOutputCluster`); the rename belongs to the \
              integration step"
)]
pub struct BinaryOutputCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl Default for BinaryOutputCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl BinaryOutputCluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Set the binary output state.
    #[inline]
    pub fn set_present_value(&mut self, active: bool) { self.store.update(ATTR_PRESENT_VALUE, ZclValue::Bool(active)); }
}

impl Cluster for BinaryOutputCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::BINARY_OUTPUT }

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
        self.store.update(ATTR_PRESENT_VALUE, ZclValue::Bool(false));
        self.store.update(ATTR_RELIABILITY, ZclValue::U8(0));
        self.store.update(ATTR_RELINQUISH_DEFAULT, ZclValue::Bool(false));
    }
}
