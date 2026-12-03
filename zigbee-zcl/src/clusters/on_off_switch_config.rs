//! On/Off Switch Configuration cluster (0x0007).
//!
//! Configures the behaviour of an on/off switch device.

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
pub const ATTR_SWITCH_TYPE: AttributeId = AttributeId(0x0000);
pub const ATTR_SWITCH_ACTIONS: AttributeId = AttributeId(0x0010);

// SwitchType enumeration values
pub const SWITCH_TYPE_TOGGLE: u8 = 0x00;
pub const SWITCH_TYPE_MOMENTARY: u8 = 0x01;
pub const SWITCH_TYPE_MULTIFUNCTION: u8 = 0x02;

// SwitchActions enumeration values
pub const SWITCH_ACTION_ON_OFF: u8 = 0x00;
pub const SWITCH_ACTION_OFF_ON: u8 = 0x01;
pub const SWITCH_ACTION_TOGGLE: u8 = 0x02;

/// On/Off Switch Configuration cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct OnOffSwitchConfigCluster {
    /// The cluster's attributes.
    store: AttributeStore<2>,
}

impl OnOffSwitchConfigCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(switch_type: u8) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_SWITCH_TYPE, ZclDataType::Enum8, AttributeAccess::ReadOnly, "SwitchType"),
            ZclValue::Enum8(switch_type),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_SWITCH_ACTIONS,
                ZclDataType::Enum8,
                AttributeAccess::ReadWrite,
                "SwitchActions",
            ),
            ZclValue::Enum8(SWITCH_ACTION_ON_OFF),
        );
        Self { store }
    }
}

impl Cluster for OnOffSwitchConfigCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0007) }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, _cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // No cluster-specific commands defined for On/Off Switch Configuration.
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
        // SwitchType is a physical-capability constructor parameter and is
        // preserved; SwitchActions is the only writable attribute.
        self.store.update(ATTR_SWITCH_ACTIONS, ZclValue::Enum8(SWITCH_ACTION_ON_OFF));
    }
}
