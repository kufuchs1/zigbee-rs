//! Fan Control cluster (0x0202).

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
pub const ATTR_FAN_MODE: AttributeId = AttributeId(0x0000);
pub const ATTR_FAN_MODE_SEQUENCE: AttributeId = AttributeId(0x0001);

// FanMode values
pub const FAN_MODE_OFF: u8 = 0x00;
pub const FAN_MODE_LOW: u8 = 0x01;
pub const FAN_MODE_MEDIUM: u8 = 0x02;
pub const FAN_MODE_HIGH: u8 = 0x03;
pub const FAN_MODE_ON: u8 = 0x04;
pub const FAN_MODE_AUTO: u8 = 0x05;
pub const FAN_MODE_SMART: u8 = 0x06;

// FanModeSequence values
pub const FAN_SEQ_LOW_MED_HIGH: u8 = 0x00;
pub const FAN_SEQ_LOW_HIGH: u8 = 0x01;
pub const FAN_SEQ_LOW_MED_HIGH_AUTO: u8 = 0x02;
pub const FAN_SEQ_LOW_HIGH_AUTO: u8 = 0x03;
pub const FAN_SEQ_ON_AUTO: u8 = 0x04;

/// Fan Control cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct FanControlCluster {
    /// The cluster's attributes.
    store: AttributeStore<2>,
}

impl Default for FanControlCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl FanControlCluster {
    /// Get the current fan mode.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn fan_mode(&self) -> u8 {
        match self.store.get(ATTR_FAN_MODE) {
            Some(&ZclValue::Enum8(value)) => value,
            _ => FAN_MODE_AUTO,
        }
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(ATTR_FAN_MODE, ZclDataType::Enum8, AttributeAccess::ReadWrite, "FanMode"),
            ZclValue::Enum8(FAN_MODE_AUTO),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_FAN_MODE_SEQUENCE,
                ZclDataType::Enum8,
                AttributeAccess::ReadWrite,
                "FanModeSequence",
            ),
            ZclValue::Enum8(FAN_SEQ_LOW_MED_HIGH_AUTO),
        );
        Self { store }
    }

    /// Set the fan mode.
    #[inline]
    pub fn set_fan_mode(&mut self, mode: u8) { self.store.update(ATTR_FAN_MODE, ZclValue::Enum8(mode)); }
}

impl Cluster for FanControlCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0202) }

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
        self.store.update(ATTR_FAN_MODE, ZclValue::Enum8(FAN_MODE_AUTO));
        self.store.update(ATTR_FAN_MODE_SEQUENCE, ZclValue::Enum8(FAN_SEQ_LOW_MED_HIGH_AUTO));
    }
}
