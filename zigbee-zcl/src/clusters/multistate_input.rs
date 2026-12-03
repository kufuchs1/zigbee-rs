//! Multistate Input Basic cluster (0x0012).
//!
//! Generic multi-state input object, commonly used for rotary switches,
//! multi-position selectors, or enumerated sensor readings.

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
pub const ATTR_DESCRIPTION: AttributeId = AttributeId(0x001C);
pub const ATTR_NUMBER_OF_STATES: AttributeId = AttributeId(0x004A);
pub const ATTR_OUT_OF_SERVICE: AttributeId = AttributeId(0x0051);
pub const ATTR_PRESENT_VALUE: AttributeId = AttributeId(0x0055);
pub const ATTR_RELIABILITY: AttributeId = AttributeId(0x0067);
pub const ATTR_STATUS_FLAGS: AttributeId = AttributeId(0x006F);
pub const ATTR_APPLICATION_TYPE: AttributeId = AttributeId(0x0100);

// StatusFlags bitmap bits
pub const STATUS_FLAG_IN_ALARM: u8 = 0x01;
pub const STATUS_FLAG_FAULT: u8 = 0x02;
pub const STATUS_FLAG_OVERRIDDEN: u8 = 0x04;
pub const STATUS_FLAG_OUT_OF_SERVICE: u8 = 0x08;

/// Multistate Input Basic cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "every cluster server is named `<Cluster>Cluster` and other packages name most of them; the rename of the \
              family belongs to the integration step"
)]
pub struct MultistateInputCluster {
    /// The cluster's attributes.
    store: AttributeStore<7>,
}

impl MultistateInputCluster {
    /// Get the current present value.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_value(&self) -> u16 {
        match self.store.get(ATTR_PRESENT_VALUE) {
            Some(&ZclValue::U16(value)) => value,
            _ => 0,
        }
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(number_of_states: u16) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_DESCRIPTION,
                ZclDataType::CharString,
                AttributeAccess::ReadWrite,
                "Description",
            ),
            ZclValue::CharString(heapless::Vec::new()),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_NUMBER_OF_STATES,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "NumberOfStates",
            ),
            ZclValue::U16(number_of_states),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_OUT_OF_SERVICE,
                ZclDataType::Bool,
                AttributeAccess::ReadWrite,
                "OutOfService",
            ),
            ZclValue::Bool(false),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_PRESENT_VALUE, ZclDataType::U16, AttributeAccess::Reportable, "PresentValue"),
            ZclValue::U16(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_RELIABILITY, ZclDataType::Enum8, AttributeAccess::ReadWrite, "Reliability"),
            ZclValue::Enum8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_STATUS_FLAGS,
                ZclDataType::Bitmap8,
                AttributeAccess::Reportable,
                "StatusFlags",
            ),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_APPLICATION_TYPE,
                ZclDataType::U32,
                AttributeAccess::ReadOnly,
                "ApplicationType",
            ),
            ZclValue::U32(0),
        );
        Self { store }
    }

    /// Set the present value of the multistate input.
    #[inline]
    pub fn set_value(&mut self, value: u16) { self.store.update(ATTR_PRESENT_VALUE, ZclValue::U16(value)); }
}

impl Cluster for MultistateInputCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0012) }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, _cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // No cluster-specific commands defined for Multistate Input Basic.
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
        self.store.update(ATTR_DESCRIPTION, ZclValue::CharString(heapless::Vec::new()));
        self.store.update(ATTR_OUT_OF_SERVICE, ZclValue::Bool(false));
        self.store.update(ATTR_RELIABILITY, ZclValue::Enum8(0x00));
        // PresentValue is a live sensor reading fed by the driver via
        // `set_value`, and NumberOfStates is a physical-capability
        // constructor parameter — neither is reset here.
    }
}
