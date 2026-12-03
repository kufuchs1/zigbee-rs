//! Diagnostics cluster (0x0B05).
//!
//! Exposes network-layer and MAC-layer counters for monitoring device health.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_NUMBER_OF_RESETS: AttributeId = AttributeId(0x0000);
pub const ATTR_MAC_RX_BCAST: AttributeId = AttributeId(0x0100);
pub const ATTR_MAC_TX_BCAST: AttributeId = AttributeId(0x0101);
pub const ATTR_MAC_RX_UCAST: AttributeId = AttributeId(0x0102);
pub const ATTR_MAC_TX_UCAST: AttributeId = AttributeId(0x0103);
pub const ATTR_MAC_TX_UCAST_RETRY: AttributeId = AttributeId(0x0104);
pub const ATTR_MAC_TX_UCAST_FAIL: AttributeId = AttributeId(0x0105);
pub const ATTR_APS_RX_BCAST: AttributeId = AttributeId(0x0106);
pub const ATTR_APS_TX_BCAST: AttributeId = AttributeId(0x0107);
pub const ATTR_APS_RX_UCAST: AttributeId = AttributeId(0x0108);
pub const ATTR_APS_TX_UCAST_SUCCESS: AttributeId = AttributeId(0x0109);
pub const ATTR_APS_TX_UCAST_RETRY: AttributeId = AttributeId(0x010A);
pub const ATTR_APS_TX_UCAST_FAIL: AttributeId = AttributeId(0x010B);
pub const ATTR_LAST_MESSAGE_LQI: AttributeId = AttributeId(0x011C);
pub const ATTR_LAST_MESSAGE_RSSI: AttributeId = AttributeId(0x011D);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 15] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_NUMBER_OF_RESETS,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "NumberOfResets",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_RX_BCAST,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "MacRxBcast",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_TX_BCAST,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "MacTxBcast",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_RX_UCAST,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "MacRxUcast",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_TX_UCAST,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "MacTxUcast",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_TX_UCAST_RETRY,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "MacTxUcastRetry",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MAC_TX_UCAST_FAIL,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "MacTxUcastFail",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_RX_BCAST,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSRxBcast",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_TX_BCAST,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSTxBcast",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_RX_UCAST,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSRxUcast",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_TX_UCAST_SUCCESS,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSTxUcastSuccess",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_TX_UCAST_RETRY,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSTxUcastRetry",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APS_TX_UCAST_FAIL,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "APSTxUcastFail",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAST_MESSAGE_LQI,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "LastMessageLQI",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAST_MESSAGE_RSSI,
            ZclDataType::I8,
            AttributeAccess::ReadOnly,
            "LastMessageRSSI",
        ),
        value:      ZclValue::I8(0),
    },
];

/// Diagnostics cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::diagnostics::DiagnosticsCluster`); the rename belongs to the \
              integration step"
)]
pub struct DiagnosticsCluster {
    /// The cluster's attributes.
    store: AttributeStore<15>,
}

impl Default for DiagnosticsCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl DiagnosticsCluster {
    /// Increment a U16 or U32 counter attribute by one (saturating).
    #[inline]
    pub fn increment_counter(&mut self, attr: AttributeId) {
        match self.store.get(attr) {
            Some(&ZclValue::U16(count)) => {
                self.store.update(attr, ZclValue::U16(count.saturating_add(1)));
            },
            Some(&ZclValue::U32(count)) => {
                self.store.update(attr, ZclValue::U32(count.saturating_add(1)));
            },
            _ => {},
        }
    }

    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }
}

impl Cluster for DiagnosticsCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId(0x0B05) }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, _cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        // No cluster-specific commands defined for Diagnostics cluster.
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

    /// No writable attributes: every counter is a monitoring statistic
    /// maintained by the stack, not application state a Basic cluster reset
    /// should discard.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}
