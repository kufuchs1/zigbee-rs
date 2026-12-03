//! Alarms cluster (0x0009).
//!
//! Provides a mechanism for alerting the network about device-specific alarms.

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
pub const ATTR_ALARM_COUNT: AttributeId = AttributeId(0x0000);

// Client→Server command IDs
pub const CMD_RESET_ALARM: CommandId = CommandId(0x00);
pub const CMD_RESET_ALL_ALARMS: CommandId = CommandId(0x01);
pub const CMD_GET_ALARM: CommandId = CommandId(0x02);
pub const CMD_RESET_ALARM_LOG: CommandId = CommandId(0x03);

// Server→Client command IDs
pub const CMD_ALARM: CommandId = CommandId(0x00);
pub const CMD_GET_ALARM_RESPONSE: CommandId = CommandId(0x01);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 1] = [AttributeValue {
    definition: AttributeDefinition::new(ATTR_ALARM_COUNT, ZclDataType::U16, AttributeAccess::ReadOnly, "AlarmCount"),
    value:      ZclValue::U16(0),
}];

/// Alarms cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::alarms::AlarmsCluster`); the rename belongs to the integration step"
)]
pub struct AlarmsCluster {
    /// The cluster's attributes.
    store: AttributeStore<1>,
}

impl Default for AlarmsCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl AlarmsCluster {
    /// Build an Alarm notification payload (server→client).
    #[inline]
    #[must_use = "the payload is only built"]
    pub const fn build_alarm_payload(alarm_code: u8, cluster_id: u16) -> heapless::Vec<u8, 64> {
        let [cluster_lo, cluster_hi] = cluster_id.to_le_bytes();
        heapless::Vec::from_array([alarm_code, cluster_lo, cluster_hi])
    }

    /// Build a `GetAlarmResponse` payload (server→client).
    #[inline]
    #[must_use = "the payload is only built"]
    pub const fn build_get_alarm_response(
        status: u8,
        alarm_code: u8,
        cluster_id: u16,
        timestamp: u32,
    ) -> heapless::Vec<u8, 64> {
        let [cluster_lo, cluster_hi] = cluster_id.to_le_bytes();
        let [time_0, time_1, time_2, time_3] = timestamp.to_le_bytes();
        heapless::Vec::from_array([status, alarm_code, cluster_lo, cluster_hi, time_0, time_1, time_2, time_3])
    }

    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }
}

impl Cluster for AlarmsCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ALARMS }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([CMD_ALARM.0, CMD_GET_ALARM_RESPONSE.0])
    }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_RESET_ALARM => {
                if payload.len() < 3 {
                    return Err(ZclStatus::MalformedCommand);
                }
                // alarm_code (u8) + cluster_id (u16 LE) — acknowledged
                Ok(heapless::Vec::new())
            },
            CMD_RESET_ALL_ALARMS | CMD_RESET_ALARM_LOG => {
                self.store.update(ATTR_ALARM_COUNT, ZclValue::U16(0));
                Ok(heapless::Vec::new())
            },
            CMD_GET_ALARM => {
                // Respond with GetAlarmResponse: no pending alarms → status
                // 0x01 (NOT_FOUND)
                Ok(Self::build_get_alarm_response(0x01, 0x00, 0x0000, 0))
            },
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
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
    fn received_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([CMD_RESET_ALARM.0, CMD_RESET_ALL_ALARMS.0, CMD_GET_ALARM.0, CMD_RESET_ALARM_LOG.0])
    }

    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        // AlarmCount tracks the pending-alarm log, which the cluster's own
        // Reset Alarm(s) commands already clear to 0 — restore that idle
        // state here too.
        self.store.update(ATTR_ALARM_COUNT, ZclValue::U16(0));
    }
}
