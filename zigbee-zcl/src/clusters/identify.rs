//! Identify cluster (0x0003).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeStore},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole, definition, register, update},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_IDENTIFY_TIME: AttributeId = AttributeId(0x0000);

// Command IDs
pub const CMD_IDENTIFY: CommandId = CommandId(0x00);
pub const CMD_IDENTIFY_QUERY: CommandId = CommandId(0x01);
pub const CMD_TRIGGER_EFFECT: CommandId = CommandId(0x40);

// Response command IDs (server to client)
pub const CMD_IDENTIFY_QUERY_RESPONSE: CommandId = CommandId(0x00);

/// Identify cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime and zigbee-tests name `identify::IdentifyCluster`; the rename of the cluster servers \
              belongs to the integration step"
)]
pub struct IdentifyCluster {
    /// Pending trigger effect: (`effect_id`, `effect_variant`).
    /// Set by `TriggerEffect` command, cleared by application via
    /// `take_pending_effect()`.
    pending_effect: Option<(u8, u8)>,
    /// The cluster's attributes.
    store:          AttributeStore<1>,
}

impl Default for IdentifyCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl IdentifyCluster {
    /// Check if there is a pending trigger effect (without consuming it).
    #[inline]
    #[must_use = "the state is only read"]
    pub const fn has_pending_effect(&self) -> bool { self.pending_effect.is_some() }

    /// Whether the device is currently identifying.
    #[inline]
    #[must_use = "the state is only read"]
    pub fn is_identifying(&self) -> bool {
        matches!(self.store.get(ATTR_IDENTIFY_TIME), Some(&ZclValue::U16(time)) if time > 0)
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new() -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            definition(ATTR_IDENTIFY_TIME, ZclDataType::U16, AttributeAccess::ReadWrite, "IdentifyTime"),
            ZclValue::U16(0),
        );
        Self { pending_effect: None, store }
    }

    /// Returns the pending trigger effect if one was received, or `None`.
    /// Calling this clears the pending effect.
    #[inline]
    pub const fn take_pending_effect(&mut self) -> Option<(u8, u8)> { self.pending_effect.take() }

    /// Tick down identify timer by `elapsed_secs`.
    #[inline]
    pub fn tick(&mut self, elapsed_secs: u16) {
        if let Some(&ZclValue::U16(time)) = self.store.get(ATTR_IDENTIFY_TIME) {
            let remaining = time.saturating_sub(elapsed_secs);
            update(&mut self.store, ATTR_IDENTIFY_TIME, ZclValue::U16(remaining));
        }
    }
}

impl Cluster for IdentifyCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::IDENTIFY }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::from_slice(&[0x00]).unwrap_or_default() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_IDENTIFY => {
                let Some(&time) = payload.first_chunk::<2>() else {
                    return Err(ZclStatus::MalformedCommand);
                };
                update(&mut self.store, ATTR_IDENTIFY_TIME, ZclValue::U16(u16::from_le_bytes(time)));
                Ok(heapless::Vec::new())
            },
            CMD_IDENTIFY_QUERY => {
                // Respond with IdentifyQueryResponse if identifying.
                match self.store.get(ATTR_IDENTIFY_TIME) {
                    Some(&ZclValue::U16(time)) if time > 0 => {
                        Ok(heapless::Vec::from_slice(&time.to_le_bytes()).unwrap_or_default())
                    },
                    _ => Ok(heapless::Vec::new()),
                }
            },
            CMD_TRIGGER_EFFECT => {
                // Payload: effect_id (u8) + effect_variant (u8)
                let &[effect_id, effect_variant, ..] = payload else {
                    return Err(ZclStatus::MalformedCommand);
                };
                self.pending_effect = Some((effect_id, effect_variant));
                Ok(heapless::Vec::new())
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
        heapless::Vec::from_slice(&[0x00, 0x01, 0x40]).unwrap_or_default()
    }

    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        update(&mut self.store, ATTR_IDENTIFY_TIME, ZclValue::U16(0));
        self.pending_effect = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_clears_identify_timer_and_pending_effect() {
        let mut cluster = IdentifyCluster::new();
        // Start identifying and queue a trigger-effect command.
        assert_eq!(cluster.handle_command(CMD_IDENTIFY, &30_u16.to_le_bytes()), Ok(heapless::Vec::new()));
        assert_eq!(cluster.handle_command(CMD_TRIGGER_EFFECT, &[0x00, 0x00]), Ok(heapless::Vec::new()));
        assert!(cluster.is_identifying());
        assert!(cluster.has_pending_effect());

        Cluster::reset_to_factory_defaults(&mut cluster);

        assert!(!cluster.is_identifying());
        assert_eq!(cluster.attributes().get(ATTR_IDENTIFY_TIME), Some(&ZclValue::U16(0)));
        assert!(!cluster.has_pending_effect());
        assert!(cluster.take_pending_effect().is_none());
    }
}
