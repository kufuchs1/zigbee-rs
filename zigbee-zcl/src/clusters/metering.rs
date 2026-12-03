//! Simple Metering cluster (0x0702).
//!
//! Smart Energy metering for electricity, gas, water, etc. Provides
//! cumulative summation counters, instantaneous demand readings, and
//! formatting/unit metadata. Read/report only — no cluster-specific commands.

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
pub const ATTR_CURRENT_SUMMATION_DELIVERED: AttributeId = AttributeId(0x0000);
pub const ATTR_CURRENT_SUMMATION_RECEIVED: AttributeId = AttributeId(0x0001);
pub const ATTR_UNIT_OF_MEASURE: AttributeId = AttributeId(0x0300);
pub const ATTR_MULTIPLIER: AttributeId = AttributeId(0x0301);
pub const ATTR_DIVISOR: AttributeId = AttributeId(0x0302);
pub const ATTR_SUMMATION_FORMATTING: AttributeId = AttributeId(0x0303);
pub const ATTR_DEMAND_FORMATTING: AttributeId = AttributeId(0x0304);
pub const ATTR_METERING_DEVICE_TYPE: AttributeId = AttributeId(0x0308);
pub const ATTR_INSTANTANEOUS_DEMAND: AttributeId = AttributeId(0x0400);
pub const ATTR_POWER_FACTOR: AttributeId = AttributeId(0x0510);

// Unit of measure values
pub const UNIT_KWH: u8 = 0x00;
pub const UNIT_M3: u8 = 0x01;
pub const UNIT_FT3: u8 = 0x02;
pub const UNIT_CCF: u8 = 0x03;
pub const UNIT_US_GAL: u8 = 0x04;
pub const UNIT_IMP_GAL: u8 = 0x05;
pub const UNIT_BTU: u8 = 0x06;
pub const UNIT_LITERS: u8 = 0x07;
pub const UNIT_KPA: u8 = 0x08;

// Metering device type values
pub const DEVICE_TYPE_ELECTRIC: u8 = 0x00;
pub const DEVICE_TYPE_GAS: u8 = 0x01;
pub const DEVICE_TYPE_WATER: u8 = 0x02;

/// The largest value of a 48-bit summation counter.
const MAX_U48: u64 = (1_u64 << 48_u32) - 1;

/// Simple Metering cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `metering::MeteringCluster`; the rename of the cluster servers belongs to the \
              integration step"
)]
pub struct MeteringCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl MeteringCluster {
    /// Add energy to the delivered summation counter.
    #[inline]
    pub fn add_energy_delivered(&mut self, wh: u64) {
        let current = match self.store.get(ATTR_CURRENT_SUMMATION_DELIVERED) {
            Some(&ZclValue::U48(value)) => value,
            _ => 0,
        };
        self.set_total_delivered(current.saturating_add(wh));
    }

    /// Get the total energy delivered counter.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn get_total_delivered(&self) -> u64 {
        match self.store.get(ATTR_CURRENT_SUMMATION_DELIVERED) {
            Some(&ZclValue::U48(value)) => value,
            _ => 0,
        }
    }

    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(unit: u8, multiplier: u32, divisor: u32) -> Self {
        let mut store = AttributeStore::new();
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_CURRENT_SUMMATION_DELIVERED,
                ZclDataType::U48,
                AttributeAccess::Reportable,
                "CurrentSummationDelivered",
            ),
            ZclValue::U48(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_CURRENT_SUMMATION_RECEIVED,
                ZclDataType::U48,
                AttributeAccess::Reportable,
                "CurrentSummationReceived",
            ),
            ZclValue::U48(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_UNIT_OF_MEASURE,
                ZclDataType::Enum8,
                AttributeAccess::ReadOnly,
                "UnitOfMeasure",
            ),
            ZclValue::Enum8(unit),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_MULTIPLIER, ZclDataType::U24, AttributeAccess::ReadOnly, "Multiplier"),
            ZclValue::U24(multiplier),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_DIVISOR, ZclDataType::U24, AttributeAccess::ReadOnly, "Divisor"),
            ZclValue::U24(divisor),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_SUMMATION_FORMATTING,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadOnly,
                "SummationFormatting",
            ),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_DEMAND_FORMATTING,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadOnly,
                "DemandFormatting",
            ),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_METERING_DEVICE_TYPE,
                ZclDataType::Bitmap8,
                AttributeAccess::ReadOnly,
                "MeteringDeviceType",
            ),
            ZclValue::Bitmap8(0x00),
        );
        register(
            &mut store,
            AttributeDefinition::new(
                ATTR_INSTANTANEOUS_DEMAND,
                ZclDataType::I32,
                AttributeAccess::Reportable,
                "InstantaneousDemand",
            ),
            ZclValue::I32(0),
        );
        register(
            &mut store,
            AttributeDefinition::new(ATTR_POWER_FACTOR, ZclDataType::I8, AttributeAccess::ReadOnly, "PowerFactor"),
            ZclValue::I8(0),
        );
        Self { store }
    }

    /// Set the instantaneous demand in watts (signed).
    #[inline]
    pub fn set_instantaneous_demand(&mut self, watts: i32) {
        self.store.update(ATTR_INSTANTANEOUS_DEMAND, ZclValue::I32(watts));
    }

    /// Restore the cumulative delivered-energy counter from durable storage.
    #[inline]
    pub fn set_total_delivered(&mut self, wh: u64) {
        self.store.update(ATTR_CURRENT_SUMMATION_DELIVERED, ZclValue::U48(wh.min(MAX_U48)));
    }
}

impl Cluster for MeteringCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::METERING }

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

    /// No writable attributes. `CurrentSummationDelivered`/`...Received` are
    /// durable, billing-relevant cumulative registers and MUST survive a
    /// Basic cluster reset; the remaining attributes are fixed unit/scaling
    /// configuration supplied at construction.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_delivered_can_be_restored_and_saturates_to_u48() {
        let mut cluster = MeteringCluster::new(UNIT_KWH, 1, 1_000);
        cluster.set_total_delivered(12_345);
        assert_eq!(cluster.get_total_delivered(), 12_345);

        cluster.set_total_delivered(u64::MAX);
        assert_eq!(cluster.get_total_delivered(), MAX_U48);
        cluster.add_energy_delivered(1);
        assert_eq!(cluster.get_total_delivered(), MAX_U48);
    }
}
