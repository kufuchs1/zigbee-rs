//! Electrical Measurement cluster (0x0B04).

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
pub const ATTR_MEASUREMENT_TYPE: AttributeId = AttributeId(0x0000);
pub const ATTR_DC_VOLTAGE: AttributeId = AttributeId(0x0100);
pub const ATTR_DC_CURRENT: AttributeId = AttributeId(0x0103);
pub const ATTR_DC_POWER: AttributeId = AttributeId(0x0106);
pub const ATTR_AC_FREQUENCY: AttributeId = AttributeId(0x0300);
pub const ATTR_RMS_VOLTAGE: AttributeId = AttributeId(0x0505);
pub const ATTR_RMS_CURRENT: AttributeId = AttributeId(0x0508);
pub const ATTR_ACTIVE_POWER: AttributeId = AttributeId(0x050B);
pub const ATTR_REACTIVE_POWER: AttributeId = AttributeId(0x050E);
pub const ATTR_APPARENT_POWER: AttributeId = AttributeId(0x050F);
pub const ATTR_POWER_FACTOR: AttributeId = AttributeId(0x0510);
pub const ATTR_AC_VOLTAGE_MULTIPLIER: AttributeId = AttributeId(0x0600);
pub const ATTR_AC_VOLTAGE_DIVISOR: AttributeId = AttributeId(0x0601);
pub const ATTR_AC_CURRENT_MULTIPLIER: AttributeId = AttributeId(0x0602);
pub const ATTR_AC_CURRENT_DIVISOR: AttributeId = AttributeId(0x0603);
pub const ATTR_AC_POWER_MULTIPLIER: AttributeId = AttributeId(0x0604);
pub const ATTR_AC_POWER_DIVISOR: AttributeId = AttributeId(0x0605);

/// The attributes of the Electrical Measurement cluster with their initial
/// values.
const ATTRIBUTES: [AttributeValue; 17] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MEASUREMENT_TYPE,
            ZclDataType::U32,
            AttributeAccess::ReadOnly,
            "MeasurementType",
        ),
        value:      ZclValue::U32(0x0000_0008),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_DC_VOLTAGE, ZclDataType::I16, AttributeAccess::ReadOnly, "DCVoltage"),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_DC_CURRENT, ZclDataType::I16, AttributeAccess::ReadOnly, "DCCurrent"),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_DC_POWER, ZclDataType::I16, AttributeAccess::ReadOnly, "DCPower"),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_FREQUENCY,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACFrequency",
        ),
        value:      ZclValue::U16(50),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_RMS_VOLTAGE,
            ZclDataType::U16,
            AttributeAccess::Reportable,
            "RMSVoltage",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_RMS_CURRENT,
            ZclDataType::U16,
            AttributeAccess::Reportable,
            "RMSCurrent",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ACTIVE_POWER,
            ZclDataType::I16,
            AttributeAccess::Reportable,
            "ActivePower",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_REACTIVE_POWER,
            ZclDataType::I16,
            AttributeAccess::ReadOnly,
            "ReactivePower",
        ),
        value:      ZclValue::I16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APPARENT_POWER,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ApparentPower",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_POWER_FACTOR,
            ZclDataType::I8,
            AttributeAccess::ReadOnly,
            "PowerFactor",
        ),
        value:      ZclValue::I8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_VOLTAGE_MULTIPLIER,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACVoltageMultiplier",
        ),
        value:      ZclValue::U16(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_VOLTAGE_DIVISOR,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACVoltageDivisor",
        ),
        value:      ZclValue::U16(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_CURRENT_MULTIPLIER,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACCurrentMultiplier",
        ),
        value:      ZclValue::U16(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_CURRENT_DIVISOR,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACCurrentDivisor",
        ),
        value:      ZclValue::U16(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_POWER_MULTIPLIER,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACPowerMultiplier",
        ),
        value:      ZclValue::U16(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_AC_POWER_DIVISOR,
            ZclDataType::U16,
            AttributeAccess::ReadOnly,
            "ACPowerDivisor",
        ),
        value:      ZclValue::U16(1),
    },
];

/// Scaling applied by clients to the raw AC measurement attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime builds the scaling with a struct literal; the switch to a constructor belongs to the \
              integration step"
)]
pub struct AcScaling {
    /// `ACCurrentDivisor`, non-zero.
    pub current_divisor:    u16,
    /// `ACCurrentMultiplier`.
    pub current_multiplier: u16,
    /// `ACPowerDivisor`, non-zero.
    pub power_divisor:      u16,
    /// `ACPowerMultiplier`.
    pub power_multiplier:   u16,
    /// `ACVoltageDivisor`, non-zero.
    pub voltage_divisor:    u16,
    /// `ACVoltageMultiplier`.
    pub voltage_multiplier: u16,
}

impl Default for AcScaling {
    #[inline]
    fn default() -> Self {
        Self {
            current_divisor:    1,
            current_multiplier: 1,
            power_divisor:      1,
            power_multiplier:   1,
            voltage_divisor:    1,
            voltage_multiplier: 1,
        }
    }
}

/// Electrical Measurement cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `electrical::ElectricalMeasurementCluster`; the rename of the cluster servers \
              belongs to the integration step"
)]
pub struct ElectricalMeasurementCluster {
    /// The cluster's attributes.
    store: AttributeStore<20>,
}

impl Default for ElectricalMeasurementCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ElectricalMeasurementCluster {
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Configure the multiplier/divisor pairs used to interpret AC readings.
    ///
    /// Divisors must be non-zero. A common smart-plug representation is
    /// decivolts (`1/10`), milliamps (`1/1000`), and whole watts (`1/1`).
    ///
    /// # Errors
    ///
    /// `InvalidValue` when a divisor is zero; no attribute changes then.
    #[inline]
    pub fn set_ac_scaling(&mut self, scaling: AcScaling) -> Result<(), ZclStatus> {
        if scaling.voltage_divisor == 0 || scaling.current_divisor == 0 || scaling.power_divisor == 0 {
            return Err(ZclStatus::InvalidValue);
        }

        let values = [
            (ATTR_AC_VOLTAGE_MULTIPLIER, scaling.voltage_multiplier),
            (ATTR_AC_VOLTAGE_DIVISOR, scaling.voltage_divisor),
            (ATTR_AC_CURRENT_MULTIPLIER, scaling.current_multiplier),
            (ATTR_AC_CURRENT_DIVISOR, scaling.current_divisor),
            (ATTR_AC_POWER_MULTIPLIER, scaling.power_multiplier),
            (ATTR_AC_POWER_DIVISOR, scaling.power_divisor),
        ];
        for (attribute, value) in values {
            self.store.update(attribute, ZclValue::U16(value));
        }
        Ok(())
    }

    /// Update electrical measurements.
    #[inline]
    pub fn set_measurements(&mut self, voltage: u16, current: u16, power: i16) {
        self.store.update(ATTR_RMS_VOLTAGE, ZclValue::U16(voltage));
        self.store.update(ATTR_RMS_CURRENT, ZclValue::U16(current));
        self.store.update(ATTR_ACTIVE_POWER, ZclValue::I16(power));
    }
}

impl Cluster for ElectricalMeasurementCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::ELECTRICAL_MEASUREMENT }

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

    /// No writable attributes: every attribute is a live measurement or
    /// fixed AC scaling configuration set by the product/board at
    /// installation time, not application state reset by a ZCL command.
    #[inline]
    fn reset_to_factory_defaults(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ac_scaling_updates_all_multiplier_divisor_pairs() {
        let mut cluster = ElectricalMeasurementCluster::new();
        let scaling = AcScaling {
            current_divisor:    1_000,
            current_multiplier: 1,
            power_divisor:      1,
            power_multiplier:   1,
            voltage_divisor:    10,
            voltage_multiplier: 1,
        };
        assert_eq!(cluster.set_ac_scaling(scaling), Ok(()));

        assert_eq!(cluster.attributes().get(ATTR_AC_VOLTAGE_DIVISOR), Some(&ZclValue::U16(10)));
        assert_eq!(cluster.attributes().get(ATTR_AC_CURRENT_DIVISOR), Some(&ZclValue::U16(1_000)));
        assert_eq!(cluster.attributes().get(ATTR_AC_POWER_MULTIPLIER), Some(&ZclValue::U16(1)));
    }

    #[test]
    fn ac_scaling_rejects_zero_divisors_without_partial_update() {
        let mut cluster = ElectricalMeasurementCluster::new();
        assert_eq!(
            cluster.set_ac_scaling(AcScaling { voltage_divisor: 10, current_divisor: 0, ..AcScaling::default() }),
            Err(ZclStatus::InvalidValue)
        );
        assert_eq!(cluster.attributes().get(ATTR_AC_VOLTAGE_DIVISOR), Some(&ZclValue::U16(1)));
    }
}
