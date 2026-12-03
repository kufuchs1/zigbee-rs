//! Ballast Configuration cluster (0x0301).
//!
//! Used by lighting ballast devices to expose configuration of the physical
//! ballast (min/max levels, lamp burn hours, etc.).

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Ballast Information
pub const ATTR_PHYSICAL_MIN_LEVEL: AttributeId = AttributeId(0x0000);
pub const ATTR_PHYSICAL_MAX_LEVEL: AttributeId = AttributeId(0x0001);
pub const ATTR_BALLAST_STATUS: AttributeId = AttributeId(0x0002);

// Ballast Settings
pub const ATTR_MIN_LEVEL: AttributeId = AttributeId(0x0010);
pub const ATTR_MAX_LEVEL: AttributeId = AttributeId(0x0011);
pub const ATTR_POWER_ON_LEVEL: AttributeId = AttributeId(0x0012);
pub const ATTR_POWER_ON_FADE_TIME: AttributeId = AttributeId(0x0013);
pub const ATTR_INTRINSIC_BALLAST_FACTOR: AttributeId = AttributeId(0x0014);
pub const ATTR_BALLAST_FACTOR_ADJUSTMENT: AttributeId = AttributeId(0x0015);

// Lamp Information
pub const ATTR_LAMP_QUANTITY: AttributeId = AttributeId(0x0020);

// Lamp Settings
pub const ATTR_LAMP_TYPE: AttributeId = AttributeId(0x0030);
pub const ATTR_LAMP_MANUFACTURER: AttributeId = AttributeId(0x0031);
pub const ATTR_LAMP_RATED_HOURS: AttributeId = AttributeId(0x0032);
pub const ATTR_LAMP_BURN_HOURS: AttributeId = AttributeId(0x0033);
pub const ATTR_LAMP_ALARM_MODE: AttributeId = AttributeId(0x0034);
pub const ATTR_LAMP_BURN_HOURS_TRIP_POINT: AttributeId = AttributeId(0x0035);

/// The attributes of a new cluster with their values, in registration order.
const ATTRIBUTES: [AttributeValue; 14] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_PHYSICAL_MIN_LEVEL,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "PhysicalMinLevel",
        ),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_PHYSICAL_MAX_LEVEL,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "PhysicalMaxLevel",
        ),
        value:      ZclValue::U8(254),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BALLAST_STATUS,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "BallastStatus",
        ),
        value:      ZclValue::U8(0x01), // ballast is operational
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_MIN_LEVEL, ZclDataType::U8, AttributeAccess::ReadWrite, "MinLevel"),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_MAX_LEVEL, ZclDataType::U8, AttributeAccess::ReadWrite, "MaxLevel"),
        value:      ZclValue::U8(254),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_POWER_ON_LEVEL,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "PowerOnLevel",
        ),
        value:      ZclValue::U8(254),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_POWER_ON_FADE_TIME,
            ZclDataType::U16,
            AttributeAccess::ReadWrite,
            "PowerOnFadeTime",
        ),
        value:      ZclValue::U16(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_INTRINSIC_BALLAST_FACTOR,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "IntrinsicBallastFactor",
        ),
        value:      ZclValue::U8(0xFF), // unknown
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_BALLAST_FACTOR_ADJUSTMENT,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "BallastFactorAdjustment",
        ),
        value:      ZclValue::U8(0xFF),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAMP_QUANTITY,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "LampQuantity",
        ),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAMP_RATED_HOURS,
            ZclDataType::U24,
            AttributeAccess::ReadWrite,
            "LampRatedHours",
        ),
        value:      ZclValue::U32(0x00FF_FFFF), // unknown
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAMP_BURN_HOURS,
            ZclDataType::U24,
            AttributeAccess::ReadWrite,
            "LampBurnHours",
        ),
        value:      ZclValue::U32(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAMP_ALARM_MODE,
            ZclDataType::U8,
            AttributeAccess::ReadWrite,
            "LampAlarmMode",
        ),
        value:      ZclValue::U8(0),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LAMP_BURN_HOURS_TRIP_POINT,
            ZclDataType::U24,
            AttributeAccess::ReadWrite,
            "LampBurnHoursTripPoint",
        ),
        value:      ZclValue::U32(0x00FF_FFFF),
    },
];

/// Ballast Configuration cluster.
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of zigbee-zcl (`clusters::ballast_config::BallastConfigCluster`); the rename belongs to the \
              integration step"
)]
pub struct BallastConfigCluster {
    /// The cluster's attributes.
    store: AttributeStore<16>,
}

impl Default for BallastConfigCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl BallastConfigCluster {
    /// A cluster with every attribute at its default.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self { store: AttributeStore::from_array(ATTRIBUTES) } }

    /// Update lamp burn hours.
    #[inline]
    pub fn set_lamp_burn_hours(&mut self, hours: u32) {
        self.store.update(ATTR_LAMP_BURN_HOURS, ZclValue::U32(hours & 0x00FF_FFFF));
    }
}

impl Cluster for BallastConfigCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::BALLAST_CONFIG }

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
        // PhysicalMinLevel/PhysicalMaxLevel/BallastStatus/LampQuantity are
        // read-only physical-capability attributes and are preserved.
        self.store.update(ATTR_MIN_LEVEL, ZclValue::U8(1));
        self.store.update(ATTR_MAX_LEVEL, ZclValue::U8(254));
        self.store.update(ATTR_POWER_ON_LEVEL, ZclValue::U8(254));
        self.store.update(ATTR_POWER_ON_FADE_TIME, ZclValue::U16(0));
        self.store.update(ATTR_INTRINSIC_BALLAST_FACTOR, ZclValue::U8(0xFF));
        self.store.update(ATTR_BALLAST_FACTOR_ADJUSTMENT, ZclValue::U8(0xFF));
        self.store.update(ATTR_LAMP_RATED_HOURS, ZclValue::U32(0x00FF_FFFF));
        self.store.update(ATTR_LAMP_BURN_HOURS, ZclValue::U32(0));
        self.store.update(ATTR_LAMP_ALARM_MODE, ZclValue::U8(0));
        self.store.update(ATTR_LAMP_BURN_HOURS_TRIP_POINT, ZclValue::U32(0x00FF_FFFF));
    }
}
