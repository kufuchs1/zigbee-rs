//! Basic cluster (0x0000) — mandatory for all Zigbee devices.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{MAX_STRING_LEN, ZclDataType, ZclValue},
};
use core::str;

// Attribute IDs
pub const ATTR_ZCL_VERSION: AttributeId = AttributeId(0x0000);
pub const ATTR_APPLICATION_VERSION: AttributeId = AttributeId(0x0001);
pub const ATTR_STACK_VERSION: AttributeId = AttributeId(0x0002);
pub const ATTR_HW_VERSION: AttributeId = AttributeId(0x0003);
pub const ATTR_MANUFACTURER_NAME: AttributeId = AttributeId(0x0004);
pub const ATTR_MODEL_IDENTIFIER: AttributeId = AttributeId(0x0005);
pub const ATTR_DATE_CODE: AttributeId = AttributeId(0x0006);
pub const ATTR_POWER_SOURCE: AttributeId = AttributeId(0x0007);
pub const ATTR_GENERIC_DEVICE_CLASS: AttributeId = AttributeId(0x0008);
pub const ATTR_GENERIC_DEVICE_TYPE: AttributeId = AttributeId(0x0009);
pub const ATTR_PRODUCT_CODE: AttributeId = AttributeId(0x000A);
pub const ATTR_PRODUCT_URL: AttributeId = AttributeId(0x000B);
pub const ATTR_LOCATION_DESCRIPTION: AttributeId = AttributeId(0x0010);
pub const ATTR_SW_BUILD_ID: AttributeId = AttributeId(0x4000);

// Command IDs
pub const CMD_RESET_TO_FACTORY_DEFAULTS: CommandId = CommandId(0x00);

/// The attributes of a new cluster with their values, in registration order.
///
/// The constructor replaces the application version, the identity strings
/// and the power source with the product's own.
const ATTRIBUTES: [AttributeValue; 10] = [
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_ZCL_VERSION,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "ZCLVersion",
        ),
        value:      ZclValue::U8(8), // ZCL Rev 8
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_APPLICATION_VERSION,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "ApplicationVersion",
        ),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_STACK_VERSION,
            ZclDataType::U8,
            AttributeAccess::ReadOnly,
            "StackVersion",
        ),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(ATTR_HW_VERSION, ZclDataType::U8, AttributeAccess::ReadOnly, "HWVersion"),
        value:      ZclValue::U8(1),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MANUFACTURER_NAME,
            ZclDataType::CharString,
            AttributeAccess::ReadOnly,
            "ManufacturerName",
        ),
        value:      ZclValue::CharString(heapless::Vec::new()),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_MODEL_IDENTIFIER,
            ZclDataType::CharString,
            AttributeAccess::ReadOnly,
            "ModelIdentifier",
        ),
        value:      ZclValue::CharString(heapless::Vec::new()),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_DATE_CODE,
            ZclDataType::CharString,
            AttributeAccess::ReadOnly,
            "DateCode",
        ),
        value:      ZclValue::CharString(heapless::Vec::new()),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_POWER_SOURCE,
            ZclDataType::Enum8,
            AttributeAccess::ReadOnly,
            "PowerSource",
        ),
        value:      ZclValue::Enum8(0x00),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_LOCATION_DESCRIPTION,
            ZclDataType::CharString,
            AttributeAccess::ReadWrite,
            "LocationDescription",
        ),
        value:      ZclValue::CharString(heapless::Vec::new()),
    },
    AttributeValue {
        definition: AttributeDefinition::new(
            ATTR_SW_BUILD_ID,
            ZclDataType::CharString,
            AttributeAccess::ReadOnly,
            "SWBuildID",
        ),
        value:      ZclValue::CharString(heapless::Vec::new()),
    },
];

/// Basic-cluster `PowerSource` values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime casts it to its attribute value with `as`, which a non-exhaustive enum forbids outside \
              this crate; the switch to `u8::from` belongs to the integration step"
)]
pub enum PowerSource {
    /// The power source is not known.
    Unknown          = 0x00,
    /// Mains, single phase.
    MainsSinglePhase = 0x01,
    /// Mains, three phase.
    MainsThreePhase  = 0x02,
    /// A battery.
    Battery          = 0x03,
    /// A DC source.
    DcSource         = 0x04,
    /// Emergency mains, constantly powered.
    EmergencyMainsConstantlyPowered = 0x05,
    /// Emergency mains with a transfer switch.
    EmergencyMainsTransferSwitch = 0x06,
    /// Not known, with a battery backup.
    UnknownWithBatteryBackup = 0x80,
    /// Mains, single phase, with a battery backup.
    MainsSinglePhaseWithBatteryBackup = 0x81,
    /// Mains, three phase, with a battery backup.
    MainsThreePhaseWithBatteryBackup = 0x82,
    /// A battery with a battery backup.
    BatteryWithBatteryBackup = 0x83,
    /// A DC source with a battery backup.
    DcSourceWithBatteryBackup = 0x84,
    /// Emergency mains, constantly powered, with a battery backup.
    EmergencyMainsConstantlyPoweredWithBatteryBackup = 0x85,
    /// Emergency mains with a transfer switch and a battery backup.
    EmergencyMainsTransferSwitchWithBatteryBackup = 0x86,
}

impl From<PowerSource> for u8 {
    /// The `PowerSource` attribute value.
    #[inline]
    fn from(source: PowerSource) -> Self {
        match source {
            PowerSource::Unknown => 0x00,
            PowerSource::MainsSinglePhase => 0x01,
            PowerSource::MainsThreePhase => 0x02,
            PowerSource::Battery => 0x03,
            PowerSource::DcSource => 0x04,
            PowerSource::EmergencyMainsConstantlyPowered => 0x05,
            PowerSource::EmergencyMainsTransferSwitch => 0x06,
            PowerSource::UnknownWithBatteryBackup => 0x80,
            PowerSource::MainsSinglePhaseWithBatteryBackup => 0x81,
            PowerSource::MainsThreePhaseWithBatteryBackup => 0x82,
            PowerSource::BatteryWithBatteryBackup => 0x83,
            PowerSource::DcSourceWithBatteryBackup => 0x84,
            PowerSource::EmergencyMainsConstantlyPoweredWithBatteryBackup => 0x85,
            PowerSource::EmergencyMainsTransferSwitchWithBatteryBackup => 0x86,
        }
    }
}

/// Basic cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::basic::BasicCluster`; the rename belongs to the integration step"
)]
pub struct BasicCluster {
    /// The cluster's attributes.
    store: AttributeStore<10>,
}

impl BasicCluster {
    /// The `DateCode` attribute.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn date_code(&self) -> &str { self.string_attribute(ATTR_DATE_CODE) }

    /// The `ManufacturerName` attribute.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn manufacturer_name(&self) -> &str { self.string_attribute(ATTR_MANUFACTURER_NAME) }

    /// The `ModelIdentifier` attribute.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn model_identifier(&self) -> &str { self.string_attribute(ATTR_MODEL_IDENTIFIER) }

    /// Create a Basic cluster.
    ///
    /// ZCL strings are limited to [`MAX_STRING_LEN`] bytes. Longer values are
    /// truncated at a UTF-8 character boundary.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new(manufacturer: &str, model: &str, date_code: &str, sw_build: &str, power_source: PowerSource) -> Self {
        Self::new_with_application_version(manufacturer, model, date_code, sw_build, 1, power_source)
    }

    /// Create a Basic cluster with an explicit `ApplicationVersion` value.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub fn new_with_application_version(
        manufacturer: &str,
        model: &str,
        date_code: &str,
        sw_build: &str,
        application_version: u8,
        power_source: PowerSource,
    ) -> Self {
        let mut store = AttributeStore::from_array(ATTRIBUTES);
        store.update(ATTR_APPLICATION_VERSION, ZclValue::U8(application_version));
        store.update(ATTR_MANUFACTURER_NAME, ZclValue::CharString(zcl_string(manufacturer)));
        store.update(ATTR_MODEL_IDENTIFIER, ZclValue::CharString(zcl_string(model)));
        store.update(ATTR_DATE_CODE, ZclValue::CharString(zcl_string(date_code)));
        store.update(ATTR_POWER_SOURCE, ZclValue::Enum8(u8::from(power_source)));
        store.update(ATTR_SW_BUILD_ID, ZclValue::CharString(zcl_string(sw_build)));
        Self { store }
    }

    /// Reset writable Basic attributes while preserving configured identity.
    #[inline]
    #[expect(
        clippy::same_name_method,
        reason = "zigbee-runtime calls it on the Basic cluster it owns; folding it into the `Cluster` impl belongs to \
                  the integration step"
    )]
    pub fn reset_to_factory_defaults(&mut self) {
        self.store.update(ATTR_LOCATION_DESCRIPTION, ZclValue::CharString(heapless::Vec::new()));
    }

    /// Set the power source enum value.
    #[inline]
    pub fn set_power_source(&mut self, source: PowerSource) {
        self.store.update(ATTR_POWER_SOURCE, ZclValue::Enum8(u8::from(source)));
    }

    /// The string attribute `id`, empty if it is not a valid UTF-8 string.
    ///
    /// The constructor registers every string attribute and fills it from a
    /// `&str`, so only a raw write of other bytes leaves it empty.
    #[expect(
        clippy::pattern_type_mismatch,
        reason = "`ref_patterns` and `needless_borrowed_reference` reject the explicit \
                  `Some(&ZclValue::CharString(ref value))`, so the string borrows through the default binding mode"
    )]
    fn string_attribute(&self, id: AttributeId) -> &str {
        match self.store.get(id) {
            Some(ZclValue::CharString(value)) => str::from_utf8(value).unwrap_or_default(),
            _ => "",
        }
    }

    /// The `SWBuildID` attribute.
    #[inline]
    #[must_use = "the attribute is only read"]
    pub fn sw_build_id(&self) -> &str { self.string_attribute(ATTR_SW_BUILD_ID) }
}

impl Cluster for BasicCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { &mut self.store }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::BASIC }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::new() }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, _payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_RESET_TO_FACTORY_DEFAULTS => {
                self.reset_to_factory_defaults();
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
    fn received_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::from_array([0x00]) }

    #[inline]
    fn reset_to_factory_defaults(&mut self) { Self::reset_to_factory_defaults(self); }
}

/// `value` as a ZCL string: its longest prefix of whole UTF-8 characters
/// that fits in [`MAX_STRING_LEN`] bytes.
fn zcl_string(value: &str) -> heapless::Vec<u8, MAX_STRING_LEN> {
    let prefix = value.get(..value.floor_char_boundary(MAX_STRING_LEN)).unwrap_or_default();
    // The prefix fits: it is at most `MAX_STRING_LEN` bytes long.
    heapless::Vec::from_slice(prefix.as_bytes()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_preserves_identity_and_clears_location() {
        let mut cluster =
            BasicCluster::new("Acme Corp", "Widget-1000", "20240101", "1.2.3", PowerSource::MainsSinglePhase);
        assert_eq!(
            cluster
                .attributes_mut()
                .set(ATTR_LOCATION_DESCRIPTION, ZclValue::CharString(heapless::Vec::from_array(*b"Living Room"))),
            Ok(())
        );

        Cluster::reset_to_factory_defaults(&mut cluster);

        assert_eq!(cluster.manufacturer_name(), "Acme Corp");
        assert_eq!(cluster.model_identifier(), "Widget-1000");
        assert_eq!(cluster.date_code(), "20240101");
        assert_eq!(cluster.sw_build_id(), "1.2.3");
        assert_eq!(
            cluster.attributes().get(ATTR_POWER_SOURCE),
            Some(&ZclValue::Enum8(u8::from(PowerSource::MainsSinglePhase)))
        );
        assert_eq!(
            cluster.attributes().get(ATTR_LOCATION_DESCRIPTION),
            Some(&ZclValue::CharString(heapless::Vec::new()))
        );
    }
}
