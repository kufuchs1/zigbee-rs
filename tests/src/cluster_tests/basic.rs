//! Basic cluster (0x0000).

use zigbee_zcl::{
    CommandId,
    ZclStatus,
    clusters::{
        Cluster as _,
        basic::{
            ATTR_APPLICATION_VERSION,
            ATTR_LOCATION_DESCRIPTION,
            ATTR_MANUFACTURER_NAME,
            ATTR_MODEL_IDENTIFIER,
            ATTR_POWER_SOURCE,
            ATTR_ZCL_VERSION,
            BasicCluster,
            CMD_RESET_TO_FACTORY_DEFAULTS,
            PowerSource,
        },
    },
    data_types::ZclValue,
};

#[test]
fn attributes_set_from_constructor() {
    let cluster = BasicCluster::new("TestMfr", "Model-X", "20260101", "1.0.0", PowerSource::MainsSinglePhase);
    let manufacturer = assert_ok!(heapless::Vec::from_slice(b"TestMfr"));
    assert_eq!(
        cluster.attributes().get(ATTR_MANUFACTURER_NAME),
        Some(&ZclValue::CharString(manufacturer)),
        "ManufacturerName"
    );
    let model = assert_ok!(heapless::Vec::from_slice(b"Model-X"));
    assert_eq!(cluster.attributes().get(ATTR_MODEL_IDENTIFIER), Some(&ZclValue::CharString(model)));
    assert_eq!(cluster.attributes().get(ATTR_ZCL_VERSION), Some(&ZclValue::U8(8)));
}

#[test]
fn explicit_application_version_is_reported() {
    let cluster =
        BasicCluster::new_with_application_version("TestMfr", "Model-X", "20260101", "3", 3, PowerSource::Battery);
    assert_eq!(cluster.attributes().get(ATTR_APPLICATION_VERSION), Some(&ZclValue::U8(3)));
}

#[test]
fn set_power_source() {
    let mut cluster = BasicCluster::new("", "", "", "", PowerSource::Unknown);
    cluster.set_power_source(PowerSource::MainsSinglePhaseWithBatteryBackup);
    assert_eq!(cluster.attributes().get(ATTR_POWER_SOURCE), Some(&ZclValue::Enum8(0x81)));
}

#[test]
fn oversized_strings_are_truncated_at_utf8_boundaries() {
    let cluster = BasicCluster::new(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "1234567890123456789012345678901\u{e9}",
        "",
        "",
        PowerSource::Unknown,
    );

    let manufacturer = cluster.manufacturer_name().as_bytes();
    assert_eq!(manufacturer.len(), 32);
    assert_eq!(manufacturer, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345");

    let model = cluster.model_identifier();
    assert!(model.is_char_boundary(model.len()));
    assert_eq!(model.len(), 31);
    assert_eq!(model, "1234567890123456789012345678901");
}

#[test]
fn reset_to_factory_defaults_accepted() {
    let mut cluster = BasicCluster::new("", "", "", "", PowerSource::Unknown);
    let office = assert_ok!(heapless::Vec::from_slice(b"Office"));
    assert_ok!(cluster.attributes_mut().set(ATTR_LOCATION_DESCRIPTION, ZclValue::CharString(office)));
    let resp = assert_ok!(cluster.handle_command(CMD_RESET_TO_FACTORY_DEFAULTS, &[]));
    assert!(resp.is_empty());
    assert_eq!(cluster.attributes().get(ATTR_LOCATION_DESCRIPTION), Some(&ZclValue::CharString(heapless::Vec::new())));
}

#[test]
fn unsupported_command() {
    let mut cluster = BasicCluster::new("", "", "", "", PowerSource::Unknown);
    assert_eq!(cluster.handle_command(CommandId(0x01), &[]), Err(ZclStatus::UnsupClusterCommand));
}
