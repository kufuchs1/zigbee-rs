//! Identify cluster (0x0003).

use zigbee_zcl::{
    clusters::{
        identify::{IdentifyCluster, ATTR_IDENTIFY_TIME, CMD_IDENTIFY, CMD_IDENTIFY_QUERY, CMD_TRIGGER_EFFECT},
        Cluster as _,
    },
    data_types::ZclValue,
    CommandId,
    ZclStatus,
};

#[test]
fn initial_state_not_identifying() {
    let cluster = IdentifyCluster::new();
    assert!(!cluster.is_identifying());
}

#[test]
fn identify_command_starts_identifying() {
    let mut cluster = IdentifyCluster::new();
    let time: u16 = 60;
    assert_ok!(cluster.handle_command(CMD_IDENTIFY, &time.to_le_bytes()));
    assert!(cluster.is_identifying());
}

#[test]
fn identify_tick_counts_down() {
    let mut cluster = IdentifyCluster::new();
    assert_ok!(cluster.handle_command(CMD_IDENTIFY, &30_u16.to_le_bytes()));
    assert!(cluster.is_identifying());

    cluster.tick(10);
    assert!(cluster.is_identifying());

    cluster.tick(20);
    assert!(!cluster.is_identifying(), "30 - 10 - 20 = 0");
}

#[test]
fn tick_saturates_at_zero() {
    let mut cluster = IdentifyCluster::new();
    assert_ok!(cluster.handle_command(CMD_IDENTIFY, &5_u16.to_le_bytes()));
    cluster.tick(100); // way more than 5
    assert!(!cluster.is_identifying());

    // Verify attribute is 0, not wrapped around
    assert_eq!(cluster.attributes().get(ATTR_IDENTIFY_TIME), Some(&ZclValue::U16(0)));
}

#[test]
fn identify_query_responds_when_identifying() {
    let mut cluster = IdentifyCluster::new();
    assert_ok!(cluster.handle_command(CMD_IDENTIFY, &120_u16.to_le_bytes()));

    let resp = assert_ok!(cluster.handle_command(CMD_IDENTIFY_QUERY, &[]));
    assert_eq!(resp.len(), 2);
    let remaining = resp.first_chunk().copied().map(u16::from_le_bytes);
    assert_eq!(remaining, Some(120));
}

#[test]
fn identify_query_empty_when_not_identifying() {
    let mut cluster = IdentifyCluster::new();
    let resp = assert_ok!(cluster.handle_command(CMD_IDENTIFY_QUERY, &[]));
    assert!(resp.is_empty());
}

#[test]
fn trigger_effect_accepted() {
    let mut cluster = IdentifyCluster::new();
    let resp = assert_ok!(cluster.handle_command(CMD_TRIGGER_EFFECT, &[0x01, 0x00]));
    assert!(resp.is_empty());
}

#[test]
fn identify_malformed_payload() {
    let mut cluster = IdentifyCluster::new();
    assert_eq!(
        cluster.handle_command(CMD_IDENTIFY, &[0x01]), // only 1 byte
        Err(ZclStatus::MalformedCommand)
    );
}

#[test]
fn unsupported_command() {
    let mut cluster = IdentifyCluster::new();
    assert_eq!(cluster.handle_command(CommandId(0xFE), &[]), Err(ZclStatus::UnsupClusterCommand));
}
