//! On/Off cluster (0x0006) — advanced commands.

use zigbee_zcl::{
    ZclStatus,
    clusters::{
        Cluster as _,
        on_off::{
            self,
            ATTR_GLOBAL_SCENE_CONTROL,
            ATTR_OFF_WAIT_TIME,
            ATTR_ON_TIME,
            CMD_OFF_WITH_EFFECT,
            CMD_ON,
            CMD_ON_WITH_RECALL_GLOBAL_SCENE,
            CMD_ON_WITH_TIMED_OFF,
            CMD_TOGGLE,
        },
    },
    data_types::ZclValue,
};

/// The payload of an On With Timed Off command.
fn timed_off_payload(control: u8, on_time: u16, off_wait_time: u16) -> Vec<u8> {
    let mut payload = vec![control];
    payload.extend_from_slice(&on_time.to_le_bytes());
    payload.extend_from_slice(&off_wait_time.to_le_bytes());
    payload
}

#[test]
fn off_with_effect_turns_off_and_clears_global_scene() {
    let mut cluster = on_off::Server::new();
    assert_ok!(cluster.handle_command(CMD_ON, &[]));
    assert!(cluster.is_on());

    // effect_id=0, effect_variant=0
    assert_ok!(cluster.handle_command(CMD_OFF_WITH_EFFECT, &[0x00, 0x00]));
    assert!(!cluster.is_on());

    // GlobalSceneControl should be false
    assert_eq!(cluster.attributes().get(ATTR_GLOBAL_SCENE_CONTROL), Some(&ZclValue::Bool(false)));
}

#[test]
fn on_with_recall_global_scene_restores() {
    let mut cluster = on_off::Server::new();
    // Start off with global scene cleared
    assert_ok!(cluster.handle_command(CMD_OFF_WITH_EFFECT, &[0x00, 0x00]));

    assert_ok!(cluster.handle_command(CMD_ON_WITH_RECALL_GLOBAL_SCENE, &[]));
    assert!(cluster.is_on());
    assert_eq!(cluster.attributes().get(ATTR_GLOBAL_SCENE_CONTROL), Some(&ZclValue::Bool(true)));
}

#[test]
fn on_with_timed_off_sets_timers() {
    let mut cluster = on_off::Server::new();
    // control=0, on_time=100, off_wait=50
    assert_ok!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &timed_off_payload(0x00, 100, 50)));
    assert!(cluster.is_on());
    assert_eq!(cluster.attributes().get(ATTR_ON_TIME), Some(&ZclValue::U16(100)));
    assert_eq!(cluster.attributes().get(ATTR_OFF_WAIT_TIME), Some(&ZclValue::U16(50)));
}

#[test]
fn on_with_timed_off_accept_only_when_on_rejected_when_off() {
    let mut cluster = on_off::Server::new();
    assert!(!cluster.is_on());

    // control bit 0 set = accept only when on
    assert_ok!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &timed_off_payload(0x01, 100, 50)));
    assert!(!cluster.is_on(), "should still be off");
}

#[test]
fn on_with_timed_off_accept_only_when_on_accepted_when_on() {
    let mut cluster = on_off::Server::new();
    assert_ok!(cluster.handle_command(CMD_ON, &[]));

    // accept only when on
    assert_ok!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &timed_off_payload(0x01, 200, 100)));
    assert!(cluster.is_on());
    assert_eq!(cluster.attributes().get(ATTR_ON_TIME), Some(&ZclValue::U16(200)));
}

#[test]
fn off_with_effect_malformed() {
    let mut cluster = on_off::Server::new();
    assert_eq!(cluster.handle_command(CMD_OFF_WITH_EFFECT, &[0x00]), Err(ZclStatus::MalformedCommand));
}

#[test]
fn on_with_timed_off_malformed() {
    let mut cluster = on_off::Server::new();
    assert_eq!(cluster.handle_command(CMD_ON_WITH_TIMED_OFF, &[0, 0, 0, 0]), Err(ZclStatus::MalformedCommand));
}

#[test]
fn toggle_flips_state() {
    let mut cluster = on_off::Server::new();
    assert!(!cluster.is_on());
    assert_ok!(cluster.handle_command(CMD_TOGGLE, &[]));
    assert!(cluster.is_on());
    assert_ok!(cluster.handle_command(CMD_TOGGLE, &[]));
    assert!(!cluster.is_on());
}
