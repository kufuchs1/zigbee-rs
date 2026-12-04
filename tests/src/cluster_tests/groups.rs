//! Groups cluster (0x0004).

use zigbee_zcl::{
    ClusterId,
    CommandId,
    ZclStatus,
    clusters::{
        Cluster as _,
        groups::{
            self,
            CMD_ADD_GROUP,
            CMD_ADD_GROUP_IF_IDENTIFYING,
            CMD_GET_GROUP_MEMBERSHIP,
            CMD_REMOVE_ALL_GROUPS,
            CMD_REMOVE_GROUP,
            CMD_VIEW_GROUP,
            GroupAction,
            MAX_GROUPS,
        },
    },
};

/// The `DUPLICATE_EXISTS` status of the Groups cluster.
const DUPLICATE_EXISTS: u8 = 0x8A;

/// The payload of a command that carries only a group ID.
const fn gid_payload(gid: u16) -> [u8; 2] { gid.to_le_bytes() }

/// The status byte that leads a response.
fn status(response: &[u8]) -> Option<u8> { response.first().copied() }

/// The little-endian `u16` at `offset` in `bytes`.
fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    bytes.get(offset..)?.first_chunk().copied().map(u16::from_le_bytes)
}

#[test]
fn cluster_id_is_groups() {
    let cluster = groups::Server::new();
    assert_eq!(cluster.cluster_id(), ClusterId::GROUPS);
}

#[test]
fn add_group_success_and_response() {
    let mut cluster = groups::Server::new();
    let resp = assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)));
    assert_eq!(status(&resp), Some(u8::from(ZclStatus::Success)));
    assert_eq!(u16_at(&resp, 1), Some(0x0001));
}

#[test]
fn add_duplicate_group_returns_duplicate_exists() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)));
    let resp = assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)));
    assert_eq!(status(&resp), Some(DUPLICATE_EXISTS));
}

#[test]
fn add_group_triggers_added_action() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0042)));
    let action = cluster.take_action();
    assert!(matches!(action, GroupAction::Added(0x0042)), "expected Added(0x0042), got {action:?}");
    // Second take should be None
    assert!(matches!(cluster.take_action(), GroupAction::None));
}

#[test]
fn view_group_found_and_not_found() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)));

    let found = assert_ok!(cluster.handle_command(CMD_VIEW_GROUP, &gid_payload(0x000A)));
    assert_eq!(status(&found), Some(u8::from(ZclStatus::Success)));

    let not_found = assert_ok!(cluster.handle_command(CMD_VIEW_GROUP, &gid_payload(0x00FF)));
    assert_eq!(status(&not_found), Some(u8::from(ZclStatus::NotFound)));
}

#[test]
fn remove_group_success_and_not_found() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0005)));

    let removed = assert_ok!(cluster.handle_command(CMD_REMOVE_GROUP, &gid_payload(0x0005)));
    assert_eq!(status(&removed), Some(u8::from(ZclStatus::Success)));
    let action = cluster.take_action();
    assert!(matches!(action, GroupAction::Removed(0x0005)), "expected Removed(0x0005), got {action:?}");

    let already_removed = assert_ok!(cluster.handle_command(CMD_REMOVE_GROUP, &gid_payload(0x0005)));
    assert_eq!(status(&already_removed), Some(u8::from(ZclStatus::NotFound)));
}

#[test]
fn remove_all_groups_clears_and_triggers_action() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)));
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0002)));
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x0003)));

    assert_ok!(cluster.handle_command(CMD_REMOVE_ALL_GROUPS, &[]));
    assert!(matches!(cluster.take_action(), GroupAction::RemovedAll));

    // Verify all gone
    let resp = assert_ok!(cluster.handle_command(CMD_VIEW_GROUP, &gid_payload(0x0001)));
    assert_eq!(status(&resp), Some(u8::from(ZclStatus::NotFound)));
}

#[test]
fn get_group_membership_all() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)));
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x000B)));

    // Empty request → return all groups
    let resp = assert_ok!(cluster.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[0]));
    assert_eq!(resp.first().copied().map(usize::from), MAX_GROUPS.checked_sub(2), "capacity");
    assert_eq!(resp.get(1), Some(&2), "count");
}

#[test]
fn get_group_membership_filtered() {
    let mut cluster = groups::Server::new();
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)));
    assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0x000B)));

    // Request membership for [0x000A, 0x00FF]
    let mut payload = vec![2_u8]; // count=2
    payload.extend_from_slice(&0x000A_u16.to_le_bytes());
    payload.extend_from_slice(&0x00FF_u16.to_le_bytes());

    let resp = assert_ok!(cluster.handle_command(CMD_GET_GROUP_MEMBERSHIP, &payload));
    assert_eq!(resp.get(1), Some(&1), "only 0x000A matched");
}

#[test]
fn add_group_malformed_payload() {
    let mut cluster = groups::Server::new();
    let result = cluster.handle_command(CMD_ADD_GROUP, &[0x01]); // only 1 byte
    assert_eq!(result, Err(ZclStatus::MalformedCommand));
}

#[test]
fn add_group_if_identifying_no_response() {
    let mut cluster = groups::Server::new();
    let resp = assert_ok!(cluster.handle_command(CMD_ADD_GROUP_IF_IDENTIFYING, &gid_payload(0x0010)));
    assert!(resp.is_empty(), "no response per spec");
    assert!(matches!(cluster.take_action(), GroupAction::None));
}

#[test]
fn add_group_external_duplicate() {
    let mut cluster = groups::Server::new();
    assert_eq!(cluster.add_group_external(0x0001), u8::from(ZclStatus::Success));
    assert_eq!(cluster.add_group_external(0x0001), DUPLICATE_EXISTS);
}

#[test]
fn group_table_full_returns_insufficient_space() {
    let mut cluster = groups::Server::new();
    let capacity = assert_ok!(u16::try_from(MAX_GROUPS));
    for gid in 1..=capacity {
        assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(gid)));
    }
    // Table is full (0xFFF7 is the highest valid group ID)
    let resp = assert_ok!(cluster.handle_command(CMD_ADD_GROUP, &gid_payload(0xFFF7)));
    assert_eq!(status(&resp), Some(u8::from(ZclStatus::InsufficientSpace)));
}

#[test]
fn unsupported_command_rejected() {
    let mut cluster = groups::Server::new();
    assert_eq!(cluster.handle_command(CommandId(0xFF), &[]), Err(ZclStatus::UnsupClusterCommand));
}
