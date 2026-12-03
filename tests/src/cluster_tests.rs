//! Comprehensive cluster tests — exercises every cluster's handle_command(),
//! attribute store, setters, and edge cases (malformed payloads, unsupported
//! commands, capacity limits, state machines).

use zigbee_zcl::{clusters::Cluster, data_types::ZclValue, ClusterId, CommandId, ZclStatus};

// ────────────────────────────────────────────────────────────────────────
// Groups cluster (0x0004)
// ────────────────────────────────────────────────────────────────────────

mod groups {
    use super::*;
    use zigbee_zcl::clusters::groups::*;

    fn gid_payload(gid: u16) -> [u8; 2] { gid.to_le_bytes() }

    #[test]
    fn cluster_id_is_groups() {
        let c = GroupsCluster::new();
        assert_eq!(c.cluster_id(), ClusterId::GROUPS);
    }

    #[test]
    fn add_group_success_and_response() {
        let mut c = GroupsCluster::new();
        let resp = c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)).unwrap();
        assert_eq!(resp[0], ZclStatus::Success as u8);
        assert_eq!(u16::from_le_bytes([resp[1], resp[2]]), 0x0001);
    }

    #[test]
    fn add_duplicate_group_returns_duplicate_exists() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)).unwrap();
        let resp = c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)).unwrap();
        assert_eq!(resp[0], 0x8A); // DUPLICATE_EXISTS
    }

    #[test]
    fn add_group_triggers_added_action() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0042)).unwrap();
        match c.take_action() {
            GroupAction::Added(gid) => assert_eq!(gid, 0x0042),
            other => panic!("expected Added, got {:?}", other),
        }
        // Second take should be None
        assert!(matches!(c.take_action(), GroupAction::None));
    }

    #[test]
    fn view_group_found_and_not_found() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)).unwrap();

        // Found
        let resp = c.handle_command(CMD_VIEW_GROUP, &gid_payload(0x000A)).unwrap();
        assert_eq!(resp[0], ZclStatus::Success as u8);

        // Not found
        let resp = c.handle_command(CMD_VIEW_GROUP, &gid_payload(0x00FF)).unwrap();
        assert_eq!(resp[0], ZclStatus::NotFound as u8);
    }

    #[test]
    fn remove_group_success_and_not_found() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0005)).unwrap();

        let resp = c.handle_command(CMD_REMOVE_GROUP, &gid_payload(0x0005)).unwrap();
        assert_eq!(resp[0], ZclStatus::Success as u8);
        match c.take_action() {
            GroupAction::Removed(gid) => assert_eq!(gid, 0x0005),
            other => panic!("expected Removed, got {:?}", other),
        }

        // Already removed
        let resp = c.handle_command(CMD_REMOVE_GROUP, &gid_payload(0x0005)).unwrap();
        assert_eq!(resp[0], ZclStatus::NotFound as u8);
    }

    #[test]
    fn remove_all_groups_clears_and_triggers_action() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0001)).unwrap();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0002)).unwrap();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x0003)).unwrap();

        c.handle_command(CMD_REMOVE_ALL_GROUPS, &[]).unwrap();
        assert!(matches!(c.take_action(), GroupAction::RemovedAll));

        // Verify all gone
        let resp = c.handle_command(CMD_VIEW_GROUP, &gid_payload(0x0001)).unwrap();
        assert_eq!(resp[0], ZclStatus::NotFound as u8);
    }

    #[test]
    fn get_group_membership_all() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)).unwrap();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x000B)).unwrap();

        // Empty request → return all groups
        let resp = c.handle_command(CMD_GET_GROUP_MEMBERSHIP, &[0]).unwrap();
        assert_eq!(resp[0], (MAX_GROUPS - 2) as u8); // capacity
        assert_eq!(resp[1], 2); // count
    }

    #[test]
    fn get_group_membership_filtered() {
        let mut c = GroupsCluster::new();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x000A)).unwrap();
        c.handle_command(CMD_ADD_GROUP, &gid_payload(0x000B)).unwrap();

        // Request membership for [0x000A, 0x00FF]
        let mut payload = vec![2u8]; // count=2
        payload.extend_from_slice(&0x000Au16.to_le_bytes());
        payload.extend_from_slice(&0x00FFu16.to_le_bytes());

        let resp = c.handle_command(CMD_GET_GROUP_MEMBERSHIP, &payload).unwrap();
        assert_eq!(resp[1], 1); // only 0x000A matched
    }

    #[test]
    fn add_group_malformed_payload() {
        let mut c = GroupsCluster::new();
        let result = c.handle_command(CMD_ADD_GROUP, &[0x01]); // only 1 byte
        assert_eq!(result, Err(ZclStatus::MalformedCommand));
    }

    #[test]
    fn add_group_if_identifying_no_response() {
        let mut c = GroupsCluster::new();
        let resp = c.handle_command(CMD_ADD_GROUP_IF_IDENTIFYING, &gid_payload(0x0010)).unwrap();
        assert!(resp.is_empty()); // no response per spec
        assert!(matches!(c.take_action(), GroupAction::None));
    }

    #[test]
    fn add_group_external_duplicate() {
        let mut c = GroupsCluster::new();
        assert_eq!(c.add_group_external(0x0001), ZclStatus::Success as u8);
        assert_eq!(c.add_group_external(0x0001), 0x8A); // DUPLICATE_EXISTS
    }

    #[test]
    fn group_table_full_returns_insufficient_space() {
        let mut c = GroupsCluster::new();
        for i in 0..MAX_GROUPS as u16 {
            c.handle_command(CMD_ADD_GROUP, &gid_payload(i + 1)).unwrap();
        }
        // Table is full (0xFFF7 is the highest valid group ID)
        let resp = c.handle_command(CMD_ADD_GROUP, &gid_payload(0xFFF7)).unwrap();
        assert_eq!(resp[0], ZclStatus::InsufficientSpace as u8);
    }

    #[test]
    fn unsupported_command_rejected() {
        let mut c = GroupsCluster::new();
        assert_eq!(c.handle_command(CommandId(0xFF), &[]), Err(ZclStatus::UnsupClusterCommand));
    }
}

// ────────────────────────────────────────────────────────────────────────
// Identify cluster (0x0003)
// ────────────────────────────────────────────────────────────────────────

mod identify {
    use super::*;
    use zigbee_zcl::clusters::identify::*;

    #[test]
    fn initial_state_not_identifying() {
        let c = IdentifyCluster::new();
        assert!(!c.is_identifying());
    }

    #[test]
    fn identify_command_starts_identifying() {
        let mut c = IdentifyCluster::new();
        let time: u16 = 60;
        c.handle_command(CMD_IDENTIFY, &time.to_le_bytes()).unwrap();
        assert!(c.is_identifying());
    }

    #[test]
    fn identify_tick_counts_down() {
        let mut c = IdentifyCluster::new();
        c.handle_command(CMD_IDENTIFY, &30u16.to_le_bytes()).unwrap();
        assert!(c.is_identifying());

        c.tick(10);
        assert!(c.is_identifying());

        c.tick(20);
        assert!(!c.is_identifying()); // 30 - 10 - 20 = 0
    }

    #[test]
    fn tick_saturates_at_zero() {
        let mut c = IdentifyCluster::new();
        c.handle_command(CMD_IDENTIFY, &5u16.to_le_bytes()).unwrap();
        c.tick(100); // way more than 5
        assert!(!c.is_identifying());

        // Verify attribute is 0, not wrapped around
        if let Some(ZclValue::U16(t)) = c.attributes().get(ATTR_IDENTIFY_TIME) {
            assert_eq!(*t, 0);
        } else {
            panic!("expected U16 attribute");
        }
    }

    #[test]
    fn identify_query_responds_when_identifying() {
        let mut c = IdentifyCluster::new();
        c.handle_command(CMD_IDENTIFY, &120u16.to_le_bytes()).unwrap();

        let resp = c.handle_command(CMD_IDENTIFY_QUERY, &[]).unwrap();
        assert_eq!(resp.len(), 2);
        let remaining = u16::from_le_bytes([resp[0], resp[1]]);
        assert_eq!(remaining, 120);
    }

    #[test]
    fn identify_query_empty_when_not_identifying() {
        let mut c = IdentifyCluster::new();
        let resp = c.handle_command(CMD_IDENTIFY_QUERY, &[]).unwrap();
        assert!(resp.is_empty());
    }

    #[test]
    fn trigger_effect_accepted() {
        let mut c = IdentifyCluster::new();
        let resp = c.handle_command(CMD_TRIGGER_EFFECT, &[0x01, 0x00]).unwrap();
        assert!(resp.is_empty());
    }

    #[test]
    fn identify_malformed_payload() {
        let mut c = IdentifyCluster::new();
        assert_eq!(
            c.handle_command(CMD_IDENTIFY, &[0x01]), // only 1 byte
            Err(ZclStatus::MalformedCommand)
        );
    }

    #[test]
    fn unsupported_command() {
        let mut c = IdentifyCluster::new();
        assert_eq!(c.handle_command(CommandId(0xFE), &[]), Err(ZclStatus::UnsupClusterCommand));
    }
}

// ────────────────────────────────────────────────────────────────────────
// On/Off cluster (0x0006) — advanced commands
// ────────────────────────────────────────────────────────────────────────

mod on_off {
    use super::*;
    use zigbee_zcl::clusters::on_off::*;

    #[test]
    fn off_with_effect_turns_off_and_clears_global_scene() {
        let mut c = OnOffCluster::new();
        c.handle_command(CMD_ON, &[]).unwrap();
        assert!(c.is_on());

        // effect_id=0, effect_variant=0
        c.handle_command(CMD_OFF_WITH_EFFECT, &[0x00, 0x00]).unwrap();
        assert!(!c.is_on());

        // GlobalSceneControl should be false
        if let Some(ZclValue::Bool(v)) = c.attributes().get(ATTR_GLOBAL_SCENE_CONTROL) {
            assert!(!v);
        }
    }

    #[test]
    fn on_with_recall_global_scene_restores() {
        let mut c = OnOffCluster::new();
        // Start off with global scene cleared
        c.handle_command(CMD_OFF_WITH_EFFECT, &[0x00, 0x00]).unwrap();

        c.handle_command(CMD_ON_WITH_RECALL_GLOBAL_SCENE, &[]).unwrap();
        assert!(c.is_on());
        if let Some(ZclValue::Bool(v)) = c.attributes().get(ATTR_GLOBAL_SCENE_CONTROL) {
            assert!(v);
        }
    }

    #[test]
    fn on_with_timed_off_sets_timers() {
        let mut c = OnOffCluster::new();
        // control=0, on_time=100, off_wait=50
        let mut payload = vec![0x00u8];
        payload.extend_from_slice(&100u16.to_le_bytes());
        payload.extend_from_slice(&50u16.to_le_bytes());

        c.handle_command(CMD_ON_WITH_TIMED_OFF, &payload).unwrap();
        assert!(c.is_on());
        if let Some(ZclValue::U16(v)) = c.attributes().get(ATTR_ON_TIME) {
            assert_eq!(*v, 100);
        }
        if let Some(ZclValue::U16(v)) = c.attributes().get(ATTR_OFF_WAIT_TIME) {
            assert_eq!(*v, 50);
        }
    }

    #[test]
    fn on_with_timed_off_accept_only_when_on_rejected_when_off() {
        let mut c = OnOffCluster::new();
        assert!(!c.is_on());

        // control bit 0 set = accept only when on
        let mut payload = vec![0x01u8];
        payload.extend_from_slice(&100u16.to_le_bytes());
        payload.extend_from_slice(&50u16.to_le_bytes());

        c.handle_command(CMD_ON_WITH_TIMED_OFF, &payload).unwrap();
        assert!(!c.is_on()); // should still be off
    }

    #[test]
    fn on_with_timed_off_accept_only_when_on_accepted_when_on() {
        let mut c = OnOffCluster::new();
        c.handle_command(CMD_ON, &[]).unwrap();

        let mut payload = vec![0x01u8]; // accept only when on
        payload.extend_from_slice(&200u16.to_le_bytes());
        payload.extend_from_slice(&100u16.to_le_bytes());

        c.handle_command(CMD_ON_WITH_TIMED_OFF, &payload).unwrap();
        assert!(c.is_on());
        if let Some(ZclValue::U16(v)) = c.attributes().get(ATTR_ON_TIME) {
            assert_eq!(*v, 200);
        }
    }

    #[test]
    fn off_with_effect_malformed() {
        let mut c = OnOffCluster::new();
        assert_eq!(c.handle_command(CMD_OFF_WITH_EFFECT, &[0x00]), Err(ZclStatus::MalformedCommand));
    }

    #[test]
    fn on_with_timed_off_malformed() {
        let mut c = OnOffCluster::new();
        assert_eq!(c.handle_command(CMD_ON_WITH_TIMED_OFF, &[0, 0, 0, 0]), Err(ZclStatus::MalformedCommand));
    }

    #[test]
    fn toggle_flips_state() {
        let mut c = OnOffCluster::new();
        assert!(!c.is_on());
        c.handle_command(CMD_TOGGLE, &[]).unwrap();
        assert!(c.is_on());
        c.handle_command(CMD_TOGGLE, &[]).unwrap();
        assert!(!c.is_on());
    }
}

// ────────────────────────────────────────────────────────────────────────
// Basic cluster (0x0000)
// ────────────────────────────────────────────────────────────────────────

mod basic {
    use super::*;
    use zigbee_zcl::clusters::basic::*;

    #[test]
    fn attributes_set_from_constructor() {
        let c = BasicCluster::new("TestMfr", "Model-X", "20260101", "1.0.0", PowerSource::MainsSinglePhase);
        if let Some(ZclValue::CharString(s)) = c.attributes().get(ATTR_MANUFACTURER_NAME) {
            assert_eq!(s.as_slice(), b"TestMfr");
        } else {
            panic!("missing ManufacturerName");
        }
        if let Some(ZclValue::CharString(s)) = c.attributes().get(ATTR_MODEL_IDENTIFIER) {
            assert_eq!(s.as_slice(), b"Model-X");
        }
        if let Some(ZclValue::U8(v)) = c.attributes().get(ATTR_ZCL_VERSION) {
            assert_eq!(*v, 8);
        }
    }

    #[test]
    fn explicit_application_version_is_reported() {
        let c =
            BasicCluster::new_with_application_version("TestMfr", "Model-X", "20260101", "3", 3, PowerSource::Battery);
        assert_eq!(c.attributes().get(ATTR_APPLICATION_VERSION), Some(&ZclValue::U8(3)));
    }

    #[test]
    fn set_power_source() {
        let mut c = BasicCluster::new("", "", "", "", PowerSource::Unknown);
        c.set_power_source(PowerSource::MainsSinglePhaseWithBatteryBackup);
        if let Some(ZclValue::Enum8(v)) = c.attributes().get(ATTR_POWER_SOURCE) {
            assert_eq!(*v, 0x81);
        }
    }

    #[test]
    fn oversized_strings_are_truncated_at_utf8_boundaries() {
        let c = BasicCluster::new(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "1234567890123456789012345678901é",
            "",
            "",
            PowerSource::Unknown,
        );

        let manufacturer = c.manufacturer_name().as_bytes();
        assert_eq!(manufacturer.len(), 32);
        assert_eq!(manufacturer, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345");

        let model = c.model_identifier();
        assert!(model.is_char_boundary(model.len()));
        assert_eq!(model.len(), 31);
        assert_eq!(model, "1234567890123456789012345678901");
    }

    #[test]
    fn reset_to_factory_defaults_accepted() {
        let mut c = BasicCluster::new("", "", "", "", PowerSource::Unknown);
        c.attributes_mut()
            .set(ATTR_LOCATION_DESCRIPTION, ZclValue::CharString(heapless::Vec::from_slice(b"Office").unwrap()))
            .unwrap();
        let resp = c.handle_command(CMD_RESET_TO_FACTORY_DEFAULTS, &[]).unwrap();
        assert!(resp.is_empty());
        assert_eq!(c.attributes().get(ATTR_LOCATION_DESCRIPTION), Some(&ZclValue::CharString(heapless::Vec::new())));
    }

    #[test]
    fn unsupported_command() {
        let mut c = BasicCluster::new("", "", "", "", PowerSource::Unknown);
        assert_eq!(c.handle_command(CommandId(0x01), &[]), Err(ZclStatus::UnsupClusterCommand));
    }
}

// ────────────────────────────────────────────────────────────────────────
// Measurement cluster: Temperature
// ────────────────────────────────────────────────────────────────────────

mod measurement {
    use super::*;

    #[test]
    fn temperature_cluster_set_and_read() {
        use zigbee_zcl::clusters::temperature::*;
        let mut c = TemperatureCluster::new(-4000, 12500);
        c.set_temperature(2350);
        if let Some(ZclValue::I16(v)) = c.attributes().get(ATTR_MEASURED_VALUE) {
            assert_eq!(*v, 2350);
        }
        assert_eq!(c.cluster_id(), ClusterId::TEMPERATURE);
    }
}

// ────────────────────────────────────────────────────────────────────────
// Default Response parsing/serialization
// ────────────────────────────────────────────────────────────────────────

mod default_response {
    use zigbee_zcl::{foundation::default_response::DefaultResponse, ZclStatus};

    #[test]
    fn parse_success() {
        let data = [0x02, 0x00]; // command_id=2, status=Success
        let dr = DefaultResponse::parse(&data).unwrap();
        assert_eq!(dr.command_id, 0x02);
        assert_eq!(dr.status, ZclStatus::Success);
    }

    #[test]
    fn parse_failure_status() {
        let data = [0x0B, 0x86]; // command_id=0x0B, status=UnsupportedAttribute
        let dr = DefaultResponse::parse(&data).unwrap();
        assert_eq!(dr.command_id, 0x0B);
        assert_eq!(dr.status, ZclStatus::UnsupportedAttribute);
    }

    #[test]
    fn parse_too_short() {
        assert!(DefaultResponse::parse(&[0x01]).is_none());
        assert!(DefaultResponse::parse(&[]).is_none());
    }

    #[test]
    fn serialize_roundtrip() {
        let dr = DefaultResponse { command_id: 0x42, status: ZclStatus::MalformedCommand };
        let mut buf = [0u8; 4];
        let len = dr.serialize(&mut buf);
        assert_eq!(len, 2);

        let parsed = DefaultResponse::parse(&buf[..len]).unwrap();
        assert_eq!(parsed.command_id, 0x42);
        assert_eq!(parsed.status, ZclStatus::MalformedCommand);
    }

    #[test]
    fn serialize_buffer_too_small() {
        let dr = DefaultResponse { command_id: 0, status: ZclStatus::Success };
        let mut buf = [0u8; 1];
        assert_eq!(dr.serialize(&mut buf), 0);
    }
}
