//! Default Response parsing/serialization.

use zigbee_zcl::{ZclStatus, foundation::default_response::DefaultResponse};

#[test]
fn parse_success() {
    let data = [0x02, 0x00]; // command_id=2, status=Success
    let response = assert_some!(DefaultResponse::parse(&data));
    assert_eq!(response.command_id, 0x02);
    assert_eq!(response.status, ZclStatus::Success);
}

#[test]
fn parse_failure_status() {
    let data = [0x0B, 0x86]; // command_id=0x0B, status=UnsupportedAttribute
    let response = assert_some!(DefaultResponse::parse(&data));
    assert_eq!(response.command_id, 0x0B);
    assert_eq!(response.status, ZclStatus::UnsupportedAttribute);
}

#[test]
fn parse_too_short() {
    assert!(DefaultResponse::parse(&[0x01]).is_none());
    assert!(DefaultResponse::parse(&[]).is_none());
}

#[test]
fn serialize_roundtrip() {
    let response = DefaultResponse { command_id: 0x42, status: ZclStatus::MalformedCommand };
    let mut buf = [0_u8; 4];
    let len = response.serialize(&mut buf);
    assert_eq!(len, 2);

    let parsed = assert_some!(DefaultResponse::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.command_id, 0x42);
    assert_eq!(parsed.status, ZclStatus::MalformedCommand);
}

#[test]
fn serialize_buffer_too_small() {
    let response = DefaultResponse { command_id: 0, status: ZclStatus::Success };
    let mut buf = [0_u8; 1];
    assert_eq!(response.serialize(&mut buf), 0);
}
