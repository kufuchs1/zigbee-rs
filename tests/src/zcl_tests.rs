//! Comprehensive tests for the zigbee-zcl crate.

use zigbee_zcl::{
    AttributeId,
    ClusterDirection,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore},
    clusters::{
        Cluster as _,
        basic::{self, BasicCluster},
        on_off::{self, OnOffCluster},
        temperature::{self, TemperatureCluster},
    },
    data_types::{self, ZclDataType, ZclValue},
    foundation::{
        FoundationCommandId,
        discover::{self, DiscoverAttributesRequest},
        read_attributes::{self, ReadAttributesRequest, ReadAttributesResponse},
        reporting::{
            AttributeReport,
            ConfigureReportingRequest,
            ConfigureReportingResponse,
            ConfigureReportingStatusRecord,
            ReportAttributes,
            ReportDirection,
            ReportingConfig,
            ReportingEngine,
        },
        write_attributes::{self, WriteAttributeRecord, WriteAttributesRequest},
    },
    frame::{ZclFrame, ZclFrameError, ZclFrameHeader, ZclFrameType},
};

// ---------------------------------------------------------------------------
// 1. ZclFrame / ZclHeader
// ---------------------------------------------------------------------------

#[test]
fn frame_global_roundtrip() {
    let frame = ZclFrame::new_global(
        0x42,
        CommandId(0x00), // ReadAttributes
        ClusterDirection::ClientToServer,
        false,
    );
    assert_eq!(frame.header.frame_type(), ZclFrameType::Global);
    assert_eq!(frame.header.seq_number, 0x42);
    assert_eq!(frame.header.command_id, CommandId(0x00));
    assert_eq!(frame.header.direction(), ClusterDirection::ClientToServer);
    assert!(!frame.header.disable_default_response());
    assert!(!frame.header.is_manufacturer_specific());

    let mut buf = [0_u8; 64];
    let len = assert_ok!(frame.serialize(&mut buf));
    let parsed = assert_ok!(ZclFrame::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.header.frame_type(), ZclFrameType::Global);
    assert_eq!(parsed.header.seq_number, 0x42);
    assert_eq!(parsed.header.command_id, CommandId(0x00));
    assert_eq!(parsed.header.direction(), ClusterDirection::ClientToServer);
}

#[test]
fn frame_cluster_specific_roundtrip() {
    let mut frame = ZclFrame::new_cluster_specific(
        0x01,
        CommandId(0x02), // Toggle
        ClusterDirection::ClientToServer,
        true,
    );
    // Add some payload
    assert_ok!(frame.payload.push(0xAA));
    assert_ok!(frame.payload.push(0xBB));

    assert_eq!(frame.header.frame_type(), ZclFrameType::ClusterSpecific);
    assert!(frame.header.disable_default_response());

    let mut buf = [0_u8; 64];
    let len = assert_ok!(frame.serialize(&mut buf));
    let parsed = assert_ok!(ZclFrame::parse(assert_some!(buf.get(..len))));

    assert_eq!(parsed.header.frame_type(), ZclFrameType::ClusterSpecific);
    assert_eq!(parsed.header.seq_number, 0x01);
    assert_eq!(parsed.header.command_id, CommandId(0x02));
    assert!(parsed.header.disable_default_response());
    assert_eq!(parsed.payload.len(), 2);
    assert_eq!(parsed.payload.as_slice(), [0xAA, 0xBB]);
}

#[test]
fn frame_server_to_client_direction() {
    let frame = ZclFrame::new_global(0x10, CommandId(0x01), ClusterDirection::ServerToClient, false);
    assert_eq!(frame.header.direction(), ClusterDirection::ServerToClient);

    let mut buf = [0_u8; 64];
    let len = assert_ok!(frame.serialize(&mut buf));
    let parsed = assert_ok!(ZclFrame::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.header.direction(), ClusterDirection::ServerToClient);
}

#[test]
fn frame_parse_too_short() {
    assert!(matches!(ZclFrame::parse(&[0x00, 0x01]), Err(ZclFrameError::TooShort)));
    assert!(matches!(ZclFrame::parse(&[]), Err(ZclFrameError::TooShort)));
}

#[test]
fn frame_manufacturer_specific() {
    // Build a manufacturer-specific frame manually
    let frame_control = ZclFrameHeader::build_frame_control(
        ZclFrameType::Global,
        true, // manufacturer_specific
        ClusterDirection::ClientToServer,
        false,
    );
    let frame = ZclFrame {
        header:  ZclFrameHeader {
            frame_control,
            manufacturer_code: Some(0x1234),
            seq_number: 0x05,
            command_id: CommandId(0x00),
        },
        payload: heapless::Vec::new(),
    };

    assert!(frame.header.is_manufacturer_specific());
    assert_eq!(frame.header.manufacturer_code, Some(0x1234));

    let mut buf = [0_u8; 64];
    let len = assert_ok!(frame.serialize(&mut buf));
    // Manufacturer-specific header: fc(1) + mfr(2) + seq(1) + cmd(1) = 5 bytes
    assert_eq!(len, 5);

    let parsed = assert_ok!(ZclFrame::parse(assert_some!(buf.get(..len))));
    assert!(parsed.header.is_manufacturer_specific());
    assert_eq!(parsed.header.manufacturer_code, Some(0x1234));
    assert_eq!(parsed.header.seq_number, 0x05);
}

// ---------------------------------------------------------------------------
// 2. AttributeStore
// ---------------------------------------------------------------------------

#[test]
fn attribute_store_register_and_get() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);

    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "TestAttr",
        },
        ZclValue::U8(42),
    ));

    assert_eq!(store.len(), 1);
    assert!(!store.is_empty());
    assert_eq!(store.get(AttributeId(0x0000)), Some(&ZclValue::U8(42)));
}

#[test]
fn attribute_store_get_nonexistent() {
    let store: AttributeStore<8> = AttributeStore::new();
    assert_eq!(store.get(AttributeId(0x9999)), None);
}

#[test]
fn attribute_store_write_readwrite() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0010),
            data_type: ZclDataType::U16,
            access:    AttributeAccess::ReadWrite,
            name:      "RWAttr",
        },
        ZclValue::U16(100),
    ));

    assert_ok!(store.set(AttributeId(0x0010), ZclValue::U16(200)));
    assert_eq!(store.get(AttributeId(0x0010)), Some(&ZclValue::U16(200)));
}

#[test]
fn attribute_store_write_readonly_rejected() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "ROAttr",
        },
        ZclValue::U8(1),
    ));

    let result = store.set(AttributeId(0x0000), ZclValue::U8(2));
    assert_eq!(result, Err(ZclStatus::ReadOnly));
    // Value unchanged
    assert_eq!(store.get(AttributeId(0x0000)), Some(&ZclValue::U8(1)));
}

#[test]
fn attribute_store_write_wrong_type_rejected() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0010),
            data_type: ZclDataType::U16,
            access:    AttributeAccess::ReadWrite,
            name:      "U16Attr",
        },
        ZclValue::U16(0),
    ));

    let result = store.set(AttributeId(0x0010), ZclValue::U8(5));
    assert_eq!(result, Err(ZclStatus::InvalidDataType));
}

#[test]
fn attribute_store_set_raw_bypasses_access() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::I16,
            access:    AttributeAccess::Reportable,
            name:      "Sensor",
        },
        ZclValue::I16(0),
    ));

    // Reportable is not writable, but set_raw should work
    assert_ok!(store.set_raw(AttributeId(0x0000), ZclValue::I16(2500)));
    assert_eq!(store.get(AttributeId(0x0000)), Some(&ZclValue::I16(2500)));
}

#[test]
fn attribute_store_find_definition() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0001),
            data_type: ZclDataType::Bool,
            access:    AttributeAccess::ReadWrite,
            name:      "TestBool",
        },
        ZclValue::Bool(false),
    ));

    let def = assert_some!(store.find(AttributeId(0x0001)));
    assert_eq!(def.data_type, ZclDataType::Bool);
    assert_eq!(def.name, "TestBool");
    assert!(store.find(AttributeId(0x9999)).is_none());
}

// ---------------------------------------------------------------------------
// 3. ZclDataType / ZclValue
// ---------------------------------------------------------------------------

#[test]
fn data_type_from_u8() {
    assert_eq!(ZclDataType::from_u8(0x10), Some(ZclDataType::Bool));
    assert_eq!(ZclDataType::from_u8(0x20), Some(ZclDataType::U8));
    assert_eq!(ZclDataType::from_u8(0x21), Some(ZclDataType::U16));
    assert_eq!(ZclDataType::from_u8(0x29), Some(ZclDataType::I16));
    assert_eq!(ZclDataType::from_u8(0x42), Some(ZclDataType::CharString));
    assert_eq!(ZclDataType::from_u8(0xFF), None);
}

#[test]
fn data_type_size_fixed() {
    assert_eq!(data_types::data_type_size(ZclDataType::Bool), Some(1));
    assert_eq!(data_types::data_type_size(ZclDataType::U16), Some(2));
    assert_eq!(data_types::data_type_size(ZclDataType::I32), Some(4));
    assert_eq!(data_types::data_type_size(ZclDataType::U64), Some(8));
    assert_eq!(data_types::data_type_size(ZclDataType::SecurityKey128), Some(16));
    // Variable-length
    assert_eq!(data_types::data_type_size(ZclDataType::CharString), None);
    assert_eq!(data_types::data_type_size(ZclDataType::OctetString), None);
}

#[test]
fn zcl_value_data_type_tag() {
    assert_eq!(ZclValue::Bool(true).data_type(), ZclDataType::Bool);
    assert_eq!(ZclValue::U8(0).data_type(), ZclDataType::U8);
    assert_eq!(ZclValue::U16(0).data_type(), ZclDataType::U16);
    assert_eq!(ZclValue::I16(0).data_type(), ZclDataType::I16);
    assert_eq!(ZclValue::Enum8(0).data_type(), ZclDataType::Enum8);
    assert_eq!(ZclValue::CharString(heapless::Vec::new()).data_type(), ZclDataType::CharString);
}

#[test]
fn zcl_value_serialize_deserialize_roundtrip() {
    let test_cases: Vec<(ZclDataType, ZclValue)> = vec![
        (ZclDataType::Bool, ZclValue::Bool(true)),
        (ZclDataType::U8, ZclValue::U8(0xAB)),
        (ZclDataType::U16, ZclValue::U16(0x1234)),
        (ZclDataType::I16, ZclValue::I16(-500)),
        (ZclDataType::U32, ZclValue::U32(0xDEAD_BEEF)),
        (ZclDataType::I32, ZclValue::I32(-100_000)),
        (ZclDataType::U64, ZclValue::U64(0x0102_0304_0506_0708)),
        (ZclDataType::Enum8, ZclValue::Enum8(0x03)),
        (ZclDataType::UtcTime, ZclValue::UtcTime(1_700_000_000)),
        (ZclDataType::IeeeAddr, ZclValue::IeeeAddr(0x0012_4B00_1CAF_BABE)),
    ];

    for (data_type, value) in test_cases {
        let mut buf = [0_u8; 32];
        let written = value.serialize(&mut buf);
        let (deserialized, consumed) = assert_some!(ZclValue::deserialize(data_type, assert_some!(buf.get(..written))));
        assert_eq!(consumed, written, "size mismatch for {data_type:?}");
        assert_eq!(deserialized, value, "roundtrip failed for {data_type:?}");
    }
}

#[test]
fn zcl_value_char_string_roundtrip() {
    let value = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(b"Zigbee")));
    let mut buf = [0_u8; 64];
    let written = value.serialize(&mut buf);
    // length prefix (1) + 6 chars
    assert_eq!(written, 7);
    assert_eq!(buf.first(), Some(&6), "length byte");

    let (parsed, consumed) =
        assert_some!(ZclValue::deserialize(ZclDataType::CharString, assert_some!(buf.get(..written))));
    assert_eq!(consumed, 7);
    assert_eq!(parsed, value, "expected the CharString \"Zigbee\"");
}

#[test]
fn analog_vs_discrete_types() {
    assert!(data_types::is_analog_type(ZclDataType::U16));
    assert!(data_types::is_analog_type(ZclDataType::I16));
    assert!(data_types::is_analog_type(ZclDataType::Float32));
    assert!(!data_types::is_analog_type(ZclDataType::Bool));
    assert!(!data_types::is_analog_type(ZclDataType::Enum8));
    assert!(data_types::is_discrete_type(ZclDataType::Bool));
    assert!(!data_types::is_discrete_type(ZclDataType::U16));
}

// ---------------------------------------------------------------------------
// 4. Cluster instantiation
// ---------------------------------------------------------------------------

#[test]
fn basic_cluster_id_and_defaults() {
    let cluster = BasicCluster::new("TestMfr", "Model1", "20240101", "1.0.0", basic::PowerSource::MainsSinglePhase);
    assert_eq!(cluster.cluster_id(), ClusterId::BASIC);

    let attrs = cluster.attributes();
    // ZCL version = 8
    assert_eq!(attrs.get(basic::ATTR_ZCL_VERSION), Some(&ZclValue::U8(8)));
    // Manufacturer name
    let manufacturer = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(b"TestMfr")));
    assert_eq!(
        attrs.get(basic::ATTR_MANUFACTURER_NAME),
        Some(&manufacturer),
        "expected CharString for ManufacturerName"
    );
    // Model identifier
    let model = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(b"Model1")));
    assert_eq!(attrs.get(basic::ATTR_MODEL_IDENTIFIER), Some(&model), "expected CharString for ModelIdentifier");
    // Power source
    assert_eq!(attrs.get(basic::ATTR_POWER_SOURCE), Some(&ZclValue::Enum8(0x01)));
}

#[test]
fn on_off_cluster_defaults_and_commands() {
    let mut cluster = OnOffCluster::new();
    assert_eq!(cluster.cluster_id(), ClusterId::ON_OFF);
    assert!(!cluster.is_on());

    // CMD_ON
    assert_ok!(cluster.handle_command(on_off::CMD_ON, &[]));
    assert!(cluster.is_on());

    // CMD_OFF
    assert_ok!(cluster.handle_command(on_off::CMD_OFF, &[]));
    assert!(!cluster.is_on());

    // CMD_TOGGLE
    assert_ok!(cluster.handle_command(on_off::CMD_TOGGLE, &[]));
    assert!(cluster.is_on());
    assert_ok!(cluster.handle_command(on_off::CMD_TOGGLE, &[]));
    assert!(!cluster.is_on());
}

#[test]
fn on_off_unsupported_command() {
    let mut cluster = OnOffCluster::new();
    let result = cluster.handle_command(CommandId(0xFF), &[]);
    assert_eq!(result, Err(ZclStatus::UnsupClusterCommand));
}

#[test]
fn temperature_cluster_id_and_update() {
    let mut cluster = TemperatureCluster::new(-4000, 8500);
    assert_eq!(cluster.cluster_id(), ClusterId::TEMPERATURE);

    let attrs = cluster.attributes();
    assert_eq!(attrs.get(temperature::ATTR_MEASURED_VALUE), Some(&ZclValue::I16(0)));
    assert_eq!(attrs.get(temperature::ATTR_MIN_MEASURED_VALUE), Some(&ZclValue::I16(-4000)));
    assert_eq!(attrs.get(temperature::ATTR_MAX_MEASURED_VALUE), Some(&ZclValue::I16(8500)));

    cluster.set_temperature(2350);
    assert_eq!(cluster.attributes().get(temperature::ATTR_MEASURED_VALUE), Some(&ZclValue::I16(2350)));
}

// ---------------------------------------------------------------------------
// 5. Foundation commands
// ---------------------------------------------------------------------------

#[test]
fn read_attributes_request_roundtrip() {
    let mut req = ReadAttributesRequest { attributes: heapless::Vec::new() };
    assert_ok!(req.attributes.push(AttributeId(0x0000)));
    assert_ok!(req.attributes.push(AttributeId(0x0005)));

    let mut buf = [0_u8; 64];
    let len = req.serialize(&mut buf);
    assert_eq!(len, 4); // 2 attrs * 2 bytes each

    let parsed = assert_some!(ReadAttributesRequest::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.attributes.as_slice(), [AttributeId(0x0000), AttributeId(0x0005)]);
}

#[test]
fn process_read_existing_attribute() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "ZCLVersion",
        },
        ZclValue::U8(8),
    ));

    let mut req = ReadAttributesRequest { attributes: heapless::Vec::new() };
    assert_ok!(req.attributes.push(AttributeId(0x0000)));

    let resp = read_attributes::process_read_dyn(&store, &req);
    assert_eq!(resp.records.len(), 1);
    let record = assert_some!(resp.records.first());
    assert_eq!(record.status, ZclStatus::Success);
    assert_eq!(record.value, Some(ZclValue::U8(8)));
}

#[test]
fn process_read_unsupported_attribute() {
    let store: AttributeStore<4> = AttributeStore::new();
    let mut req = ReadAttributesRequest { attributes: heapless::Vec::new() };
    assert_ok!(req.attributes.push(AttributeId(0xFFFF)));

    let resp = read_attributes::process_read_dyn(&store, &req);
    assert_eq!(resp.records.len(), 1);
    let record = assert_some!(resp.records.first());
    assert_eq!(record.status, ZclStatus::UnsupportedAttribute);
    assert_eq!(record.value, None);
}

#[test]
fn read_attributes_response_serialize_parse_roundtrip() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "ZCLVersion",
        },
        ZclValue::U8(8),
    ));

    let mut req = ReadAttributesRequest { attributes: heapless::Vec::new() };
    assert_ok!(req.attributes.push(AttributeId(0x0000)));
    let resp = read_attributes::process_read_dyn(&store, &req);

    let mut buf = [0_u8; 128];
    let len = resp.serialize(&mut buf);
    let parsed = assert_some!(ReadAttributesResponse::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.records.len(), 1);
    let record = assert_some!(parsed.records.first());
    assert_eq!(record.status, ZclStatus::Success);
    assert_eq!(record.value, Some(ZclValue::U8(8)));
}

#[test]
fn write_attributes_request_roundtrip() {
    let mut req = WriteAttributesRequest { records: heapless::Vec::new() };
    assert_ok!(req.records.push(WriteAttributeRecord {
        id:        AttributeId(0x0010),
        data_type: ZclDataType::U16,
        value:     ZclValue::U16(300),
    }));

    let mut buf = [0_u8; 64];
    let len = req.serialize(&mut buf);
    // attr_id(2) + data_type(1) + value(2) = 5
    assert_eq!(len, 5);

    let parsed = assert_some!(WriteAttributesRequest::parse(assert_some!(buf.get(..len))));
    assert_eq!(parsed.records.len(), 1);
    let record = assert_some!(parsed.records.first());
    assert_eq!(record.id, AttributeId(0x0010));
    assert_eq!(record.value, ZclValue::U16(300));
}

#[test]
fn process_write_success() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0010),
            data_type: ZclDataType::CharString,
            access:    AttributeAccess::ReadWrite,
            name:      "Location",
        },
        ZclValue::CharString(heapless::Vec::new()),
    ));

    let mut req = WriteAttributesRequest { records: heapless::Vec::new() };
    let office = ZclValue::CharString(assert_ok!(heapless::Vec::from_slice(b"Office")));
    assert_ok!(req.records.push(WriteAttributeRecord {
        id:        AttributeId(0x0010),
        data_type: ZclDataType::CharString,
        value:     office.clone(),
    }));

    let resp = write_attributes::process_write(&mut store, &req);
    assert_eq!(resp.records.len(), 1);
    assert_eq!(resp.records.first().map(|record| record.status), Some(ZclStatus::Success));

    assert_eq!(store.get(AttributeId(0x0010)), Some(&office), "expected the CharString \"Office\"");
}

#[test]
fn process_write_readonly_fails() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "ReadOnly",
        },
        ZclValue::U8(1),
    ));

    let mut req = WriteAttributesRequest { records: heapless::Vec::new() };
    assert_ok!(req.records.push(WriteAttributeRecord {
        id:        AttributeId(0x0000),
        data_type: ZclDataType::U8,
        value:     ZclValue::U8(99),
    }));

    let resp = write_attributes::process_write(&mut store, &req);
    assert_eq!(resp.records.first().map(|record| record.status), Some(ZclStatus::ReadOnly));
    // Value unchanged
    assert_eq!(store.get(AttributeId(0x0000)), Some(&ZclValue::U8(1)));
}

// ---------------------------------------------------------------------------
// 6. Discover Attributes
// ---------------------------------------------------------------------------

#[test]
fn discover_attributes_all() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U8,
            access:    AttributeAccess::ReadOnly,
            name:      "A",
        },
        ZclValue::U8(0),
    ));
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0001),
            data_type: ZclDataType::Bool,
            access:    AttributeAccess::ReadOnly,
            name:      "B",
        },
        ZclValue::Bool(false),
    ));

    let req = DiscoverAttributesRequest { start_id: AttributeId(0x0000), max_results: 10 };
    let resp = discover::process_discover_dyn(&store, &req);
    assert!(resp.complete);
    assert_eq!(resp.attributes.len(), 2);
    let first = assert_some!(resp.attributes.first());
    assert_eq!(first.id, AttributeId(0x0000));
    assert_eq!(first.data_type, ZclDataType::U8);
    assert_eq!(resp.attributes.get(1).map(|attribute| attribute.id), Some(AttributeId(0x0001)));
}

#[test]
fn discover_attributes_partial() {
    let mut store: AttributeStore<8> = AttributeStore::new();
    for (id, value) in (0..5_u16).zip(0_u8..) {
        assert_ok!(store.register(
            AttributeDefinition {
                id:        AttributeId(id),
                data_type: ZclDataType::U8,
                access:    AttributeAccess::ReadOnly,
                name:      "X",
            },
            ZclValue::U8(value),
        ));
    }

    let req = DiscoverAttributesRequest { start_id: AttributeId(0x0000), max_results: 3 };
    let resp = discover::process_discover_dyn(&store, &req);
    assert!(!resp.complete); // more attributes remain
    assert_eq!(resp.attributes.len(), 3);
}

// ---------------------------------------------------------------------------
// 7. Reporting
// ---------------------------------------------------------------------------

#[test]
fn reporting_engine_max_interval() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::I16,
            access:    AttributeAccess::Reportable,
            name:      "Temp",
        },
        ZclValue::I16(2200),
    ));

    let mut engine = ReportingEngine::new();
    assert_ok!(engine.configure(ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::I16,
        min_interval:      0,
        max_interval:      60,
        reportable_change: None,
    }));

    // First check should trigger (no previous value, min_interval=0)
    let first = assert_some!(engine.check_and_report(&store));
    assert_eq!(first.reports.len(), 1);
    assert_eq!(first.reports.first().map(|report| &report.value), Some(&ZclValue::I16(2200)));

    // Immediately after, no report (value unchanged, max not elapsed)
    assert!(engine.check_and_report(&store).is_none());

    // Advance past max_interval → periodic report even without value change
    engine.tick(61);
    assert!(engine.check_and_report(&store).is_some());
}

#[test]
fn reporting_engine_force_all_due_bypasses_intervals_and_change_thresholds() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::I16,
            access:    AttributeAccess::Reportable,
            name:      "Temp",
        },
        ZclValue::I16(2200),
    ));

    let mut engine = ReportingEngine::new();
    assert_ok!(engine.configure(ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::I16,
        min_interval:      300,
        max_interval:      0,
        reportable_change: Some(ZclValue::I16(100)),
    }));

    engine.tick(300);
    assert!(engine.check_and_report(&store).is_some());
    assert!(engine.check_and_report(&store).is_none());

    engine.force_all_due();
    let report = assert_some!(engine.check_and_report(&store));
    assert_eq!(report.reports.len(), 1);
    assert_eq!(report.reports.first().map(|attribute| &attribute.value), Some(&ZclValue::I16(2200)));
}

#[test]
fn reporting_engine_value_change() {
    let mut store: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::Bool,
            access:    AttributeAccess::Reportable,
            name:      "OnOff",
        },
        ZclValue::Bool(false),
    ));

    let mut engine = ReportingEngine::new();
    assert_ok!(engine.configure(ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::Bool,
        min_interval:      0,
        max_interval:      300,
        reportable_change: None,
    }));

    // First report (initial, min_interval=0 so triggers immediately)
    assert!(engine.check_and_report(&store).is_some());

    // Change value — should report immediately since min_interval=0
    assert_ok!(store.set_raw(AttributeId(0x0000), ZclValue::Bool(true)));

    let report = assert_some!(engine.check_and_report(&store));
    assert_eq!(report.reports.first().map(|attribute| &attribute.value), Some(&ZclValue::Bool(true)));
}

#[test]
fn configure_reporting_parse() {
    // Construct a ConfigureReporting payload for a discrete Bool attribute
    // direction=0x00 (Send), attr_id=0x0000, data_type=0x10 (Bool),
    // min=0x0001, max=0x012C (300)
    let payload: &[u8] = &[
        0x00, // direction: Send
        0x00, 0x00, // attribute_id: 0x0000
        0x10, // data_type: Bool
        0x01, 0x00, // min_interval: 1
        0x2C, 0x01, /* max_interval: 300
               * no reportable_change for discrete */
    ];

    let parsed = assert_some!(ConfigureReportingRequest::parse(payload));
    assert_eq!(parsed.configs.len(), 1);
    let config = assert_some!(parsed.configs.first());
    assert_eq!(config.direction, ReportDirection::Send);
    assert_eq!(config.attribute_id, AttributeId(0x0000));
    assert_eq!(config.min_interval, 1);
    assert_eq!(config.max_interval, 300);
    assert!(config.reportable_change.is_none());
}

#[test]
fn report_attributes_serialize() {
    let mut reports_vec = heapless::Vec::new();
    assert_ok!(reports_vec.push(AttributeReport {
        id:        AttributeId(0x0000),
        data_type: ZclDataType::Bool,
        value:     ZclValue::Bool(true),
    }));

    let report = ReportAttributes { reports: reports_vec };

    let mut buf = [0_u8; 64];
    let len = report.serialize(&mut buf);
    // attr_id(2) + data_type(1) + value(1) = 4
    assert_eq!(len, 4);
    // attr_id low, attr_id high, data_type Bool, value true
    assert_eq!(buf.first_chunk(), Some(&[0x00, 0x00, 0x10, 0x01]));
}

#[test]
fn reporting_engine_cluster_aware() {
    // Two clusters on different endpoints, each with a MeasuredValue (attr
    // 0x0000)
    let mut store_temp: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store_temp.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::I16,
            access:    AttributeAccess::Reportable,
            name:      "TempValue",
        },
        ZclValue::I16(2200),
    ));

    let mut store_hum: AttributeStore<4> = AttributeStore::new();
    assert_ok!(store_hum.register(
        AttributeDefinition {
            id:        AttributeId(0x0000),
            data_type: ZclDataType::U16,
            access:    AttributeAccess::Reportable,
            name:      "HumValue",
        },
        ZclValue::U16(5000),
    ));

    let mut engine = ReportingEngine::new();

    // Configure temp (ep=1, cluster=0x0402) and humidity (ep=1, cluster=0x0405)
    assert_ok!(engine.configure_for_cluster(1, 0x0402, ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::I16,
        min_interval:      0,
        max_interval:      60,
        reportable_change: None,
    }));

    assert_ok!(engine.configure_for_cluster(1, 0x0405, ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::U16,
        min_interval:      0,
        max_interval:      60,
        reportable_change: None,
    }));

    // Check temp cluster only — should get temp report
    let temperature = assert_some!(engine.check_and_report_cluster(1, 0x0402, &store_temp));
    assert_eq!(temperature.reports.first().map(|report| &report.value), Some(&ZclValue::I16(2200)));

    // Check humidity cluster only — should get humidity report
    let humidity = assert_some!(engine.check_and_report_cluster(1, 0x0405, &store_hum));
    assert_eq!(humidity.reports.first().map(|report| &report.value), Some(&ZclValue::U16(5000)));

    // No repeat report without time or value change
    assert!(engine.check_and_report_cluster(1, 0x0402, &store_temp).is_none());
}

#[test]
fn reporting_engine_get_config() {
    let mut engine = ReportingEngine::new();
    assert_ok!(engine.configure_for_cluster(1, 0x0402, ReportingConfig {
        direction:         ReportDirection::Send,
        attribute_id:      AttributeId(0x0000),
        data_type:         ZclDataType::I16,
        min_interval:      10,
        max_interval:      300,
        reportable_change: None,
    }));

    // Should find it
    let config = assert_some!(engine.get_config(1, 0x0402, ReportDirection::Send, AttributeId(0x0000)));
    assert_eq!(config.min_interval, 10);
    assert_eq!(config.max_interval, 300);

    // Wrong cluster — should not find
    assert!(engine.get_config(1, 0x0405, ReportDirection::Send, AttributeId(0x0000)).is_none());

    // Wrong endpoint — should not find
    assert!(engine.get_config(2, 0x0402, ReportDirection::Send, AttributeId(0x0000)).is_none());
}

#[test]
fn configure_reporting_response_serialize() {
    let success = ConfigureReportingStatusRecord {
        status:       ZclStatus::Success,
        direction:    ReportDirection::Send,
        attribute_id: AttributeId(0x0000),
    };

    // All success → single byte
    let mut all_success = heapless::Vec::new();
    assert_ok!(all_success.push(success.clone()));
    let response = ConfigureReportingResponse { records: all_success };
    let mut buf = [0_u8; 64];
    let len = response.serialize(&mut buf);
    assert_eq!(len, 1);
    assert_eq!(buf.first(), Some(&0x00), "Success");

    // Mixed results → individual records
    let mut mixed = heapless::Vec::new();
    assert_ok!(mixed.push(success));
    assert_ok!(mixed.push(ConfigureReportingStatusRecord {
        status:       ZclStatus::UnsupportedAttribute,
        direction:    ReportDirection::Send,
        attribute_id: AttributeId(0x0001),
    }));
    let mixed_response = ConfigureReportingResponse { records: mixed };
    let mixed_len = mixed_response.serialize(&mut buf);
    assert_eq!(mixed_len, 8, "2 records x (status + direction + attr_id) = 2x4");
}

#[test]
fn foundation_command_id_from_u8() {
    assert_eq!(FoundationCommandId::from_u8(0x00), Some(FoundationCommandId::ReadAttributes));
    assert_eq!(FoundationCommandId::from_u8(0x02), Some(FoundationCommandId::WriteAttributes));
    assert_eq!(FoundationCommandId::from_u8(0x06), Some(FoundationCommandId::ConfigureReporting));
    assert_eq!(FoundationCommandId::from_u8(0x0A), Some(FoundationCommandId::ReportAttributes));
    assert_eq!(FoundationCommandId::from_u8(0x0C), Some(FoundationCommandId::DiscoverAttributes));
    assert_eq!(FoundationCommandId::from_u8(0xFF), None);
}

// ---------------------------------------------------------------------------
// 9. ZclStatus
// ---------------------------------------------------------------------------

#[test]
fn zcl_status_from_u8() {
    assert_eq!(ZclStatus::from_u8(0x00), ZclStatus::Success);
    assert_eq!(ZclStatus::from_u8(0x86), ZclStatus::UnsupportedAttribute);
    assert_eq!(ZclStatus::from_u8(0x88), ZclStatus::ReadOnly);
    assert_eq!(ZclStatus::from_u8(0x8D), ZclStatus::InvalidDataType);
    // Unknown maps to Failure
    assert_eq!(ZclStatus::from_u8(0xFE), ZclStatus::Failure);
}

// ---------------------------------------------------------------------------
// 10. ClusterId constants
// ---------------------------------------------------------------------------

#[test]
fn cluster_id_constants() {
    assert_eq!(ClusterId::BASIC.0, 0x0000);
    assert_eq!(ClusterId::ON_OFF.0, 0x0006);
    assert_eq!(ClusterId::TEMPERATURE.0, 0x0402);
    assert_eq!(ClusterId::HUMIDITY.0, 0x0405);
    assert_eq!(ClusterId::PRESSURE.0, 0x0403);
    assert_eq!(ClusterId::COLOR_CONTROL.0, 0x0300);
    assert_eq!(ClusterId::LEVEL_CONTROL.0, 0x0008);
}

// ---------------------------------------------------------------------------
// 11. SecurityKey128 roundtrip
// ---------------------------------------------------------------------------

#[test]
fn security_key_roundtrip() {
    let key = [1_u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let value = ZclValue::SecurityKey128(key);
    let mut buf = [0_u8; 32];
    let written = value.serialize(&mut buf);
    assert_eq!(written, 16);

    let (parsed, consumed) =
        assert_some!(ZclValue::deserialize(ZclDataType::SecurityKey128, assert_some!(buf.get(..16))));
    assert_eq!(consumed, 16);
    assert_eq!(parsed, ZclValue::SecurityKey128(key));
}
