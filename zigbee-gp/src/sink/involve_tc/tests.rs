use super::{
    super::{
        ServerCommand,
        Sink,
        SinkCommissioningMode,
        SinkConfig,
        SinkDrop,
        SinkOutcome,
        security_level_attr,
        sink_commissioning_options,
        zcl_status,
    },
    JoinKind,
};
use crate::{
    Error,
    Result,
    cluster::{attr, server_cmd},
    commissioning::CommissioningPayload,
    frame::{FrameType, GpdfParams, parse, parse_mac},
    security,
    types::{SecurityLevel, cmd},
};
use zigbee_crypto::SoftwareAesProvider;

const BITMAP8: u8 = 0x18;
const SRC: u32 = 0x1234_5678;

type TestSink = Sink<4, 4>;

/// A sink with gpsSecurityLevel 0 on channel 15.
fn sink() -> TestSink {
    let mut sink = TestSink::new(SinkConfig { endpoint: Some(1), security_level: 0x00, ..SinkConfig::default() });
    sink.set_own_address(0x5B1C, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    sink.set_operational_channel(15);
    sink
}

/// gpsSecurityLevel as read over the air.
fn security_level(sink: &TestSink) -> Result<u8> {
    let mut out = [0_u8; 1];
    sink.read_attribute(attr::GPS_SECURITY_LEVEL, &mut out)?;
    Ok(u8::from_le_bytes(out))
}

/// An unprotected Commissioning GPDF (no key) heard directly.
fn commission(sink: &mut TestSink, seq: u8) -> Result<SinkOutcome> {
    let payload = CommissioningPayload {
        device_id:              0x02,
        mac_seq_num_capability: true,
        rx_on_capability:       false,
        pan_id_request:         false,
        security_key_request:   false,
        fixed_location:         true,
        security:               None,
        app_info:               None,
    };
    let mut buf = [0_u8; 32];
    let payload_len = payload.encode(&mut buf)?;
    let mut raw = [0_u8; 127];
    let len = security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        None,
        &GpdfParams {
            frame_type:         FrameType::Data,
            auto_commissioning: false,
            src_id:             Some(SRC),
            security_level:     SecurityLevel::None,
            individual_key:     false,
            rx_after_tx:        false,
            to_gpd:             false,
            frame_counter:      0,
        },
        seq,
        cmd::COMMISSIONING,
        buf.get(..payload_len).ok_or(Error::Truncated)?,
        &mut raw,
    )?;
    let mac = parse_mac(raw.get(..len).ok_or(Error::Truncated)?)?;
    let frame = parse(raw.get(mac.payload_offset..len).ok_or(Error::Truncated)?, mac.seq, None)?;
    Ok(sink.on_gpdf(&mut SoftwareAesProvider::new(), &frame, u32::from(seq)))
}

/// The ZCL status a GP Sink Commissioning Mode (enter) is answered with.
fn sink_commissioning_mode(sink: &mut TestSink) -> Result<u8> {
    let mode = SinkCommissioningMode {
        options:               sink_commissioning_options::ACTION,
        gpm_addr_for_security: 0xFFFF,
        gpm_addr_for_pairing:  0xFFFF,
        sink_endpoint:         0xFF,
    };
    let mut buf = [0_u8; 8];
    let len = mode.encode(&mut buf)?;
    let command = ServerCommand {
        src_nwk:    0x0000,
        unicast:    true,
        tsn:        1,
        command_id: server_cmd::SINK_COMMISSIONING_MODE,
        payload:    buf.get(..len).ok_or(Error::Truncated)?,
    };
    let (status, _) = sink.on_server_command(&mut SoftwareAesProvider::new(), &command, 0)?;
    Ok(status)
}

#[test]
fn involve_tc_is_writable_and_stops_commissioning() {
    let mut sink = sink();
    assert_ok!(sink.enter_commissioning(0, false));
    // A tool sets `InvolveTC` during the window: the GPD is refused.
    assert_eq!(sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x08]), zcl_status::SUCCESS);
    assert_eq!(security_level(&sink), Ok(security_level_attr::INVOLVE_TC));
    assert_eq!(commission(&mut sink, 1), Ok(SinkOutcome::Dropped(SinkDrop::InvolveTc)));
    assert_eq!(sink.entries(), []);
    sink.exit_commissioning();
    assert_eq!(sink.enter_commissioning(0, false), Err(Error::Unsupported));
    assert_eq!(sink_commissioning_mode(&mut sink), Ok(zcl_status::UNSUP_COMMAND));
    // Bits above `InvolveTC` stay reserved.
    assert_eq!(sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x18]), zcl_status::INVALID_VALUE);
    // Cleared again, commissioning works.
    assert_eq!(sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x00]), zcl_status::SUCCESS);
    assert_eq!(sink_commissioning_mode(&mut sink), Ok(zcl_status::SUCCESS));
    assert_eq!(commission(&mut sink, 2), Ok(SinkOutcome::Commissioned));
}

#[test]
fn a_trust_center_sink_commissions_with_involve_tc_set() {
    let mut sink = sink();
    sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x08]);
    assert!(sink.derive_involve_tc(JoinKind::TrustCenter));
    assert!(sink.is_trust_center());
    assert_eq!(sink_commissioning_mode(&mut sink), Ok(zcl_status::SUCCESS));
    assert_eq!(commission(&mut sink, 1), Ok(SinkOutcome::Commissioned));
}

#[test]
fn involve_tc_follows_the_join_as_gecko_sdk_derives_it() {
    let mut sink = sink();
    // Default global key: the configured value stays.
    assert!(!sink.derive_involve_tc(JoinKind::CentralizedDefaultKey));
    sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x09]);
    assert!(sink.derive_involve_tc(JoinKind::CentralizedDefaultKey));
    // A distributed network clears it, keeping the other bits.
    assert!(!sink.derive_involve_tc(JoinKind::Distributed));
    assert_eq!(security_level(&sink), Ok(0x01));
    // An install-code join sets it.
    assert!(sink.derive_involve_tc(JoinKind::CentralizedPreconfiguredKey));
    assert_eq!(security_level(&sink), Ok(0x09));
    assert!(!sink.is_trust_center());
    assert_eq!(sink.enter_commissioning(0, false), Err(Error::Unsupported));
}
