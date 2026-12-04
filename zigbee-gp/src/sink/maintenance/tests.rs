use super::{
    super::{MAINTENANCE_FUNCTIONALITY, ServerCommand, Sink, SinkConfig, SinkDrop, SinkOutcome, zcl_status},
    REPEAT_SUPPRESSION_MS,
};
use crate::{
    Error,
    Result,
    cluster::{
        CommissioningNotification,
        GppGpdLink,
        Notification,
        ProxyInfo,
        Response,
        attr,
        client_cmd,
        functionality,
        server_cmd,
    },
    commissioning::channel_request,
    frame::{FrameType, GpdfParams, parse, parse_mac},
    proxy::TxFrame,
    security,
    types::{GpdId, KeyType, SecurityLevel, cmd},
};
use zigbee_crypto::SoftwareAesProvider;

const OWN: u16 = 0x5B1C;
const PROXY: u16 = 0x1111;

type TestSink = Sink<4, 4>;
/// A GP Response: `TempMaster`, GPD receive channel, command, payload.
type Answer = (u16, u8, u8, [u8; 1]);

/// A sink on channel 15.
fn sink() -> TestSink {
    let mut sink = TestSink::new(SinkConfig { endpoint: Some(1), ..SinkConfig::default() });
    sink.set_own_address(OWN, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    sink.set_operational_channel(15);
    sink
}

/// A sink in commissioning mode, its GP Proxy Commissioning Mode sent.
fn commissioning_sink() -> Result<TestSink> {
    let mut sink = sink();
    sink.enter_commissioning(0, false)?;
    while sink.poll(0).is_some() {}
    Ok(sink)
}

/// The Channel Configuration `config` for the GPD receive channel
/// `channel`, delivered by `temp_master`.
const fn answer(temp_master: u16, channel: u8, config: u8) -> Answer {
    (temp_master, channel, cmd::CHANNEL_CONFIGURATION, [config])
}

/// A Maintenance Channel Request GPDF (no `SrcID`) asking for an answer on
/// `next` (then `second`).
fn channel_request_gpdf(seq: u8, next: u8, second: u8) -> Result<([u8; 127], usize)> {
    let mut raw = [0_u8; 127];
    let params = GpdfParams {
        frame_type:         FrameType::Maintenance,
        auto_commissioning: false,
        src_id:             None,
        security_level:     SecurityLevel::None,
        individual_key:     false,
        rx_after_tx:        false,
        to_gpd:             false,
        frame_counter:      0,
    };
    let request = channel_request(next, second)?;
    let len = security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        None,
        &params,
        seq,
        cmd::CHANNEL_REQUEST,
        &[request],
        &mut raw,
    )?;
    Ok((raw, len))
}

/// A Channel Request for `next` heard directly at `now`.
fn direct(sink: &mut TestSink, seq: u8, next: u8, now: u32) -> Result<SinkOutcome> {
    let (raw, len) = channel_request_gpdf(seq, next, 26)?;
    let mac = parse_mac(raw.get(..len).ok_or(Error::Truncated)?)?;
    let frame = parse(raw.get(mac.payload_offset..len).ok_or(Error::Truncated)?, mac.seq, None)?;
    Ok(sink.on_gpdf(&mut SoftwareAesProvider::new(), &frame, now))
}

/// The GP Responses the sink sent.
fn responses(sink: &mut TestSink, now: u32) -> Option<heapless::Vec<Answer, 4>> {
    let mut out = heapless::Vec::new();
    while let Some(tx) = sink.poll(now) {
        let frame = tx.tx.frame;
        assert!(matches!(frame, TxFrame::GpCommand { command_id: _, payload: _ }), "unexpected frame {frame:?}");
        let TxFrame::GpCommand { command_id, payload } = frame else {
            return None;
        };
        assert_eq!(command_id, client_cmd::RESPONSE);
        let response = Response::decode(&payload).ok()?;
        assert_eq!(response.gpd_id, GpdId::SrcId(0));
        let config = response.payload.try_into().ok()?;
        out.push((response.temp_master_short, response.tx_channel(), response.command_id, config)).ok()?;
    }
    Some(out)
}

#[test]
fn a_direct_channel_request_gets_the_operational_channel_through_the_own_proxy() {
    let mut sink = sink();
    sink.set_direct_bidirectional(true);
    // Outside commissioning mode the request is ignored.
    assert_eq!(direct(&mut sink, 1, 20, 0), Ok(SinkOutcome::Dropped(SinkDrop::NotCommissioning)));
    assert_ok!(sink.enter_commissioning(0, false));
    while sink.poll(0).is_some() {}
    // The GPD listens next on channel 20: the own proxy delivers there
    // the operational channel 15 (0x04) with the Basic bit.
    assert_eq!(direct(&mut sink, 2, 20, 10), Ok(SinkOutcome::ChannelConfigurationSent));
    assert_eq!(assert_some!(responses(&mut sink, 10)).as_slice(), [answer(OWN, 20, 0x14)]);
    // The GPD repeats its request: one GP Response serves them.
    assert_eq!(direct(&mut sink, 3, 20, 200), Ok(SinkOutcome::ChannelConfigurationSent));
    assert_eq!(assert_some!(responses(&mut sink, 200)).as_slice(), []);
    // The same sequence number again is a duplicate.
    assert_eq!(direct(&mut sink, 3, 20, 210), Ok(SinkOutcome::Dropped(SinkDrop::Duplicate)));
    // After the window, or for another channel, a new answer.
    assert_eq!(direct(&mut sink, 4, 20, 200 + REPEAT_SUPPRESSION_MS), Ok(SinkOutcome::ChannelConfigurationSent));
    assert_eq!(assert_some!(responses(&mut sink, 1_300)).len(), 1);
    assert_eq!(direct(&mut sink, 5, 11, 1_300), Ok(SinkOutcome::ChannelConfigurationSent));
    assert_eq!(assert_some!(responses(&mut sink, 1_300)).as_slice(), [answer(OWN, 11, 0x14)]);
}

#[test]
fn a_direct_channel_request_needs_a_local_temp_master() {
    let mut sink = assert_ok!(commissioning_sink());
    assert_eq!(direct(&mut sink, 1, 15, 0), Ok(SinkOutcome::Dropped(SinkDrop::NoTempMaster)));
    assert_eq!(assert_some!(responses(&mut sink, 0)).as_slice(), []);
}

/// A GP Commissioning Notification tunnelling a Channel Request of `gpd`
/// for channel 25 (then 26).
fn commissioning_notification(gpd: GpdId, rx_after_tx: bool, counter: u32) -> Result<heapless::Vec<u8, 32>> {
    let payload = [channel_request(25, 26)?];
    let notification = CommissioningNotification {
        gpd_id: gpd,
        rx_after_tx,
        security_level: SecurityLevel::None,
        key_type: KeyType::NoKey,
        security_failed: None,
        bidirectional_cap: true,
        frame_counter: counter,
        command_id: cmd::CHANNEL_REQUEST,
        payload: Some(&payload),
        proxy_info: ProxyInfo::Link { gpp_short: PROXY, link: GppGpdLink(0xC0) },
    };
    let mut buf = [0_u8; 32];
    let len = notification.encode(&mut buf)?;
    Ok(heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?)?)
}

/// The ZCL status and outcome of the GP command `command_id` from `PROXY`.
fn server(sink: &mut TestSink, command_id: u8, payload: &[u8], now: u32) -> Result<(u8, Option<SinkOutcome>)> {
    let command = ServerCommand { src_nwk: PROXY, unicast: false, tsn: 7, command_id, payload };
    sink.on_server_command(&mut SoftwareAesProvider::new(), &command, now)
}

#[test]
fn a_tunnelled_channel_request_is_answered_through_the_forwarding_proxy() {
    let mut sink = sink();
    let notification = assert_ok!(commissioning_notification(GpdId::SrcId(0), true, 9));
    assert_eq!(
        server(&mut sink, server_cmd::COMMISSIONING_NOTIFICATION, &notification, 0),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::NotCommissioning))))
    );
    assert_ok!(sink.enter_commissioning(0, false));
    while sink.poll(0).is_some() {}
    assert_eq!(
        server(&mut sink, server_cmd::COMMISSIONING_NOTIFICATION, &notification, 10),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::ChannelConfigurationSent)))
    );
    assert_eq!(assert_some!(responses(&mut sink, 10)).as_slice(), [answer(PROXY, 25, 0x14)]);
    // Only GPD ID 0 sends Channel Requests; a proxy that saw no receive
    // window cannot be the `TempMaster`.
    let other_gpd = assert_ok!(commissioning_notification(GpdId::SrcId(0x1234_5678), true, 10));
    assert_eq!(
        server(&mut sink, server_cmd::COMMISSIONING_NOTIFICATION, &other_gpd, 20),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::Invalid))))
    );
    let no_window = assert_ok!(commissioning_notification(GpdId::SrcId(0), false, 11));
    assert_eq!(
        server(&mut sink, server_cmd::COMMISSIONING_NOTIFICATION, &no_window, 30),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::NoTempMaster))))
    );
    assert_eq!(assert_some!(responses(&mut sink, 30)).as_slice(), []);
}

#[test]
fn a_channel_request_in_a_notification_is_answered_too() {
    let mut sink = assert_ok!(commissioning_sink());
    let payload = [assert_ok!(channel_request(12, 13))];
    let notification = Notification {
        gpd_id:                  GpdId::SrcId(0),
        also_unicast:            false,
        also_derived_group:      false,
        also_commissioned_group: false,
        security_level:          SecurityLevel::None,
        key_type:                KeyType::NoKey,
        rx_after_tx:             true,
        tx_queue_full:           false,
        bidirectional_cap:       true,
        frame_counter:           3,
        command_id:              cmd::CHANNEL_REQUEST,
        payload:                 Some(&payload),
        proxy_info:              ProxyInfo::Link { gpp_short: PROXY, link: GppGpdLink(0xC0) },
    };
    let mut buf = [0_u8; 32];
    let len = assert_ok!(notification.encode(&mut buf));
    let encoded = assert_some!(buf.get(..len));
    assert_eq!(
        server(&mut sink, server_cmd::NOTIFICATION, encoded, 5),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::ChannelConfigurationSent)))
    );
    assert_eq!(assert_some!(responses(&mut sink, 5)).as_slice(), [answer(PROXY, 12, 0x14)]);
}

#[test]
fn gps_functionality_advertises_gpd_maintenance() {
    assert_eq!(MAINTENANCE_FUNCTIONALITY, functionality::GPD_MAINTENANCE);
    let sink = sink();
    let mut out = [0_u8; 4];
    let (_, len) = assert_some!(assert_ok!(sink.read_attribute(attr::GPS_FUNCTIONALITY, &mut out)));
    let [low, middle, high, _] = out;
    let value = u32::from_le_bytes([low, middle, high, 0]);
    assert_eq!(len, 3);
    assert_ne!(value & functionality::GPD_MAINTENANCE, 0);
}
