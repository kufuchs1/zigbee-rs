//! Application Description collection on the sink.

use super::*;
use crate::{
    Error,
    Result,
    app_description::tests::{HUMIDITY, TEMPERATURE, frame as adcf},
    cluster::{CommissioningNotification, GppGpdLink, ProxyInfo, Response, client_cmd, server_cmd},
    commissioning::{ApplicationInfo, CommissioningSecurity},
    frame::{FrameType, GpdfParams, parse, parse_mac},
    proxy::TxFrame,
    security::{self, Direction},
    sink::{ServerCommand, SinkCommissioningExit, SinkConfig, zcl_status},
    types::{KeyType, SecurityLevel},
};
#[cfg(feature = "key-provisioning")]
use crate::{commissioning::CommissioningReply, security::WrappedKey};
use zigbee_crypto::{AesKey, SoftwareAesProvider};

const KEY: AesKey = [0xC5; 16];
const PROXY: u16 = 0x1111;
const SRC: u32 = 0x0BAD_CAFE;
const GPD: GpdId = GpdId::SrcId(SRC);

type TestSink = Sink<4, 4>;

/// A sink in commissioning mode on channel 15.
fn sink() -> Result<TestSink> {
    let mut sink = TestSink::new(SinkConfig::default());
    sink.set_own_address(0x5B1C, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    sink.set_operational_channel(15);
    sink.enter_commissioning(0, false)?;
    Ok(sink)
}

/// A multi-sensor Commissioning payload: L3 individual key (TC-LK
/// wrapped), counter 10, "application description follows".
fn commissioning() -> Result<heapless::Vec<u8, 64>> {
    let wrapped = security::wrap_key(
        &mut SoftwareAesProvider::new(),
        &security::DEFAULT_TC_LINK_KEY,
        &GPD,
        Direction::FromGpd,
        0,
        &KEY,
    )?;
    let payload = CommissioningPayload {
        device_id:              0x07,
        mac_seq_num_capability: true,
        rx_on_capability:       false,
        pan_id_request:         false,
        security_key_request:   false,
        fixed_location:         true,
        security:               Some(CommissioningSecurity {
            level:            SecurityLevel::Encrypted,
            key_type:         KeyType::IndividualKey,
            key:              Some((wrapped.key, Some(u32::from_le_bytes(wrapped.mic)))),
            outgoing_counter: Some(10),
        }),
        app_info:               Some(ApplicationInfo { app_description_follows: true, ..ApplicationInfo::default() }),
    };
    let mut buf = [0_u8; 64];
    let len = payload.encode(&mut buf)?;
    Ok(heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?)?)
}

/// The MAC frame `raw` (`len` bytes) as the sink receives it at `now_ms`.
fn receive(sink: &mut TestSink, raw: &[u8], len: usize, now_ms: u32) -> Result<SinkOutcome> {
    let mac = parse_mac(raw.get(..len).ok_or(Error::Truncated)?)?;
    let gpdf = parse(raw.get(mac.payload_offset..len).ok_or(Error::Truncated)?, mac.seq, None)?;
    Ok(sink.on_gpdf(&mut SoftwareAesProvider::new(), &gpdf, now_ms))
}

/// A GPDF from the test GPD as received directly.
fn direct(sink: &mut TestSink, level: SecurityLevel, counter: u32, command: u8, payload: &[u8]) -> Result<SinkOutcome> {
    let mut raw = [0_u8; 127];
    let params = GpdfParams {
        frame_type:         FrameType::Data,
        auto_commissioning: false,
        src_id:             Some(SRC),
        security_level:     level,
        individual_key:     level.is_protected(),
        rx_after_tx:        false,
        to_gpd:             false,
        frame_counter:      counter,
    };
    let len = security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        level.is_protected().then_some(&KEY),
        &params,
        counter.truncate(),
        command,
        payload,
        &mut raw,
    )?;
    receive(sink, &raw, len, counter.wrapping_mul(100))
}

/// The same command tunnelled by a proxy in commissioning mode; `None`
/// unless the sink answers SUCCESS with an outcome.
fn tunnelled(sink: &mut TestSink, counter: u32, rx_after_tx: bool, command: u8, payload: &[u8]) -> Option<SinkOutcome> {
    let notification = CommissioningNotification {
        gpd_id: GPD,
        rx_after_tx,
        security_level: SecurityLevel::None,
        key_type: KeyType::NoKey,
        security_failed: None,
        bidirectional_cap: true,
        frame_counter: counter,
        command_id: command,
        payload: Some(payload),
        proxy_info: ProxyInfo::Link { gpp_short: PROXY, link: GppGpdLink(0xC0) },
    };
    let mut buf = [0_u8; 127];
    let len = notification.encode(&mut buf).ok()?;
    let server_command = ServerCommand {
        src_nwk:    PROXY,
        unicast:    false,
        tsn:        0x42,
        command_id: server_cmd::COMMISSIONING_NOTIFICATION,
        payload:    buf.get(..len)?,
    };
    let (status, outcome) =
        sink.on_server_command(&mut SoftwareAesProvider::new(), &server_command, counter.wrapping_mul(100)).ok()?;
    assert_eq!(status, zcl_status::SUCCESS);
    outcome
}

/// Drop the queued application events.
fn drain_events(sink: &mut TestSink) { while sink.take_event().is_some() {} }

/// The queued application events, oldest first.
fn events(sink: &mut TestSink) -> Option<heapless::Vec<SinkEvent, 4>> {
    let mut queued = heapless::Vec::new();
    while let Some(event) = sink.take_event() {
        queued.push(event).ok()?;
    }
    Some(queued)
}

/// The event reporting the descriptors `raw` (`count` of `total`).
fn reports(total: u8, count: u8, raw: &[&[u8]]) -> Option<SinkEvent> {
    let mut reports = heapless::Vec::new();
    for report in raw {
        reports.extend_from_slice(report).ok()?;
    }
    Some(SinkEvent::ApplicationDescription(ApplicationDescriptionReports {
        gpd_id: GPD,
        report_count: count,
        reports,
        total_reports: total,
    }))
}

/// The payload of the GP Response the sink sends at 300 ms.
fn response_payload(sink: &mut TestSink) -> Option<heapless::Vec<u8, 64>> {
    let frame = sink.poll(300)?.tx.frame;
    assert!(matches!(frame, TxFrame::GpCommand { command_id: _, payload: _ }), "unexpected frame {frame:?}");
    let TxFrame::GpCommand { command_id, payload } = frame else {
        return None;
    };
    assert_eq!(command_id, client_cmd::RESPONSE);
    heapless::Vec::from_slice(&payload).ok()
}

#[test]
fn pairing_waits_for_all_reports() {
    let mut sink = assert_ok!(sink());
    let commissioning = assert_ok!(commissioning());
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 1, cmd::COMMISSIONING, &commissioning),
        Ok(SinkOutcome::CommissioningStep)
    );
    assert_eq!(sink.entries(), []);
    assert_eq!(sink.collecting_application_description(), Some(GPD));
    assert_eq!(sink.next_deadline(), Some(100 + APP_DESCRIPTION_TIMEOUT_MS));
    drain_events(&mut sink);

    // Report 1 of 2, protected with the new key: found in the pending entry.
    let one = adcf(2, &[&HUMIDITY]);
    assert_eq!(
        direct(&mut sink, SecurityLevel::Encrypted, 11, cmd::APPLICATION_DESCRIPTION, &one),
        Ok(SinkOutcome::CommissioningStep)
    );
    assert_eq!(assert_some!(events(&mut sink)).as_slice(), [assert_some!(reports(2, 1, &[&HUMIDITY]))]);
    // Other commands do not complete a collecting commissioning.
    assert_eq!(
        direct(&mut sink, SecurityLevel::Encrypted, 12, cmd::SUCCESS, &[]),
        Ok(SinkOutcome::Dropped(SinkDrop::NoEntry))
    );
    // A repetition adds nothing; the remaining report completes the pairing.
    let both = adcf(2, &[&TEMPERATURE, &HUMIDITY]);
    assert_eq!(
        direct(&mut sink, SecurityLevel::Encrypted, 13, cmd::APPLICATION_DESCRIPTION, &both),
        Ok(SinkOutcome::Commissioned)
    );
    assert_eq!(sink.entries().len(), 1);
    let entry = assert_some!(sink.entries().first());
    assert_eq!((entry.device_id, entry.key, entry.frame_counter), (0x07, Some(KEY), 10));
    assert_eq!(assert_some!(events(&mut sink)).as_slice(), [
        assert_some!(reports(2, 1, &[&TEMPERATURE])),
        SinkEvent::Commissioned { gpd_id: GPD, device_id: 0x07 },
        SinkEvent::CommissioningLeft(SinkCommissioningExit::FirstPairing),
    ]);
    assert_eq!(sink.collecting_application_description(), None);
    // Further descriptions are not collected.
    assert_eq!(
        direct(&mut sink, SecurityLevel::Encrypted, 14, cmd::APPLICATION_DESCRIPTION, &both),
        Ok(SinkOutcome::Dropped(SinkDrop::NoEntry))
    );
}

#[test]
fn collection_times_out() {
    let mut sink = assert_ok!(sink());
    let commissioning = assert_ok!(commissioning());
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 1, cmd::COMMISSIONING, &commissioning),
        Ok(SinkOutcome::CommissioningStep)
    );
    drain_events(&mut sink);
    let deadline = 100 + APP_DESCRIPTION_TIMEOUT_MS;
    assert!(sink.poll(deadline - 1).is_none());
    assert_eq!(sink.collecting_application_description(), Some(GPD));
    assert!(sink.poll(deadline).is_none());
    assert_eq!(sink.collecting_application_description(), None);
    assert_eq!(assert_some!(events(&mut sink)).as_slice(), [SinkEvent::CommissioningFailed {
        gpd_id: GPD,
        reason: SinkDrop::DescriptionTimeout,
    }]);
    assert_eq!(sink.entries(), []);
    // The pending entry went with it: its key no longer opens frames.
    assert_eq!(
        direct(&mut sink, SecurityLevel::Encrypted, 11, cmd::APPLICATION_DESCRIPTION, &adcf(1, &[&TEMPERATURE])),
        Ok(SinkOutcome::Dropped(SinkDrop::AuthFailed))
    );
}

#[test]
fn rejects_inconsistent_descriptions() {
    let mut sink = assert_ok!(sink());
    let commissioning = assert_ok!(commissioning());
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 1, cmd::COMMISSIONING, &commissioning),
        Ok(SinkOutcome::CommissioningStep)
    );
    // Report ID 1 of 1 total.
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 2, cmd::APPLICATION_DESCRIPTION, &adcf(1, &[&HUMIDITY])),
        Ok(SinkOutcome::Dropped(SinkDrop::Invalid))
    );
    // Malformed, then a total that changes.
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 3, cmd::APPLICATION_DESCRIPTION, &[2, 1, 0]),
        Ok(SinkOutcome::Dropped(SinkDrop::Invalid))
    );
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 4, cmd::APPLICATION_DESCRIPTION, &adcf(2, &[&TEMPERATURE])),
        Ok(SinkOutcome::CommissioningStep)
    );
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 5, cmd::APPLICATION_DESCRIPTION, &adcf(3, &[&HUMIDITY])),
        Ok(SinkOutcome::Dropped(SinkDrop::Invalid))
    );
    // More than `MAX_REPORTS`.
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 6, cmd::APPLICATION_DESCRIPTION, &adcf(33, &[&TEMPERATURE])),
        Ok(SinkOutcome::Dropped(SinkDrop::Unsupported))
    );
    // A description of no reports.
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 7, cmd::APPLICATION_DESCRIPTION, &adcf(0, &[])),
        Ok(SinkOutcome::Dropped(SinkDrop::Invalid))
    );
    assert_eq!(sink.entries(), []);
}

#[test]
fn descriptions_outside_a_collection_are_dropped() {
    let mut sink = assert_ok!(sink());
    let one = adcf(1, &[&TEMPERATURE]);
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 1, cmd::APPLICATION_DESCRIPTION, &one),
        Ok(SinkOutcome::Dropped(SinkDrop::NoEntry))
    );
    // A Channel Request is not an Application Description: unsupported, or
    // with `channel-request` invalid from a GPD other than `SrcID` 0.
    let expected = if cfg!(feature = "channel-request") { SinkDrop::Invalid } else { SinkDrop::Unsupported };
    assert_eq!(tunnelled(&mut sink, 2, true, cmd::CHANNEL_REQUEST, &[0x44]), Some(SinkOutcome::Dropped(expected)));
}

/// Through a proxy: the last report asks for a Commissioning Reply, the
/// GPD's Success completes the pairing (`gecko_sdk`
/// `lastReportIdHasRxAfterTx`).
#[test]
fn bidirectional_reply_after_the_last_report() {
    let mut sink = assert_ok!(sink());
    let commissioning = assert_ok!(commissioning());
    // `RxAfterTx` with "application description follows" is dropped.
    assert_eq!(
        tunnelled(&mut sink, 1, true, cmd::COMMISSIONING, &commissioning),
        Some(SinkOutcome::Dropped(SinkDrop::Unsupported))
    );
    assert_eq!(
        tunnelled(&mut sink, 2, false, cmd::COMMISSIONING, &commissioning),
        Some(SinkOutcome::CommissioningStep)
    );
    let both = adcf(2, &[&TEMPERATURE, &HUMIDITY]);
    assert_eq!(
        tunnelled(&mut sink, 3, true, cmd::APPLICATION_DESCRIPTION, &both),
        Some(SinkOutcome::CommissioningReplySent)
    );
    assert_eq!(sink.entries(), []);
    let payload = assert_some!(response_payload(&mut sink));
    let response = assert_ok!(Response::decode(&payload));
    assert_eq!((response.temp_master_short, response.command_id), (PROXY, cmd::COMMISSIONING_REPLY));
    assert_eq!(response.payload, &[0x98]);
    // The GPD's Success, protected with its new key.
    assert_eq!(direct(&mut sink, SecurityLevel::Encrypted, 11, cmd::SUCCESS, &[]), Ok(SinkOutcome::Commissioned));
    assert_eq!(assert_some!(sink.entries().first()).key, Some(KEY));
}

#[test]
fn leaving_commissioning_ends_the_collection() {
    let mut sink = assert_ok!(sink());
    let commissioning = assert_ok!(commissioning());
    assert_eq!(
        direct(&mut sink, SecurityLevel::None, 1, cmd::COMMISSIONING, &commissioning),
        Ok(SinkOutcome::CommissioningStep)
    );
    sink.exit_commissioning();
    assert_eq!(sink.collecting_application_description(), None);
    assert_eq!(sink.next_deadline(), None);
}

/// A multi-sensor asking for a key gets it in the Commissioning Reply sent
/// after its last report (`key-provisioning`).
#[cfg(feature = "key-provisioning")]
#[test]
fn the_reply_after_the_last_report_provides_the_key() {
    let mut sink = assert_ok!(sink());
    let shared = [0x3C; 16];
    sink.set_shared_key(KeyType::GpdGroupKey, shared);
    // L3 individual key (TC-LK wrapped), asks for a key, descriptions follow.
    let commissioning = assert_ok!(commissioning());
    let mut asking = assert_ok!(CommissioningPayload::decode(&commissioning));
    asking.security_key_request = true;
    let mut buf = [0_u8; 64];
    let len = assert_ok!(asking.encode(&mut buf));
    let encoded = assert_some!(buf.get(..len));
    assert_eq!(tunnelled(&mut sink, 2, false, cmd::COMMISSIONING, encoded), Some(SinkOutcome::CommissioningStep));
    let both = adcf(2, &[&TEMPERATURE, &HUMIDITY]);
    assert_eq!(
        tunnelled(&mut sink, 3, true, cmd::APPLICATION_DESCRIPTION, &both),
        Some(SinkOutcome::CommissioningReplySent)
    );
    let payload = assert_some!(response_payload(&mut sink));
    let response = assert_ok!(Response::decode(&payload));
    let reply = assert_ok!(CommissioningReply::decode(response.payload));
    assert_eq!(reply.key_type, KeyType::GpdGroupKey);
    // Protected with `gpLinkKey` like the GPD's own key, counter 10 + 1.
    let (key, protection) = assert_some!(reply.key);
    let (mic, counter) = assert_some!(protection, "the key must be protected");
    assert_eq!(counter, 11);
    let clear = assert_ok!(security::unwrap_key(
        &mut SoftwareAesProvider::new(),
        &security::DEFAULT_TC_LINK_KEY,
        &GPD,
        Direction::ToGpd,
        counter,
        &WrappedKey::new(key, mic.to_le_bytes()),
    ));
    assert_eq!(clear, shared);
    // The GPD's Success under the provided key completes the pairing.
    let mut raw = [0_u8; 127];
    let params = GpdfParams {
        frame_type:         FrameType::Data,
        auto_commissioning: false,
        src_id:             Some(SRC),
        security_level:     SecurityLevel::Encrypted,
        individual_key:     false,
        rx_after_tx:        false,
        to_gpd:             false,
        frame_counter:      11,
    };
    let raw_len = assert_ok!(security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        Some(&shared),
        &params,
        11,
        cmd::SUCCESS,
        &[],
        &mut raw
    ));
    assert_eq!(receive(&mut sink, &raw, raw_len, 400), Ok(SinkOutcome::Commissioned));
    let entry = assert_some!(sink.entries().first());
    assert_eq!((entry.key, entry.key_type), (Some(shared), KeyType::GpdGroupKey));
}
