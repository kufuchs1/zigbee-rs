//! The sink: commissioning, operational processing, the Sink Table and its
//! attributes.

use super::*;
#[cfg(feature = "key-provisioning")]
use crate::security::DEFAULT_TC_LINK_KEY;
use crate::{
    cluster::GppGpdLink,
    commissioning::{ApplicationInfo, CommissioningSecurity},
    frame::{parse, parse_mac},
    proxy::MAX_GP_COMMAND_LEN,
};
use zigbee_crypto::SoftwareAesProvider;

const ENDPOINT: u8 = 1;
const KEY: AesKey = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];
const OWN: u16 = 0x5B1C;
const OWN_IEEE: IeeeAddress = [1, 2, 3, 4, 5, 6, 7, 8];
/// The proxy that tunnels the GPD's frames.
const PROXY: u16 = 0x1111;
/// A multi-sensor attribute report (GPD command 0xA0).
const REPORT: [u8; 7] = [0x02, 0x04, 0x00, 0x00, 0x29, 0x10, 0x09];
const SRC: u32 = 0x1234_5678;
const GPD: GpdId = GpdId::SrcId(SRC);

/// The payload of a GP command.
type GpPayload = heapless::Vec<u8, MAX_GP_COMMAND_LEN>;
/// A Sink Table entry as the runtime journals it: encoding plus counter
/// mode.
type Stored = (heapless::Vec<u8, MAX_SINK_ENTRY_ENCODED_LEN>, bool);
type TestSink = Sink<4, 4>;

/// A GPDF as received: MAC frame built, then parsed like the runtime.
struct Frame {
    /// Length of the MAC frame in `raw`.
    len: usize,
    /// The MAC frame.
    raw: [u8; 127],
}

impl Frame {
    /// The GPDF, parsed like the runtime.
    fn gpdf(&self) -> Result<Gpdf<'_>> {
        let mac = parse_mac(self.raw.get(..self.len).ok_or(Error::Truncated)?)?;
        parse(self.raw.get(mac.payload_offset..self.len).ok_or(Error::Truncated)?, mac.seq, None)
    }
}

/// A sink with `config` on channel 15.
fn sink(config: SinkConfig) -> TestSink {
    let mut sink = TestSink::new(config);
    sink.set_own_address(OWN, OWN_IEEE, 0x1A62);
    sink.set_operational_channel(15);
    sink
}

/// A sink for `ENDPOINT`.
fn default_sink() -> TestSink { sink(SinkConfig { endpoint: Some(ENDPOINT), ..SinkConfig::default() }) }

/// A GPDF of the test GPD, protected with `KEY` when `level` is.
fn frame(level: SecurityLevel, counter: u32, rx_after_tx: bool, command: u8, payload: &[u8]) -> Result<Frame> {
    let mut raw = [0_u8; 127];
    let params = GpdfParams {
        frame_type: FrameType::Data,
        auto_commissioning: false,
        src_id: Some(SRC),
        security_level: level,
        individual_key: level.is_protected(),
        rx_after_tx,
        to_gpd: false,
        frame_counter: counter,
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
    Ok(Frame { len, raw })
}

/// A Commissioning payload of a level 3 GPD with the individual key `KEY`,
/// TC-LK protected when `wrapped`, and outgoing counter `counter`.
fn commissioning_payload(counter: u32, wrapped: bool) -> Result<heapless::Vec<u8, 64>> {
    let key = if wrapped {
        let wrapped_key = security::wrap_key(
            &mut SoftwareAesProvider::new(),
            &DEFAULT_TC_LINK_KEY,
            &GPD,
            Direction::FromGpd,
            0,
            &KEY,
        )?;
        (wrapped_key.key, Some(u32::from_le_bytes(wrapped_key.mic)))
    } else {
        (KEY, None)
    };
    let payload = CommissioningPayload {
        device_id:              0x02,
        mac_seq_num_capability: true,
        rx_on_capability:       false,
        pan_id_request:         false,
        security_key_request:   false,
        fixed_location:         true,
        security:               Some(CommissioningSecurity {
            level:            SecurityLevel::Encrypted,
            key_type:         KeyType::IndividualKey,
            key:              Some(key),
            outgoing_counter: Some(counter),
        }),
        app_info:               Some(ApplicationInfo {
            manufacturer_id: Some(0x6D6B),
            model_id: Some(0xF400),
            ..ApplicationInfo::default()
        }),
    };
    let mut buf = [0_u8; 64];
    let len = payload.encode(&mut buf)?;
    Ok(heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?)?)
}

/// The command and payload of a GP command transmission.
fn command(tx: &GpTx) -> Option<(u8, GpPayload)> {
    match tx.frame.clone() {
        TxFrame::GpCommand { command_id, payload } => Some((command_id, payload)),
        TxFrame::DeviceAnnce { alias: _ } => None,
    }
}

/// The command and payload of the first transmission of `txs`.
fn first_command(txs: &[GpTx]) -> Option<(u8, GpPayload)> { command(txs.first()?) }

/// The transmissions the sink sends at `now`.
fn drain(sink: &mut TestSink, now: u32) -> Option<heapless::Vec<GpTx, 8>> {
    let mut out = heapless::Vec::new();
    while let Some(tx) = sink.poll(now) {
        out.push(tx.tx).ok()?;
    }
    Some(out)
}

/// Drop the transmissions the sink sends at `now`.
fn discard_tx(sink: &mut TestSink, now: u32) { while sink.poll(now).is_some() {} }

/// Commission the test GPD directly (unprotected Commissioning GPDF
/// carrying a TC-LK wrapped key and outgoing counter 10).
fn commissioned() -> Option<TestSink> {
    let mut sink = default_sink();
    sink.enter_commissioning(0, true).ok()?;
    discard_tx(&mut sink, 0);
    let commissioning =
        frame(SecurityLevel::None, 1, false, cmd::COMMISSIONING, &commissioning_payload(10, true).ok()?);
    let outcome = sink.on_gpdf(&mut SoftwareAesProvider::new(), &commissioning.ok()?.gpdf().ok()?, 100);
    assert_eq!(outcome, SinkOutcome::Commissioned);
    Some(sink)
}

#[test]
fn sink_entry_round_trips_and_locates_its_counter() {
    let mut protected = SinkEntry::new(GPD);
    protected.security_level = SecurityLevel::Encrypted;
    protected.key_type = KeyType::IndividualKey;
    protected.key = Some(KEY);
    protected.frame_counter = 0x0102_0304;
    protected.persisted_counter = protected.frame_counter;
    protected.device_id = 0x02;
    protected.mac_seq_cap = true;
    let mut grouped = SinkEntry::new(GpdId::Ieee { ieee: [9; 8], endpoint: 3 });
    grouped.communication_mode = CommunicationMode::CommissionedGroupcast;
    assert_ok!(grouped.groups.push(SinkGroup { group: 0x0B84, alias: None }));
    assert_ok!(grouped.groups.push(SinkGroup { group: 0x1000, alias: Some(0x2222) }));
    grouped.assigned_alias = Some(0x3333);
    grouped.groupcast_radius = 7;
    grouped.mac_seq_cap = true;
    grouped.frame_counter = 0x55;
    grouped.persisted_counter = 0x55;
    for entry in [protected, grouped, SinkEntry::new(GpdId::SrcId(7))] {
        let mut buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
        let len = assert_ok!(entry.encode(&mut buf));
        let encoded = assert_some!(buf.get(..len));
        assert_eq!(SinkEntry::decode(encoded), Ok((entry.clone(), len)));
        let (id, counter) = assert_ok!(SinkEntry::encoded_layout(encoded));
        assert_eq!(id.len(), entry.gpd_id.wire_len());
        match counter {
            Some(at) => {
                assert!(entry.security_level.is_protected());
                let stored_counter = encoded.get(at..).and_then(<[u8]>::first_chunk::<4>);
                assert_eq!(stored_counter, Some(&entry.frame_counter.to_le_bytes()));
            },
            None => assert!(!entry.security_level.is_protected()),
        }
    }
}

/// The `gecko_sdk` `storeSinkTableEntryInBuffer` layout, byte by byte.
#[test]
fn sink_entry_matches_the_silabs_layout() {
    let mut entry = SinkEntry::new(GPD);
    entry.communication_mode = CommunicationMode::CommissionedGroupcast;
    assert_ok!(entry.groups.push(SinkGroup { group: 0x0B84, alias: None }));
    entry.security_level = SecurityLevel::Encrypted;
    entry.key_type = KeyType::IndividualKey;
    entry.key = Some(KEY);
    entry.frame_counter = 16;
    entry.device_id = 0xFE;
    entry.mac_seq_cap = true;
    entry.fixed_location = true;
    let mut buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
    let len = assert_ok!(entry.encode(&mut buf));
    let mut expected = heapless::Vec::<u8, 64>::new();
    // Options: `ApplicationID` 0, commissioned groupcast (0b10 << 3),
    // sequence number capability, fixed location, security use.
    assert_ok!(expected.extend_from_slice(&[0xB0, 0x02]));
    assert_ok!(expected.extend_from_slice(&SRC.to_le_bytes()));
    assert_ok!(expected.push(0xFE)); // `DeviceID`
    assert_ok!(expected.extend_from_slice(&[1, 0x84, 0x0B, 0xFF, 0xFF]));
    assert_ok!(expected.push(0)); // groupcast radius
    assert_ok!(expected.push(0x13)); // level 3, key type 0b100
    assert_ok!(expected.extend_from_slice(&16_u32.to_le_bytes()));
    assert_ok!(expected.extend_from_slice(&KEY));
    assert_eq!(buf.get(..len), Some(expected.as_slice()));
    // `gecko_sdk` sets `SecurityUse` for level 0 GPDs that sent extended
    // options: the frame counter (sequence number capability) follows,
    // no key.
    let silabs_level0 = [0x28, 0x02, 0x78, 0x56, 0x34, 0x12, 0x02, 0x00, 0x00, 9, 0, 0, 0];
    let (decoded, used) = assert_ok!(SinkEntry::decode(&silabs_level0));
    assert_eq!(used, silabs_level0.len());
    assert_eq!(decoded.security_level, SecurityLevel::None);
    assert_eq!(decoded.frame_counter, 9);
    assert_eq!(decoded.key, None);
}

#[test]
fn a_local_window_times_out_even_when_exiting_on_first_pairing() {
    // The default exit mode is "on first pairing" only (`gecko_sdk`).
    let mut sink = default_sink();
    assert_eq!(sink.config().exit_mode, exit_mode_attr::ON_FIRST_PAIRING);
    assert_ok!(sink.enter_commissioning(1000, true));
    let entered = assert_some!(drain(&mut sink, 1000));
    // The proxies are told to exit on the first pairing, no window.
    assert_eq!(assert_some!(first_command(&entered)).0, client_cmd::PROXY_COMMISSIONING_MODE);
    assert_eq!(sink.take_event(), Some(SinkEvent::CommissioningEntered { window_s: Some(180), involve_proxies: true }));
    assert_eq!(sink.next_deadline(), Some(181_000));
    discard_tx(&mut sink, 180_999);
    assert!(sink.in_commissioning_mode());
    // The window elapses: the sink leaves and tells the proxies, which
    // had no window of their own.
    let left = assert_some!(drain(&mut sink, 181_000));
    assert!(!sink.in_commissioning_mode());
    assert_eq!(sink.take_event(), Some(SinkEvent::CommissioningLeft(SinkCommissioningExit::Timeout)));
    assert_eq!(left.len(), 1);
    let (id, payload) = assert_some!(first_command(&left));
    assert_eq!(id, client_cmd::PROXY_COMMISSIONING_MODE);
    assert_eq!(payload.first().map(|options| options & 0x01), Some(0), "exit");
    // GP Sink Commissioning Mode from the network keeps the exit mode:
    // no window.
    let mut aes = SoftwareAesProvider::new();
    let enter = SinkCommissioningMode {
        options:               sink_commissioning_options::ACTION | sink_commissioning_options::INVOLVE_PROXIES,
        gpm_addr_for_security: 0xFFFF,
        gpm_addr_for_pairing:  0xFFFF,
        sink_endpoint:         0xFF,
    };
    let mut buf = [0_u8; 8];
    let len = assert_ok!(enter.encode(&mut buf));
    let command = ServerCommand {
        src_nwk:    0,
        unicast:    true,
        tsn:        1,
        command_id: server_cmd::SINK_COMMISSIONING_MODE,
        payload:    assert_some!(buf.get(..len)),
    };
    assert_ok!(sink.on_server_command(&mut aes, &command, 200_000));
    assert!(sink.in_commissioning_mode());
    assert_eq!(sink.next_deadline(), None);
}

#[test]
fn commissioning_mode_drives_the_proxies() {
    let mut sink = sink(SinkConfig {
        exit_mode: exit_mode_attr::ON_WINDOW_EXPIRATION | exit_mode_attr::ON_PROXY_COMMISSIONING_MODE_EXIT,
        ..SinkConfig::default()
    });
    assert_ok!(sink.enter_commissioning(1000, true));
    let entered = assert_some!(drain(&mut sink, 1000));
    assert_eq!(entered.len(), 1);
    let first = assert_some!(entered.first());
    assert_eq!(first.dest, DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE));
    let (id, payload) = assert_some!(command(first));
    assert_eq!((id, payload.as_slice()), (client_cmd::PROXY_COMMISSIONING_MODE, &[0x0B, 0xB4, 0x00][..]));
    assert_eq!(sink.take_event(), Some(SinkEvent::CommissioningEntered { window_s: Some(180), involve_proxies: true }));
    assert_eq!(sink.next_deadline(), Some(181_000));
    // The window elapses; the proxies time out on their own window.
    assert!(sink.poll(180_999).is_none());
    assert!(sink.in_commissioning_mode());
    assert!(sink.poll(181_000).is_none());
    assert!(!sink.in_commissioning_mode());
    assert_eq!(sink.take_event(), Some(SinkEvent::CommissioningLeft(SinkCommissioningExit::Timeout)));
    // An explicit exit tells the proxies.
    assert_ok!(sink.enter_commissioning(0, true));
    discard_tx(&mut sink, 0);
    sink.exit_commissioning();
    let (exit_id, exit_payload) = assert_some!(first_command(&assert_some!(drain(&mut sink, 1))));
    assert_eq!((exit_id, exit_payload.as_slice()), (client_cmd::PROXY_COMMISSIONING_MODE, &[0x08][..]));
    // Without involving proxies nothing is broadcast.
    assert_ok!(sink.enter_commissioning(0, false));
    assert_eq!(assert_some!(drain(&mut sink, 0)).as_slice(), []);
}

#[test]
fn direct_commissioning_stores_entry_pairs_and_announces_the_alias() {
    let mut sink = assert_some!(commissioned());
    let entry = assert_some!(sink.entries().first());
    assert_eq!(entry.gpd_id, GPD);
    assert_eq!(entry.key, Some(KEY));
    assert_eq!(entry.frame_counter, 10);
    assert_eq!(entry.device_id, 0x02);
    assert_eq!(entry.communication_mode, CommunicationMode::DerivedGroupcast);
    assert!(sink.take_dirty());
    assert_eq!(sink.take_group_change(), Some(GroupChange::Join(derive_alias(&GPD))));
    // Exit on first pairing (default exit mode): PCM exit follows the
    // Pairing and the alias `Device_annce`.
    assert!(!sink.in_commissioning_mode());
    let txs = assert_some!(drain(&mut sink, 100));
    assert_eq!(txs.len(), 3);
    let pairing_tx = assert_some!(txs.first());
    let annce = assert_some!(txs.get(1));
    let exit = assert_some!(txs.get(2));
    let (id, payload) = assert_some!(command(pairing_tx));
    assert_eq!(id, client_cmd::PAIRING);
    let pairing = assert_ok!(Pairing::decode(&payload));
    assert!(pairing.add_sink);
    assert_eq!(pairing.communication_mode, CommunicationMode::DerivedGroupcast);
    assert_eq!(pairing.sink, PairingSink::Group(derive_alias(&GPD)));
    assert_eq!(pairing.key, Some(KEY));
    assert_eq!(pairing.frame_counter, Some(10));
    assert_eq!(pairing.security_level, SecurityLevel::Encrypted);
    assert_eq!(pairing.key_type, KeyType::IndividualKey);
    assert!(pairing.gpd_fixed && pairing.mac_seq_cap);
    assert_eq!(annce.frame, TxFrame::DeviceAnnce { alias: derive_alias(&GPD) });
    assert_eq!(annce.alias, Some((derive_alias(&GPD), 0)));
    assert_eq!(assert_some!(command(exit)).0, client_cmd::PROXY_COMMISSIONING_MODE);
    assert!(matches!(sink.take_event(), Some(SinkEvent::CommissioningEntered { involve_proxies: _, window_s: _ })));
    assert_eq!(sink.take_event(), Some(SinkEvent::Commissioned { gpd_id: GPD, device_id: 0x02 }));
}

#[test]
fn secured_toggle_is_translated_and_replays_are_rejected() {
    let mut sink = assert_some!(commissioned());
    let mut aes = SoftwareAesProvider::new();
    let toggle = assert_ok!(frame(SecurityLevel::Encrypted, 11, false, 0x22, &[]));
    let toggle_gpdf = assert_ok!(toggle.gpdf());
    assert_eq!(sink.on_gpdf(&mut aes, &toggle_gpdf, 200), SinkOutcome::Translated);
    let translated = assert_some!(sink.take_command());
    assert_eq!((translated.gpd_id, translated.endpoint), (GPD, ENDPOINT));
    assert_eq!(translated.translation.cluster_id, translation::ON_OFF_CLUSTER);
    assert_eq!(translated.translation.command_id, 0x02);
    // The second copy (GPDs send each frame twice) is a duplicate.
    assert_eq!(sink.on_gpdf(&mut aes, &toggle_gpdf, 300), SinkOutcome::Dropped(SinkDrop::Duplicate));
    // After the duplicate window it is stale.
    assert_eq!(sink.on_gpdf(&mut aes, &toggle_gpdf, 5000), SinkOutcome::Dropped(SinkDrop::Stale));
    // A tampered frame fails the MIC.
    let mut bad = assert_ok!(frame(SecurityLevel::Encrypted, 12, false, 0x22, &[]));
    *assert_some!(bad.raw.get_mut(..bad.len).and_then(<[u8]>::last_mut)) ^= 1;
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(bad.gpdf()), 6000), SinkOutcome::Dropped(SinkDrop::AuthFailed));
    // An unprotected frame for a protected entry is refused.
    let clear = assert_ok!(frame(SecurityLevel::None, 13, false, 0x22, &[]));
    assert_eq!(
        sink.on_gpdf(&mut aes, &assert_ok!(clear.gpdf()), 7000),
        SinkOutcome::Dropped(SinkDrop::SecurityMismatch)
    );
    assert!(sink.take_command().is_none());
    // Reports have no translation and reach the application.
    let report =
        assert_ok!(frame(SecurityLevel::Encrypted, 14, false, 0xA0, &[0x02, 0x04, 0x00, 0x00, 0x29, 0x66, 0x08]));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(report.gpdf()), 8000), SinkOutcome::PassedThrough);
    let last = iter::from_fn(|| sink.take_event()).last();
    assert!(
        matches!(last, Some(SinkEvent::GpdCommand { command_id: _, payload: _, device_id: _, gpd_id: _ })),
        "{last:?}"
    );
    let Some(SinkEvent::GpdCommand { command_id, payload, device_id: _, gpd_id: _ }) = last else {
        return;
    };
    assert_eq!(command_id, 0xA0);
    assert_eq!(payload.len(), 7);
}

/// The GP command `command_id` from `src_nwk`, ZCL TSN 0x42.
const fn server_command(src_nwk: u16, unicast: bool, command_id: u8, payload: &[u8]) -> ServerCommand<'_> {
    ServerCommand { src_nwk, unicast, tsn: 0x42, command_id, payload }
}

/// A GP Notification of the test GPD's command `command` at `counter`.
fn notification(counter: u32, command: u8, proxy_info: ProxyInfo) -> Result<heapless::Vec<u8, 64>> {
    let notification = Notification {
        gpd_id: GPD,
        also_unicast: false,
        also_derived_group: true,
        also_commissioned_group: false,
        security_level: SecurityLevel::Encrypted,
        key_type: KeyType::IndividualKey,
        rx_after_tx: false,
        tx_queue_full: false,
        bidirectional_cap: false,
        frame_counter: counter,
        command_id: command,
        payload: Some(&[]),
        proxy_info,
    };
    let mut buf = [0_u8; 64];
    let len = notification.encode(&mut buf)?;
    Ok(heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?)?)
}

#[test]
fn notifications_from_proxies_are_translated_once() {
    let mut sink = assert_some!(commissioned());
    discard_tx(&mut sink, 100);
    let mut aes = SoftwareAesProvider::new();
    let on = assert_ok!(notification(20, 0x21, ProxyInfo::None));
    assert_eq!(
        sink.on_server_command(&mut aes, &server_command(PROXY, false, server_cmd::NOTIFICATION, &on), 1000),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Translated)))
    );
    assert_eq!(assert_some!(sink.take_command()).translation.command_id, 0x01);
    // A second proxy's copy, and the GPDF heard directly, are dropped.
    assert_eq!(
        sink.on_server_command(&mut aes, &server_command(0x2222, false, server_cmd::NOTIFICATION, &on), 1010),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::Duplicate))))
    );
    let direct = assert_ok!(frame(SecurityLevel::Encrypted, 20, false, 0x21, &[]));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(direct.gpdf()), 1020), SinkOutcome::Dropped(SinkDrop::Duplicate));
    assert_eq!(
        sink.on_server_command(&mut aes, &server_command(0x2222, false, server_cmd::NOTIFICATION, &on), 9000),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::Stale))))
    );
    assert!(sink.take_command().is_none());
    // Unknown GPDs and the counter floor.
    assert_eq!(assert_some!(sink.entries().first()).frame_counter, 20);
    // Commissioning tunnelled in a Notification is dropped.
    let commissioning = assert_ok!(notification(21, cmd::COMMISSIONING, ProxyInfo::None));
    assert_eq!(
        sink.on_server_command(&mut aes, &server_command(PROXY, false, server_cmd::NOTIFICATION, &commissioning), 9100),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::NotCommissioning))))
    );
    assert_eq!(assert_some!(drain(&mut sink, 9100)).as_slice(), []);
}

#[test]
fn unicast_notifications_get_a_notification_response() {
    let mut sink = assert_some!(commissioned());
    discard_tx(&mut sink, 100);
    let mut aes = SoftwareAesProvider::new();
    // Not paired in full unicast: no response.
    let groupcast = assert_ok!(notification(30, 0x21, ProxyInfo::None));
    assert_ok!(sink.on_server_command(
        &mut aes,
        &server_command(PROXY, true, server_cmd::NOTIFICATION, &groupcast),
        1000
    ));
    assert_eq!(assert_some!(drain(&mut sink, 1000)).as_slice(), []);
    assert_some!(sink.table.first_mut()).communication_mode = CommunicationMode::FullUnicast;
    let unicast = assert_ok!(notification(31, 0x21, ProxyInfo::None));
    for (proxy, first) in [(PROXY, true), (0x2222, false), (PROXY, true)] {
        assert_ok!(sink.on_server_command(
            &mut aes,
            &server_command(proxy, true, server_cmd::NOTIFICATION, &unicast),
            2000
        ));
        let txs = assert_some!(drain(&mut sink, 2000));
        let tx = assert_some!(txs.first());
        assert_eq!(tx.dest, DestAddr::Unicast { nwk: proxy, ieee: None });
        let (id, payload) = assert_some!(command(tx));
        assert_eq!(id, client_cmd::NOTIFICATION_RESPONSE);
        let response = assert_ok!(NotificationResponse::decode(&payload));
        assert_eq!((response.first_to_forward, response.no_pairing, response.frame_counter), (first, false, 31));
    }
    // A GPD this sink has no pairing for: `NoPairing`.
    assert!(sink.remove(&GPD));
    discard_tx(&mut sink, 3000);
    let unpaired = assert_ok!(notification(32, 0x21, ProxyInfo::None));
    assert_eq!(
        sink.on_server_command(&mut aes, &server_command(PROXY, true, server_cmd::NOTIFICATION, &unpaired), 3000),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::NoEntry))))
    );
    let (_, payload) = assert_some!(first_command(&assert_some!(drain(&mut sink, 3000))));
    let response = assert_ok!(NotificationResponse::decode(&payload));
    assert!(response.no_pairing && !response.first_to_forward);
}

/// A GP Commissioning Notification of the test GPD's command `command`
/// from `PROXY`, with "security processing failed" and the MIC when
/// `security_failed`.
fn commissioning_notification(
    counter: u32,
    rx_after_tx: bool,
    command: u8,
    payload: &[u8],
    security_failed: Option<u32>,
) -> Result<heapless::Vec<u8, 96>> {
    let notification = CommissioningNotification {
        gpd_id: GPD,
        rx_after_tx,
        security_level: if security_failed.is_some() { SecurityLevel::Encrypted } else { SecurityLevel::None },
        key_type: if security_failed.is_some() { KeyType::IndividualKey } else { KeyType::NoKey },
        security_failed,
        bidirectional_cap: true,
        frame_counter: counter,
        command_id: command,
        payload: Some(payload),
        proxy_info: ProxyInfo::Link { gpp_short: PROXY, link: GppGpdLink(0xC0) },
    };
    let mut buf = [0_u8; 96];
    let len = notification.encode(&mut buf)?;
    Ok(heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?)?)
}

#[test]
fn commissioning_notification_commissions_outside_radio_range() {
    let mut sink = default_sink();
    let mut aes = SoftwareAesProvider::new();
    let payload = assert_ok!(commissioning_payload(10, false));
    let notification = assert_ok!(commissioning_notification(3, false, cmd::COMMISSIONING, &payload, None));
    let command = server_command(PROXY, false, server_cmd::COMMISSIONING_NOTIFICATION, &notification);
    // Outside commissioning mode nothing happens.
    assert_eq!(
        sink.on_server_command(&mut aes, &command, 0),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::NotCommissioning))))
    );
    assert_ok!(sink.enter_commissioning(0, false));
    assert_eq!(
        sink.on_server_command(&mut aes, &command, 10),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Commissioned)))
    );
    assert_eq!(assert_some!(sink.entries().first()).key, Some(KEY));
}

/// Bidirectional commissioning through a `TempMaster`: GP Response with a
/// Commissioning Reply, then the GPD's Success, tunnelled with
/// "security processing failed" because the proxy has no key yet.
#[test]
fn bidirectional_commissioning_completes_on_tunnelled_success() {
    let mut sink = default_sink();
    let mut aes = SoftwareAesProvider::new();
    assert_ok!(sink.enter_commissioning(0, false));
    let payload = assert_ok!(commissioning_payload(10, true));
    let notification = assert_ok!(commissioning_notification(3, true, cmd::COMMISSIONING, &payload, None));
    assert_eq!(
        sink.on_server_command(
            &mut aes,
            &server_command(PROXY, false, server_cmd::COMMISSIONING_NOTIFICATION, &notification),
            10
        ),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::CommissioningReplySent)))
    );
    assert_eq!(sink.entries(), []);
    let replies = assert_some!(drain(&mut sink, 10));
    let reply = assert_some!(replies.first());
    assert_eq!(reply.dest, DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE));
    let (id, reply_payload) = assert_some!(command(reply));
    assert_eq!(id, client_cmd::RESPONSE);
    let response = assert_ok!(Response::decode(&reply_payload));
    assert_eq!(response.temp_master_short, PROXY);
    assert_eq!(response.tx_channel(), 15);
    assert_eq!(response.command_id, cmd::COMMISSIONING_REPLY);
    // zigpy's reply for an L3 individual-key GPD (no key, no PAN ID).
    assert_eq!(response.payload, &[0x98]);

    // Success (0xE2), protected with the GPD's key, counter 11; the
    // proxy forwards it encrypted with its MIC.
    let success = assert_ok!(frame(SecurityLevel::Encrypted, 11, false, cmd::SUCCESS, &[]));
    let gpdf = assert_ok!(success.gpdf());
    let mic = u32::from_le_bytes(assert_some!(gpdf.mic));
    let (&command_id, encrypted) = assert_some!(gpdf.payload.split_first());
    let tampered = assert_ok!(commissioning_notification(11, false, command_id, encrypted, Some(mic ^ 1)));
    assert_eq!(
        sink.on_server_command(
            &mut aes,
            &server_command(PROXY, false, server_cmd::COMMISSIONING_NOTIFICATION, &tampered),
            20
        ),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Dropped(SinkDrop::AuthFailed))))
    );
    let tunnelled = assert_ok!(commissioning_notification(11, false, command_id, encrypted, Some(mic)));
    assert_eq!(
        sink.on_server_command(
            &mut aes,
            &server_command(PROXY, false, server_cmd::COMMISSIONING_NOTIFICATION, &tunnelled),
            30
        ),
        Ok((zcl_status::SUCCESS, Some(SinkOutcome::Commissioned)))
    );
    assert_eq!(assert_some!(sink.entries().first()).frame_counter, 11);
    assert_eq!(assert_some!(first_command(&assert_some!(drain(&mut sink, 30)))).0, client_cmd::PAIRING);
}

#[test]
fn direct_bidirectional_commissioning_needs_a_local_temp_master() {
    let mut sink = default_sink();
    let mut aes = SoftwareAesProvider::new();
    assert_ok!(sink.enter_commissioning(0, false));
    let payload = assert_ok!(commissioning_payload(10, true));
    let first = assert_ok!(frame(SecurityLevel::None, 1, true, cmd::COMMISSIONING, &payload));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(first.gpdf()), 10), SinkOutcome::Dropped(SinkDrop::NoTempMaster));
    sink.set_direct_bidirectional(true);
    let second = assert_ok!(frame(SecurityLevel::None, 2, true, cmd::COMMISSIONING, &payload));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(second.gpdf()), 20), SinkOutcome::CommissioningReplySent);
    let (_, reply) = assert_some!(first_command(&assert_some!(drain(&mut sink, 20))));
    assert_eq!(assert_ok!(Response::decode(&reply)).temp_master_short, OWN);
    // The GPD's Success, heard directly, is opened with the pending key.
    let success = assert_ok!(frame(SecurityLevel::Encrypted, 11, false, cmd::SUCCESS, &[]));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(success.gpdf()), 30), SinkOutcome::Commissioned);
}

#[test]
fn security_policy_is_enforced_at_commissioning() {
    let mut aes = SoftwareAesProvider::new();
    let unprotected = CommissioningPayload {
        device_id:              0x02,
        mac_seq_num_capability: true,
        rx_on_capability:       false,
        pan_id_request:         false,
        security_key_request:   false,
        fixed_location:         false,
        security:               None,
        app_info:               None,
    };
    let mut buf = [0_u8; 8];
    let len = assert_ok!(unprotected.encode(&mut buf));
    let unprotected_payload = assert_some!(buf.get(..len));
    // Default `gpsSecurityLevel`: minimal level 0b01, level 0 refused.
    let mut sink = default_sink();
    assert_ok!(sink.enter_commissioning(0, false));
    let refused = assert_ok!(frame(SecurityLevel::None, 1, false, cmd::COMMISSIONING, unprotected_payload));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(refused.gpdf()), 0), SinkOutcome::Dropped(SinkDrop::SecurityPolicy));
    // Minimal level 0 accepts it.
    assert_eq!(sink.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x00]), zcl_status::SUCCESS);
    let accepted = assert_ok!(frame(SecurityLevel::None, 2, false, cmd::COMMISSIONING, unprotected_payload));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(accepted.gpdf()), 0), SinkOutcome::Commissioned);
    // "Protection with `gpLinkKey`" refuses a key sent in the clear.
    let mut protecting = default_sink();
    assert_eq!(protecting.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x04]), zcl_status::SUCCESS);
    assert_ok!(protecting.enter_commissioning(0, false));
    let clear_key = assert_ok!(commissioning_payload(10, false));
    let clear = assert_ok!(frame(SecurityLevel::None, 1, false, cmd::COMMISSIONING, &clear_key));
    assert_eq!(
        protecting.on_gpdf(&mut aes, &assert_ok!(clear.gpdf()), 0),
        SinkOutcome::Dropped(SinkDrop::SecurityPolicy)
    );
    // A wrong key MIC is refused.
    let mut wrong_mic = assert_ok!(commissioning_payload(10, true));
    *assert_some!(wrong_mic.get_mut(10)) ^= 1;
    let tampered = assert_ok!(frame(SecurityLevel::None, 2, false, cmd::COMMISSIONING, &wrong_mic));
    assert_eq!(
        protecting.on_gpdf(&mut aes, &assert_ok!(tampered.gpdf()), 0),
        SinkOutcome::Dropped(SinkDrop::AuthFailed)
    );
    // Involve-TC is not supported.
    assert_eq!(
        protecting.write_attribute(attr::GPS_SECURITY_LEVEL, BITMAP8, &[0x08]),
        // `InvolveTC` is writable with `involve-tc` (`sink::involve_tc`).
        if cfg!(feature = "involve-tc") { zcl_status::SUCCESS } else { zcl_status::INVALID_VALUE }
    );
    protecting.set_config(SinkConfig { security_level: security_level_attr::INVOLVE_TC, ..*protecting.config() });
    assert_eq!(protecting.enter_commissioning(0, false), Err(Error::Unsupported));
}

#[test]
fn decommissioning_removes_the_gpd_everywhere() {
    let mut sink = assert_some!(commissioned());
    discard_tx(&mut sink, 100);
    while sink.take_group_change().is_some() {}
    assert!(sink.take_dirty());
    let mut aes = SoftwareAesProvider::new();
    let decommissioning = assert_ok!(frame(SecurityLevel::Encrypted, 11, false, cmd::DECOMMISSIONING, &[]));
    assert_eq!(sink.on_gpdf(&mut aes, &assert_ok!(decommissioning.gpdf()), 200), SinkOutcome::Decommissioned);
    assert_eq!(sink.entries(), []);
    assert!(sink.take_dirty());
    assert_eq!(sink.take_group_change(), Some(GroupChange::Leave(derive_alias(&GPD))));
    let (_, payload) = assert_some!(first_command(&assert_some!(drain(&mut sink, 200))));
    let pairing = assert_ok!(Pairing::decode(&payload));
    assert!(pairing.remove_gpd && !pairing.add_sink);
    assert_eq!(pairing.gpd_id, GPD);
    // A replayed (stale) Decommissioning of another commissioning is
    // refused.
    let mut recommissioned = assert_some!(commissioned());
    let replayed = assert_ok!(frame(SecurityLevel::Encrypted, 9, false, cmd::DECOMMISSIONING, &[]));
    assert_eq!(
        recommissioned.on_gpdf(&mut aes, &assert_ok!(replayed.gpdf()), 200),
        SinkOutcome::Dropped(SinkDrop::Stale)
    );
    assert_eq!(recommissioned.entries().len(), 1);
}

/// Send the Sink Table Request `request` from the coordinator; `None` when
/// it cannot be sent.
fn send_table_request(sink: &mut TestSink, request: SinkTableRequest, unicast: bool) -> Option<()> {
    let mut buf = [0_u8; 16];
    let len = request.encode(&mut buf).ok()?;
    let encoded = buf.get(..len)?;
    assert_eq!(SinkTableRequest::decode(encoded), Ok(request));
    let command = server_command(0x0000, unicast, server_cmd::SINK_TABLE_REQUEST, encoded);
    sink.on_server_command(&mut SoftwareAesProvider::new(), &command, 0).ok()?;
    Some(())
}

/// The Sink Table Response to the unicast Sink Table Request `request`.
fn table_request(sink: &mut TestSink, request: SinkTableRequest) -> Option<GpPayload> {
    send_table_request(sink, request, true)?;
    let reply = sink.poll(0)?;
    // The response reuses the request's ZCL TSN.
    assert_eq!(reply.tsn, Some(0x42));
    assert_eq!(reply.tx.dest, DestAddr::Unicast { nwk: 0, ieee: None });
    let (id, payload) = command_checked(&reply.tx)?;
    assert_eq!(id, client_cmd::SINK_TABLE_RESPONSE);
    Some(payload)
}

/// The command and payload of `tx`, asserted to be a GP command.
fn command_checked(tx: &GpTx) -> Option<(u8, GpPayload)> {
    assert!(matches!(tx.frame, TxFrame::GpCommand { command_id: _, payload: _ }), "unexpected frame {:?}", tx.frame);
    command(tx)
}

#[test]
fn sink_table_request_follows_the_silabs_rules() {
    let mut sink = default_sink();
    // Empty table.
    let empty = assert_some!(table_request(&mut sink, SinkTableRequest::ByIndex(0)));
    assert_eq!(empty.as_slice(), &[status::NOT_FOUND, 0, 0, 0]);
    for src_id in 0x100_u32..0x104 {
        let mut entry = SinkEntry::new(GpdId::SrcId(src_id));
        entry.security_level = SecurityLevel::Encrypted;
        entry.key_type = KeyType::IndividualKey;
        entry.key = Some(KEY);
        assert_ok!(sink.restore(entry));
    }
    // Broadcast requests are not answered.
    assert_some!(send_table_request(&mut sink, SinkTableRequest::ByIndex(0), false));
    assert!(sink.poll(0).is_none());
    let by_index = assert_some!(table_request(&mut sink, SinkTableRequest::ByIndex(1)));
    assert_eq!(by_index.get(..3), Some(&[status::SUCCESS, 4, 1][..]));
    assert!(by_index.len() <= MAX_TX_PAYLOAD);
    let (first, _) = assert_ok!(SinkEntry::decode(assert_some!(by_index.get(4..))));
    assert_eq!(first.gpd_id, GpdId::SrcId(0x101));
    assert!((1..3).contains(assert_some!(by_index.get(3))));
    let past_the_end = assert_some!(table_request(&mut sink, SinkTableRequest::ByIndex(4)));
    assert_eq!(past_the_end.as_slice(), &[status::NOT_FOUND, 4, 4, 0]);
    let by_id = assert_some!(table_request(&mut sink, SinkTableRequest::ByGpdId(GpdId::SrcId(0x102))));
    assert_eq!(by_id.get(..4), Some(&[status::SUCCESS, 4, 0xFF, 1][..]));
    let unknown = assert_some!(table_request(&mut sink, SinkTableRequest::ByGpdId(GpdId::SrcId(0x999))));
    assert_eq!(unknown.as_slice(), &[status::NOT_FOUND, 4, 0xFF, 0]);
}

/// The data type and length of attribute `id`, read into `out`.
fn read(sink: &TestSink, id: u16, out: &mut [u8]) -> Option<(u8, usize)> { sink.read_attribute(id, out).ok().flatten() }

#[test]
fn sink_attributes_read_and_write() {
    use zcl_status::{INVALID_DATA_TYPE, INVALID_VALUE, READ_ONLY, SUCCESS, UNSUPPORTED_ATTRIBUTE};

    let mut sink = assert_some!(commissioned());
    let mut out = [0_u8; 128];
    assert_eq!(read(&sink, attr::GPS_MAX_SINK_TABLE_ENTRIES, &mut out), Some((UINT8, 1)));
    assert_eq!(out.first(), Some(&4));
    assert_eq!(read(&sink, attr::GPS_COMMUNICATION_MODE, &mut out), Some((BITMAP8, 1)));
    assert_eq!(out.first(), Some(&0x01));
    assert_eq!(read(&sink, attr::GPS_COMMISSIONING_EXIT_MODE, &mut out), Some((BITMAP8, 1)));
    assert_eq!(out.first(), Some(&0x02));
    assert_eq!(read(&sink, attr::GPS_COMMISSIONING_WINDOW, &mut out), Some((UINT16, 2)));
    assert_eq!(out.get(..2), Some(&[0xB4, 0x00][..]));
    assert_eq!(read(&sink, attr::GPS_SECURITY_LEVEL, &mut out), Some((BITMAP8, 1)));
    assert_eq!(read(&sink, attr::GPS_FUNCTIONALITY, &mut out), Some((BITMAP24, 3)));
    let [low, middle, high, ..] = out;
    let functionality = u32::from_le_bytes([low, middle, high, 0]);
    assert_eq!(functionality, SINK_FUNCTIONALITY | CONFIGURATION_FUNCTIONALITY | MAINTENANCE_FUNCTIONALITY);
    assert_eq!(functionality & PROXIMITY_BIDIRECTIONAL, 0);
    sink.set_direct_bidirectional(true);
    assert_eq!(read(&sink, attr::GPS_FUNCTIONALITY, &mut out), Some((BITMAP24, 3)));
    let [bidirectional_low, ..] = out;
    assert_ne!(u32::from(bidirectional_low) & PROXIMITY_BIDIRECTIONAL, 0);
    assert_eq!(read(&sink, attr::GPS_ACTIVE_FUNCTIONALITY, &mut out), Some((BITMAP24, 3)));
    let (data_type, len) = assert_some!(read(&sink, attr::SINK_TABLE, &mut out));
    assert_eq!(data_type, LONG_OCTET_STRING);
    let [table_len_low, table_len_high, ..] = out;
    assert_eq!(Some(usize::from(u16::from_le_bytes([table_len_low, table_len_high]))), len.checked_sub(2));
    assert_eq!(assert_ok!(SinkEntry::decode(assert_some!(out.get(2..len)))).0.gpd_id, GPD);
    assert_eq!(sink.read_attribute(attr::PROXY_TABLE, &mut out), Ok(None));

    assert_eq!(sink.write_attribute(attr::GPS_FUNCTIONALITY, BITMAP24, &[0, 0, 0]), READ_ONLY);
    assert_eq!(sink.write_attribute(0x0042, UINT8, &[0]), UNSUPPORTED_ATTRIBUTE);
    assert_eq!(sink.write_attribute(attr::GPS_COMMISSIONING_WINDOW, UINT8, &[5]), INVALID_DATA_TYPE);
    assert_eq!(sink.write_attribute(attr::GPS_COMMISSIONING_WINDOW, UINT16, &[0x3C, 0x00]), SUCCESS);
    assert_eq!(sink.config().commissioning_window_s, 60);
    // Commissioned groupcast needs a configured group.
    assert_eq!(sink.write_attribute(attr::GPS_COMMUNICATION_MODE, BITMAP8, &[0x02]), INVALID_VALUE);
    assert_eq!(sink.write_attribute(attr::GPS_COMMUNICATION_MODE, BITMAP8, &[0x00]), SUCCESS);
    assert_eq!(sink.config().communication_mode, CommunicationMode::FullUnicast);
    assert_eq!(sink.write_attribute(attr::GPS_COMMISSIONING_EXIT_MODE, BITMAP8, &[0x08]), INVALID_VALUE);
}

/// The ZCL status a GP Sink Commissioning Mode is answered with; `None`
/// when it cannot be sent.
fn send_commissioning_mode(sink: &mut TestSink, options: u8, gpm: u16, endpoint: u8) -> Option<u8> {
    let mode = SinkCommissioningMode {
        options,
        gpm_addr_for_security: gpm,
        gpm_addr_for_pairing: 0xFFFF,
        sink_endpoint: endpoint,
    };
    let mut buf = [0_u8; 8];
    let len = mode.encode(&mut buf).ok()?;
    let encoded = buf.get(..len)?;
    assert_eq!(SinkCommissioningMode::decode(encoded), Ok(mode));
    let command = server_command(0, true, server_cmd::SINK_COMMISSIONING_MODE, encoded);
    sink.on_server_command(&mut SoftwareAesProvider::new(), &command, 0)
        .ok()
        .map(|(response_status, _)| response_status)
}

#[test]
fn sink_commissioning_mode_command() {
    use sink_commissioning_options::{ACTION, INVOLVE_GPM_IN_SECURITY, INVOLVE_PROXIES};

    let mut sink = default_sink();
    assert_eq!(send_commissioning_mode(&mut sink, ACTION, 0xFFFF, 7), Some(zcl_status::NOT_FOUND));
    assert_eq!(
        send_commissioning_mode(&mut sink, ACTION | INVOLVE_GPM_IN_SECURITY, 0xFFFF, 0xFF),
        Some(zcl_status::UNSUP_COMMAND)
    );
    assert_eq!(send_commissioning_mode(&mut sink, ACTION, 0x1234, ENDPOINT), Some(zcl_status::INVALID_FIELD));
    assert!(!sink.in_commissioning_mode());
    assert_eq!(
        send_commissioning_mode(&mut sink, ACTION | INVOLVE_PROXIES, 0xFFFF, ENDPOINT),
        Some(zcl_status::SUCCESS)
    );
    assert!(sink.in_commissioning_mode());
    assert_eq!(assert_some!(first_command(&assert_some!(drain(&mut sink, 0)))).0, client_cmd::PROXY_COMMISSIONING_MODE);
    assert_eq!(send_commissioning_mode(&mut sink, 0, 0xFFFF, 0xFF), Some(zcl_status::SUCCESS));
    assert!(!sink.in_commissioning_mode());
    // Translation Table and Pairing Configuration are not supported.
    let command = server_command(0, true, server_cmd::TRANSLATION_TABLE_REQUEST, &[0]);
    assert_eq!(sink.on_server_command(&mut SoftwareAesProvider::new(), &command, 0), Err(Error::Unsupported));
}

#[test]
fn restore_skips_protected_counters_ahead() {
    let sink = assert_some!(commissioned());
    let entry = assert_some!(sink.entries().first()).clone();
    let mut buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
    let len = assert_ok!(entry.encode(&mut buf));
    let (stored, _) = assert_ok!(SinkEntry::decode(assert_some!(buf.get(..len))));
    let mut rebooted = default_sink();
    assert_ok!(rebooted.restore(stored));
    assert_eq!(assert_some!(rebooted.entries().first()).frame_counter, 10 + DEFAULT_SINK_COUNTER_PERSIST_STRIDE - 1);
    let mut aes = SoftwareAesProvider::new();
    let replay = assert_ok!(frame(SecurityLevel::Encrypted, 11, false, 0x22, &[]));
    assert_eq!(rebooted.on_gpdf(&mut aes, &assert_ok!(replay.gpdf()), 0), SinkOutcome::Dropped(SinkDrop::Stale));
    let next = assert_ok!(frame(SecurityLevel::Encrypted, 10 + DEFAULT_SINK_COUNTER_PERSIST_STRIDE, false, 0x22, &[]));
    assert_eq!(rebooted.on_gpdf(&mut aes, &assert_ok!(next.gpdf()), 0), SinkOutcome::Translated);
    // The first frame above the floor is persisted.
    assert!(rebooted.take_dirty());
    assert_eq!(rebooted.required_groups().next(), Some(derive_alias(&GPD)));
}

/// The first entry as the runtime journals it.
fn stored(sink: &TestSink) -> Option<Stored> {
    let entry = sink.entries().first()?;
    let mut buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
    let len = entry.encode(&mut buf).ok()?;
    Some((heapless::Vec::from_slice(buf.get(..len)?).ok()?, entry.counter_exact()))
}

/// A sink rebooted from the journalled entry `stored`.
fn reboot_from(stored: &Stored) -> Option<TestSink> {
    let (entry, _) = SinkEntry::decode(&stored.0).ok()?;
    let mut sink = default_sink();
    sink.restore(entry.with_counter_exact(stored.1)).ok()?;
    Some(sink)
}

/// A Toggle (`toggle`) or a report of the test GPD at `counter`, received
/// at `now`; the commands and events it produces are dropped.
fn toggle_or_report(sink: &mut TestSink, toggle: bool, counter: u32, now: u32) -> Result<SinkOutcome> {
    let received = if toggle {
        frame(SecurityLevel::Encrypted, counter, false, 0x22, &[])
    } else {
        frame(SecurityLevel::Encrypted, counter, false, 0xA0, &REPORT)
    }?;
    let outcome = sink.on_gpdf(&mut SoftwareAesProvider::new(), &received.gpdf()?, now);
    while sink.take_command().is_some() {}
    while sink.take_event().is_some() {}
    Ok(outcome)
}

/// Reboot after `frames` Toggles (exact) or reports (batched): no counter
/// is accepted twice and the first Toggle after the reboot works.
#[test]
fn reboot_after_1_2_64_65_frames_in_both_modes() {
    for frames in [1_u32, 2, 64, 65] {
        let last = frames.wrapping_add(10);
        for toggle in [true, false] {
            let mut sink = assert_some!(commissioned());
            assert!(assert_some!(sink.entries().first()).counter_exact(), "new entries are exact");
            assert!(sink.take_dirty());
            let mut flash = assert_some!(stored(&sink));
            let mut now = 100_u32;
            for counter in 11..=last {
                now = now.wrapping_add(60_000);
                let outcome = assert_ok!(toggle_or_report(&mut sink, toggle, counter, now));
                assert!(
                    matches!(outcome, SinkOutcome::Translated | SinkOutcome::PassedThrough),
                    "frames {frames} counter {counter}: {outcome:?}"
                );
                if sink.take_dirty() {
                    flash = assert_some!(stored(&sink));
                }
            }
            assert_eq!(assert_some!(sink.entries().first()).counter_exact(), toggle);
            let mut rebooted = assert_some!(reboot_from(&flash));
            for counter in 10..=last {
                now = now.wrapping_add(1_000);
                assert_eq!(
                    toggle_or_report(&mut rebooted, toggle, counter, now),
                    Ok(SinkOutcome::Dropped(SinkDrop::Stale)),
                    "frames {frames} toggle {toggle}: replayed {counter}"
                );
            }
            let floor = assert_some!(rebooted.entries().first()).frame_counter;
            if toggle {
                assert_eq!(floor, last);
                now = now.wrapping_add(60_000);
                assert_eq!(
                    toggle_or_report(&mut rebooted, toggle, last.wrapping_add(1), now),
                    Ok(SinkOutcome::Translated),
                    "frames {frames}: the first Toggle after the reboot"
                );
            } else {
                let batch = last..last.wrapping_add(DEFAULT_SINK_COUNTER_PERSIST_STRIDE);
                assert!(batch.contains(&floor), "frames {frames}: {floor}");
            }
        }
    }
}

#[test]
fn repeated_commissioning_follows_the_counter_stride() {
    let mut sink = sink(SinkConfig { exit_mode: exit_mode_attr::ON_WINDOW_EXPIRATION, ..SinkConfig::default() });
    let mut aes = SoftwareAesProvider::new();
    assert_ok!(sink.enter_commissioning(0, false));
    for (index, (counter, dirty)) in (0_u32..).zip([(10, true), (11, false), (12, false), (5, true)]) {
        let payload = assert_ok!(commissioning_payload(counter, true));
        let commissioning =
            assert_ok!(frame(SecurityLevel::None, index.wrapping_add(1), false, cmd::COMMISSIONING, &payload));
        assert_eq!(
            sink.on_gpdf(&mut aes, &assert_ok!(commissioning.gpdf()), index.wrapping_mul(10)),
            SinkOutcome::Commissioned
        );
        assert_eq!(sink.take_dirty(), dirty, "counter {counter}");
        // Every commissioning re-announces the pairing.
        assert_eq!(assert_some!(first_command(&assert_some!(drain(&mut sink, 0)))).0, client_cmd::PAIRING);
    }
    assert!(sink.in_commissioning_mode());
    assert_eq!(sink.entries().len(), 1);
}

#[test]
fn full_table_reports_a_failed_commissioning() {
    let mut sink = default_sink();
    for src_id in 0x100_u32..0x104 {
        assert_ok!(sink.restore(SinkEntry::new(GpdId::SrcId(src_id))));
    }
    assert_ok!(sink.enter_commissioning(0, false));
    let payload = assert_ok!(commissioning_payload(10, true));
    let commissioning = assert_ok!(frame(SecurityLevel::None, 1, false, cmd::COMMISSIONING, &payload));
    assert_eq!(
        sink.on_gpdf(&mut SoftwareAesProvider::new(), &assert_ok!(commissioning.gpdf()), 0),
        SinkOutcome::Dropped(SinkDrop::TableFull)
    );
    assert_eq!(
        iter::from_fn(|| sink.take_event()).last(),
        Some(SinkEvent::CommissioningFailed { gpd_id: GPD, reason: SinkDrop::TableFull })
    );
}
