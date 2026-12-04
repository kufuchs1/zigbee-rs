use super::{
    super::{Sink, SinkConfig, SinkDrop, SinkOutcome, zcl_status},
    MAX_OOB_KEYS,
    derive_shared_key,
    gpd_key_encryption,
};
use crate::{
    Error,
    Result,
    cluster::{Response, attr, client_cmd},
    commissioning::{CommissioningPayload, CommissioningReply, CommissioningSecurity},
    frame::{FrameType, GpdfParams, parse, parse_mac},
    proxy::TxFrame,
    security::{self, DEFAULT_TC_LINK_KEY, Direction, WrappedKey},
    types::{GpdId, KeyType, SecurityLevel, cmd},
};
use zigbee_crypto::{AesKey, SoftwareAesProvider};

const GPD_KEY: AesKey = [0x5D; 16];
const KEY_C0: AesKey = [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];
const OWN: u16 = 0x5B1C;
const SRC: u32 = 0x1234_5678;
const GPD: GpdId = GpdId::SrcId(SRC);

type TestSink = Sink<4, 4>;

/// A sink on channel 15.
fn sink() -> TestSink {
    let mut sink = TestSink::new(SinkConfig { endpoint: Some(1), ..SinkConfig::default() });
    sink.set_own_address(OWN, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    sink.set_operational_channel(15);
    sink
}

/// Put `sink` in commissioning mode and drop its GP Proxy Commissioning
/// Mode.
fn commissioning(sink: &mut TestSink) -> Result<()> {
    sink.enter_commissioning(0, false)?;
    while sink.poll(0).is_some() {}
    Ok(())
}

/// `gecko_sdk` `green-power-security-test-vectors.c` (GP spec A.1.5.7.1,
/// A.1.5.7.2, A.1.5.12.1).
#[test]
fn shared_key_derivation_matches_the_spec_vectors() {
    let mut aes = SoftwareAesProvider::new();
    let nwk = [0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D];
    assert_eq!(
        derive_shared_key(&mut aes, KeyType::NwkKeyDerivedGroupKey, &KEY_C0, Some(&nwk), &GPD),
        Some([0xBA, 0x88, 0x86, 0x7F, 0xC0, 0x09, 0x39, 0x87, 0xEB, 0x88, 0x64, 0xCE, 0xBE, 0x5F, 0xC6, 0x13])
    );
    assert_eq!(
        derive_shared_key(&mut aes, KeyType::DerivedIndividualKey, &KEY_C0, None, &GpdId::SrcId(0x8765_4321)),
        Some([0x7A, 0x3A, 0x73, 0x43, 0x8D, 0x6E, 0x47, 0x55, 0x28, 0x81, 0xA0, 0x28, 0xAD, 0x59, 0x23, 0x2E])
    );
    assert_eq!(
        derive_shared_key(&mut aes, KeyType::DerivedIndividualKey, &KEY_C0, None, &GpdId::Ieee {
            ieee:     [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            endpoint: 0x0A,
        }),
        Some([0x8A, 0xE7, 0x5B, 0x07, 0x5F, 0x7A, 0x13, 0x23, 0x06, 0x08, 0xFF, 0x7E, 0x93, 0x07, 0x97, 0x6D])
    );
    assert_eq!(derive_shared_key(&mut aes, KeyType::NwkKey, &KEY_C0, Some(&nwk), &GPD), Some(nwk));
    assert_eq!(derive_shared_key(&mut aes, KeyType::NwkKey, &KEY_C0, None, &GPD), None);
    assert_eq!(derive_shared_key(&mut aes, KeyType::GpdGroupKey, &KEY_C0, None, &GPD), Some(KEY_C0));
    assert_eq!(derive_shared_key(&mut aes, KeyType::NoKey, &KEY_C0, None, &GPD), None);
}

/// A.1.5.8.3: the Commissioning Reply key for `SrcID` 0x12345678 with frame
/// counter 4 (the GPD's counter 3 + 1).
#[test]
fn the_reply_key_is_protected_as_the_spec_vector() {
    let sink = sink();
    let (key, protection) = assert_some!(sink.reply_key(&mut SoftwareAesProvider::new(), &GPD, &KEY_C0, true, 3));
    assert_eq!(key, [0xE9, 0x00, 0x06, 0x63, 0x1D, 0x0D, 0xFD, 0xC6, 0x38, 0x06, 0x8E, 0x5E, 0x69, 0x67, 0xD3, 0x25]);
    assert_eq!(protection, Some((u32::from_le_bytes([0x27, 0x55, 0x9F, 0x75]), 4)));
    assert_eq!(sink.reply_key(&mut SoftwareAesProvider::new(), &GPD, &KEY_C0, false, 3), Some((KEY_C0, None)));
}

#[test]
fn key_attributes_are_writable_and_the_keys_write_only() {
    let mut sink = sink();
    let mut out = [0_u8; 16];
    assert_eq!(sink.read_attribute(attr::GP_SHARED_SECURITY_KEY_TYPE, &mut out), Ok(Some((0x18, 1))));
    assert_eq!(out.first(), Some(&0));
    assert_eq!(sink.write_attribute(attr::GP_SHARED_SECURITY_KEY_TYPE, 0x18, &[7]), zcl_status::SUCCESS);
    assert_eq!(sink.shared_key_type(), KeyType::DerivedIndividualKey);
    assert_eq!(sink.write_attribute(attr::GP_SHARED_SECURITY_KEY_TYPE, 0x18, &[5]), zcl_status::INVALID_VALUE);
    assert_eq!(sink.write_attribute(attr::GP_SHARED_SECURITY_KEY, 0xF1, &KEY_C0), zcl_status::SUCCESS);
    assert_eq!(sink.write_attribute(attr::GP_SHARED_SECURITY_KEY, 0x18, &KEY_C0), zcl_status::INVALID_DATA_TYPE);
    assert_eq!(sink.write_attribute(attr::GP_LINK_KEY, 0xF1, &KEY_C0), zcl_status::SUCCESS);
    assert_eq!(sink.gp_link_key(), &KEY_C0);
    assert_eq!(sink.read_attribute(attr::GP_SHARED_SECURITY_KEY, &mut out), Ok(None));
    assert_eq!(sink.read_attribute(attr::GP_LINK_KEY, &mut out), Ok(None));
}

/// The MAC frame `raw` (`len` bytes) as the sink receives it at `now_ms`.
fn receive(sink: &mut TestSink, raw: &[u8], len: usize, now_ms: u32) -> Result<SinkOutcome> {
    let mac = parse_mac(raw.get(..len).ok_or(Error::Truncated)?)?;
    let frame = parse(raw.get(mac.payload_offset..len).ok_or(Error::Truncated)?, mac.seq, None)?;
    Ok(sink.on_gpdf(&mut SoftwareAesProvider::new(), &frame, now_ms))
}

/// A Commissioning GPDF heard directly.
fn commissioning_gpdf(
    sink: &mut TestSink,
    seq: u8,
    rx_after_tx: bool,
    payload: &CommissioningPayload,
) -> Result<SinkOutcome> {
    let mut buf = [0_u8; 64];
    let payload_len = payload.encode(&mut buf)?;
    let mut raw = [0_u8; 127];
    let len = security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        None,
        &GpdfParams {
            frame_type: FrameType::Data,
            auto_commissioning: false,
            src_id: Some(SRC),
            security_level: SecurityLevel::None,
            individual_key: false,
            rx_after_tx,
            to_gpd: false,
            frame_counter: 0,
        },
        seq,
        cmd::COMMISSIONING,
        buf.get(..payload_len).ok_or(Error::Truncated)?,
        &mut raw,
    )?;
    receive(sink, &raw, len, u32::from(seq).wrapping_mul(10))
}

/// A level 3 GPDF protected with `key`.
fn protected_gpdf(sink: &mut TestSink, key: &AesKey, counter: u32, command: u8) -> Result<SinkOutcome> {
    let mut raw = [0_u8; 127];
    let len = security::build_gpdf(
        &mut SoftwareAesProvider::new(),
        Some(key),
        &GpdfParams {
            frame_type:         FrameType::Data,
            auto_commissioning: false,
            src_id:             Some(SRC),
            security_level:     SecurityLevel::Encrypted,
            individual_key:     true,
            rx_after_tx:        false,
            to_gpd:             false,
            frame_counter:      counter,
        },
        counter.truncate(),
        command,
        &[],
        &mut raw,
    )?;
    receive(sink, &raw, len, counter.wrapping_add(1_000))
}

/// A Commissioning payload of a level 3 GPD with an individual key.
const fn payload(key: Option<(AesKey, Option<u32>)>, key_request: bool) -> CommissioningPayload {
    CommissioningPayload {
        device_id:              0x02,
        mac_seq_num_capability: true,
        rx_on_capability:       key_request,
        pan_id_request:         false,
        security_key_request:   key_request,
        fixed_location:         true,
        security:               Some(CommissioningSecurity {
            level: SecurityLevel::Encrypted,
            key_type: KeyType::IndividualKey,
            key,
            outgoing_counter: Some(20),
        }),
        app_info:               None,
    }
}

/// The Commissioning Reply in the sink's GP Response.
fn reply(sink: &mut TestSink) -> Option<CommissioningReply> {
    while let Some(tx) = sink.poll(100) {
        if let TxFrame::GpCommand { command_id: client_cmd::RESPONSE, payload } = tx.tx.frame {
            let response = Response::decode(&payload).ok()?;
            assert_eq!(response.command_id, cmd::COMMISSIONING_REPLY);
            return CommissioningReply::decode(response.payload).ok();
        }
    }
    None
}

#[test]
fn a_gpd_asking_for_a_key_gets_the_derived_individual_key() {
    let mut sink = sink();
    sink.set_direct_bidirectional(true);
    sink.set_shared_key(KeyType::DerivedIndividualKey, KEY_C0);
    assert_ok!(commissioning(&mut sink));
    let expected = assert_some!(derive_shared_key(
        &mut SoftwareAesProvider::new(),
        KeyType::DerivedIndividualKey,
        &KEY_C0,
        None,
        &GPD
    ));
    // The GPD proposes its own key, TC-LK protected, and asks for one.
    let wrapped = assert_ok!(security::wrap_key(
        &mut SoftwareAesProvider::new(),
        &DEFAULT_TC_LINK_KEY,
        &GPD,
        Direction::FromGpd,
        0,
        &GPD_KEY
    ));
    let proposal = payload(Some((wrapped.key, Some(u32::from_le_bytes(wrapped.mic)))), true);
    assert_eq!(commissioning_gpdf(&mut sink, 1, true, &proposal), Ok(SinkOutcome::CommissioningReplySent));
    let sent = assert_some!(reply(&mut sink), "no GP Response");
    assert_eq!(sent.key_type, KeyType::DerivedIndividualKey);
    // Protected like the GPD's own key, with its outgoing counter + 1.
    let (key, protection) = assert_some!(sent.key);
    let (mic, counter) = assert_some!(protection, "the key must be TC-LK protected");
    assert_eq!(counter, 21);
    let clear = assert_ok!(security::unwrap_key(
        &mut SoftwareAesProvider::new(),
        &DEFAULT_TC_LINK_KEY,
        &GPD,
        Direction::ToGpd,
        counter,
        &WrappedKey::new(key, mic.to_le_bytes())
    ));
    assert_eq!(clear, expected);
    // The GPD's Success, protected with the provided key, completes it.
    assert_eq!(protected_gpdf(&mut sink, &expected, 21, cmd::SUCCESS), Ok(SinkOutcome::Commissioned));
    let entry = assert_some!(sink.entries().first());
    assert_eq!((entry.key, entry.key_type), (Some(expected), KeyType::DerivedIndividualKey));
}

#[test]
fn a_gpd_without_a_key_request_keeps_its_own_key() {
    let mut sink = sink();
    sink.set_direct_bidirectional(true);
    sink.set_shared_key(KeyType::GpdGroupKey, KEY_C0);
    assert_ok!(commissioning(&mut sink));
    let proposal = payload(Some((GPD_KEY, None)), false);
    assert_eq!(commissioning_gpdf(&mut sink, 1, true, &proposal), Ok(SinkOutcome::CommissioningReplySent));
    let sent = assert_some!(reply(&mut sink), "no GP Response");
    assert_eq!((sent.key, sent.key_type), (None, KeyType::IndividualKey));
}

#[test]
fn an_out_of_band_key_commissions_a_gpd_that_sends_none() {
    let mut sink = sink();
    assert_ok!(commissioning(&mut sink));
    // Without its key the protected GPD cannot commission.
    assert_eq!(
        commissioning_gpdf(&mut sink, 1, false, &payload(None, false)),
        Ok(SinkOutcome::Dropped(SinkDrop::NoKey))
    );
    assert_ok!(sink.provision_oob_key(GPD, GPD_KEY));
    assert_eq!(commissioning_gpdf(&mut sink, 2, false, &payload(None, false)), Ok(SinkOutcome::Commissioned));
    assert_eq!(assert_some!(sink.entries().first()).key, Some(GPD_KEY));
    // Used once; a re-commissioning without a key keeps the entry's key.
    assert!(!sink.forget_oob_key(&GPD));
    assert_ok!(commissioning(&mut sink));
    assert_eq!(commissioning_gpdf(&mut sink, 3, false, &payload(None, false)), Ok(SinkOutcome::Commissioned));
    assert_eq!(assert_some!(sink.entries().first()).key, Some(GPD_KEY));
    // The store is bounded and refuses reserved GPD IDs.
    for src_id in (0x1000_u32..).take(MAX_OOB_KEYS) {
        assert_ok!(sink.provision_oob_key(GpdId::SrcId(src_id), GPD_KEY));
    }
    assert_eq!(sink.provision_oob_key(GpdId::SrcId(0x2000), GPD_KEY), Err(Error::BufferFull));
    assert_eq!(sink.provision_oob_key(GpdId::SrcId(0), GPD_KEY), Err(Error::Unsupported));
}

#[test]
fn the_key_encryption_bit_is_read_from_the_extended_options() {
    assert!(gpd_key_encryption(&[0x02, 0x80, 0x40]));
    assert!(!gpd_key_encryption(&[0x02, 0x80, 0x00]));
    assert!(!gpd_key_encryption(&[0x02, 0x00, 0x40]));
    assert!(!gpd_key_encryption(&[0x02]));
}
