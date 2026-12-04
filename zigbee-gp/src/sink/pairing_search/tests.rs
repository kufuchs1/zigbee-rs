use super::{
    super::{ServerCommand, SinkConfig, SinkEntry},
    CommunicationMode,
    Sink,
    zcl_status,
};
use crate::{
    Error,
    cluster::{Pairing, PairingSink, client_cmd, server_cmd},
    proxy::{DestAddr, SinkGroup, TxFrame},
    types::{GpdId, KeyType, SecurityLevel},
};
use zigbee_crypto::{AesKey, SoftwareAesProvider};

const KEY: AesKey = [0x5A; 16];
const PROXY: u16 = 0x6D6B;
const SRC: u32 = 0x7C1D_3E41;
const GPD: GpdId = GpdId::SrcId(SRC);

type TestSink = Sink<4, 4>;

/// A sink paired with `GPD` in `mode`.
fn paired(mode: CommunicationMode) -> Option<TestSink> {
    let mut sink = TestSink::new(SinkConfig::default());
    sink.set_own_address(0x6A1D, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    let mut entry = SinkEntry::new(GPD);
    entry.communication_mode = mode;
    entry.device_id = 0x02;
    entry.security_level = SecurityLevel::Encrypted;
    entry.key_type = KeyType::IndividualKey;
    entry.key = Some(KEY);
    entry.frame_counter = 0x07D0;
    if mode == CommunicationMode::CommissionedGroupcast {
        entry.groups.push(SinkGroup { group: 0x0B84, alias: None }).ok()?;
    }
    sink.import(entry, false).ok()?;
    while sink.poll(0).is_some() {}
    Some(sink)
}

/// The GP Pairing Search `raw` from `PROXY`.
fn search_command(raw: &[u8]) -> ServerCommand<'_> {
    ServerCommand {
        src_nwk:    PROXY,
        unicast:    false,
        tsn:        0x10,
        command_id: server_cmd::PAIRING_SEARCH,
        payload:    raw,
    }
}

/// The GP Pairing the sink answers the GP Pairing Search `raw` with, and
/// where it goes.
fn search(sink: &mut TestSink, raw: &[u8]) -> Option<(DestAddr, Pairing)> {
    let result = sink.on_server_command(&mut SoftwareAesProvider::new(), &search_command(raw), 0);
    assert_eq!(result, Ok((zcl_status::SUCCESS, None)));
    let tx = sink.poll(0)?.tx;
    assert!(sink.poll(0).is_none());
    assert!(matches!(tx.frame, TxFrame::GpCommand { command_id: _, payload: _ }), "unexpected frame {:?}", tx.frame);
    let TxFrame::GpCommand { command_id, payload } = tx.frame else {
        return None;
    };
    assert_eq!(command_id, client_cmd::PAIRING);
    Some((tx.dest, Pairing::decode(&payload).ok()?))
}

#[test]
fn answers_a_matching_search_to_the_proxy() {
    let mut sink = assert_some!(paired(CommunicationMode::DerivedGroupcast));
    // `gecko_sdk` layout: options 0x00F8 (every sink kind, counter and key),
    // `SrcID` 0x7c1d3e41.
    let (dest, pairing) = assert_some!(search(&mut sink, &[0xF8, 0x00, 0x41, 0x3E, 0x1D, 0x7C]));
    assert_eq!(dest, DestAddr::Unicast { nwk: PROXY, ieee: None });
    assert!(pairing.add_sink && !pairing.remove_gpd);
    assert_eq!(pairing.gpd_id, GPD);
    assert_eq!(pairing.communication_mode, CommunicationMode::DerivedGroupcast);
    assert_eq!((pairing.frame_counter, pairing.key), (Some(0x07D0), Some(KEY)));
    assert_eq!(pairing.device_id, Some(0x02));
}

#[test]
fn counter_and_key_only_when_requested() {
    let mut sink = assert_some!(paired(CommunicationMode::CommissionedGroupcast));
    // Commissioned groupcast sinks, no counter, no key.
    let (_, pairing) = assert_some!(search(&mut sink, &[0x20, 0x00, 0x41, 0x3E, 0x1D, 0x7C]));
    assert_eq!(pairing.sink, PairingSink::Group(0x0B84));
    assert_eq!((pairing.frame_counter, pairing.key), (None, None));
    let (_, with_counter) = assert_some!(search(&mut sink, &[0x60, 0x00, 0x41, 0x3E, 0x1D, 0x7C]));
    assert_eq!((with_counter.frame_counter, with_counter.key), (Some(0x07D0), None));
}

#[test]
fn no_answer_without_a_matching_pairing() {
    let mut sink = assert_some!(paired(CommunicationMode::LightweightUnicast));
    // Groupcast sinks only.
    assert!(search(&mut sink, &[0x30, 0x00, 0x41, 0x3E, 0x1D, 0x7C]).is_none());
    // Unknown GPD.
    assert!(search(&mut sink, &[0xF8, 0x00, 0x01, 0x00, 0x00, 0x00]).is_none());
    // Unicast sinks: answered with this sink's address.
    let (_, pairing) = assert_some!(search(&mut sink, &[0x08, 0x00, 0x41, 0x3E, 0x1D, 0x7C]));
    assert_eq!(pairing.sink, PairingSink::Unicast { ieee: [1, 2, 3, 4, 5, 6, 7, 8], nwk: 0x6A1D });
    // Malformed.
    let malformed = sink.on_server_command(&mut SoftwareAesProvider::new(), &search_command(&[0x08, 0x00, 0x79]), 0);
    assert_eq!(malformed, Err(Error::Truncated));
}
