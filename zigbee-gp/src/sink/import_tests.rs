//! Importing and restoring Sink Table entries.

use super::*;

const KEY: AesKey = [0x5A; 16];
const OWN: u16 = 0x0000;

type TestSink = Sink<2, 4>;

/// A sink with room for two entries.
fn sink() -> TestSink {
    let mut sink = TestSink::new(SinkConfig::default());
    sink.set_own_address(OWN, [1, 2, 3, 4, 5, 6, 7, 8], 0x1A62);
    sink
}

/// A level 3 entry of `src` with an individual key at frame counter
/// `counter`.
fn protected(src: u32, counter: u32) -> SinkEntry {
    let mut entry = SinkEntry::new(GpdId::SrcId(src));
    entry.security_level = SecurityLevel::Encrypted;
    entry.key_type = KeyType::IndividualKey;
    entry.key = Some(KEY);
    entry.frame_counter = counter;
    entry.device_id = 0x02;
    entry
}

#[test]
fn import_keeps_the_counter_joins_groups_and_pairs_only_on_request() {
    let mut sink = sink();
    assert_eq!(sink.import(protected(0x1111_2222, 500), false), Ok(()));
    assert!(sink.take_dirty());
    let alias = derive_alias(&GpdId::SrcId(0x1111_2222));
    assert_eq!(sink.take_group_change(), Some(GroupChange::Join(alias)));
    assert!(!sink.has_tx(), "no GP Pairing without announce");
    let entry = assert_some!(sink.entries().first());
    assert_eq!((entry.frame_counter, entry.key, entry.counter_exact()), (500, Some(KEY), true));
    // A restored copy keeps the exact counter: nothing at or below it
    // is ever accepted again.
    let mut copy = self::sink();
    assert_ok!(copy.restore(entry.clone()));
    assert_eq!(assert_some!(copy.entries().first()).frame_counter, 500);

    assert_eq!(sink.import(protected(0x1111_2222, 9), false), Err(ImportError::AlreadyExists));
    assert_eq!(sink.import(protected(0x3333_4444, 1), true), Ok(()));
    assert!(sink.has_tx(), "announce queues GP Pairing");
    let tx = assert_some!(sink.poll(0));
    assert!(matches!(tx.tx.frame, TxFrame::GpCommand { command_id: client_cmd::PAIRING, payload: _ }));
    assert_eq!(sink.import(protected(0x5555_6666, 1), false), Err(ImportError::TableFull));
}

#[test]
fn import_rejects_unusable_entries() {
    let mut sink = sink();
    let mut no_key = protected(0x1111_2222, 1);
    no_key.key = None;
    assert_eq!(sink.import(no_key, false), Err(ImportError::Invalid));
    let mut reserved = protected(0x1111_2222, 1);
    reserved.security_level = SecurityLevel::Reserved;
    assert_eq!(sink.import(reserved, false), Err(ImportError::Invalid));
    assert_eq!(sink.import(protected(0, 1), false), Err(ImportError::Invalid), "SrcID 0 is reserved");
    let mut group = protected(0x1111_2222, 1);
    group.communication_mode = CommunicationMode::CommissionedGroupcast;
    assert_eq!(sink.import(group, false), Err(ImportError::Invalid));
    assert_eq!(sink.entries(), []);
}

#[test]
fn quiet_removal_sends_nothing_but_reports_and_releases_groups() {
    let mut sink = sink();
    assert_ok!(sink.import(protected(0x1111_2222, 5), false));
    assert!(matches!(sink.take_group_change(), Some(GroupChange::Join(_))));
    assert!(sink.remove_quietly(&GpdId::SrcId(0x1111_2222)));
    assert!(!sink.remove_quietly(&GpdId::SrcId(0x1111_2222)));
    assert!(!sink.has_tx());
    assert!(matches!(sink.take_group_change(), Some(GroupChange::Leave(_))));
    assert_eq!(sink.events().last(), Some(&SinkEvent::Decommissioned { gpd_id: GpdId::SrcId(0x1111_2222) }));
    assert_eq!(sink.entries(), []);
}
