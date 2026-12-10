//! Coordinator NCP Trust Center table (`ncp-capacity`, ZRHP spec 8.9).

use super::*;
use crate::attributes;

fn ieee(index: usize) -> IeeeAddress {
    let [lo, hi, ..] = index.to_le_bytes();
    [lo, hi, 0x3C, 0x3C, 0x3C, 0x3C, 0x3C, 0x3C]
}

fn joined(index: usize) -> Device {
    Device {
        active: true,
        ieee_address: ieee(index),
        join_timeout_remaining_secs: 0,
        key_attributes: KeyAttributes::Verified,
        key_origin: KeyOrigin::GeneratedUnique,
        link_key: [index.truncate(); 16],
        parent_address: [0x11; 8],
        short_address: ShortAddress::new(0x1000 | index.truncate::<u16>()),
    }
}

#[test]
fn the_table_holds_320_devices_and_tracks_pending_keys_beyond_bit_31() {
    assert_eq!(MAX_TRUST_CENTER_DEVICES, 320);
    let mut table = Table::new();
    for index in 0..MAX_TRUST_CENTER_DEVICES {
        assert_eq!(table.restore_device(joined(index)), Ok(()));
    }
    assert_eq!(table.devices().count(), MAX_TRUST_CENTER_DEVICES);
    assert_eq!(table.restore_device(joined(MAX_TRUST_CENTER_DEVICES)), Err(Error::DeviceTableFull));
    // Slots past the first mask word keep independent pending bits.
    for index in [31, 32, 200, 255, 256, 319] {
        assert_eq!(table.install_generated_trust_center_link_key(ieee(index), [0xA7; 16], 2), Ok(()));
    }
    for index in 0..MAX_TRUST_CENTER_DEVICES {
        assert_eq!(
            table.has_pending_link_key_for(&ieee(index)),
            matches!(index, 31 | 32 | 200 | 255 | 256 | 319),
            "slot {index}"
        );
    }
    // Verified devices abandon an unfinished re-key without removal.
    assert_eq!(table.tick(Policy::from_attributes(&attributes::Set::default()), 2), Action::None);
    assert!(!table.has_pending_link_key_for(&ieee(200)));
    assert!(table.device(&ieee(200)).is_some());
    assert_eq!(table.devices().count(), MAX_TRUST_CENTER_DEVICES);
}
