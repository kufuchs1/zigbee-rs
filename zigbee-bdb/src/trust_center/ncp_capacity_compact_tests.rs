//! Compact coordinator NCP Trust Center table (`ncp-capacity-compact`).

use super::*;

fn ieee(index: usize) -> IeeeAddress {
    let [lo, hi, ..] = index.to_le_bytes();
    [lo, hi, 0x3C, 0x3C, 0x3C, 0x3C, 0x3C, 0x3C]
}

fn joined(index: usize) -> TrustCenterDevice {
    TrustCenterDevice {
        active: true,
        ieee_address: ieee(index),
        join_timeout_remaining_secs: 0,
        key_attributes: TrustCenterKeyAttributes::Verified,
        key_origin: TrustCenterKeyOrigin::GeneratedUnique,
        link_key: [index.truncate(); 16],
        parent_address: [0x11; 8],
        short_address: ShortAddress::new(0x1000 | index.truncate::<u16>()),
    }
}

#[test]
fn the_table_holds_128_devices_and_tracks_pending_keys_beyond_bit_31() {
    assert_eq!(MAX_TRUST_CENTER_DEVICES, 128);
    let mut table = TrustCenterTable::new();
    for index in 0..MAX_TRUST_CENTER_DEVICES {
        assert_eq!(table.restore_device(joined(index)), Ok(()));
    }
    assert_eq!(table.restore_device(joined(MAX_TRUST_CENTER_DEVICES)), Err(TrustCenterError::DeviceTableFull));
    for index in [31, 32, 100, 127] {
        assert_eq!(table.install_generated_trust_center_link_key(ieee(index), [0xA7; 16], 2), Ok(()));
    }
    for index in 0..MAX_TRUST_CENTER_DEVICES {
        assert_eq!(table.has_pending_link_key_for(&ieee(index)), matches!(index, 31 | 32 | 100 | 127), "slot {index}");
    }
}
