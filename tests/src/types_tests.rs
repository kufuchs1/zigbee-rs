//! Tests for the zigbee-types crate.

use zigbee_types::*;

#[test]
fn short_address_constants() {
    assert_eq!(ShortAddress::BROADCAST.0, 0xFFFF);
    assert_eq!(ShortAddress::UNASSIGNED.0, 0xFFFE);
    assert_eq!(ShortAddress::COORDINATOR.0, 0x0000);
}

#[test]
fn pan_id_broadcast() {
    assert_eq!(PanId::BROADCAST.0, 0xFFFF);
}

#[test]
fn mac_address_pan_id() {
    let short = MacAddress::Short(PanId(0x1234), ShortAddress(0x5678));
    assert_eq!(short.pan_id(), PanId(0x1234));

    let ext = MacAddress::Extended(PanId(0xABCD), [1; 8]);
    assert_eq!(ext.pan_id(), PanId(0xABCD));
}

#[test]
fn channel_from_number() {
    assert_eq!(Channel::from_number(11), Some(Channel::Ch11));
    assert_eq!(Channel::from_number(26), Some(Channel::Ch26));
    assert_eq!(Channel::from_number(10), None);
    assert_eq!(Channel::from_number(27), None);
}

#[test]
fn channel_number() {
    assert_eq!(Channel::Ch11.number(), 11);
    assert_eq!(Channel::Ch26.number(), 26);
}

#[test]
fn channel_mask_all_2_4ghz() {
    let mask = ChannelMask::ALL_2_4GHZ;
    for ch in 11..=26 {
        assert!(mask.contains(assert_some!(Channel::from_number(ch))), "Channel {ch} should be in ALL_2_4GHZ mask");
    }
}

#[test]
fn channel_mask_contains() {
    let mask = ChannelMask((1 << 15) | (1 << 20));
    assert!(mask.contains(Channel::Ch15));
    assert!(mask.contains(Channel::Ch20));
    assert!(!mask.contains(Channel::Ch11));
    assert!(!mask.contains(Channel::Ch25));
}

#[test]
fn channel_mask_iter() {
    let mask = ChannelMask((1 << 11) | (1 << 15) | (1 << 26));
    let channels: heapless::Vec<u8, 16> = mask.iter().map(zigbee_types::Channel::number).collect();
    assert_eq!(channels.as_slice(), &[11, 15, 26]);
}

#[test]
fn channel_mask_empty_iter() {
    let mask = ChannelMask(0);
    assert_eq!(mask.iter().count(), 0);
}

#[test]
fn channel_mask_preferred() {
    let pref = ChannelMask::PREFERRED;
    assert!(pref.contains(Channel::Ch11));
    assert!(pref.contains(Channel::Ch15));
    assert!(pref.contains(Channel::Ch20));
    assert!(pref.contains(Channel::Ch25));
}
