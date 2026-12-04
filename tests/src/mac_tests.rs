//! Tests for the `mock::Mac` backend and MAC primitives.

use zigbee_mac::{mock, pib, primitives::*, AddressMode, MacDriver as _, MacError, McpsDataRequest, TxOptions};
use zigbee_types::*;

fn make_mock() -> mock::Mac { mock::Mac::new([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11]) }

// ── mock::Mac Scan Tests ───────────────────────────────

#[tokio::test]
async fn mock_scan_empty() {
    let mut mac = make_mock();
    let result = mac.mlme_scan(MlmeScanRequest::new(ChannelMask::ALL_2_4GHZ, 3, ScanType::Active)).await;

    // Mock returns NoBeacon when no beacons are configured
    assert_eq!(result.err(), Some(MacError::NoBeacon));
}

#[tokio::test]
async fn mock_scan_with_beacon() {
    let mut mac = make_mock();

    // Pre-configure a beacon response
    mac.add_beacon(PanDescriptor::new(
        15,
        MacAddress::Short(PanId::new(0x1234), ShortAddress::COORDINATOR),
        200,
        false,
        SuperframeSpec::default()
            .with_beacon_order(15)
            .with_superframe_order(15)
            .with_final_cap_slot(0)
            .with_battery_life_ext(false)
            .with_pan_coordinator(true)
            .with_association_permit(true),
        ZigbeeBeaconPayload::new([0x11; 8])
            .with_protocol_id(0)
            .with_stack_profile(2)
            .with_protocol_version(2)
            .with_router_capacity(true)
            .with_device_depth(0)
            .with_end_device_capacity(true)
            .with_update_id(0)
            .with_tx_offset([0xFF, 0xFF, 0xFF]),
    ));

    let result = assert_ok!(mac.mlme_scan(MlmeScanRequest::new(ChannelMask::ALL_2_4GHZ, 3, ScanType::Active)).await);

    assert_eq!(result.pan_descriptors.len(), 1);
    let descriptor = assert_some!(result.pan_descriptors.first());
    assert_eq!(descriptor.channel, 15);
    assert_eq!(descriptor.lqi, 200);
}

// ── mock::Mac Association Tests ────────────────────────

#[tokio::test]
async fn mock_associate_default() {
    let mut mac = make_mock();

    // Pre-configure a successful associate response
    mac.set_associate_response(MlmeAssociateConfirm::new(ShortAddress::new(0x0001), AssociationStatus::Success));

    let result = mac
        .mlme_associate(MlmeAssociateRequest::new(
            CapabilityInfo::new().with_allocate_address(true),
            15,
            MacAddress::Short(PanId::new(0x1234), ShortAddress::COORDINATOR),
        ))
        .await;

    let confirm = assert_ok!(result);
    assert_eq!(confirm.status, AssociationStatus::Success);
    assert_ne!(confirm.short_address, ShortAddress::new(0xFFFF));
}

// ── mock::Mac Data TX/RX Tests ─────────────────────────

#[tokio::test]
async fn mock_data_tx() {
    let mut mac = make_mock();
    let payload = [0x01, 0x02, 0x03, 0x04];

    let result = mac
        .mcps_data(McpsDataRequest::new(
            MacAddress::Short(PanId::new(0x1234), ShortAddress::new(0x5678)),
            1,
            &payload,
            AddressMode::Short,
            TxOptions::default(),
        ))
        .await;

    assert_ok!(result);

    // Check TX history
    let history = mac.tx_history();
    assert_eq!(history.len(), 1);
}

// ── mock::Mac Reset Test ───────────────────────────────

#[tokio::test]
async fn mock_reset() {
    let mut mac = make_mock();
    assert_ok!(mac.mlme_reset(true));
}

// ── mock::Mac PIB Tests ────────────────────────────────

#[tokio::test]
async fn mock_pib_get_set() {
    let mut mac = make_mock();

    // Get extended address
    let extended = assert_ok!(mac.mlme_get(pib::Attribute::MacExtendedAddress).await);
    assert_eq!(extended, pib::Value::ExtendedAddress([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11]));

    // Set short address
    assert_ok!(
        mac.mlme_set(pib::Attribute::MacShortAddress, pib::Value::ShortAddress(ShortAddress::new(0x1234))).await
    );
}

// ── Capabilities Test ────────────────────────────────

#[tokio::test]
async fn mock_capabilities() {
    let mac = make_mock();
    let caps = mac.capabilities();
    // Mock should report basic capabilities
    assert!(caps.coordinator || caps.router); // Mock reports basic capabilities
}

// ── CapabilityInfo Tests ─────────────────────────────

#[test]
fn capability_info_to_byte() {
    let cap = CapabilityInfo::new()
        .with_device_type_ffd(true)
        .with_mains_powered(true)
        .with_rx_on_when_idle(true)
        .with_allocate_address(true);
    let byte = cap.to_byte();
    assert_ne!(byte, 0); // Should have bits set
    assert_eq!(byte & 0x02, 0x02); // device_type_ffd
    assert_eq!(byte & 0x04, 0x04); // mains_powered
    assert_eq!(byte & 0x08, 0x08); // rx_on_when_idle
    assert_eq!(byte & 0x80, 0x80); // allocate_address
}
