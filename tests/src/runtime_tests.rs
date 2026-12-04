//! Tests for the runtime: builder API, NV storage, power management.

use core::mem::MaybeUninit;
use zigbee_mac::mock;
use zigbee_nwk::DeviceType;
use zigbee_runtime::{nv_storage::*, power::*, *};
use zigbee_types::*;
use zigbee_zcl::{ClusterId, DeviceId};

fn make_mock() -> mock::Mac { mock::Mac::new([1, 2, 3, 4, 5, 6, 7, 8]) }

// ── Builder Tests ────────────────────────────────────

#[test]
fn device_builder_basic() {
    let device = ZigbeeDevice::builder(make_mock())
        .device_type(DeviceType::EndDevice)
        .manufacturer("TestCo")
        .model("TestSensor")
        .build();

    assert_eq!(device.device_type(), DeviceType::EndDevice);
    assert_eq!(device.manufacturer_name(), "TestCo");
    assert_eq!(device.model_identifier(), "TestSensor");
}

#[test]
fn device_builder_build_into_preserves_basic_identity() {
    let mut storage = MaybeUninit::uninit();
    let device = ZigbeeDevice::builder(make_mock())
        .manufacturer("TestCo")
        .model("TestSensor")
        .date_code("20260719")
        .sw_build("2.0.0")
        .build_into(&mut storage);

    assert_eq!(device.manufacturer_name(), "TestCo");
    assert_eq!(device.model_identifier(), "TestSensor");
    assert_eq!(device.date_code(), "20260719");
    assert_eq!(device.sw_build_id(), "2.0.0");
}

#[test]
fn device_builder_with_endpoints() {
    let device = ZigbeeDevice::builder(make_mock())
        .endpoint(1, 0x0104, DeviceId::TEMPERATURE_SENSOR, |ep| {
            ep.cluster_server(ClusterId::BASIC).cluster_server(ClusterId::TEMPERATURE)
        })
        .endpoint(2, 0x0104, DeviceId::THERMOSTAT, |ep| {
            ep.cluster_server(ClusterId::BASIC).cluster_server(ClusterId::HUMIDITY)
        })
        .build();

    assert_eq!(device.endpoints().len(), 2);
    let first = assert_some!(device.endpoints().first());
    assert_eq!(first.endpoint, 1);
    assert_eq!(first.server_clusters.len(), 2);
    assert_eq!(device.endpoints().get(1).map(|endpoint| endpoint.endpoint), Some(2));
}

#[test]
fn device_builder_channel_mask() {
    let mask = ChannelMask::new((1 << 15) | (1 << 20) | (1 << 25));
    let device = ZigbeeDevice::builder(make_mock()).channels(mask).build();

    assert_eq!(device.channel_mask(), mask);
}

// ── NV Storage Tests ─────────────────────────────────

#[test]
fn ram_nv_write_read() {
    let mut nv = nv_storage::Ram::new();

    let data = [0x12, 0x34, 0x56, 0x78];
    assert_ok!(nv.write(NvItemId::NwkPanId, &data));

    let mut buf = [0_u8; 8];
    let len = assert_ok!(nv.read(NvItemId::NwkPanId, &mut buf));
    assert_eq!(len, 4);
    assert_eq!(buf.first_chunk(), Some(&data));
}

#[test]
fn ram_nv_not_found() {
    let mut nv = nv_storage::Ram::new();
    let mut buf = [0_u8; 8];
    assert_eq!(nv.read(NvItemId::NwkChannel, &mut buf), Err(NvError::NotFound));
}

#[test]
fn ram_nv_overwrite() {
    let mut nv = nv_storage::Ram::new();
    assert_ok!(nv.write(NvItemId::NwkChannel, &[15]));
    assert_ok!(nv.write(NvItemId::NwkChannel, &[20]));

    let mut buf = [0_u8; 1];
    assert_ok!(nv.read(NvItemId::NwkChannel, &mut buf));
    assert_eq!(buf[0], 20);
}

#[test]
fn ram_nv_delete() {
    let mut nv = nv_storage::Ram::new();
    assert_ok!(nv.write(NvItemId::NwkKey, &[0xAA; 16]));
    assert_eq!(nv.exists(NvItemId::NwkKey), Ok(true));

    assert_ok!(nv.delete(NvItemId::NwkKey));
    assert_eq!(nv.exists(NvItemId::NwkKey), Ok(false));
}

#[test]
fn ram_nv_item_length() {
    let mut nv = nv_storage::Ram::new();
    assert_ok!(nv.write(NvItemId::NwkIeeeAddress, &[1, 2, 3, 4, 5, 6, 7, 8]));
    assert_eq!(nv.item_length(NvItemId::NwkIeeeAddress), Ok(8));
}

// ── Power Management Tests ───────────────────────────

#[test]
fn always_on_never_sleeps() {
    let pm = power::Manager::new(power::Mode::AlwaysOn);
    let decision = pm.decide(1000);
    assert!(matches!(decision, SleepDecision::StayAwake), "Expected StayAwake, got {decision:?}");
}

#[test]
fn sleepy_device_sleeps_after_wake() {
    let mut pm = power::Manager::new(power::Mode::Sleepy { poll_interval_ms: 5000, wake_duration_ms: 100 });
    pm.record_activity(0);
    pm.record_poll(0);

    // Just after activity: stay awake
    let awake = pm.decide(50);
    assert!(matches!(awake, SleepDecision::StayAwake), "Expected StayAwake, got {awake:?}");

    // After wake duration: can sleep
    let asleep = pm.decide(200);
    assert!(
        matches!(asleep, SleepDecision::LightSleep(1..=5000)),
        "Expected LightSleep of 1..=5000 ms, got {asleep:?}"
    );
}

#[test]
fn pending_tx_prevents_sleep() {
    let mut pm = power::Manager::new(power::Mode::Sleepy { poll_interval_ms: 5000, wake_duration_ms: 100 });
    pm.record_activity(0);
    pm.record_poll(0);
    pm.set_pending_tx(true);

    let decision = pm.decide(10_000);
    assert!(matches!(decision, SleepDecision::StayAwake), "Expected StayAwake due to pending TX, got {decision:?}");
}

#[test]
fn should_poll_timing() {
    let mut pm = power::Manager::new(power::Mode::Sleepy { poll_interval_ms: 1000, wake_duration_ms: 100 });
    pm.record_poll(0);

    assert!(!pm.should_poll(500)); // Too early
    assert!(pm.should_poll(1000)); // Exactly on time
    assert!(pm.should_poll(1500)); // Overdue
}
