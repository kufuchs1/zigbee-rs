//! Tests of `mock`.

use super::*;
use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};

/// The output of `future`, which the mock completes at once (`None` if it
/// is still pending).
fn ready<T>(future: impl Future<Output = T>) -> Option<T> {
    let mut pinned = pin!(future);
    match pinned.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

/// The association response for the `index`-th device.
fn response(index: u8) -> MlmeAssociateResponse {
    MlmeAssociateResponse::new([index; 8], ShortAddress::new(0x1000 | u16::from(index)), AssociationStatus::Success)
}

#[test]
fn taken_association_responses_make_room_for_more() {
    let mut mac = Mac::new([0xA0; 8]);
    for index in 0..8 {
        assert_eq!(ready(mac.mlme_associate_response(response(index))), Some(Ok(())));
        // The NWK layer drains the deliveries as the stack steps.
        let _: Option<MacCommandEvent> = mac.command_queue.pop();
    }
    assert_eq!(ready(mac.mlme_associate_response(response(8))), Some(Err(MacError::TransactionOverflow)), "full");
    let taken = mac.take_association_responses();
    assert_eq!(taken.iter().map(|response| response.device_address[0]).collect::<Vec<u8, 8>>(), [
        0, 1, 2, 3, 4, 5, 6, 7
    ]);
    assert_eq!(mac.association_responses().len(), 0);
    assert_eq!(ready(mac.mlme_associate_response(response(8))), Some(Ok(())));
    let recorded: Vec<[u8; 8], 8> = mac.association_responses().iter().map(|kept| kept.device_address).collect();
    assert_eq!(recorded, [[8; 8]]);
}

#[test]
fn a_cleared_pending_history_takes_more_updates() {
    let mut mac = Mac::new([0xA0; 8]);
    let child = MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x2001));
    for pending in [true, false].into_iter().cycle().take(16) {
        assert_eq!(mac.set_indirect_data_pending(child, pending), Ok(()));
    }
    assert_eq!(mac.set_indirect_data_pending(child, true), Err(MacError::TransactionOverflow), "full");
    mac.clear_indirect_pending_history();
    assert_eq!(mac.indirect_pending_history(), []);
    assert_eq!(mac.set_indirect_data_pending(child, true), Ok(()));
    assert_eq!(mac.indirect_pending_history(), [(child, true)]);
}

/// Timed transmission (`timed-tx`): unsupported until enabled; then a frame
/// goes out at its instant (the clock moves there), a passed instant is
/// missed, and a delivered frame carries the time it ended.
#[cfg(feature = "timed-tx")]
#[test]
fn timed_transmission_meets_its_instant_or_reports_it_missed() {
    let mut mac = Mac::new([0xA0; 8]);
    assert!(!mac.timed_tx_supported());
    assert_eq!(ready(mac.transmit_raw_at(&[1, 2, 3], 100)), Some(Err(MacError::Unsupported)));
    mac.set_timed_tx(true);
    assert!(mac.timed_tx_supported());
    mac.set_time_micros(1_000);
    assert_eq!(ready(mac.transmit_raw_at(&[1, 2, 3], 21_000)), Some(Ok(())));
    assert_eq!(mac.monotonic_micros(), 21_000, "the clock moved to the instant");
    assert_eq!(ready(mac.transmit_raw_at(&[4], 20_999)), Some(Err(MacError::TransactionExpired)), "passed");
    let sent = mac.take_timed_tx_history();
    assert_eq!(sent.len(), 1);
    let first = sent.first().map(|record| (record.at_us, record.called_us, record.frame.as_slice()));
    assert_eq!(first, Some((21_000, 1_000, [1_u8, 2, 3].as_slice())));
    assert!(mac.timed_tx_history().is_empty());

    let pan = PanId::new(0x1A62);
    let frame = MacFrame::from_slice(&[0x0C, 0x00]).unwrap_or_default();
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(pan, ShortAddress::new(0xFFFF)),
        200,
        frame,
        false,
        MacAddress::Short(pan, ShortAddress::new(0x1234)),
    ));
    let delivered =
        ready(mac.mcps_data_indication()).and_then(Result::ok).map(|indication| indication.payload.rx_end_us());
    assert_eq!(delivered, Some(21_000), "stamped with the delivery time");
    mac.set_timed_tx(false);
    assert_eq!(
        ready(mac.transmit_raw_at(&[5], 30_000)),
        Some(Err(MacError::TransactionExpired)),
        "a radio that misses"
    );
}

#[test]
fn the_sniffer_hears_the_queued_frames_in_promiscuous_mode_only() {
    let mut mac = Mac::new([0xA0; 8]);
    let mut frame = PhyRxFrame::EMPTY;
    let beacon_request = [0x03, 0x08, 0x55, 0xFF, 0xFF, 0xFF, 0xFF, 0x07];
    mac.enqueue_raw(PhyRxFrame::from_slice(&beacon_request, 200).unwrap_or(PhyRxFrame::EMPTY));
    assert_eq!(ready(mac.raw_receive(1_000, &mut frame)), Some(Err(MacError::InvalidParameter)));

    assert_eq!(ready(mac.mlme_set(pib::Attribute::MacPromiscuousMode, pib::Value::Bool(true))), Some(Ok(())));
    assert!(mac.promiscuous());
    assert_eq!(ready(mac.raw_receive(1_000, &mut frame)), Some(Ok(true)));
    assert_eq!((frame.as_slice(), frame.lqi()), (&beacon_request[..], 200));
    let before = mac.monotonic_micros();
    assert_eq!(ready(mac.raw_receive(1_000, &mut frame)), Some(Ok(false)));
    assert_eq!(mac.monotonic_micros().wrapping_sub(before), 1_000, "the timeout passed");
    assert_eq!(mac.channel(), 11);
}

#[test]
fn the_mock_counts_what_it_sends_and_hands_up() {
    let mut mac = Mac::new([0xA0; 8]);
    let request = |ack| McpsDataRequest {
        dst_address:   MacAddress::Short(PanId::new(1), ShortAddress::new(if ack { 0x1234 } else { 0xFFFF })),
        msdu_handle:   1,
        payload:       &[1, 2, 3],
        src_addr_mode: crate::AddressMode::Short,
        tx_options:    crate::TxOptions::new().with_ack_tx(ack),
    };
    assert_eq!(ready(mac.mcps_data(request(true))).map(|sent| sent.is_ok()), Some(true));
    assert_eq!(ready(mac.mcps_data(request(false))).map(|sent| sent.is_ok()), Some(true));
    mac.set_tx_failures(1);
    assert_eq!(ready(mac.mcps_data(request(true))).map(|sent| sent.is_ok()), Some(false));
    mac.enqueue_rx(McpsDataIndication::new(
        MacAddress::Short(PanId::new(1), ShortAddress::new(0xFFFF)),
        200,
        MacFrame::from_slice(&[1]).unwrap_or_default(),
        false,
        MacAddress::Short(PanId::new(1), ShortAddress::new(0x1234)),
    ));
    assert_eq!(ready(mac.mcps_data_indication()).map(|heard| heard.is_ok()), Some(true));
    let counted = mac.counters().unwrap_or_default();
    assert_eq!((counted.tx_unicast_success, counted.tx_broadcast, counted.tx_unicast_failed), (1, 1, 1));
    assert_eq!((counted.rx_broadcast, counted.rx_unicast), (1, 0));
}

/// A `ScanDuration` above 14 is refused, as the radio MAC refuses it.
#[test]
fn the_mock_refuses_a_scan_duration_above_14() {
    let mut mac = Mac::new([0xA0; 8]);
    let scan = |duration| MlmeScanRequest::new(ChannelMask::new(1 << 15), duration, ScanType::Ed);
    assert_eq!(ready(mac.mlme_scan(scan(14))).map(|result| result.is_ok()), Some(true));
    assert_eq!(ready(mac.mlme_scan(scan(15))).map(Result::err), Some(Some(MacError::InvalidParameter)));
}

/// A payload that leaves no room for its MAC header is refused as the radio
/// MAC refuses it: 116 bytes fill a frame with short addresses, 110 one
/// with an extended source.
#[test]
fn the_mock_refuses_a_frame_longer_than_a_psdu() {
    let mut mac = Mac::new([0xA0; 8]);
    let payload = [0x5A_u8; 117];
    let request = |len, src_addr_mode| McpsDataRequest {
        dst_address: MacAddress::Short(PanId::new(1), ShortAddress::new(0x1234)),
        msdu_handle: 1,
        payload: payload.get(..len).unwrap_or_default(),
        src_addr_mode,
        tx_options: crate::TxOptions::new().with_ack_tx(true),
    };
    let mut sent = |len, mode| ready(mac.mcps_data(request(len, mode))).map(Result::err);
    assert_eq!(sent(116, crate::AddressMode::Short), Some(None));
    assert_eq!(sent(117, crate::AddressMode::Short), Some(Some(MacError::FrameTooLong)));
    assert_eq!(sent(110, crate::AddressMode::Extended), Some(None));
    assert_eq!(sent(111, crate::AddressMode::Extended), Some(Some(MacError::FrameTooLong)));
    assert_eq!(mac.tx_history().len(), 2, "only the frames that fit are recorded");
}

/// `set_tx_failures_to` fails only the acknowledged frames to the one
/// device, as many as asked, and counts them as failed unicasts.
#[test]
fn a_device_misses_only_its_own_frames() {
    let mut mac = Mac::new([0xA0; 8]);
    let to = |short: u16| McpsDataRequest {
        dst_address:   MacAddress::Short(PanId::new(1), ShortAddress::new(short)),
        msdu_handle:   1,
        payload:       &[0x41],
        src_addr_mode: crate::AddressMode::Short,
        tx_options:    crate::TxOptions::new().with_ack_tx(short != 0xFFFF),
    };
    mac.set_tx_failures_to(ShortAddress::new(0x1234), 2);
    assert_eq!(ready(mac.mcps_data(to(0x5678))).map(|sent| sent.is_ok()), Some(true), "another device");
    assert_eq!(ready(mac.mcps_data(to(0xFFFF))).map(|sent| sent.is_ok()), Some(true), "a broadcast");
    for _ in 0..2_u8 {
        assert_eq!(ready(mac.mcps_data(to(0x1234))).map(Result::err), Some(Some(MacError::NoAck)));
    }
    assert_eq!(ready(mac.mcps_data(to(0x1234))).map(|sent| sent.is_ok()), Some(true), "the third gets through");
    assert_eq!(mac.counters().unwrap_or_default().tx_unicast_failed, 2);
}
