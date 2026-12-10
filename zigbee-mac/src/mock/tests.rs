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
