//! A build without the `router` feature cannot run a coordinator, so it must
//! refuse a persisted coordinator record instead of resuming it, and leave
//! the record's frame-counter floors untouched.
#![cfg(not(feature = "router"))]

#[cfg(test)]
mod tests {
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_mac::mock::MockMac;
    use zigbee_runtime::{
        ZigbeeDevice,
        event_loop::StartError,
        security_store::{PersistentSecurityState, RamSecurityStateStore, SecurityStateStore as _, SecurityStoreError},
    };
    use zigbee_types::ShortAddress;

    /// Outgoing global NWK frame-counter floor of the stored record.
    const GLOBAL_FLOOR: u32 = 0x800;
    /// IEEE address of the stored coordinator and of the starting device.
    const IEEE_ADDRESS: [u8; 8] = [0x02, 0x55, 0x4E, 0x33, 0x39, 0x36, 0x34, 0x46];
    /// Outgoing Trust Center link-key frame-counter floor of the stored record.
    const TCLK_FLOOR: u32 = 0x600;

    /// Poll `future` to completion on this thread.
    fn block_on<F>(future: F) -> F::Output
    where
        F: Future,
    {
        let mut context = Context::from_waker(Waker::noop());
        let mut pinned = pin!(future);
        loop {
            if let Poll::Ready(output) = pinned.as_mut().poll(&mut context) {
                return output;
            }
            thread::yield_now();
        }
    }

    /// The frame-counter floors of the record in `store`, if one is stored.
    fn stored_floors(store: &mut RamSecurityStateStore) -> Result<Option<(u32, u32)>, SecurityStoreError> {
        store
            .load()
            .map(|loaded| loaded.map(|persisted| (persisted.global_counter_limit, persisted.tclk_counter_limit)))
    }

    #[test]
    fn no_router_startup_rejects_a_commissioned_coordinator_record() {
        let mut state = PersistentSecurityState::empty();
        state.commissioned = true;
        state.extended_pan_id = [0xCC; 8];
        state.pan_id = 0x2A2A;
        state.short_address = ShortAddress::COORDINATOR.get();
        state.ieee_address = IEEE_ADDRESS;
        state.channel = 20;
        state.depth = 0;
        state.parent_address = 0xFFFF;
        state.update_id = 9;
        state.update_id_valid = true;
        state.network_key = [0xA5; 16];
        state.key_sequence = 7;
        state.global_counter_limit = GLOBAL_FLOOR;
        state.tclk_counter_limit = TCLK_FLOOR;
        assert_eq!(state.validate(), Ok(()));

        let mut store = RamSecurityStateStore::new();
        assert_eq!(store.store(&state), Ok(()));
        let mut device = ZigbeeDevice::builder(MockMac::new(IEEE_ADDRESS)).build();

        assert_eq!(
            block_on(device.start_or_resume_with_security_store(&mut store)),
            Err(StartError::PersistenceFailed(SecurityStoreError::Corrupt))
        );
        assert_eq!(stored_floors(&mut store), Ok(Some((GLOBAL_FLOOR, TCLK_FLOOR))));

        let mut steering_device = ZigbeeDevice::builder(MockMac::new(IEEE_ADDRESS)).build();
        assert_eq!(
            block_on(steering_device.start_or_resume_steering_with_security_store(&mut store)),
            Err(StartError::PersistenceFailed(SecurityStoreError::Corrupt))
        );
        assert_eq!(stored_floors(&mut store), Ok(Some((GLOBAL_FLOOR, TCLK_FLOOR))));
    }
}
