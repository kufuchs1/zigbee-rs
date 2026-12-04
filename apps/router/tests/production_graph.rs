//! Run this target in isolation, without workspace/all-features unification.
//! The facade includes the same test under its independent dependency graph.

#[cfg(test)]
mod tests {
    use core::{
        future::Future,
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_aps::{
        frames::{ApsCommandId, ApsFrameControl, ApsFrameType, ApsHeader},
        security::{
            ApsSecurity,
            ApsSecurityHeader,
            KEY_ID_KEY_TRANSPORT,
            SEC_LEVEL_ENC_MIC_32,
            derive_key_transport_key,
        },
    };
    use zigbee_mac::{
        PlatformServices as _,
        mock::MockMac,
        primitives::{
            AssociationStatus,
            MacFrame,
            McpsDataIndication,
            MlmeAssociateConfirm,
            PanDescriptor,
            SuperframeSpec,
            ZigbeeBeaconPayload,
        },
    };
    use zigbee_nwk::{
        DeviceType,
        frames::{NwkFrameControl, NwkFrameType, NwkHeader},
    };
    use zigbee_runtime::{
        ZigbeeDevice,
        power::PowerMode,
        security_store::{RamSecurityStateStore, SecurityStateStore as _},
    };
    use zigbee_types::{ChannelMask, MacAddress, PanId, ShortAddress};

    /// The joining end device's IEEE address.
    const IEEE: [u8; 8] = [0x11; 8];
    /// The Trust Center's IEEE address.
    const TC: [u8; 8] = [0x22; 8];
    /// The network's PAN identifier.
    const PAN: PanId = PanId::new(0x1234);
    /// The short address the coordinator assigns.
    const ADDRESS: ShortAddress = ShortAddress::new(0x3344);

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

    /// The Trust Center's initial network-key Transport-Key, APS-secured with
    /// the key-transport key of the default Trust Center link key, as the MAC
    /// frame the coordinator unicasts to the joined end device.
    fn initial_key() -> Option<MacFrame> {
        let mut command = [0_u8; 35];
        let (head, rest) = command.split_first_chunk_mut::<2>()?;
        *head = [u8::from(ApsCommandId::TransportKey), 1];
        let (network_key, addresses) = rest.split_first_chunk_mut::<17>()?;
        network_key.get_mut(..16)?.fill(0x42);
        let (destination, source) = addresses.split_first_chunk_mut::<8>()?;
        *destination = IEEE;
        source.copy_from_slice(&TC);

        let security = ApsSecurity::new();
        let key = derive_key_transport_key(security.default_tc_link_key());
        let header = ApsHeader {
            frame_control: ApsFrameControl {
                frame_type: u8::from(ApsFrameType::Command),
                security: true,
                ..Default::default()
            },
            aps_counter: 1,
            ..Default::default()
        };
        let auxiliary = ApsSecurityHeader {
            security_control: (KEY_ID_KEY_TRANSPORT << 3_u8) | (1 << 5_u8),
            frame_counter:    1,
            source_address:   Some(TC),
            key_seq_number:   None,
        };
        let mut aps = [0_u8; 96];
        let header_len = header.serialize(&mut aps);
        let aad_len = header_len.checked_add(auxiliary.serialize(aps.get_mut(header_len..)?))?;
        // The security level is part of the authenticated data but is
        // transmitted as zero.
        *aps.get_mut(header_len)? |= SEC_LEVEL_ENC_MIC_32;
        let encrypted = security.encrypt(aps.get(..aad_len)?, &command, &key, &auxiliary)?;
        *aps.get_mut(header_len)? &= !0x07;
        let aps_len = aad_len.checked_add(encrypted.len())?;
        aps.get_mut(aad_len..aps_len)?.copy_from_slice(&encrypted);

        let nwk = NwkHeader {
            frame_control:     NwkFrameControl {
                frame_type: u8::from(NwkFrameType::Data),
                protocol_version: 2,
                ..Default::default()
            },
            dst_addr:          ADDRESS,
            src_addr:          ShortAddress::COORDINATOR,
            radius:            30,
            seq_number:        1,
            dst_ieee:          None,
            src_ieee:          None,
            multicast_control: None,
            source_route:      None,
        };
        let mut bytes = [0_u8; 128];
        let nwk_len = nwk.serialize(&mut bytes);
        let frame_len = nwk_len.checked_add(aps_len)?;
        bytes.get_mut(nwk_len..frame_len)?.copy_from_slice(aps.get(..aps_len)?);
        MacFrame::from_slice(bytes.get(..frame_len)?)
    }

    #[test]
    fn centralized_join_arms_and_runtime_advances_tclk_without_feature_unification() {
        let mut mac = MockMac::new(IEEE);
        mac.add_beacon(PanDescriptor {
            channel:         15,
            coord_address:   MacAddress::Short(PAN, ShortAddress::COORDINATOR),
            superframe_spec: SuperframeSpec { association_permit: true, pan_coordinator: true, ..Default::default() },
            lqi:             220,
            security_use:    false,
            zigbee_beacon:   ZigbeeBeaconPayload {
                protocol_id:         0,
                stack_profile:       2,
                protocol_version:    2,
                router_capacity:     true,
                device_depth:        0,
                end_device_capacity: true,
                extended_pan_id:     [0x33; 8],
                tx_offset:           [0xFF; 3],
                update_id:           0,
            },
        });
        mac.set_associate_response(MlmeAssociateConfirm {
            short_address: ADDRESS,
            status:        AssociationStatus::Success,
        });
        let key_frame = initial_key();
        assert!(key_frame.is_some(), "the Transport-Key frame does not fit");
        let Some(payload) = key_frame else { return };
        mac.enqueue_rx(McpsDataIndication {
            src_address: MacAddress::Short(PAN, ShortAddress::COORDINATOR),
            dst_address: MacAddress::Short(PAN, ADDRESS),
            lqi: 220,
            payload,
            security_use: false,
        });
        let mut device = ZigbeeDevice::builder(mac)
            .device_type(DeviceType::EndDevice)
            .power_mode(PowerMode::AlwaysOn)
            .channels(ChannelMask::new(1 << 15_u32))
            .build();
        let mut store = RamSecurityStateStore::new();
        assert_eq!(block_on(device.start_or_resume_steering_with_security_store(&mut store)), Ok(ADDRESS.get()));
        assert!(device.bdb().tclk_exchange_active());
        assert!(matches!(store.load(), Ok(Some(state)) if !state.commissioned));
        let start = device.bdb().tclk_exchange_stage();
        block_on(device.mac_mut().delay_micros(400_000));
        for _ in 0_u8..3 {
            let ticked = block_on(device.tick_with_steering_security_store(0, &mut [], &mut store)).ok();
            assert!(ticked.is_some(), "the runtime tick failed");
        }
        assert_ne!(
            device.bdb().tclk_exchange_stage(),
            start,
            "BDB arming without the runtime tick driver must not pass this gate"
        );
        assert!(device.bdb().tclk_exchange_active());
    }
}
