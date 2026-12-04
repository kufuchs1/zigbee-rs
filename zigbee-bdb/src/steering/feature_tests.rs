//! Tests of the steering helpers and the on-network steering of an end device.

use super::*;
use crate::attributes::NodeJoinLinkKeyType;
use core::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};
use zigbee_aps::ApsLayer;
use zigbee_mac::mock::MockMac;
use zigbee_nwk::{NwkLayer, frames::NwkHeader};
use zigbee_types::PanId;
use zigbee_zdo::ZdoLayer;

#[test]
fn steering_scans_channel_15_then_primary_then_secondary() {
    let primary = ChannelMask::new((1 << 11) | (1 << 15) | (1 << 20));
    let secondary = ChannelMask::new((1 << 12) | (1 << 20) | (1 << 25));

    assert_eq!(ordered_steering_channel_sets(primary, secondary), [
        ChannelMask::new(1 << 15),
        ChannelMask::new((1 << 11) | (1 << 20)),
        ChannelMask::new((1 << 12) | (1 << 25)),
    ]);
}

#[test]
fn steering_preserves_primary_order_when_channel_15_is_not_primary() {
    let primary = ChannelMask::new((1 << 20) | (1 << 25));
    let secondary = ChannelMask::new((1 << 15) | (1 << 26));

    assert_eq!(ordered_steering_channel_sets(primary, secondary), [ChannelMask::new(0), primary, secondary]);
}

fn block_on_role_test<F>(future: F) -> F::Output
where
    F: Future,
{
    let mut context = Context::from_waker(Waker::noop());
    let mut pinned = pin!(future);
    loop {
        if let Poll::Ready(output) = pinned.as_mut().poll(&mut context) {
            return output;
        }
    }
}

fn joined_distributed_end_device() -> BdbLayer<MockMac> {
    let ieee = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let mac = MockMac::new(ieee);
    let mut nwk = NwkLayer::new(mac, DeviceType::EndDevice);
    nwk.set_joined(true);
    nwk.security_mut().set_network_key([0x5A; 16], 0);
    {
        let nib = nwk.nib_mut();
        nib.network_address = ShortAddress::new(0x1234);
        nib.pan_id = PanId::new(0x5678);
        nib.ieee_address = ieee;
        nib.logical_channel = 15;
        nib.security_enabled = true;
        nib.outgoing_frame_counter_limit = 0x400;
    };
    let aps = ApsLayer::new(nwk);
    let mut zdo = ZdoLayer::new(aps);
    zdo.set_local_nwk_addr(ShortAddress::new(0x1234));
    zdo.set_local_ieee_addr(ieee);
    let mut bdb = BdbLayer::new(zdo);
    bdb.attributes_mut().node_is_on_a_network = true;
    bdb.attributes_mut().node_join_link_key_type = NodeJoinLinkKeyType::DistributedSecurityGlobalLinkKey;
    bdb.zdo_mut().aps_mut().aib_mut().aps_trust_center_address = [0xFF; 8];
    bdb
}

#[test]
fn distributed_end_device_broadcasts_permit_joining_without_admitting_children() {
    let mut bdb = joined_distributed_end_device();

    assert_eq!(block_on_role_test(bdb.activate_permit_joining_after_steering()), Ok(()));

    let history = bdb.zdo().nwk().mac().tx_history();
    assert_eq!(history.len(), 1);
    let sent = assert_some!(history.first());
    let (header, _) = assert_some!(NwkHeader::parse(sent.payload.as_slice()));
    assert_eq!(header.dst_addr, ShortAddress::BROADCAST_ROUTERS_AND_COORDINATOR);
    assert!(
        !bdb.zdo().nwk().nib().permit_joining,
        "a sleepy end device requests the network-wide window but cannot admit children"
    );
}
