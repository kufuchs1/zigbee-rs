//! The sink's view of this node (`green-power-sink`): its addresses and,
//! with `green-power-key-provisioning`, the network's active key, which the
//! shared GPD key types 1 (network key) and 3 (NWK-key derived group key)
//! need.

use crate::green_power::GpSink;
use zigbee_bdb::BdbLayer;
use zigbee_mac::MacDriver;

/// Give `sink` this node's addresses (and the active network key).
#[inline]
#[cfg_attr(
    not(feature = "green-power-key-provisioning"),
    expect(
        clippy::missing_const_for_fn,
        reason = "one signature for every build: with `green-power-key-provisioning` it also reads the active \
                  network key, which is not const"
    )
)]
pub fn sync<M>(sink: &mut GpSink, bdb: &BdbLayer<M>, nwk: u16, ieee: [u8; 8], pan_id: u16)
where
    M: MacDriver,
{
    sink.set_own_address(nwk, ieee, pan_id);
    #[cfg(feature = "green-power-key-provisioning")]
    sink.set_network_key(bdb.zdo().nwk().security().active_key().map(|active| active.key));
    #[cfg(not(feature = "green-power-key-provisioning"))]
    let _: &BdbLayer<M> = bdb;
}
