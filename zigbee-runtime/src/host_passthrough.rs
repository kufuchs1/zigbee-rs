//! Raw APS data indications for an external host (`host-passthrough`).
//!
//! A network co-processor has no application endpoints of its own: every
//! APS data frame addressed to an application endpoint (1..=240, and the
//! 0xFF broadcast endpoint) belongs to the host and is moved here instead
//! of the compile-time ZCL dispatcher. ZDO frames (endpoint 0) are copied
//! as well, flagged `handled_by_ncp` when the runtime's ZDO server answers
//! them, and still processed locally. The Green Power endpoint (242) stays
//! with the runtime's GP proxy/sink, except that with `green-power-ncp` in
//! `HOST_SINK` mode the GP server frames (client → server: GP Notification,
//! GP Commissioning Notification, ...) go to the host sink instead
//! (`green_power::ncp`).
//!
//! The queue is a bounded process-wide singleton: an NCP image composes
//! exactly one Zigbee device. When it is full the frame is dropped and
//! counted ([`take_dropped`]); the frame was already APS-acknowledged, so the
//! drop is reported to the host as `EVT_INDICATIONS_DROPPED`, never silent.
//!
//! Each record carries the last hop's RSSI (`zigbee-mac` `rx-rssi`: measured
//! by the ESP32, CC26x2 and EFR32 Series 2 PHYs, `RSSI_UNKNOWN_DBM` = -128
//! on backends that do not measure it) and the frame's APS security
//! separately from its NWK security, with the kind of link key that secured
//! it.

use crate::{ZigbeeDevice, role::DeviceRole};
use core::{cell::RefCell, mem};
use critical_section::{Mutex, with};
use heapless::{Deque, Vec};
use zigbee_aps::{ApsAddress, ApsAddressMode, ApsRxSecurity, apsde::ApsdeDataIndication};
use zigbee_mac::{MacDriver, McpsDataIndication};
use zigbee_types::{IeeeAddress, MacAddress, ShortAddress};
use zigbee_zdo::descriptors::{MAX_CLUSTERS, SimpleDescriptor};

/// Largest ASDU forwarded; longer frames are dropped and counted.
pub const MAX_HOST_ASDU: usize = 128;
/// Queued indications.
pub const HOST_QUEUE_LEN: usize = 8;
/// Most input (or output) clusters of one host endpoint.
pub const MAX_HOST_ENDPOINT_CLUSTERS: usize = MAX_CLUSTERS;
/// Endpoint of the Green Power cluster (kept by the runtime).
const GP_ENDPOINT: u8 = 242;
/// ZRHP `dst_mode` of a group-addressed frame.
const DST_MODE_GROUP: u8 = 0x01;
/// ZRHP `dst_mode` of a unicast frame.
const DST_MODE_UNICAST: u8 = 0x02;
/// ZRHP `dst_mode` of a broadcast frame.
const DST_MODE_BROADCAST: u8 = 0x0F;
/// Short address reported when the frame names none.
const NO_SHORT_ADDRESS: u16 = 0xFFFF;

/// The process-wide host queue.
static STATE: Mutex<RefCell<State>> = Mutex::new(RefCell::new(State { dropped: 0, queue: Deque::new() }));

/// One received APS data frame for the host.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostIndication {
    /// APS-secured with a link key (independent of `nwk_secured`).
    pub aps_counter:    u8,
    /// APS-secured with a link key (independent of `nwk_secured`).
    pub aps_secured:    bool,
    /// The ASDU.
    pub asdu:           Vec<u8, MAX_HOST_ASDU>,
    /// The cluster identifier.
    pub cluster:        u16,
    /// Destination group or short address.
    pub dst:            u16,
    /// Destination endpoint.
    pub dst_ep:         u8,
    /// ZRHP `dst_mode`: `0x01` group, `0x02` unicast, `0x0F` broadcast.
    pub dst_mode:       u8,
    /// The runtime's ZDO server answers the frame (a ZDO request unicast to
    /// this node).
    pub handled_by_ncp: bool,
    /// ZRHP `key_source` of an APS-secured frame: 0 n/a, 1 global Trust
    /// Center link key, 2 unique Trust Center link key, 3 application link
    /// key.
    pub key_source:     u8,
    /// Short address of the last hop, `0xFFFF` when it sent from its IEEE
    /// address.
    pub last_hop_nwk:   u16,
    /// Link quality of the last hop.
    pub lqi:            u8,
    /// NWK-secured.
    pub nwk_secured:    bool,
    /// The profile identifier.
    pub profile:        u16,
    /// Last hop RSSI in dBm; -128 when the PHY does not measure it.
    pub rssi:           i8,
    /// Source endpoint.
    pub src_ep:         u8,
    /// IEEE address of the source, when this node knows it.
    pub src_ieee:       Option<IeeeAddress>,
    /// Short address of the source, `0xFFFF` when it is not known.
    pub src_nwk:        u16,
}

/// The host queue and its drop counter.
struct State {
    /// Indications dropped since the last [`take_dropped`].
    dropped: u32,
    /// Queued indications, oldest first.
    queue:   Deque<HostIndication, HOST_QUEUE_LEN>,
}

/// Why a host endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "kufuchs1/pmg24_rust's ncp-core matches every reason; the wildcard arm belongs to the integration step"
)]
pub enum HostEndpointError {
    /// Not an application endpoint (1..=240).
    InvalidEndpoint,
    /// The ZDO endpoint registry is full.
    RegistryFull,
    /// More than [`MAX_HOST_ENDPOINT_CLUSTERS`] input or output clusters.
    TooManyClusters,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the host passthrough is a feature module of the device (`host-passthrough`)"
)]
impl<M, R> ZigbeeDevice<M, R>
where
    M: MacDriver,
    R: DeviceRole,
{
    /// Hand an APS data indication to the host queue; `true` = consumed.
    #[cfg_attr(
        not(feature = "green-power-ncp"),
        expect(
            clippy::needless_pass_by_ref_mut,
            reason = "one signature for every build: with `green-power-ncp` the capture hands Green Power frames to \
                      the host sink, which changes the device"
        )
    )]
    pub(crate) fn host_passthrough_capture(
        &mut self,
        aps_indication: &ApsdeDataIndication<'_>,
        mac_indication: &McpsDataIndication,
        nwk_source: ShortAddress,
        nwk_secured: bool,
    ) -> bool {
        let src_ieee = self.bdb.zdo().nwk().find_ieee_by_short(nwk_source);
        // Green Power frames for a host sink (`HOST_SINK`, spec 7.11).
        #[cfg(feature = "green-power-ncp")]
        if let Some(consumed) = self.gp_ncp_capture(
            aps_indication,
            &mac_indication.src_address,
            mac_indication.payload.rssi_dbm(),
            nwk_secured,
            src_ieee,
        ) {
            return consumed;
        }
        capture(
            aps_indication,
            &mac_indication.src_address,
            mac_indication.payload.rssi_dbm(),
            nwk_secured,
            self.bdb.zdo().aps().last_rx_security(),
            src_ieee,
        )
    }

    /// Register a host endpoint with the ZDO server (`Active_EP`,
    /// `Simple_Desc`, `Match_Desc`), replacing a registered endpoint with
    /// the same number. Its frames already go to the host.
    ///
    /// # Errors
    ///
    /// [`HostEndpointError::InvalidEndpoint`] for an endpoint outside
    /// 1..=240, [`HostEndpointError::TooManyClusters`] for more than
    /// [`MAX_HOST_ENDPOINT_CLUSTERS`] input or output clusters and
    /// [`HostEndpointError::RegistryFull`] when the ZDO endpoint registry
    /// has no room.
    #[inline]
    pub fn register_host_endpoint(
        &mut self,
        endpoint: u8,
        profile_id: u16,
        device_id: u16,
        device_version: u8,
        input_clusters: &[u16],
        output_clusters: &[u16],
    ) -> Result<(), HostEndpointError> {
        if !matches!(endpoint, 1..=240) {
            return Err(HostEndpointError::InvalidEndpoint);
        }
        let descriptor = SimpleDescriptor {
            endpoint,
            profile_id,
            device_id,
            device_version,
            input_clusters: Vec::from_slice(input_clusters).ok().ok_or(HostEndpointError::TooManyClusters)?,
            output_clusters: Vec::from_slice(output_clusters).ok().ok_or(HostEndpointError::TooManyClusters)?,
        };
        match self.bdb.zdo_mut().upsert_endpoint(descriptor) {
            Ok(_replaced) => Ok(()),
            Err(_status) => Err(HostEndpointError::RegistryFull),
        }
    }

    /// Remove endpoint `endpoint` from the ZDO server's registry.
    #[inline]
    pub fn unregister_host_endpoint(&mut self, endpoint: u8) -> bool {
        self.bdb.zdo_mut().unregister_endpoint(endpoint).is_some()
    }
}

/// Oldest queued indication.
#[inline]
#[must_use = "the indication is removed from the queue"]
pub fn take() -> Option<HostIndication> { with(|cs| STATE.borrow_ref_mut(cs).queue.pop_front()) }

/// Indications dropped since the last call (queue full or ASDU too long).
#[inline]
#[must_use = "the count is reset"]
pub fn take_dropped() -> u32 { with(|cs| mem::take(&mut STATE.borrow_ref_mut(cs).dropped)) }

/// Empty the queue (network left or reset).
#[inline]
pub fn clear() { with(|cs| STATE.borrow_ref_mut(cs).queue.clear()); }

/// Whether `endpoint` belongs to the host.
#[inline]
#[must_use = "the endpoint is only classified"]
pub const fn is_host_endpoint(endpoint: u8) -> bool { matches!(endpoint, 1..=240 | 0xFF) }

/// Copy an indication for the host. Returns `true` when the frame belongs
/// to the host only and the runtime must not dispatch it further.
pub(crate) fn capture(
    indication: &ApsdeDataIndication<'_>,
    mac_source: &MacAddress,
    rssi: i8,
    nwk_secured: bool,
    aps_security: ApsRxSecurity,
    src_ieee: Option<IeeeAddress>,
) -> bool {
    let dst_ep = indication.dst_endpoint;
    if dst_ep == GP_ENDPOINT {
        return false;
    }
    copy(indication, mac_source, rssi, nwk_secured, aps_security, src_ieee);
    is_host_endpoint(dst_ep)
}

/// Queue a copy of `indication` for the host; a full queue or an ASDU
/// longer than [`MAX_HOST_ASDU`] drops it and counts the drop.
pub(crate) fn copy(
    indication: &ApsdeDataIndication<'_>,
    mac_source: &MacAddress,
    rssi: i8,
    nwk_secured: bool,
    aps_security: ApsRxSecurity,
    src_ieee: Option<IeeeAddress>,
) {
    let dst_ep = indication.dst_endpoint;
    let (dst_mode, dst) = match (indication.dst_addr_mode, indication.dst_address) {
        (ApsAddressMode::Group, ApsAddress::Group(group)) => (DST_MODE_GROUP, group),
        (_, ApsAddress::Short(address)) if address.0 >= 0xFFF8 => (DST_MODE_BROADCAST, address.0),
        (_, ApsAddress::Short(address)) => (DST_MODE_UNICAST, address.0),
        _ => (DST_MODE_UNICAST, 0x0000),
    };
    let src_nwk = match indication.src_address {
        ApsAddress::Short(address) => address.0,
        ApsAddress::Extended(_) | ApsAddress::Group(_) => NO_SHORT_ADDRESS,
    };
    let last_hop_nwk = match *mac_source {
        MacAddress::Short(_, address) => address.0,
        MacAddress::Extended(..) => NO_SHORT_ADDRESS,
    };
    // The ZDO server answers requests (cluster < 0x8000) addressed to it.
    let handled_by_ncp = dst_ep == 0 && indication.cluster_id < 0x8000 && dst_mode == DST_MODE_UNICAST;
    let Ok(asdu) = Vec::from_slice(indication.payload) else {
        with(|cs| {
            let mut state = STATE.borrow_ref_mut(cs);
            state.dropped = state.dropped.saturating_add(1);
        });
        return;
    };
    #[expect(
        clippy::as_conversions,
        reason = "the ZRHP code is the `repr(u8)` discriminant; zigbee-aps has no `u8::from` for `ApsRxKeySource` yet"
    )]
    let key_source = aps_security.key_source as u8;
    let record = HostIndication {
        aps_counter: indication.aps_counter,
        aps_secured: aps_security.aps_secured,
        asdu,
        cluster: indication.cluster_id,
        dst,
        dst_ep,
        dst_mode,
        handled_by_ncp,
        key_source,
        last_hop_nwk,
        lqi: indication.lqi,
        nwk_secured,
        profile: indication.profile_id,
        rssi,
        src_ep: indication.src_endpoint,
        src_ieee,
        src_nwk,
    };
    with(|cs| {
        let mut state = STATE.borrow_ref_mut(cs);
        if state.queue.push_back(record).is_err() {
            state.dropped = state.dropped.saturating_add(1);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::{HOST_QUEUE_LEN, capture, clear, take, take_dropped};
    use zigbee_aps::{ApsAddress, ApsAddressMode, ApsRxKeySource, ApsRxSecurity, apsde::ApsdeDataIndication};
    use zigbee_types::{MacAddress, PanId, ShortAddress};

    /// The value inside the `Option` `$option`, asserted to be `Some`.
    macro_rules! assert_some {
        ($option:expr $(,)?) => {{
            let option = $option;
            assert!(option.is_some(), "{} is None", stringify!($option));
            let Some(value) = option else { return };
            value
        }};
    }

    /// A unicast indication for `dst_ep` from 0x1234.
    fn indication(dst_ep: u8, cluster: u16, payload: &[u8]) -> ApsdeDataIndication<'_> {
        ApsdeDataIndication {
            dst_addr_mode: ApsAddressMode::Short,
            dst_address: ApsAddress::Short(ShortAddress(0x0000)),
            dst_endpoint: dst_ep,
            src_addr_mode: ApsAddressMode::Short,
            src_address: ApsAddress::Short(ShortAddress(0x1234)),
            src_endpoint: 1,
            profile_id: 0x0104,
            cluster_id: cluster,
            payload,
            aps_counter: 7,
            security_status: true,
            lqi: 200,
        }
    }

    // One test owns the process-wide queue.
    #[test]
    fn host_endpoints_are_consumed_zdo_is_copied_and_gp_is_left_alone() {
        clear();
        // Drops another test's frames may have counted.
        let _earlier_drops = take_dropped();
        let hop = MacAddress::Short(PanId(0x1A62), ShortAddress(0x5678));
        let plain = ApsRxSecurity::default();
        let secured = ApsRxSecurity { aps_secured: true, key_source: ApsRxKeySource::UniqueTrustCenter };
        assert!(capture(&indication(1, 0x0006, &[1, 2]), &hop, -61, true, secured, None));
        assert!(!capture(&indication(0, 0x0005, &[9]), &hop, -128, true, plain, None));
        assert!(!capture(&indication(242, 0x0021, &[0]), &hop, -40, true, plain, None));
        let first = assert_some!(take());
        assert_eq!((first.dst_mode, first.dst_ep, first.src_nwk, first.last_hop_nwk), (0x02, 1, 0x1234, 0x5678));
        assert_eq!(first.asdu.as_slice(), &[1, 2]);
        assert!(!first.handled_by_ncp, "a host endpoint's frame is the host's to answer");
        assert_eq!((first.rssi, first.aps_secured, first.key_source, first.nwk_secured), (-61, true, 2, true));
        let zdo = assert_some!(take());
        assert!(zdo.handled_by_ncp, "the runtime's ZDO server answers a ZDO request");
        assert_eq!((zdo.rssi, zdo.aps_secured, zdo.key_source), (-128, false, 0));
        assert_eq!(take(), None);

        for _ in 0..HOST_QUEUE_LEN + 2 {
            capture(&indication(1, 0x0006, &[0]), &hop, -50, true, plain, None);
        }
        assert!(capture(&indication(1, 0x0006, &[0; 200]), &hop, -50, true, plain, None));
        assert_eq!(take_dropped(), 3);
        clear();
    }
}
