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
//! exactly one Zigbee device. It never takes a frame it has acknowledged at
//! APS and cannot hold: an acknowledged unicast data frame the queue could
//! not take ([`ZigbeeDevice::host_passthrough_admits`]) is dropped before the
//! APS layer processes it, without an APS acknowledgement, so its sender
//! retries it (or reports the failure) while the host drains the queue.
//! Frames without an acknowledgement (broadcast, group, unicast without the
//! ACK request) that find the queue full are dropped and counted
//! ([`take_dropped`]); acknowledged frames left unacknowledged are counted
//! apart ([`take_refused`]), once per arrival (a sender's retries count
//! again), for a host's diagnostics.
//!
//! An ASDU longer than one record ([`MAX_HOST_ASDU`]: a reassembled
//! APS-fragmented transaction) is queued as consecutive pieces
//! ([`HostFragment`]), all or none, which the host link joins again. The
//! link sets the longest ASDU it can hand to its host ([`set_max_asdu`]):
//! a reassembled transaction longer than that is not acknowledged (its final
//! window is rolled back), so its sender reports the failure, rather than
//! being acknowledged and then dropped.
//!
//! Each record carries the last hop's RSSI (`zigbee-mac` `rx-rssi`: measured
//! by the ESP32, CC26x2 and EFR32 Series 2 PHYs, `RSSI_UNKNOWN_DBM` = -128
//! on backends that do not measure it) and the frame's APS security
//! separately from its NWK security, with the kind of link key that secured
//! it.

use crate::{ZigbeeDevice, role};
#[cfg(test)] use core::cell::Cell;
use core::{cell::RefCell, mem};
use critical_section::{Mutex, with};
use heapless::{Deque, Vec};
use zigbee_aps::{
    ApsAddress,
    ApsAddressMode,
    ApsRxSecurity,
    apsde,
    fragment::APS_MAX_FRAGMENTED_ASDU,
    frames::{ApsDeliveryMode, ApsFrameType, ApsHeader, FRAG_NONE},
};
use zigbee_mac::{MacDriver, McpsDataIndication};
use zigbee_types::{IeeeAddress, MacAddress, ShortAddress};
use zigbee_zdo::descriptors::{MAX_CLUSTERS, SimpleDescriptor};

/// Largest ASDU one record carries; a longer one (a reassembled fragmented
/// transaction) takes several records ([`HostFragment`]).
pub const MAX_HOST_ASDU: usize = 128;
/// Records the longest ASDU the APS layer delivers takes (a reassembled
/// fragmented transaction of [`APS_MAX_FRAGMENTED_ASDU`] bytes).
pub const MAX_HOST_PIECES: usize = APS_MAX_FRAGMENTED_ASDU.div_ceil(MAX_HOST_ASDU);
/// Queued records.
///
/// The coordinator NCP (`ncp-capacity`) holds 32 (about 5.3 KiB on the
/// Cortex-M33): a burst of reports, after a power cut or a group command to
/// many devices, while the host is busy. Other images hold 8. Acknowledged
/// frames beyond them wait at their senders (module docs).
#[cfg(feature = "ncp-capacity")]
pub const HOST_QUEUE_LEN: usize = 32;
/// Queued records.
#[cfg(not(feature = "ncp-capacity"))]
pub const HOST_QUEUE_LEN: usize = 8;

const _: () = assert!(MAX_HOST_PIECES <= HOST_QUEUE_LEN, "the longest ASDU fits the empty queue");
const _: () = assert!(MAX_HOST_PIECES <= 0xFF, "a piece's index and count fit a byte");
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
static STATE: Mutex<RefCell<State>> = Mutex::new(RefCell::new(State {
    dropped:  0,
    max_asdu: APS_MAX_FRAGMENTED_ASDU,
    queue:    Deque::new(),
    refused:  0,
}));

/// One received APS data frame for the host.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostIndication {
    /// APS-secured with a link key (independent of `nwk_secured`).
    pub aps_counter:    u8,
    /// APS-secured with a link key (independent of `nwk_secured`).
    pub aps_secured:    bool,
    /// The ASDU, or one piece of it ([`Self::fragment`]).
    pub asdu:           Vec<u8, MAX_HOST_ASDU>,
    /// The cluster identifier.
    pub cluster:        u16,
    /// Destination group or short address.
    pub dst:            u16,
    /// Destination endpoint.
    pub dst_ep:         u8,
    /// ZRHP `dst_mode`: `0x01` group, `0x02` unicast, `0x0F` broadcast.
    pub dst_mode:       u8,
    /// The piece of an ASDU longer than [`MAX_HOST_ASDU`] this record
    /// carries; `None` for a whole ASDU.
    pub fragment:       Option<HostFragment>,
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

/// One piece of an ASDU longer than [`MAX_HOST_ASDU`]. The pieces of one
/// ASDU are queued consecutively, in order, with the same metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct HostFragment {
    /// Pieces of the ASDU (2..=[`MAX_HOST_PIECES`]).
    pub count: u8,
    /// This piece's position, from 0.
    pub index: u8,
}

/// The host queue, its drop counter and the host's ASDU limit.
struct State {
    /// Indications dropped since the last [`take_dropped`].
    dropped:  u32,
    /// Longest ASDU the host takes ([`set_max_asdu`]).
    max_asdu: usize,
    /// Queued indications, oldest first.
    queue:    Deque<HostIndication, HOST_QUEUE_LEN>,
    /// Acknowledged frames left unacknowledged for lack of room since the
    /// last [`take_refused`].
    refused:  u32,
}

/// Why a host endpoint was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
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
    R: role::Device,
{
    /// Whether the host queue can take what the APS frame `aps_frame` from
    /// `nwk_source` may deliver, asked before the APS layer processes it.
    ///
    /// `false` only for an acknowledged unicast data frame (the ACK request
    /// set) for an endpoint the host receives, when the queue has no room
    /// for it: one record, or [`MAX_HOST_PIECES`] for a block of a
    /// fragmented transaction, which may complete it. The caller then drops
    /// the frame before APS processing (no APS ACK, no duplicate entry, no
    /// replay floor, no reassembly), and the sender retries it. A retry of a
    /// transaction already delivered is let through: the APS layer
    /// acknowledges it again and drops it as a duplicate.
    #[must_use = "the frame is only classified"]
    pub(crate) fn host_passthrough_admits(&self, aps_frame: &[u8], nwk_source: ShortAddress) -> bool {
        let Some((records, aps_counter)) = records_needed(aps_frame) else {
            return true;
        };
        admit(records, || self.bdb.zdo().aps().is_known_duplicate(nwk_source.get(), aps_counter))
    }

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
        aps_indication: &apsde::DataIndication<'_>,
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

    /// Acknowledge `aps_indication` (just accepted by the APS layer) and hand
    /// it to the host queue; `true` = consumed.
    ///
    /// A frame for the host longer than the host takes ([`set_max_asdu`]: a
    /// reassembled fragmented transaction) is rolled back instead
    /// (`abort_data_persistence`) and its acknowledgement discarded, so the
    /// sender's retries of the final window fail and it reports the failure:
    /// nothing the host cannot get is acknowledged.
    pub(crate) async fn host_passthrough_deliver(
        &mut self,
        aps_indication: &apsde::DataIndication<'_>,
        mac_indication: &McpsDataIndication,
        nwk_source: ShortAddress,
        nwk_secured: bool,
    ) -> bool {
        if is_host_endpoint(aps_indication.dst_endpoint)
            && aps_indication.dst_addr_mode != ApsAddressMode::Group
            && aps_indication.payload.len() > max_asdu()
        {
            let aps = self.bdb.zdo_mut().aps_mut();
            aps.abort_data_persistence();
            aps.discard_pending_aps_ack();
            return true;
        }
        self.send_pending_aps_ack_if_ready().await;
        self.host_passthrough_capture(aps_indication, mac_indication, nwk_source, nwk_secured)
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
        let descriptor = SimpleDescriptor::new(
            device_id,
            device_version,
            endpoint,
            Vec::from_slice(input_clusters).ok().ok_or(HostEndpointError::TooManyClusters)?,
            Vec::from_slice(output_clusters).ok().ok_or(HostEndpointError::TooManyClusters)?,
            profile_id,
        );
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

/// The records the queue must have free before the APS layer processes
/// `aps_frame`, with its APS counter: `None` unless it is an acknowledged
/// unicast data frame for an endpoint the host receives; one record for a
/// whole frame, [`MAX_HOST_PIECES`] for a block of a fragmented
/// transaction (it may complete one).
fn records_needed(aps_frame: &[u8]) -> Option<(usize, u8)> {
    let (header, _) = ApsHeader::parse(aps_frame)?;
    let control = header.frame_control;
    let acknowledged_unicast_data = control.frame_type() == u8::from(ApsFrameType::Data)
        && control.delivery_mode() == u8::from(ApsDeliveryMode::Unicast)
        && control.ack_request();
    let dst_ep = header.dst_endpoint.filter(|_| acknowledged_unicast_data)?;
    // The Green Power endpoint is the runtime's, except for what a host
    // sink receives (`green-power-ncp`).
    if dst_ep == GP_ENDPOINT && !cfg!(feature = "green-power-ncp") {
        return None;
    }
    let fragmented = header.extended_header.is_some_and(|extended| extended.fragmentation != FRAG_NONE);
    Some((if fragmented { MAX_HOST_PIECES } else { 1 }, header.aps_counter))
}

/// The longest ASDU the host takes.
#[inline]
#[must_use = "the limit is only read"]
pub fn max_asdu() -> usize { with(|cs| STATE.borrow_ref(cs).max_asdu) }

/// Set the longest ASDU the host link can hand to its host.
///
/// At most a reassembled fragmented transaction ([`APS_MAX_FRAGMENTED_ASDU`],
/// the default). Longer ASDUs are never queued, and an acknowledged one is not
/// acknowledged (`ZigbeeDevice::host_passthrough_deliver`).
#[inline]
pub fn set_max_asdu(len: usize) { with(|cs| STATE.borrow_ref_mut(cs).max_asdu = len.min(APS_MAX_FRAGMENTED_ASDU)) }

/// Records the queue can take now.
#[inline]
#[must_use = "the room is only read"]
pub fn free_records() -> usize {
    let free = with(|cs| HOST_QUEUE_LEN.saturating_sub(STATE.borrow_ref(cs).queue.len()));
    #[cfg(test)]
    if let Some(room) = tests::ROOM.with(Cell::get) {
        return free.min(room);
    }
    free
}

/// Indications dropped since the last call (queue full or ASDU too long).
#[inline]
#[must_use = "the count is reset"]
pub fn take_dropped() -> u32 { with(|cs| mem::take(&mut STATE.borrow_ref_mut(cs).dropped)) }

/// Whether an acknowledged frame that needs `records` queue records may be
/// acknowledged: there is room for it, or it is the retry of a delivered
/// transaction (`known_duplicate`, asked only for a frame of one record),
/// which the APS layer acknowledges again and drops. A refusal is counted
/// ([`take_refused`]).
fn admit(records: usize, known_duplicate: impl FnOnce() -> bool) -> bool {
    // A retry of a delivered transaction is acknowledged and dropped.
    let admitted = records == 1 && known_duplicate() || free_records() >= records;
    if !admitted {
        with(|cs| {
            let mut state = STATE.borrow_ref_mut(cs);
            state.refused = state.refused.saturating_add(1);
        });
    }
    admitted
}

/// Acknowledged frames left unacknowledged for lack of room since the last
/// call ([`ZigbeeDevice::host_passthrough_admits`]); each arrival counts,
/// a sender's retry too.
#[inline]
#[must_use = "the count is reset"]
pub fn take_refused() -> u32 { with(|cs| mem::take(&mut STATE.borrow_ref_mut(cs).refused)) }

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
    indication: &apsde::DataIndication<'_>,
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

/// Queue a copy of `indication` for the host, in [`HostFragment`] pieces
/// when its ASDU is longer than [`MAX_HOST_ASDU`]. A queue without room for
/// every piece, or an ASDU longer than the host takes ([`max_asdu`]), drops
/// it and counts the drop.
pub(crate) fn copy(
    indication: &apsde::DataIndication<'_>,
    mac_source: &MacAddress,
    rssi: i8,
    nwk_secured: bool,
    aps_security: ApsRxSecurity,
    src_ieee: Option<IeeeAddress>,
) {
    let dst_ep = indication.dst_endpoint;
    let (dst_mode, dst) = match (indication.dst_addr_mode, indication.dst_address) {
        (ApsAddressMode::Group, ApsAddress::Group(group)) => (DST_MODE_GROUP, group),
        (_, ApsAddress::Short(address)) if address.get() >= 0xFFF8 => (DST_MODE_BROADCAST, address.get()),
        (_, ApsAddress::Short(address)) => (DST_MODE_UNICAST, address.get()),
        _ => (DST_MODE_UNICAST, 0x0000),
    };
    let src_nwk = match indication.src_address {
        ApsAddress::Short(address) => address.get(),
        ApsAddress::Extended(_) | ApsAddress::Group(_) | _ => NO_SHORT_ADDRESS,
    };
    let last_hop_nwk = if let MacAddress::Short(_, address) = *mac_source { address.get() } else { NO_SHORT_ADDRESS };
    // The ZDO server answers requests (cluster < 0x8000) addressed to it.
    let handled_by_ncp = dst_ep == 0 && indication.cluster_id < 0x8000 && dst_mode == DST_MODE_UNICAST;
    let pieces = indication.payload.chunks(MAX_HOST_ASDU);
    let count = pieces.len().max(1);
    let key_source = u8::from(aps_security.key_source);
    let template = HostIndication {
        aps_counter: indication.aps_counter,
        aps_secured: aps_security.aps_secured,
        asdu: Vec::new(),
        cluster: indication.cluster_id,
        dst,
        dst_ep,
        dst_mode,
        fragment: None,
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
        let room = HOST_QUEUE_LEN.saturating_sub(state.queue.len());
        let fits = u8::try_from(count)
            .ok()
            .filter(|_| count <= MAX_HOST_PIECES && count <= room && indication.payload.len() <= state.max_asdu);
        let Some(total) = fits else {
            state.dropped = state.dropped.saturating_add(1);
            return;
        };
        if indication.payload.is_empty() {
            // Room for the record was checked above.
            state.queue.push_back(template).unwrap_or(());
            return;
        }
        for (piece, index) in pieces.zip(0_u8..) {
            let mut record = template.clone();
            // `chunks(MAX_HOST_ASDU)`: every piece fits a record.
            record.asdu.extend_from_slice(piece).unwrap_or(());
            record.fragment = (total > 1).then_some(HostFragment { count: total, index });
            // Room for every piece was checked above.
            state.queue.push_back(record).unwrap_or(());
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        APS_MAX_FRAGMENTED_ASDU,
        HOST_QUEUE_LEN,
        HostFragment,
        MAX_HOST_ASDU,
        MAX_HOST_PIECES,
        admit,
        capture,
        clear,
        free_records,
        max_asdu,
        records_needed,
        set_max_asdu,
        take,
        take_dropped,
        take_refused,
    };
    use core::{array, cell::Cell};
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use zigbee_aps::{
        ApsAddress,
        ApsAddressMode,
        ApsRxKeySource,
        ApsRxSecurity,
        apsde,
        frames::{
            ApsDeliveryMode,
            ApsExtendedHeader,
            ApsFrameControl,
            ApsFrameType,
            ApsHeader,
            FRAG_FIRST,
            FRAG_SUBSEQUENT,
        },
    };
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

    std::thread_local! {
        /// At most this many free records, for this thread's frames: a full
        /// queue without filling the process-wide one.
        pub static ROOM: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// Held by every test that reads the process-wide queue.
    static QUEUE: Mutex<()> = Mutex::new(());

    /// The process-wide queue, for this test alone.
    pub fn own_queue() -> MutexGuard<'static, ()> { QUEUE.lock().unwrap_or_else(PoisonError::into_inner) }

    /// A unicast indication for `dst_ep` from 0x1234.
    fn indication(dst_ep: u8, cluster: u16, payload: &[u8]) -> apsde::DataIndication<'_> {
        apsde::DataIndication::new(
            ApsAddressMode::Short,
            ApsAddress::Short(ShortAddress::new(0x0000)),
            dst_ep,
            ApsAddressMode::Short,
            ApsAddress::Short(ShortAddress::new(0x1234)),
            1,
            payload,
        )
        .with_profile_id(0x0104)
        .with_cluster_id(cluster)
        .with_aps_counter(7)
        .with_security_status(true)
        .with_lqi(200)
    }

    // One test owns the process-wide queue.
    #[test]
    fn host_endpoints_are_consumed_zdo_is_copied_and_gp_is_left_alone() {
        let _queue = own_queue();
        clear();
        // Drops another test's frames may have counted.
        let _earlier_drops = take_dropped();
        let hop = MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x5678));
        let plain = ApsRxSecurity::default();
        let secured = ApsRxSecurity::new(true, ApsRxKeySource::UniqueTrustCenter);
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

    /// An ASDU longer than one record (a reassembled fragmented transaction)
    /// is queued as consecutive pieces with the same metadata, all or none.
    #[test]
    fn a_long_asdu_is_queued_in_pieces_all_or_none() {
        let _queue = own_queue();
        clear();
        let _earlier_drops = take_dropped();
        let hop = MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x5678));
        let plain = ApsRxSecurity::default();
        let long: [u8; 200] = array::from_fn(|index| index.to_le_bytes()[0]);
        assert!(capture(&indication(1, 0x0B04, &long), &hop, -50, true, plain, None));
        let first = assert_some!(take());
        let second = assert_some!(take());
        assert_eq!(take(), None);
        assert_eq!(first.fragment, Some(HostFragment { count: 2, index: 0 }));
        assert_eq!(second.fragment, Some(HostFragment { count: 2, index: 1 }));
        assert_eq!(first.asdu.len(), MAX_HOST_ASDU);
        let mut joined = first.asdu.to_vec();
        joined.extend_from_slice(&second.asdu);

        assert_eq!(joined.as_slice(), long.as_slice(), "the pieces join to the ASDU");
        assert_eq!(
            (first.aps_counter, first.cluster, first.src_nwk, first.dst_ep, first.lqi),
            (second.aps_counter, second.cluster, second.src_nwk, second.dst_ep, second.lqi),
            "every piece carries the transaction's metadata"
        );

        // The longest reassembled ASDU (256 bytes) takes MAX_HOST_PIECES.
        assert!(capture(&indication(1, 0x0B04, &[0x77; 256]), &hop, -50, true, plain, None));
        for index in 0..MAX_HOST_PIECES {
            let piece = assert_some!(take());
            assert_eq!(piece.fragment.map(|fragment| usize::from(fragment.index)), Some(index));
        }
        assert_eq!(take(), None);
        assert_eq!(take_dropped(), 0);

        // An ASDU of one record is whole; an empty ASDU is one record.
        assert!(capture(&indication(1, 0x0006, &[0x01; MAX_HOST_ASDU]), &hop, -50, true, plain, None));
        assert!(capture(&indication(1, 0x0006, &[]), &hop, -50, true, plain, None));
        assert_eq!(assert_some!(take()).fragment, None);
        let empty = assert_some!(take());
        assert_eq!((empty.fragment, empty.asdu.len()), (None, 0));

        // One free record: the two pieces are refused together.
        for _ in 1..HOST_QUEUE_LEN {
            capture(&indication(1, 0x0006, &[0]), &hop, -50, true, plain, None);
        }
        assert_eq!(free_records(), 1);
        assert!(capture(&indication(1, 0x0B04, &long), &hop, -50, true, plain, None));
        assert_eq!(take_dropped(), 1, "no piece was queued");
        assert_eq!(free_records(), 1);
        clear();
    }

    /// An acknowledged frame the queue has no room for is refused and
    /// counted, each arrival again; a retry of a delivered transaction and a
    /// frame with room are admitted and not counted.
    #[test]
    fn refused_acknowledged_frames_are_counted() {
        let _queue = own_queue();
        clear();
        ROOM.with(|room| room.set(Some(1)));
        let _earlier = take_refused();
        assert!(admit(1, || false), "one record fits");
        assert!(!admit(2, || true), "two records do not, duplicate or not");
        assert!(!admit(2, || false));
        ROOM.with(|room| room.set(Some(0)));
        assert!(admit(1, || true), "a delivered transaction's retry is acknowledged again");
        assert!(!admit(1, || false));
        ROOM.with(|room| room.set(None));
        assert_eq!(take_refused(), 3);
        assert_eq!(take_refused(), 0, "taking the count clears it");
    }

    /// The room a test sets limits what the queue reports free, never more
    /// than it has.
    #[test]
    fn a_test_room_limits_the_free_records() {
        let _queue = own_queue();
        clear();
        ROOM.with(|room| room.set(Some(0)));
        assert_eq!(free_records(), 0);
        ROOM.with(|room| room.set(Some(HOST_QUEUE_LEN + 5)));
        assert_eq!(free_records(), HOST_QUEUE_LEN);
        ROOM.with(|room| room.set(None));
        assert_eq!(free_records(), HOST_QUEUE_LEN);
    }

    /// An APS header: `frame_type`, `delivery`, the ACK request, endpoint
    /// `dst_ep` and an optional fragmentation sub-field.
    fn aps_header(
        frame_type: ApsFrameType,
        delivery: ApsDeliveryMode,
        ack: bool,
        dst_ep: u8,
        fragmentation: Option<u8>,
    ) -> ([u8; 16], usize) {
        let extended = fragmentation.map(|kind| ApsExtendedHeader::new(None, 1, kind));
        let header = ApsHeader::new(
            ApsFrameControl::new()
                .with_frame_type(u8::from(frame_type))
                .with_delivery_mode(u8::from(delivery))
                .with_ack_request(ack)
                .with_extended_header(extended.is_some()),
            0x5C,
        )
        .with_dst_endpoint((delivery != ApsDeliveryMode::Group).then_some(dst_ep))
        .with_group_address((delivery == ApsDeliveryMode::Group).then_some(0x1234))
        .with_cluster_id(Some(0x0006))
        .with_profile_id(Some(0x0104))
        .with_src_endpoint(Some(1))
        .with_extended_header(extended);
        let mut bytes = [0_u8; 16];
        let len = header.serialize(&mut bytes);
        (bytes, len)
    }

    /// Only an acknowledged unicast data frame for the host needs room
    /// before APS processing: one record, or every piece for a block of a
    /// fragmented transaction.
    #[test]
    fn only_acknowledged_unicast_data_for_the_host_needs_room() {
        let needed = |frame_type, delivery, ack, dst_ep, fragmentation| {
            let (bytes, len) = aps_header(frame_type, delivery, ack, dst_ep, fragmentation);
            records_needed(bytes.get(..len).unwrap_or_default())
        };
        let (data, unicast) = (ApsFrameType::Data, ApsDeliveryMode::Unicast);
        assert_eq!(needed(data, unicast, true, 1, None), Some((1, 0x5C)));
        assert_eq!(needed(data, unicast, true, 0, None), Some((1, 0x5C)), "ZDO frames are copied too");
        assert_eq!(needed(data, unicast, true, 1, Some(FRAG_FIRST)), Some((MAX_HOST_PIECES, 0x5C)));
        assert_eq!(needed(data, unicast, true, 1, Some(FRAG_SUBSEQUENT)), Some((MAX_HOST_PIECES, 0x5C)));
        assert_eq!(needed(data, unicast, false, 1, None), None, "no acknowledgement to hold back");
        assert_eq!(needed(data, ApsDeliveryMode::Broadcast, false, 0xFF, None), None);
        assert_eq!(needed(data, ApsDeliveryMode::Group, false, 0, None), None);
        assert_eq!(needed(ApsFrameType::Command, unicast, true, 0, None), None);
        assert_eq!(
            needed(data, unicast, true, 242, None).is_some(),
            cfg!(feature = "green-power-ncp"),
            "the Green Power endpoint is the host's only for a host sink"
        );
        assert_eq!(records_needed(&[]), None);
    }

    /// An ASDU longer than the host takes is never queued, whole or in
    /// pieces; the limit never exceeds a reassembled transaction.
    #[test]
    fn the_host_limit_drops_longer_asdus() {
        let _queue = own_queue();
        clear();
        let _earlier_drops = take_dropped();
        let hop = MacAddress::Short(PanId::new(0x1A62), ShortAddress::new(0x5678));
        let plain = ApsRxSecurity::default();
        set_max_asdu(184);
        assert_eq!(max_asdu(), 184);
        assert!(capture(&indication(1, 0x0B04, &[0x33; 185]), &hop, -50, true, plain, None));
        assert_eq!(take(), None);
        assert_eq!(take_dropped(), 1);
        assert!(capture(&indication(1, 0x0B04, &[0x33; 184]), &hop, -50, true, plain, None));
        assert_eq!(assert_some!(take()).fragment, Some(HostFragment { count: 2, index: 0 }));
        assert_eq!(assert_some!(take()).asdu.len(), 184 - MAX_HOST_ASDU);
        set_max_asdu(usize::MAX);
        assert_eq!(max_asdu(), APS_MAX_FRAGMENTED_ASDU);
        clear();
    }
}
