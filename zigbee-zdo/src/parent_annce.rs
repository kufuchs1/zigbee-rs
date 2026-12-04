//! R22 Parent Announce (ZDP clusters `Parent_annce` 0x001F and
//! `Parent_annce_rsp` 0x801F).
//!
//! `Parent_annce` is a **ZDP** (Zigbee Device Profile) primitive carried over
//! APS on endpoint 0, not a NWK-layer command. A router/coordinator that has
//! rebooted and is joined and authenticated broadcasts the IEEE addresses of
//! the **end-device** children it parents, so that any *former* parent of a
//! child that has since moved prunes its stale entry. A recipient that is
//! actively parenting one of the announced children replies with
//! `Parent_annce_rsp` listing those children, and the announcer then
//! relinquishes them.
//!
//! Only routers and coordinators have a child table, so end devices never send
//! it and never act on it (the receive path is gated on `can_route()`).
//!
//! # Exact R22 §2.4.3.1.12 / §2.4.4.2.22 behaviour implemented here
//!
//! - The broadcast destination is **0xFFFC** (all routers and the coordinator),
//!   not the 0xFFFD `RxOnWhenIdle` broadcast used by `Device_annce`.
//! - Only neighbour table entries whose Device Type is `ZigBee` End Device
//!   (0x02) are announced or reconciled; a router child is never touched.
//! - Each broadcast is preceded by `apsParentAnnounceTimer` =
//!   `apsParentAnnounceBaseTimer` (10 s) + a random value in
//!   `0..=apsParentAnnounceJitterMax` (10 s). A child table that needs more
//!   than one message re-arms a fresh jittered timer before **each** additional
//!   message.
//! - Receiving a broadcast `Parent_annce` while this device's own timer is
//!   running re-calculates and restarts that timer. This is the storm/loop
//!   guard: several routers rebooting together spread their broadcasts out
//!   instead of answering each other immediately.
//! - A keepalive received from an end device before an outstanding additional
//!   message has been sent removes that child from the message.
//! - A message constructed with `NumberOfChildren == 0` is discarded, never
//!   sent — including the response, which is unicast and needs no jitter.

// `Parent_annce_rsp` is only ever *built* by a device with a child table.
#[cfg(feature = "router")] use crate::ZdpStatus;
use crate::{
    BROADCAST_ROUTERS,
    PARENT_ANNCE,
    PARENT_ANNCE_RSP,
    ZdoError,
    ZdoLayer,
    codec::{Reader, Writer},
};
use zigbee_aps::apsde::APS_MAX_PAYLOAD;
use zigbee_mac::MacDriver;
use zigbee_nwk::neighbor::MAX_NEIGHBORS;
#[cfg(feature = "router")]
use zigbee_nwk::routing::routing_random_sample;
use zigbee_types::{IeeeAddress, ShortAddress};

/// Size of one IEEE address in a child list.
const IEEE_LEN: usize = size_of::<IeeeAddress>();

/// Largest child list carried in one Parent Announce / Response.
///
/// The response has the larger fixed overhead:
/// `TSN(1) + Status(1) + Count(1) + IEEE[8] * N`. Keeping that whole payload
/// within [`zigbee_aps::apsde::APS_MAX_PAYLOAD`] also keeps the request within
/// the same bound. Larger child tables are split across multiple broadcasts.
pub const MAX_PARENT_ANNCE_CHILDREN: usize = (APS_MAX_PAYLOAD - 3).div_euclid(IEEE_LEN);

/// How long a broadcast Parent Announce accepts responses from any number of
/// current parents.
///
/// The entry stays open after the first response because one announced chunk
/// can contain children that moved to different parents.
pub const PARENT_ANNCE_RESPONSE_WINDOW_SECS: u16 = 5;

/// `apsParentAnnounceBaseTimer` (R22 Table 2-23) — the base delay, in seconds,
/// before each broadcast Parent Announce is sent.
pub const APS_PARENT_ANNOUNCE_BASE_TIMER_SECS: u16 = 10;

/// `apsParentAnnounceJitterMax` (R22 Table 2-23) — the maximum jitter, in
/// seconds, added to the base timer before each broadcast.
pub const APS_PARENT_ANNOUNCE_JITTER_MAX_SECS: u16 = 10;

/// The number of distinct jitter values, `0..=apsParentAnnounceJitterMax`.
#[cfg(feature = "router")]
const PARENT_ANNOUNCE_JITTER_SPAN: u32 = APS_PARENT_ANNOUNCE_JITTER_MAX_SECS.widen::<u32>() + 1;

/// A bounded list of child IEEE addresses decoded from a Parent Announce.
pub type ChildList = heapless::Vec<IeeeAddress, MAX_PARENT_ANNCE_CHILDREN>;

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the ZDO layer's services live in one module each (`Device_annce`, ZDP dispatcher, `Parent_annce`, host endpoints)"
)]
impl<M: MacDriver> ZdoLayer<M> {
    /// Whether a `Parent_annce_rsp` with `tsn` answers a broadcast this
    /// device is still collecting responses to.
    #[cfg(feature = "router")]
    fn accepts_parent_annce_rsp(&self, tsn: u8) -> bool {
        self.pending_responses.iter().any(|slot| {
            slot.active && slot.rsp_cluster == PARENT_ANNCE_RSP && slot.tsn == tsn && slot.remaining_secs > 0
        })
    }

    #[cfg(feature = "router")]
    /// Stop `apsParentAnnounceTimer` and drop every outstanding announcement
    /// obligation.
    ///
    /// Used when the child table stops being authoritative — a leave, factory
    /// reset or fresh commissioning — so a stale announcement can never be
    /// broadcast for a network this device is no longer part of.
    #[inline]
    pub fn cancel_parent_annce(&mut self) {
        self.parent_annce_timer_secs = 0;
        self.parent_annce_sequence_active = false;
        self.nwk_mut().clear_parent_annce_pending();
    }

    /// Close every Parent Announce response collection window.
    fn clear_pending_parent_annce(&mut self) {
        for slot in &mut self.pending_responses {
            if slot.active && slot.rsp_cluster == PARENT_ANNCE_RSP {
                slot.release();
                slot.payload.clear();
            }
        }
    }

    #[cfg(feature = "router")]
    /// `apsParentAnnounceBaseTimer + random(0..=apsParentAnnounceJitterMax)`.
    ///
    /// The sample comes from the same bounded xorshift the NWK layer uses for
    /// its R22 broadcast jitter, seeded from the platform monotonic clock, so
    /// no allocation, floating point or external RNG enters this path.
    fn next_parent_annce_timer(&self) -> u16 {
        let sample = routing_random_sample(self.nwk().mac().monotonic_micros());
        // Below `PARENT_ANNOUNCE_JITTER_SPAN`, so it fits 16 bits.
        let jitter: u16 = sample.rem_euclid(PARENT_ANNOUNCE_JITTER_SPAN).truncate();
        APS_PARENT_ANNOUNCE_BASE_TIMER_SECS.saturating_add(jitter)
    }

    #[cfg(feature = "router")]
    /// Current value of `apsParentAnnounceTimer`, in seconds (`0` = stopped).
    #[inline]
    pub const fn parent_annce_timer_secs(&self) -> u16 { self.parent_annce_timer_secs }

    /// Handle an incoming `Parent_annce` (called by the handler).
    ///
    /// Applies the announcement to the end-device child table and, if this
    /// device is keeping any announced child alive, unicasts a
    /// `Parent_annce_rsp` back to the announcer so it prunes its stale copy.
    /// Gated on `can_route()`, so an end device drops it with no further
    /// processing, as R22 requires.
    ///
    /// The dispatcher admits only the normative secured `0xFFFC` broadcast.
    /// If this device's own `apsParentAnnounceTimer` is non-zero, receipt
    /// re-calculates it and restarts the countdown before processing.
    ///
    /// # Errors
    ///
    /// [`ZdoError::InvalidLength`] for a malformed child list, otherwise the
    /// APS layer's error when a response cannot be sent.
    #[cfg(feature = "router")]
    pub(crate) async fn process_parent_annce(
        &mut self,
        announcer: ShortAddress,
        request_tsn: u8,
        payload: &[u8],
    ) -> Result<(), ZdoError> {
        if !self.nwk().can_route() {
            return Ok(());
        }
        if self.parent_annce_timer_secs != 0 {
            self.parent_annce_timer_secs = self.next_parent_annce_timer();
        }
        let Some(children) = parse_child_list(payload) else {
            return Err(ZdoError::InvalidLength);
        };
        let outcome = self.nwk_mut().apply_parent_annce(&children);
        if outcome.kept.is_empty() {
            // NumberOfChildren == 0: discard the response, send nothing.
            return Ok(());
        }
        // The response is unicast, so R22 requires no jitter between chunks.
        for chunk in outcome.kept.chunks(MAX_PARENT_ANNCE_CHILDREN) {
            let mut frame = [0_u8; 1 + 1 + 1 + MAX_PARENT_ANNCE_CHILDREN * IEEE_LEN];
            let mut writer = Writer::new(&mut frame);
            writer.byte(request_tsn)?;
            let body_len = serialize_parent_annce_rsp(ZdpStatus::Success.into(), chunk, writer.tail())?;
            writer.skip(body_len)?;
            self.send_zdp_unicast(announcer, PARENT_ANNCE_RSP, writer.into_written()).await?;
        }
        Ok(())
    }

    /// Handle an incoming `Parent_annce_rsp` (called by the handler).
    ///
    /// The responder is actively parenting the listed children, so this device
    /// relinquishes its stale records for them.
    #[cfg(feature = "router")]
    pub(crate) fn process_parent_annce_rsp(&mut self, response_tsn: u8, payload: &[u8]) {
        if !self.nwk().can_route() {
            return;
        }
        let Some((status, children)) = parse_parent_annce_rsp(payload) else {
            return;
        };
        if status != u8::from(ZdpStatus::Success) || !self.accepts_parent_annce_rsp(response_tsn) {
            return;
        }
        let dropped = self.nwk_mut().remove_children_by_ieee(&children);
        if !dropped.is_empty() {
            log::info!("[ZDO] Parent_annce_rsp: relinquished {} moved children", dropped.len());
        }
    }

    /// Register a broadcast Parent Announce with `tsn`, open for responses
    /// for [`PARENT_ANNCE_RESPONSE_WINDOW_SECS`].
    ///
    /// # Errors
    ///
    /// [`ZdoError::TableFull`] when every pending slot is taken.
    fn register_pending_parent_annce(&mut self, tsn: u8) -> Result<usize, ZdoError> {
        let slot = self.register_pending(tsn, PARENT_ANNCE_RSP, ShortAddress::BROADCAST).ok_or(ZdoError::TableFull)?;
        if let Some(pending) = self.pending_responses.get_mut(slot) {
            pending.remaining_secs = PARENT_ANNCE_RESPONSE_WINDOW_SECS;
        }
        Ok(slot)
    }

    #[cfg(feature = "router")]
    /// Schedule a R22 Parent Announce.
    ///
    /// Called when the two generating conditions of R22 §2.4.3.1.12 hold: the
    /// router/coordinator has rebooted, and it is joined and authenticated.
    /// Starts (or restarts) `apsParentAnnounceTimer`; the child list is built
    /// when that timer expires, not now, so a child admitted during the delay
    /// is included and one that leaves is not.
    ///
    /// A no-op on a device that cannot route.
    #[inline]
    pub fn schedule_parent_annce(&mut self) {
        if !self.nwk().can_route() {
            return;
        }
        // A fresh announcement supersedes any half-finished earlier sequence.
        self.nwk_mut().clear_parent_annce_pending();
        self.parent_annce_sequence_active = false;
        self.parent_annce_timer_secs = self.next_parent_annce_timer();
        log::info!("[ZDO] Parent_annce scheduled in {}s (apsParentAnnounceTimer)", self.parent_annce_timer_secs);
    }

    #[cfg(feature = "router")]
    /// Broadcast one due `Parent_annce` message.
    ///
    /// On the first expiry after [`schedule_parent_annce`](Self::schedule_parent_annce)
    /// this performs the R22 "construct the message" step — every end-device
    /// child is marked, explicitly without considering Keepalive Received —
    /// and then sends the first chunk. Each later call sends one further
    /// chunk. If children remain afterwards, a fresh jittered
    /// `apsParentAnnounceTimer` is armed for the next message.
    ///
    /// A constructed message with `NumberOfChildren == 0` is discarded and
    /// nothing is transmitted.
    ///
    /// # Errors
    ///
    /// [`ZdoError::TableFull`] when no pending slot is free for the
    /// broadcast, otherwise the APS layer's error when it cannot be sent.
    #[inline]
    pub async fn send_due_parent_annce(&mut self) -> Result<(), ZdoError> {
        if !self.nwk().can_route() {
            return Ok(());
        }
        if self.parent_annce_sequence_active {
            if !self.nwk().has_parent_annce_pending() {
                // Every remaining child kept alive before its outstanding
                // chunk. This ends the existing sequence; it must not
                // construct a new one from the full child table and start
                // broadcasting forever.
                self.parent_annce_sequence_active = false;
                return Ok(());
            }
        } else {
            self.parent_annce_sequence_active = true;
            if self.nwk_mut().mark_parent_annce_pending() == 0 {
                // Constructed with NumberOfChildren == 0 — discard, do not
                // send.
                self.parent_annce_sequence_active = false;
                return Ok(());
            }
        }
        let chunk = self.nwk_mut().take_parent_annce_chunk::<MAX_PARENT_ANNCE_CHILDREN>();
        if chunk.is_empty() {
            self.parent_annce_sequence_active = false;
            return Ok(());
        }
        self.send_parent_annce_children(&chunk).await?;
        if self.nwk().has_parent_annce_pending() {
            // R22: each additional message needs its own jittered timer.
            self.parent_annce_timer_secs = self.next_parent_annce_timer();
        } else {
            self.parent_annce_sequence_active = false;
        }
        Ok(())
    }

    /// Broadcast a `Parent_annce` listing this parent's end-device children
    /// immediately, bypassing `apsParentAnnounceTimer`.
    ///
    /// Retained for tests and for a product that has to force reconciliation
    /// (for example straight after a manual child-table restore in a lab
    /// binary). Normal operation goes through `schedule_parent_annce`, which
    /// is the jittered, normative path.
    ///
    /// A no-op (returns `Ok`) on a device that cannot route, so an end-device
    /// build never emits it.
    ///
    /// # Errors
    ///
    /// [`ZdoError::TableFull`] when no pending slot is free for a broadcast,
    /// otherwise the APS layer's error when one cannot be sent.
    #[inline]
    pub async fn send_parent_annce(&mut self) -> Result<(), ZdoError> {
        if !self.nwk().can_route() {
            return Ok(());
        }
        let children = self.nwk().authenticated_child_ieees::<MAX_NEIGHBORS>();
        self.send_parent_annce_children(&children).await
    }

    /// Broadcast `children` in as many `Parent_annce` messages as they need,
    /// each a ZDP transaction of its own.
    ///
    /// # Errors
    ///
    /// [`ZdoError::TableFull`] when no pending slot is free for a broadcast,
    /// otherwise the APS layer's error when one cannot be sent.
    async fn send_parent_annce_children(&mut self, children: &[IeeeAddress]) -> Result<(), ZdoError> {
        self.clear_pending_parent_annce();
        // Nothing to announce means nothing to reconcile.
        if children.is_empty() {
            return Ok(());
        }
        log::info!(
            "[ZDO] Parent_annce for {} children in {} frame(s)",
            children.len(),
            children.len().div_ceil(MAX_PARENT_ANNCE_CHILDREN)
        );
        for chunk in children.chunks(MAX_PARENT_ANNCE_CHILDREN) {
            let mut frame = [0_u8; 1 + 1 + MAX_PARENT_ANNCE_CHILDREN * IEEE_LEN];
            let mut writer = Writer::new(&mut frame);
            let tsn = self.next_seq();
            writer.byte(tsn)?;
            let list_len = serialize_child_list(chunk, writer.tail())?;
            writer.skip(list_len)?;
            let pending = self.register_pending_parent_annce(tsn)?;
            if let Err(error) = self.send_zdp_broadcast_to(BROADCAST_ROUTERS, PARENT_ANNCE, writer.into_written()).await
            {
                self.cancel_pending(pending);
                return Err(error);
            }
        }
        Ok(())
    }

    #[cfg(feature = "router")]
    /// Age `apsParentAnnounceTimer` and report whether a broadcast is now due.
    ///
    /// Returns `true` exactly on the tick the timer reaches zero, so the
    /// caller sends one message and lets the send path re-arm the timer if
    /// more children remain.
    #[inline]
    pub const fn tick_parent_annce_timer(&mut self, elapsed_secs: u16) -> bool {
        if self.parent_annce_timer_secs == 0 {
            return false;
        }
        self.parent_annce_timer_secs = self.parent_annce_timer_secs.saturating_sub(elapsed_secs);
        self.parent_annce_timer_secs == 0
    }

    /// Age the one-to-many Parent Announce response collection windows.
    ///
    /// Unlike ordinary ZDP requests, a broadcast announcement can receive
    /// several valid responses with the same TSN. Entries therefore remain
    /// open until this timeout expires rather than closing on the first reply.
    #[inline]
    pub fn tick_parent_annce_transactions(&mut self, elapsed_secs: u16) {
        for slot in &mut self.pending_responses {
            if !slot.active || slot.rsp_cluster != PARENT_ANNCE_RSP {
                continue;
            }
            slot.remaining_secs = slot.remaining_secs.saturating_sub(elapsed_secs);
            if slot.remaining_secs == 0 {
                slot.release();
                slot.payload.clear();
            }
        }
    }
}

/// Parse a `NumberOfChildren(1) || IEEE[8]*N` child list.
///
/// Rejects a declared count above [`MAX_PARENT_ANNCE_CHILDREN`] or a payload
/// too short for the declared count. Trailing bytes are ignored so a future
/// revision that appends fields still decodes.
#[must_use = "the list is only decoded"]
#[inline]
pub fn parse_child_list(data: &[u8]) -> Option<ChildList> {
    let mut reader = Reader::new(data);
    let count = usize::from(reader.byte().ok()?);
    if count > MAX_PARENT_ANNCE_CHILDREN {
        return None;
    }
    let list = reader.take(count.checked_mul(IEEE_LEN)?).ok()?;
    Some(list.as_chunks::<IEEE_LEN>().0.iter().copied().collect())
}

/// Parse a `Parent_annce_rsp` into `(status, child list)`.
#[must_use = "the response is only decoded"]
#[inline]
pub fn parse_parent_annce_rsp(data: &[u8]) -> Option<(u8, ChildList)> {
    let (&status, list) = data.split_first()?;
    Some((status, parse_child_list(list)?))
}

/// Serialize a `NumberOfChildren(1) || IEEE[8]*N` child list, returning the
/// encoded length.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] for more than [`MAX_PARENT_ANNCE_CHILDREN`]
/// children, [`ZdoError::BufferTooSmall`] when the list does not fit `buf`.
#[inline]
pub fn serialize_child_list(children: &[IeeeAddress], buf: &mut [u8]) -> Result<usize, ZdoError> {
    if children.len() > MAX_PARENT_ANNCE_CHILDREN {
        return Err(ZdoError::InvalidLength);
    }
    if buf.len() < children.len().saturating_mul(IEEE_LEN).saturating_add(1) {
        return Err(ZdoError::BufferTooSmall);
    }
    let mut writer = Writer::new(buf);
    // At most `MAX_PARENT_ANNCE_CHILDREN`, so the count fits its byte.
    writer.byte(children.len().truncate())?;
    for ieee in children {
        writer.put(ieee)?;
    }
    Ok(writer.len())
}

/// Serialize a `Parent_annce_rsp`: `Status(1) || NumberOfChildren(1) ||
/// IEEE[8]*N`.
///
/// # Errors
///
/// [`ZdoError::InvalidLength`] for more than [`MAX_PARENT_ANNCE_CHILDREN`]
/// children, [`ZdoError::BufferTooSmall`] when the response does not fit
/// `buf`.
#[inline]
pub fn serialize_parent_annce_rsp(status: u8, children: &[IeeeAddress], buf: &mut [u8]) -> Result<usize, ZdoError> {
    let mut writer = Writer::new(buf);
    writer.byte(status)?;
    let list_len = serialize_child_list(children, writer.tail())?;
    writer.skip(list_len)?;
    Ok(writer.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ZdpStatus;
    use alloc::vec::Vec;
    use core::{
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use zigbee_aps::{ApsLayer, frames::ApsHeader};
    use zigbee_mac::mock::{self, TxRecord};
    #[cfg(feature = "router")]
    use zigbee_nwk::frames::ED_TIMEOUT_ENUM_DEFAULT;
    use zigbee_nwk::{DeviceType, NwkLayer, frames::NwkHeader};
    #[cfg(feature = "router")]
    use zigbee_types::MacAddress;
    use zigbee_types::PanId;

    const CHILD_A: IeeeAddress = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    const CHILD_B: IeeeAddress = [0xAA; 8];

    /// Drive `future` to completion with a waker that does nothing: the
    /// mock MAC never leaves a future pending on a real event.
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
        }
    }

    fn router_zdo() -> ZdoLayer<mock::Mac> {
        let mac = mock::Mac::new([0x10; 8]);
        let mut zdo = ZdoLayer::new(ApsLayer::new(NwkLayer::new(mac, DeviceType::Router)));
        let nwk = zdo.nwk_mut();
        nwk.set_joined(true);
        nwk.nib_mut().pan_id = PanId::new(0x1234);
        nwk.nib_mut().network_address = ShortAddress::new(0x3344);
        zdo
    }

    /// The IEEE address `[index, 0, …]`.
    fn indexed_ieee(index: u8) -> IeeeAddress {
        let mut ieee = [0_u8; 8];
        ieee[0] = index;
        ieee
    }

    /// The payloads of the `Parent_annce` frames a node sent.
    fn sent_parent_annce_payloads(zdo: &ZdoLayer<mock::Mac>) -> Vec<Vec<u8>> {
        let parent_annce_payload = |record: &TxRecord| {
            let frame = record.payload.as_slice();
            let (_nwk, nwk_len) = NwkHeader::parse(frame)?;
            let aps_frame = frame.get(nwk_len..)?;
            let (aps, aps_len) = ApsHeader::parse(aps_frame)?;
            if aps.cluster_id == Some(PARENT_ANNCE) { aps_frame.get(aps_len..).map(<[u8]>::to_vec) } else { None }
        };
        zdo.nwk().mac().tx_history().iter().filter_map(parent_annce_payload).collect()
    }

    /// The `(TSN, NumberOfChildren, length)` of `payload`.
    fn summary(payload: &[u8]) -> (Option<u8>, Option<u8>, usize) {
        (payload.first().copied(), payload.get(1).copied(), payload.len())
    }

    #[test]
    fn child_list_round_trips_including_the_empty_case() {
        for children in [&[][..], &[CHILD_A][..], &[CHILD_A, CHILD_B][..]] {
            let mut buf = [0_u8; 1 + MAX_PARENT_ANNCE_CHILDREN * 8];
            let len = assert_ok!(serialize_child_list(children, &mut buf));
            assert_eq!(len, children.len().strict_mul(8).strict_add(1));
            assert_eq!(usize::from(buf[0]), children.len());
            let parsed = assert_some!(parse_child_list(assert_some!(buf.get(..len))));
            assert_eq!(parsed.as_slice(), children);
        }
    }

    #[test]
    fn child_list_encodes_ieee_addresses_least_significant_byte_first() {
        // Golden vector: one child, count byte then the 8 IEEE bytes verbatim.
        let mut buf = [0_u8; 9];
        assert_eq!(serialize_child_list(&[CHILD_A], &mut buf), Ok(9));
        assert_eq!(buf, [0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
    }

    #[test]
    fn parse_rejects_a_truncated_or_oversized_list() {
        // Declares one child but carries only 4 IEEE bytes.
        assert_eq!(parse_child_list(&[0x01, 1, 2, 3, 4]), None);
        // Declares more children than the bound allows.
        let over = assert_ok!(u8::try_from(MAX_PARENT_ANNCE_CHILDREN.strict_add(1)));
        assert_eq!(parse_child_list(&[over]), None);
        // Empty slice has no count byte.
        assert_eq!(parse_child_list(&[]), None);
    }

    #[test]
    fn one_frame_bound_matches_the_aps_payload_budget() {
        assert_eq!(MAX_PARENT_ANNCE_CHILDREN, 9);
        let children = [[0x42; 8]; MAX_PARENT_ANNCE_CHILDREN + 1];
        let mut buf = [0_u8; APS_MAX_PAYLOAD];
        assert_eq!(serialize_child_list(&children, &mut buf), Err(ZdoError::InvalidLength));
    }

    #[test]
    fn large_child_lists_are_split_into_independent_broadcasts() {
        let mut zdo = router_zdo();
        let mut children = [[0_u8; 8]; MAX_PARENT_ANNCE_CHILDREN + 1];
        for (index, ieee) in (0_u8..).zip(children.iter_mut()) {
            *ieee = indexed_ieee(index);
        }

        assert_eq!(block_on(zdo.send_parent_annce_children(&children)), Ok(()));

        let full = assert_ok!(u8::try_from(MAX_PARENT_ANNCE_CHILDREN));
        let payloads = sent_parent_annce_payloads(&zdo);
        let [first, second] = assert_ok!(<&[_; 2]>::try_from(payloads.as_slice()), "two broadcasts").each_ref();
        let (first_tsn, first_count, first_len) = summary(first);
        let (second_tsn, second_count, second_len) = summary(second);
        assert_eq!(first_count, Some(full));
        assert_eq!(first_len, MAX_PARENT_ANNCE_CHILDREN.strict_mul(8).strict_add(2));
        assert_eq!(second_count, Some(1));
        assert_eq!(second_len, 10);
        assert_ne!(first_tsn, second_tsn, "each broadcast chunk is a distinct ZDP transaction");
    }

    #[test]
    fn parse_ignores_trailing_bytes_from_a_future_revision() {
        let frame = [0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0xDE, 0xAD];
        assert_eq!(parse_child_list(&frame).as_deref(), Some(&[CHILD_A][..]));
    }

    #[test]
    fn response_round_trips_status_and_children() {
        let mut buf = [0_u8; 1 + 1 + MAX_PARENT_ANNCE_CHILDREN * 8];
        let len = assert_ok!(serialize_parent_annce_rsp(ZdpStatus::Success.into(), &[CHILD_A, CHILD_B], &mut buf));
        assert_eq!(len, 2 + 2 * 8);
        assert_eq!(buf[0], 0x00);
        let (status, children) = assert_some!(parse_parent_annce_rsp(assert_some!(buf.get(..len))));
        assert_eq!(status, 0x00);
        assert_eq!(children.as_slice(), &[CHILD_A, CHILD_B]);
    }

    #[test]
    fn response_parse_rejects_a_missing_status_byte() {
        assert_eq!(parse_parent_annce_rsp(&[]), None);
    }

    // ── apsParentAnnounceTimer and the 0xFFFC destination ───────

    #[cfg(feature = "router")]
    fn add_end_device_child(zdo: &mut ZdoLayer<mock::Mac>, short: u16, ieee: IeeeAddress) {
        assert!(
            zdo.nwk_mut().restore_child(ieee, ShortAddress::new(short), false, true, false, ED_TIMEOUT_ENUM_DEFAULT),
            "the child fits the neighbor table"
        );
    }

    /// One more end-device child than one `Parent_annce` carries, at short
    /// addresses `0x1000..` with IEEE addresses `[1, 0, …]..`.
    #[cfg(feature = "router")]
    fn add_more_children_than_one_frame_carries(zdo: &mut ZdoLayer<mock::Mac>) {
        let count = assert_ok!(u8::try_from(MAX_PARENT_ANNCE_CHILDREN));
        for index in 0..=count {
            add_end_device_child(zdo, 0x1000_u16.strict_add(index.into()), indexed_ieee(index.strict_add(1)));
        }
    }

    #[cfg(feature = "router")]
    /// Run `apsParentAnnounceTimer` to expiry exactly as the joined tick does.
    fn expire_parent_annce_timer(zdo: &mut ZdoLayer<mock::Mac>) {
        let armed = zdo.parent_annce_timer_secs();
        assert!(armed > 0, "the timer must be running to expire");
        assert!(zdo.tick_parent_annce_timer(armed), "the full countdown expires the timer");
    }

    #[cfg(feature = "router")]
    /// Destination short address of the last NWK frame this MAC transmitted.
    fn last_nwk_destination(zdo: &ZdoLayer<mock::Mac>) -> Option<u16> {
        let record = zdo.nwk().mac().tx_history().last()?;
        let (header, _) = NwkHeader::parse(record.payload.as_slice())?;
        Some(header.dst_addr.get())
    }

    #[test]
    #[cfg(feature = "router")]
    fn parent_annce_is_broadcast_to_all_routers_and_the_coordinator() {
        // R22 §2.4.3.1.12: 0xFFFC, not the 0xFFFD RxOnWhenIdle broadcast used
        // by Device_annce.
        let mut zdo = router_zdo();
        add_end_device_child(&mut zdo, 0x1111, CHILD_A);
        zdo.nwk_mut().mac_mut().clear_tx_history();

        assert_eq!(block_on(zdo.send_parent_annce()), Ok(()));

        assert_eq!(last_nwk_destination(&zdo), Some(BROADCAST_ROUTERS));
        assert_ne!(last_nwk_destination(&zdo), Some(crate::BROADCAST_RX_ON_IDLE));
    }

    #[test]
    #[cfg(feature = "router")]
    fn scheduling_arms_a_jittered_timer_within_the_r22_bounds() {
        let mut zdo = router_zdo();
        assert_eq!(zdo.parent_annce_timer_secs(), 0, "idle by default");

        zdo.schedule_parent_annce();
        let armed = zdo.parent_annce_timer_secs();
        assert!(
            (APS_PARENT_ANNOUNCE_BASE_TIMER_SECS
                ..=APS_PARENT_ANNOUNCE_BASE_TIMER_SECS + APS_PARENT_ANNOUNCE_JITTER_MAX_SECS)
                .contains(&armed),
            "apsParentAnnounceBaseTimer + 0..=apsParentAnnounceJitterMax, got {armed}"
        );

        // Only the tick that reaches zero reports the message as due.
        assert!(!zdo.tick_parent_annce_timer(armed.strict_sub(1)), "one second is left");
        assert!(zdo.tick_parent_annce_timer(1), "the last second expires the timer");
        assert_eq!(zdo.parent_annce_timer_secs(), 0);
        assert!(!zdo.tick_parent_annce_timer(100), "a stopped timer is never due again on its own");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_due_announce_sends_one_chunk_per_timer_and_rearms_for_the_rest() {
        let mut zdo = router_zdo();
        add_more_children_than_one_frame_carries(&mut zdo);
        zdo.nwk_mut().mac_mut().clear_tx_history();
        zdo.schedule_parent_annce();

        // First expiry: construct, then send exactly one full frame.
        expire_parent_annce_timer(&mut zdo);
        assert_eq!(block_on(zdo.send_due_parent_annce()), Ok(()));
        let after_first = sent_parent_annce_payloads(&zdo);
        let [first] =
            assert_ok!(<&[_; 1]>::try_from(after_first.as_slice()), "one message per timer expiry").each_ref();
        assert_eq!(summary(first).1, Some(assert_ok!(u8::try_from(MAX_PARENT_ANNCE_CHILDREN))));
        assert!(
            zdo.parent_annce_timer_secs() >= APS_PARENT_ANNOUNCE_BASE_TIMER_SECS,
            "a fresh jittered timer is armed before each additional message"
        );

        // Second expiry: the remaining child, then the sequence is finished.
        expire_parent_annce_timer(&mut zdo);
        assert_eq!(block_on(zdo.send_due_parent_annce()), Ok(()));
        let after_second = sent_parent_annce_payloads(&zdo);
        let [_, second] = assert_ok!(<&[_; 2]>::try_from(after_second.as_slice()), "one more message").each_ref();
        assert_eq!(summary(second).1, Some(1));
        assert_eq!(zdo.parent_annce_timer_secs(), 0, "no further message, so no further timer");
    }

    #[test]
    #[cfg(feature = "router")]
    fn keepalive_of_every_remaining_child_finishes_the_existing_sequence() {
        let mut zdo = router_zdo();
        add_more_children_than_one_frame_carries(&mut zdo);
        zdo.nwk_mut().mac_mut().clear_tx_history();
        zdo.schedule_parent_annce();

        expire_parent_annce_timer(&mut zdo);
        assert_eq!(block_on(zdo.send_due_parent_annce()), Ok(()));
        assert_eq!(sent_parent_annce_payloads(&zdo).len(), 1);

        let last = assert_ok!(u16::try_from(MAX_PARENT_ANNCE_CHILDREN));
        let remaining = ShortAddress::new(0x1000_u16.strict_add(last));
        assert_ok!(block_on(
            zdo.nwk_mut().service_child_data_request(MacAddress::Short(PanId::new(0x1234), remaining))
        ));

        expire_parent_annce_timer(&mut zdo);
        assert_eq!(block_on(zdo.send_due_parent_annce()), Ok(()));
        assert_eq!(
            sent_parent_annce_payloads(&zdo).len(),
            1,
            "the completed sequence must not reconstruct and resend its first chunk"
        );
        assert_eq!(zdo.parent_annce_timer_secs(), 0);
        assert!(!zdo.parent_annce_sequence_active, "the sequence is over");
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_childless_router_constructs_nothing_and_transmits_nothing() {
        // R22: "If NumberOfChildren is 0, it shall discard the previously
        // constructed Parent_annce message and not send it."
        let mut zdo = router_zdo();
        zdo.nwk_mut().mac_mut().clear_tx_history();
        zdo.schedule_parent_annce();

        expire_parent_annce_timer(&mut zdo);
        assert_eq!(block_on(zdo.send_due_parent_annce()), Ok(()));

        assert!(sent_parent_annce_payloads(&zdo).is_empty(), "nothing is broadcast");
        assert_eq!(zdo.parent_annce_timer_secs(), 0);
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_received_broadcast_announce_restarts_a_running_timer() {
        // R22 §2.4.3.1.12 "Effect on receipt": a running apsParentAnnounceTimer
        // is re-calculated and restarted. This is the storm guard for several
        // routers rebooting together.
        let mut zdo = router_zdo();
        add_end_device_child(&mut zdo, 0x1111, CHILD_A);
        zdo.schedule_parent_annce();
        // Wind the timer most of the way down so a restart is observable
        // regardless of the jitter sample.
        let armed = zdo.parent_annce_timer_secs();
        assert!(!zdo.tick_parent_annce_timer(armed.strict_sub(1)), "one second is left");
        assert_eq!(zdo.parent_annce_timer_secs(), 1);

        let mut payload = [0_u8; 9];
        assert_eq!(serialize_child_list(&[CHILD_B], &mut payload), Ok(9));
        assert_eq!(block_on(zdo.process_parent_annce(ShortAddress::new(0x0002), 7, &payload)), Ok(()));

        assert!(
            zdo.parent_annce_timer_secs() >= APS_PARENT_ANNOUNCE_BASE_TIMER_SECS,
            "the countdown restarted from the base timer"
        );
    }

    #[test]
    #[cfg(feature = "router")]
    fn an_idle_timer_is_not_started_by_a_received_announce() {
        let mut zdo = router_zdo();
        add_end_device_child(&mut zdo, 0x1111, CHILD_A);
        assert_eq!(zdo.parent_annce_timer_secs(), 0);

        let mut payload = [0_u8; 9];
        assert_eq!(serialize_child_list(&[CHILD_B], &mut payload), Ok(9));
        assert_eq!(block_on(zdo.process_parent_annce(ShortAddress::new(0x0002), 7, &payload)), Ok(()));

        assert_eq!(zdo.parent_annce_timer_secs(), 0, "receiving an announcement is not itself a generating condition");
    }

    #[test]
    #[cfg(feature = "router")]
    fn cancelling_stops_the_timer_and_drops_outstanding_children() {
        let mut zdo = router_zdo();
        add_end_device_child(&mut zdo, 0x1111, CHILD_A);
        zdo.schedule_parent_annce();
        assert_eq!(zdo.nwk_mut().mark_parent_annce_pending(), 1);

        zdo.cancel_parent_annce();

        assert_eq!(zdo.parent_annce_timer_secs(), 0);
        assert!(!zdo.nwk().has_parent_annce_pending(), "no child is outstanding");
        assert!(!zdo.parent_annce_sequence_active, "no sequence is running");
    }
}
