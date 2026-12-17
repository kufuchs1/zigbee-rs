//! NWK retry queue (router builds; sized by `ncp-capacity`).
//!
//! A unicast whose next hop did not acknowledge it after the MAC's own
//! retries (`NoAck`), or that found no clear channel
//! (`ChannelAccessFailure`), is not given up at once: the frame waits here
//! and goes to the same next hop again after a random 50 to 300 ms, up to
//! [`NWK_RETRIES`] times. Only when every retry failed is the link judged
//! failed (R22 §3.6.3.7: the per-neighbour failure scheme is the
//! implementer's): the routing-table alternative gets the frame once, the
//! route is removed, the link's outgoing cost cleared until its next Link
//! Status, a relay sends its Network Status, and a source route failure
//! counts towards the link suspicion of `adaptive-policy`. `EmberZNet`
//! keeps such a queue too (`SL_ZIGBEE_RETRY_QUEUE_SIZE`, 16 by default).
//!
//! Without it one burst of interference (Wi-Fi, a microwave oven, a busy
//! relay) cost a deleted route, a router link ignored for up to 15 s, and
//! with it the next frame's Route Request or many-to-one Route Request.
//!
//! What waits here:
//!
//! * a unicast this device relays, whatever its route (`relay_frame`, a
//!   source-routed relay included); a many-to-one route failure status keeps
//!   its own path;
//! * a unicast this device originates through
//!   [`NwkLayer::nlde_data_request_retrying`]: its sender learns the outcome
//!   end to end (APS data that asks for an APS ACK, its fragments and its APS
//!   retransmissions, which an APS retry follows). Its confirm says "accepted",
//!   as for a frame queued for a sleepy child. A plain
//!   [`NwkLayer::nlde_data_request`] keeps the confirm of the first
//!   transmission: the host's unicast without an APS ACK learns its outcome
//!   from it (`messageSentHandler`), and an APS ACK this device sends stays
//!   pending until it went out (the router application orders a binding's
//!   persistence after it).
//!
//! Never a broadcast or a frame for a sleepy child (its indirect queue
//! holds it until its poll).
//!
//! Each retry re-secures the frame with a fresh NWK frame counter: the next
//! hop keeps one replay floor per sender, which any newer frame of ours it
//! heard meanwhile (a Link Status, a broadcast, another unicast) has raised
//! above the first copy's counter. The NWK sequence number stays the
//! frame's. When only the MAC acknowledgement was lost, the destination gets
//! the frame twice, which its APS duplicate rejection drops.
//!
//! The whole span (at most 2 × 300 ms and three MAC attempt sequences) stays
//! well inside the 1.5 s an APS sender waits for its acknowledgement. A
//! frame the full queue cannot take is handled at once as before, and
//! counted ([`crate::NwkCounters::retry_overflows`], `EmberZNet`'s
//! `NWK_RETRY_OVERFLOW`).

use crate::{
    NwkLayer,
    frames::NwkHeader,
    ncp_capacity_tier,
    nlde::{MAX_NWK_FRAME, is_unicast_address},
    routing,
};
use heapless::Vec;
use zigbee_mac::{MacDriver, MacError};
use zigbee_types::ShortAddress;

/// Frames the retry queue holds: 16 on the coordinator NCP (`ncp-capacity`,
/// `EmberZNet`'s default), 8 compact, none in a router image, which keeps
/// judging a link on its first failed MAC sequence.
pub const MAX_RETRY_QUEUE: usize = ncp_capacity_tier(0, 16, 8);

/// Retransmissions of a frame to the same next hop after its first failure.
pub const NWK_RETRIES: u8 = 2;

/// The shortest wait before a retransmission.
pub const RETRY_DELAY_MIN_US: u32 = 50_000;

/// The longest wait before a retransmission.
pub const RETRY_DELAY_MAX_US: u32 = 300_000;

/// How one transmission of a waiting frame ended.
enum Attempt {
    /// The MAC failed it.
    Failed(MacError),
    /// The frame could not be secured again (no key, frame counters
    /// exhausted): it is lost, and says nothing about the link.
    NotBuilt,
    /// The next hop acknowledged it.
    Sent,
}

/// Who the waiting frame belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryOrigin {
    /// This device originated it.
    Local,
    /// This device relays it; `previous_hop` handed it over and never takes
    /// it back (a routing loop).
    Relay {
        /// The neighbour the frame came from.
        previous_hop: ShortAddress,
    },
}

/// A unicast waiting for its next transmission.
#[derive(Debug, Clone)]
pub(crate) struct ParkedFrame {
    /// When it goes on air again (µs of the MAC clock).
    deadline_us:  u32,
    /// The NWK header as it goes on air (radius, source route index).
    header:       NwkHeader,
    /// The hop that did not acknowledge it.
    next_hop:     ShortAddress,
    /// Who it belongs to.
    origin:       RetryOrigin,
    /// The NWK payload in plaintext: each transmission secures it afresh.
    payload:      Vec<u8, MAX_NWK_FRAME>,
    /// Retransmissions still allowed after the next one.
    retries_left: u8,
}

/// The frames waiting for a retransmission, in no particular order.
pub(crate) struct RetryQueue {
    /// The frames.
    entries: Vec<ParkedFrame, MAX_RETRY_QUEUE>,
}

impl RetryQueue {
    /// Drop every frame: they belong to the network being left.
    pub(crate) fn clear(&mut self) { self.entries.clear(); }

    /// Frames waiting.
    #[cfg_attr(
        not(all(test, feature = "ncp-capacity")),
        expect(dead_code, reason = "read by the tests of the coordinator NCP's queue only")
    )]
    pub(crate) const fn len(&self) -> usize { self.entries.len() }

    /// An empty queue.
    pub(crate) const fn new() -> Self { Self { entries: Vec::new() } }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, retries)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Keep a unicast whose transmission to `next_hop` ended in `result`
    /// for a retransmission: whether it now waits in the queue. `header`
    /// and `payload` are the frame as it went on air, before security.
    ///
    /// Without a queue (a router image), for a result no retransmission
    /// helps, a broadcast, or a full queue (counted), the caller handles the
    /// failure at once.
    pub(crate) fn park_for_retry(
        &mut self,
        result: Result<(), MacError>,
        header: &NwkHeader,
        payload: &[u8],
        next_hop: ShortAddress,
        origin: RetryOrigin,
    ) -> bool {
        if MAX_RETRY_QUEUE == 0 || !retryable(result) || !is_unicast_address(next_hop) {
            return false;
        }
        let Ok(plaintext) = Vec::from_slice(payload) else {
            return false;
        };
        let parked = ParkedFrame {
            deadline_us: self.retry_deadline(next_hop),
            header: header.clone(),
            next_hop,
            origin,
            payload: plaintext,
            retries_left: NWK_RETRIES.saturating_sub(1),
        };
        if self.retries.entries.push(parked).is_err() {
            self.counters.retry_overflows = self.counters.retry_overflows.wrapping_add(1);
            log::warn!(
                "[NWK] Retry queue full: frame to 0x{:04X} via 0x{:04X} not kept",
                header.dst_addr.get(),
                next_hop.get()
            );
            return false;
        }
        log::debug!(
            "[NWK] {:?} to 0x{:04X} via 0x{:04X}: kept for a retransmission",
            result,
            header.dst_addr.get(),
            next_hop.get()
        );
        true
    }

    /// When a frame for `next_hop` goes on air again: a random 50 to 300 ms
    /// from now, so retries of several frames, and of the neighbour's own
    /// traffic, spread out.
    fn retry_deadline(&self, next_hop: ShortAddress) -> u32 {
        let now = self.mac.monotonic_micros();
        let span = RETRY_DELAY_MAX_US.saturating_sub(RETRY_DELAY_MIN_US).saturating_add(1);
        let sample = routing::random_sample(now ^ (u32::from(next_hop.get()) << 16_u32));
        let jitter = sample.checked_rem(span).unwrap_or(0);
        now.wrapping_add(RETRY_DELAY_MIN_US.saturating_add(jitter))
    }

    /// The frame was delivered to `hop`: the route carrying it is in use.
    fn retry_delivered(&mut self, parked: &ParkedFrame, hop: ShortAddress) {
        let destination = parked.header.dst_addr;
        self.routing.note_used(destination, hop);
        if parked.origin == RetryOrigin::Local && parked.header.source_route.is_some() {
            self.source_route_table.note_used(destination);
        }
        log::debug!("[NWK] Retransmission to 0x{:04X} via 0x{:04X} delivered", destination.get(), hop.get());
    }

    /// Every retransmission of `parked` failed, the last one with `last`
    /// (`None`: the frame could not be secured again). Now the link is
    /// judged as it would have been on the first failure: after a `NoAck`
    /// the routing-table alternative gets the frame once (not a source
    /// route's, nor the hop a relayed frame came from); then the failure
    /// is settled as the send path or the relay path settles it.
    async fn retry_exhausted(&mut self, parked: ParkedFrame, last: Option<MacError>) {
        let destination = parked.header.dst_addr;
        let source_routed = parked.header.source_route.is_some();
        let mut failed_hop = parked.next_hop;
        log::info!(
            "[NWK] Retransmissions to 0x{:04X} via 0x{:04X} exhausted ({:?})",
            destination.get(),
            failed_hop.get(),
            last
        );
        let alternate = if source_routed || last != Some(MacError::NoAck) {
            None
        } else {
            self.noack_alternate(Err(MacError::NoAck), destination, failed_hop).filter(|hop| match parked.origin {
                RetryOrigin::Local => true,
                RetryOrigin::Relay { previous_hop } => *hop != previous_hop,
            })
        };
        if let Some(hop) = alternate {
            if matches!(self.transmit_parked(&parked, hop).await, Attempt::Sent) {
                self.retry_delivered(&parked, hop);
                return;
            }
            failed_hop = hop;
        }
        match parked.origin {
            RetryOrigin::Local => self.settle_local_failure(destination, source_routed),
            RetryOrigin::Relay { previous_hop: _ } => {
                self.handle_relay_failure_for(destination, parked.header.src_addr, failed_hop, source_routed);
            },
        }
    }

    /// Put a waiting frame on air again, to its next hop: delivered, kept
    /// for another retransmission, or given up ([`Self::retry_exhausted`]).
    async fn retry_parked(&mut self, mut parked: ParkedFrame) {
        let attempt = self.transmit_parked(&parked, parked.next_hop).await;
        match attempt {
            Attempt::Sent => self.retry_delivered(&parked, parked.next_hop),
            Attempt::Failed(error) if retryable(Err(error)) && parked.retries_left > 0 => {
                parked.retries_left = parked.retries_left.saturating_sub(1);
                parked.deadline_us = self.retry_deadline(parked.next_hop);
                // Taken out of the queue just before: its slot is free.
                if let Err(rejected) = self.retries.entries.push(parked) {
                    self.retry_exhausted(rejected, Some(error)).await;
                }
            },
            Attempt::Failed(error) => self.retry_exhausted(parked, Some(error)).await,
            Attempt::NotBuilt => self.retry_exhausted(parked, None).await,
        }
    }

    /// Retransmit the waiting frames whose wait is over.
    ///
    /// Called from [`NwkLayer::process_pending_routing`], like the broadcast
    /// schedule: a retransmission happens at the first maintenance pass after
    /// its deadline, and the receive loop runs freely in between.
    #[inline(never)]
    pub(crate) async fn service_nwk_retries(&mut self) {
        let mut index = 0_usize;
        while let Some(waiting) = self.retries.entries.get(index) {
            let now = self.mac.monotonic_micros();
            if now.wrapping_sub(waiting.deadline_us).cast_signed() < 0_i32 {
                index = index.saturating_add(1);
                continue;
            }
            // The entry that took its place is looked at next; one kept for
            // another retransmission goes to the end, not yet due.
            let parked = self.retries.entries.swap_remove(index);
            self.retry_parked(parked).await;
        }
    }

    /// Secure `parked` afresh and send it to `hop`.
    async fn transmit_parked(&mut self, parked: &ParkedFrame, hop: ShortAddress) -> Attempt {
        let mut buf = [0_u8; MAX_NWK_FRAME];
        let Some(frame) =
            self.build_nwk_frame(&parked.header, &parked.payload, &mut buf).ok().and_then(|len| buf.get(..len))
        else {
            log::warn!("[NWK] Retransmission to 0x{:04X} could not be secured", parked.header.dst_addr.get());
            return Attempt::NotBuilt;
        };
        let request = self.hop_request(hop, frame, parked.header.seq_number);
        match self.mac.mcps_data(request).await {
            Ok(_) => Attempt::Sent,
            Err(error) => Attempt::Failed(error),
        }
    }
}

/// Whether a MAC result is worth a retransmission: no acknowledgement
/// after the MAC's retries, or no clear channel.
const fn retryable(result: Result<(), MacError>) -> bool {
    matches!(result, Err(MacError::NoAck | MacError::ChannelAccessFailure))
}
