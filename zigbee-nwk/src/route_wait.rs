//! Unicasts waiting for a route (router builds; sized by `ncp-capacity`).
//!
//! A unicast this device originates for a destination it has no route to
//! starts a route discovery (R22 §3.6.3.5.1). A frame whose sender learns
//! its outcome end to end ([`NwkLayer::nlde_data_request_retrying`]: APS
//! data that asks for an APS ACK, and its APS retransmissions) is not
//! dropped meanwhile: it waits here and goes on air as soon as the
//! discovery installed a route, like `EmberZNet` buffers a frame during its
//! route discovery. Its confirm says "accepted", as for a frame queued for a
//! sleepy child.
//!
//! A frame waits at most [`ROUTE_WAIT_MAX_US`] and never past its
//! discovery: when the discovery ends without a route (it timed out, or
//! failed to start again), or the time is up, the frame is dropped, counted
//! ([`crate::NwkCounters::route_wait_failures`]) and its destination
//! reported once through [`NwkLayer::take_route_wait_failure`], so the APS
//! layer fails the acknowledged unicasts that waited for it at once
//! instead of retrying them through further discoveries.
//!
//! While a frame waits for `destination`, [`NwkLayer::holds_frame_for_route`]
//! says so: the APS layer does not count the acknowledgement wait of a
//! frame that has not been sent yet.
//!
//! A full queue, or a frame too long to keep, is refused with
//! `RouteDiscoveryFailed` as without the queue; the discovery stands.

use crate::{
    NwkLayer,
    ncp_capacity_tier,
    neighbor,
    nlde::{MAX_NSDU_ON_AIR, is_unicast_address},
};
use heapless::Vec;
use zigbee_mac::MacDriver;
use zigbee_types::ShortAddress;

/// Frames waiting for a route: 4 on the coordinator NCP (`ncp-capacity`),
/// 2 compact, none in a router image, which refuses an unroutable unicast
/// at once.
pub const MAX_ROUTE_WAITS: usize = ncp_capacity_tier(0, 4, 2);

/// The longest a frame waits for its route.
///
/// Well within the 3 s a host (zigpy-bellows) waits for the outcome of a
/// unicast to a mains-powered device, so the failure reaches it before it
/// gives up on its own.
pub const ROUTE_WAIT_MAX_US: u32 = 2_500_000;

/// A unicast waiting for a route.
#[derive(Debug, Clone)]
struct WaitingFrame {
    /// Its final destination.
    destination: ShortAddress,
    /// The NSDU (the APS frame), as the sender gave it.
    payload:     Vec<u8, MAX_NSDU_ON_AIR>,
    /// The radius the sender asked for.
    radius:      u8,
    /// Whether it goes with NWK security.
    secured:     bool,
    /// When it started waiting (µs of the MAC clock).
    since_us:    u32,
}

/// The frames waiting for a route, and the destinations whose frames were
/// dropped without one.
pub(crate) struct RouteWaits {
    /// Destinations whose waiting frames were dropped, until the APS layer
    /// takes them.
    failed: Vec<ShortAddress, MAX_ROUTE_WAITS>,
    /// The frames, oldest first.
    frames: Vec<WaitingFrame, MAX_ROUTE_WAITS>,
}

impl RouteWaits {
    /// Drop every frame and report: they belong to the network being left.
    pub(crate) fn clear(&mut self) {
        self.frames.clear();
        self.failed.clear();
    }

    /// Frames waiting.
    #[cfg_attr(
        not(all(test, feature = "ncp-capacity")),
        expect(dead_code, reason = "read by the tests of the coordinator NCP's queue only")
    )]
    pub(crate) const fn len(&self) -> usize { self.frames.len() }

    /// An empty queue.
    pub(crate) const fn new() -> Self { Self { failed: Vec::new(), frames: Vec::new() } }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, retries, route waits)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Drop the route and the source route to `destination`, so that the
    /// next unicast to it starts a route discovery (`EmberZNet`'s
    /// `APS_OPTION_FORCE_ROUTE_DISCOVERY`, which a host sets on the retry of
    /// a unicast whose route may have died silently behind the first hop).
    ///
    /// A destination this node reaches directly (its end-device child, a
    /// neighbour with a link confirmed both ways) needs no route and keeps
    /// its delivery; a many-to-one route is left to the concentrator's next
    /// many-to-one Route Request (R22 §3.6.3.5.1 forbids rediscovering it).
    #[inline]
    pub fn force_route_discovery(&mut self, destination: ShortAddress) {
        if !self.can_route() || !is_unicast_address(destination) || destination == self.nib.network_address {
            return;
        }
        if self.neighbors.find_by_short(destination).is_some_and(neighbor::Entry::is_confirmed_direct_hop) {
            return;
        }
        if self.routing.get_entry(destination).is_some_and(|route| !route.many_to_one) {
            self.routing.remove(destination);
        }
        self.source_route_table.remove(destination);
        log::info!("[NWK] Route to 0x{:04X} dropped: the sender forces a route discovery", destination.get());
    }

    /// Whether a frame for `destination` waits for its route.
    #[inline]
    #[must_use = "the queue is only queried"]
    pub fn holds_frame_for_route(&self, destination: ShortAddress) -> bool {
        self.route_waits.frames.iter().any(|frame| frame.destination == destination)
    }

    /// Keep a unicast for `destination` that has no route until its
    /// discovery installs one: whether it now waits. `payload` is the NSDU,
    /// `secured` whether the sender asked for NWK security.
    pub(crate) fn park_for_route(
        &mut self,
        destination: ShortAddress,
        radius: u8,
        payload: &[u8],
        secured: bool,
    ) -> bool {
        let Ok(kept) = Vec::from_slice(payload) else {
            return false;
        };
        let since_us = self.mac.monotonic_micros();
        let frame = WaitingFrame {
            destination,
            payload: kept,
            radius,
            secured: secured && self.nib.security_enabled,
            since_us,
        };
        if self.route_waits.frames.push(frame).is_err() {
            log::warn!("[NWK] Route wait queue full: the frame to 0x{:04X} is not kept", destination.get());
            return false;
        }
        log::info!("[NWK] Frame to 0x{:04X} waits for its route discovery", destination.get());
        true
    }

    /// Whether a frame for `destination` can now go on air: a route, a
    /// direct link or a source route leads there.
    fn route_found(&self, destination: ShortAddress) -> bool {
        self.resolve_next_hop(destination).is_ok()
            || (self.concentrator.active
                && self.source_route_table.lookup(destination).is_some_and(|relays| !relays.is_empty()))
    }

    /// Drop a waiting frame without a route and report its destination.
    fn route_wait_failed(&mut self, frame: &WaitingFrame) {
        self.counters.route_wait_failures = self.counters.route_wait_failures.wrapping_add(1);
        log::warn!("[NWK] No route to 0x{:04X} found: the waiting frame is dropped", frame.destination.get());
        if !self.route_waits.failed.contains(&frame.destination) {
            // As many reports as frames fit: there is always room.
            self.route_waits.failed.push(frame.destination).unwrap_or_else(drop);
        }
    }

    /// Send the waiting frames whose route was found; drop those whose
    /// discovery ended without one or whose wait is over.
    ///
    /// Called from [`NwkLayer::process_pending_routing`], right after the
    /// Route Reply that installs a route was processed.
    #[inline(never)]
    pub(crate) async fn service_route_waits(&mut self) {
        // Each frame waiting at the start is looked at once: one sent again
        // without a route (its source route did not fit after all) waits
        // anew at the end and is left for the next pass.
        let mut unvisited = self.route_waits.frames.len();
        let mut index = 0_usize;
        while unvisited > 0
            && let Some(waiting) = self.route_waits.frames.get(index)
        {
            unvisited = unvisited.saturating_sub(1);
            let destination = waiting.destination;
            let found = self.route_found(destination);
            let now = self.mac.monotonic_micros();
            let expired = now.wrapping_sub(waiting.since_us) >= ROUTE_WAIT_MAX_US
                || !self.routing.has_active_discovery(destination);
            if !found && !expired {
                index = index.saturating_add(1);
                continue;
            }
            // The order of the rest does not matter: each is looked at by
            // destination alone.
            let frame = self.route_waits.frames.swap_remove(index);
            if !found {
                self.route_wait_failed(&frame);
                continue;
            }
            log::info!("[NWK] Route to 0x{:04X} found: the waiting frame goes out", destination.get());
            let sent = zigbee_types::await_out_of_line!(self.nlde_data_request_retrying(
                destination,
                frame.radius,
                &frame.payload,
                frame.secured,
                true
            ));
            if let Err(status) = sent {
                log::warn!("[NWK] The frame that waited for 0x{:04X} failed: {status:?}", destination.get());
                self.route_wait_failed(&frame);
            }
        }
    }

    /// Serve the unicasts that wait: retransmit those whose retry wait is
    /// over (module `retry`), send those whose route discovery succeeded and
    /// drop those whose discovery failed.
    #[inline(never)]
    pub(crate) async fn service_waiting_unicasts(&mut self) {
        zigbee_types::await_out_of_line!(self.service_nwk_retries());
        zigbee_types::await_out_of_line!(self.service_route_waits());
    }

    /// The next destination whose frames waiting for a route were dropped,
    /// once per drop: the APS layer fails the acknowledged unicasts that
    /// waited for it.
    #[inline]
    pub fn take_route_wait_failure(&mut self) -> Option<ShortAddress> {
        if self.route_waits.failed.is_empty() { None } else { Some(self.route_waits.failed.remove(0)) }
    }
}
