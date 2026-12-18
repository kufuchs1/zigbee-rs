//! Coordinator policies within Zigbee PRO (`adaptive-policy`).
//!
//! Each policy only decides *when* or *whether* this node sends a frame it
//! could send anyway; nothing here changes a frame on air, so every device
//! that works with the stack without the feature works with it.
//!
//! - [`MtorrPacer`]: a concentrator's many-to-one Route Requests follow the
//!   host's `setConcentrator` contract — one every `max_secs`, an earlier one
//!   once route errors or delivery failures reach their thresholds, never two
//!   within `min_secs` — and an early one waits until the Route Records that
//!   the previous request set off have stopped arriving. A large network, whose
//!   records take longer to come in, is therefore not asked again while it is
//!   still answering.
//! - [`HostBroadcasts`]: a host broadcast is refused only while the broadcast
//!   transactions this node keeps (the ones it relays and the host's own of the
//!   last `nwkNetworkBroadcastDeliveryTime`) reach the threshold of EZSP
//!   `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`, as an `EmberZNet` coordinator
//!   refuses one: the rest of the table stays reserved for relaying.
//! - [`LinkSuspicion`]: a source route failure invalidates the other source
//!   routes over the same link only when that link was reported broken twice
//!   within [`LINK_FAILURE_WINDOW_US`]; one transient failure costs only the
//!   named destination's route, as without the policy.
//! - [`indirect_fair_share`]: how many of the indirect queue's slots one sleepy
//!   child may take while other children may still need one.

use crate::{
    NwkLayer,
    conflict::NETWORK_BROADCAST_DELIVERY_TIME_US,
    indirect::MAX_INDIRECT,
    routing::{ConcentratorType, MAX_BTR},
};
use zigbee_mac::MacDriver;
use zigbee_types::ShortAddress;

/// Broadcast transactions kept for relaying only: the default threshold of
/// [`HostBroadcasts`] leaves this many of the broadcast transaction table to
/// the broadcasts other devices originate.
pub const BROADCAST_RELAY_RESERVE: usize = 4;

/// Default of EZSP `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`.
///
/// The host may originate a broadcast while fewer broadcast transactions
/// than this are kept. With the coordinator's 32-entry table
/// (`ncp-capacity`) that is 28, more than an `EmberZNet` coordinator's whole
/// 15-entry table.
pub const DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD: u8 = MAX_BTR.saturating_sub(BROADCAST_RELAY_RESERVE).saturating_cast();

/// Two source route failures over one link within this window invalidate
/// every source route over it (30 s).
pub const LINK_FAILURE_WINDOW_US: u32 = 30_000_000;

/// Links reported broken that are remembered at once.
const SUSPECT_LINKS: usize = 4;

/// How long no Route Record must have arrived before an early many-to-one
/// Route Request goes out: the records of the previous request are still
/// repairing routes while they arrive.
pub const ROUTE_RECORD_QUIET_US: u32 = 2_000_000;

/// When a concentrator sends its many-to-one Route Requests (the parameters
/// of EZSP `setConcentrator`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConcentratorPolicy {
    /// APS delivery failures that call for an early request (0: none do).
    pub delivery_failure_threshold: u8,
    /// Most seconds between two requests (0: only on start and on demand).
    pub max_secs:                   u16,
    /// Least seconds between two requests sent on errors.
    pub min_secs:                   u16,
    /// Route errors (Network Status, failed source routes) that call for an
    /// early request (0: none do).
    pub route_error_threshold:      u8,
}

impl ConcentratorPolicy {
    /// A request every `max_secs`, an earlier one (never within `min_secs`
    /// of the last) after `route_error_threshold` route errors or
    /// `delivery_failure_threshold` delivery failures.
    #[inline]
    #[must_use = "the policy is only built"]
    pub const fn new(min_secs: u16, max_secs: u16, route_error_threshold: u8, delivery_failure_threshold: u8) -> Self {
        Self { delivery_failure_threshold, max_secs, min_secs, route_error_threshold }
    }
}

/// The broadcasts the host originated within
/// `nwkNetworkBroadcastDeliveryTime`, and the threshold they are admitted
/// against.
///
/// This node's broadcast transaction table records the broadcasts it
/// receives and relays; the host's own broadcasts are kept here for the
/// same 9 s, so the two together are the broadcast transactions an
/// `EmberZNet` coordinator would hold in its table.
#[derive(Debug, Clone)]
pub(crate) struct HostBroadcasts {
    /// When each live host broadcast was sent (µs).
    sent_us:   heapless::Vec<u32, MAX_BTR>,
    /// EZSP `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`.
    threshold: u8,
}

impl HostBroadcasts {
    /// Admit a host broadcast at `now_us` while `relayed` other broadcast
    /// transactions are kept: `false` once the kept transactions reach the
    /// threshold. A threshold of at least the table size never refuses, as
    /// in `EmberZNet`.
    pub(crate) fn admit(&mut self, relayed: usize, now_us: u32) -> bool {
        self.expire(now_us);
        let threshold = usize::from(self.threshold);
        if threshold < MAX_BTR && relayed.saturating_add(self.sent_us.len()) >= threshold {
            return false;
        }
        if self.sent_us.is_full() {
            // Only past the table size: drop the oldest record.
            self.sent_us.remove(0);
        }
        self.sent_us.push(now_us).unwrap_or_default();
        true
    }

    /// Forget the broadcasts older than `nwkNetworkBroadcastDeliveryTime`.
    /// Called from the maintenance pass as well, so the wrapping clock never
    /// hides an old record.
    pub(crate) fn expire(&mut self, now_us: u32) {
        self.sent_us.retain(|&sent| now_us.wrapping_sub(sent) < NETWORK_BROADCAST_DELIVERY_TIME_US);
    }

    /// None sent, the default threshold.
    pub(crate) const fn new() -> Self {
        Self { sent_us: heapless::Vec::new(), threshold: DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD }
    }

    /// Set the threshold.
    pub(crate) const fn set_threshold(&mut self, threshold: u8) { self.threshold = threshold; }

    /// The threshold.
    pub(crate) const fn threshold(&self) -> u8 { self.threshold }
}

/// Links a source route failure reported broken, remembered for
/// [`LINK_FAILURE_WINDOW_US`].
#[derive(Debug, Clone)]
pub(crate) struct LinkSuspicion {
    /// (relay, next hop, when reported) of each suspect link.
    links: heapless::Vec<(ShortAddress, ShortAddress, u32), SUSPECT_LINKS>,
}

impl LinkSuspicion {
    /// The link `from` -> `to` was reported broken at `now_us`: `true` when
    /// it already was within [`LINK_FAILURE_WINDOW_US`] (it is then
    /// forgotten), `false` when this is the first report (it is remembered).
    pub(crate) fn confirm(&mut self, from: ShortAddress, to: ShortAddress, now_us: u32) -> bool {
        self.links.retain(|&(_, _, at)| now_us.wrapping_sub(at) < LINK_FAILURE_WINDOW_US);
        if let Some(index) = self.links.iter().position(|&(reporter, next, _)| reporter == from && next == to) {
            self.links.remove(index);
            return true;
        }
        if self.links.is_full() {
            self.links.remove(0);
        }
        self.links.push((from, to, now_us)).unwrap_or_default();
        false
    }

    /// Nothing suspected.
    pub(crate) const fn new() -> Self { Self { links: heapless::Vec::new() } }
}

/// When the next early many-to-one Route Request is due.
#[derive(Debug, Clone, Copy)]
pub(crate) struct MtorrPacer {
    /// APS delivery failures since the last request.
    delivery_failures: u8,
    /// Clock (µs) of the last Route Record, while one arrived within
    /// [`ROUTE_RECORD_QUIET_US`].
    last_record_us:    Option<u32>,
    /// The host's pacing; `None` sends at the fixed interval only.
    policy:            Option<ConcentratorPolicy>,
    /// Route errors since the last request.
    route_errors:      u8,
}

impl MtorrPacer {
    /// Whether an early request is due `since_last_secs` after the last one.
    pub(crate) fn early_due(&mut self, since_last_secs: u16, now_us: u32) -> bool {
        let Some(policy) = self.policy else {
            return false;
        };
        if self.last_record_us.is_some_and(|last| now_us.wrapping_sub(last) >= ROUTE_RECORD_QUIET_US) {
            self.last_record_us = None;
        }
        let errors = policy.route_error_threshold != 0 && self.route_errors >= policy.route_error_threshold;
        let failures =
            policy.delivery_failure_threshold != 0 && self.delivery_failures >= policy.delivery_failure_threshold;
        since_last_secs >= policy.min_secs && (errors || failures) && self.last_record_us.is_none()
    }

    /// The routes this pacing counted for are gone (a NWK reset, the
    /// concentrator stopped): forget the errors, failures and the last Route
    /// Record, keeping the host's pacing.
    pub(crate) const fn forget_history(&mut self) {
        self.restart();
        self.last_record_us = None;
    }

    /// No pacing, nothing counted.
    pub(crate) const fn new() -> Self {
        Self { delivery_failures: 0, last_record_us: None, policy: None, route_errors: 0 }
    }

    /// Count an APS delivery failure.
    pub(crate) const fn note_delivery_failure(&mut self) {
        self.delivery_failures = self.delivery_failures.saturating_add(1);
    }

    /// Count a route error.
    pub(crate) const fn note_route_error(&mut self) { self.route_errors = self.route_errors.saturating_add(1); }

    /// A Route Record arrived at `now_us`.
    pub(crate) const fn note_route_record(&mut self, now_us: u32) { self.last_record_us = Some(now_us); }

    /// A request went out: count afresh.
    pub(crate) const fn restart(&mut self) {
        self.route_errors = 0;
        self.delivery_failures = 0;
    }

    /// Pace with `policy` (`None`: the fixed interval only).
    pub(crate) const fn set_policy(&mut self, policy: Option<ConcentratorPolicy>) {
        self.policy = policy;
        self.restart();
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the NWK layer's services live in one module each (NLDE, NLME, NWK commands, conflicts, host events, policies)"
)]
impl<M: MacDriver> NwkLayer<M> {
    /// Admit a broadcast or groupcast the host originates ([`HostBroadcasts`]):
    /// `false` while the broadcast transactions this node keeps — the ones
    /// in its broadcast transaction table and the host's own of the last
    /// `nwkNetworkBroadcastDeliveryTime` — reach
    /// [`Self::new_broadcast_entry_threshold`]. The stack's own broadcasts
    /// are not refused.
    #[inline]
    #[must_use = "a refused broadcast must not be sent"]
    pub fn admit_host_broadcast(&mut self) -> bool {
        let now_us = self.mac.monotonic_micros();
        let relayed = self.btr.occupied();
        self.host_broadcasts.admit(relayed, now_us)
    }

    /// Invalidate every source route that runs over the link a Network
    /// Status from `reporter` about `destination` reports broken, once that
    /// link was reported broken twice within [`LINK_FAILURE_WINDOW_US`].
    ///
    /// The relay that sends a source route failure could not hand the frame
    /// to the next hop of the route it was carrying (R22 §3.6.3.3.2). One
    /// failure may be transient (interference, a relay that rebooted), and
    /// dropping every route behind a busy relay would start one route
    /// discovery per destination, so the first report only marks the link
    /// ([`LinkSuspicion`]); the caller drops the named destination's route
    /// as without the policy. A second report confirms the link is gone for
    /// every destination behind it: each such route is dropped with its
    /// routing entry, so the next frame to any of them looks for a new path
    /// instead of dying at the same relay. Returns how many routes beyond
    /// the named one were dropped.
    pub(crate) fn invalidate_source_routes_over(&mut self, reporter: ShortAddress, destination: ShortAddress) -> usize {
        let Some(next) = self.source_route_table.hop_after(destination, reporter) else {
            return 0;
        };
        let now_us = self.mac.monotonic_micros();
        if !self.suspect_links.confirm(reporter, next, now_us) {
            return 0;
        }
        let mut others = 0_usize;
        let routing = &mut self.routing;
        self.source_route_table.remove_over_link(reporter, next, |gone| {
            routing.remove(gone);
            if gone != destination {
                others = others.saturating_add(1);
            }
        });
        if others != 0 {
            log::info!(
                "[NWK] Link 0x{:04X}->0x{:04X} broken: {} more source routes invalidated",
                reporter.get(),
                next.get(),
                others,
            );
        }
        others
    }

    /// EZSP `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`: the broadcast
    /// transactions below which the host may originate a broadcast.
    #[inline]
    #[must_use = "the threshold is only read"]
    pub const fn new_broadcast_entry_threshold(&self) -> u8 { self.host_broadcasts.threshold() }

    /// Count an APS delivery failure (an acknowledged unicast that ran out
    /// of retries) towards the concentrator's next early many-to-one Route
    /// Request.
    #[inline]
    pub const fn note_delivery_failure(&mut self) {
        if self.concentrator.active {
            self.mtorr.note_delivery_failure();
        }
    }

    /// Count a route error towards the next early many-to-one Route Request.
    pub(crate) const fn note_route_error(&mut self) {
        if self.concentrator.active {
            self.mtorr.note_route_error();
        }
    }

    /// A Route Record arrived: the routes it repairs are still coming in.
    pub(crate) fn note_route_record(&mut self) {
        if self.concentrator.active {
            let now_us = self.mac.monotonic_micros();
            self.mtorr.note_route_record(now_us);
        }
    }

    /// Maintenance: forget host broadcasts older than
    /// `nwkNetworkBroadcastDeliveryTime` and schedule an early many-to-one
    /// Route Request when [`MtorrPacer::early_due`] says so.
    pub(crate) fn pace_concentrator(&mut self, elapsed_secs: u16) {
        let now_us = self.mac.monotonic_micros();
        self.host_broadcasts.expire(now_us);
        if !(self.concentrator.active && self.joined) || self.concentrator.rreq_due {
            return;
        }
        // The fixed-interval path only counts with an interval; requests on
        // errors need the time since the last request either way.
        if self.concentrator.interval == 0 {
            self.concentrator.counter = self.concentrator.counter.saturating_add(elapsed_secs);
        }
        if self.mtorr.early_due(self.concentrator.counter, now_us) {
            log::info!("[NWK] Route errors or delivery failures: early many-to-one Route Request");
            self.concentrator.rreq_due = true;
        }
    }

    /// Set EZSP `CONFIG_NEW_BROADCAST_ENTRY_THRESHOLD`; at least the
    /// broadcast transaction table's size ([`MAX_BTR`]) never refuses.
    #[inline]
    pub const fn set_new_broadcast_entry_threshold(&mut self, threshold: u8) {
        self.host_broadcasts.set_threshold(threshold);
    }

    /// Start concentrator mode paced by `policy`: a many-to-one Route Request
    /// now and every `policy.max_secs`, and an earlier one once route errors
    /// or delivery failures reach their thresholds (never within
    /// `policy.min_secs` of the last, nor while Route Records still arrive).
    /// This is how an `EmberZNet` concentrator uses the `setConcentrator`
    /// parameters, which [`Self::start_concentrator`] reduces to a fixed
    /// interval.
    #[inline]
    pub fn start_concentrator_with_policy(
        &mut self,
        concentrator_type: ConcentratorType,
        policy: ConcentratorPolicy,
        radius: u8,
    ) {
        self.start_concentrator(concentrator_type, policy.max_secs, radius);
        if self.concentrator.active {
            self.mtorr.set_policy(Some(policy));
        }
    }
}

/// Whether a sleepy child holding `held` indirect data frames may take
/// another while `free` slots of the queue are free and, with `shared`,
/// other sleepy children may need one.
///
/// Every child may hold a quarter of the queue (at least one frame). Beyond
/// that a child only takes a slot that leaves a quarter of the queue free
/// while it shares the queue, so one child that stopped polling — or a host
/// writing a burst to one sensor — can never take the last slots another
/// child's frame needs. A parent's only sleepy child may fill the queue.
#[must_use = "the decision is only computed"]
pub(crate) const fn indirect_fair_share(held: usize, free: usize, shared: bool) -> bool {
    let quarter = MAX_INDIRECT.div_euclid(4);
    let share = if quarter == 0 { 1 } else { quarter };
    free != 0 && (!shared || held < share || free > quarter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_broadcasts_are_refused_only_at_the_threshold() {
        let mut host = HostBroadcasts::new();
        let threshold = usize::from(DEFAULT_NEW_BROADCAST_ENTRY_THRESHOLD);
        assert!(threshold >= 12, "at least an EmberZNet table less its relays");
        let mut now = 5_000_000;
        for _ in 0..threshold {
            assert!(host.admit(0, now), "below the threshold");
        }
        assert!(!host.admit(0, now), "the threshold is reached");
        // Relayed broadcasts count as well: with 4 kept, 4 fewer.
        now += NETWORK_BROADCAST_DELIVERY_TIME_US;
        for _ in 0..threshold - 4 {
            assert!(host.admit(4, now));
        }
        assert!(!host.admit(4, now));
        // Each record lives nwkNetworkBroadcastDeliveryTime.
        now += NETWORK_BROADCAST_DELIVERY_TIME_US - 1;
        assert!(!host.admit(4, now));
        now += 1;
        assert!(host.admit(4, now));
    }

    #[test]
    fn a_threshold_of_the_table_size_never_refuses() {
        let mut host = HostBroadcasts::new();
        host.set_threshold(u8::try_from(MAX_BTR).unwrap_or(u8::MAX));
        for _ in 0..3 * MAX_BTR {
            assert!(host.admit(MAX_BTR, 1_000));
        }
        host.set_threshold(0);
        assert!(!host.admit(0, 1_000), "a threshold of 0 refuses every host broadcast");
    }

    #[test]
    fn host_broadcast_records_survive_the_clock_wrap() {
        let mut host = HostBroadcasts::new();
        host.set_threshold(2);
        let start = u32::MAX - 100_000;
        assert!(host.admit(0, start));
        assert!(host.admit(0, start));
        assert!(!host.admit(0, start.wrapping_add(200_000)), "still live after the wrap");
        assert!(host.admit(0, start.wrapping_add(NETWORK_BROADCAST_DELIVERY_TIME_US)));
    }

    #[test]
    fn a_link_is_confirmed_broken_by_a_second_report_within_the_window() {
        const R1: ShortAddress = ShortAddress::new(0x0001);
        const R2: ShortAddress = ShortAddress::new(0x0002);
        let mut links = LinkSuspicion::new();
        assert!(!links.confirm(R2, R1, 1_000_000), "the first report only marks the link");
        assert!(!links.confirm(R1, R2, 1_000_000), "another direction is another link");
        assert!(links.confirm(R2, R1, 1_000_000 + LINK_FAILURE_WINDOW_US - 1), "the second report confirms it");
        assert!(!links.confirm(R2, R1, 50_000_000), "confirmed links are forgotten");
        assert!(!links.confirm(R2, R1, 50_000_000 + LINK_FAILURE_WINDOW_US), "a stale report is a first one again");
    }

    #[test]
    fn an_early_request_waits_for_the_threshold_and_the_minimum() {
        let mut pacer = MtorrPacer::new();
        pacer.note_route_error();
        pacer.note_route_error();
        pacer.note_route_error();
        assert!(!pacer.early_due(30, 0), "no policy: the fixed interval only");
        pacer.set_policy(Some(ConcentratorPolicy::new(10, 60, 3, 1)));
        pacer.note_route_error();
        pacer.note_route_error();
        assert!(!pacer.early_due(30, 0), "two route errors of three");
        pacer.note_route_error();
        assert!(!pacer.early_due(9, 0), "within the least interval");
        assert!(pacer.early_due(10, 0));
        pacer.restart();
        assert!(!pacer.early_due(30, 0), "a request was sent: count afresh");
        pacer.note_delivery_failure();
        assert!(pacer.early_due(30, 0), "one delivery failure of one");
    }

    #[test]
    fn a_zero_threshold_never_calls_for_an_early_request() {
        let mut pacer = MtorrPacer::new();
        pacer.set_policy(Some(ConcentratorPolicy::new(10, 60, 0, 0)));
        for _ in 0..10_u8 {
            pacer.note_route_error();
            pacer.note_delivery_failure();
        }
        assert!(!pacer.early_due(59, 0));
    }

    #[test]
    fn route_records_in_flight_hold_the_early_request_back() {
        let mut pacer = MtorrPacer::new();
        pacer.set_policy(Some(ConcentratorPolicy::new(10, 60, 1, 0)));
        pacer.note_route_error();
        pacer.note_route_record(100_000_000);
        assert!(!pacer.early_due(20, 100_500_000), "records are still arriving");
        assert!(!pacer.early_due(21, 101_999_999));
        assert!(pacer.early_due(22, 102_000_000), "quiet for two seconds");
    }

    #[test]
    fn forgetting_the_history_keeps_only_the_policy() {
        let mut pacer = MtorrPacer::new();
        pacer.set_policy(Some(ConcentratorPolicy::new(10, 60, 1, 1)));
        pacer.note_route_error();
        pacer.note_delivery_failure();
        pacer.note_route_record(100_000_000);
        pacer.forget_history();
        assert!(!pacer.early_due(30, 100_000_001), "no error and no failure left");
        pacer.note_route_error();
        assert!(pacer.early_due(30, 100_000_001), "the policy stays; no Route Record holds it back");
    }

    #[test]
    fn one_child_keeps_a_quarter_of_the_queue_free() {
        let quarter = MAX_INDIRECT.div_euclid(4);
        // Below its share a child takes any free slot, even the last one.
        assert!(indirect_fair_share(0, 1, true));
        assert!(indirect_fair_share(quarter - 1, 1, true));
        // Beyond it, only while a quarter stays free.
        assert!(indirect_fair_share(quarter, quarter + 1, true));
        assert!(!indirect_fair_share(quarter, quarter, true));
        assert!(!indirect_fair_share(MAX_INDIRECT - quarter, quarter, true));
        // The only sleepy child may take the last slot.
        assert!(indirect_fair_share(MAX_INDIRECT - 1, 1, false));
        // A full queue takes nothing.
        assert!(!indirect_fair_share(0, 0, true));
        assert!(!indirect_fair_share(0, 0, false));
    }
}
