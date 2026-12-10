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
//! - [`BroadcastBudget`]: a token bucket for broadcasts the host originates, so
//!   a host cannot fill the broadcast transaction tables of the mesh faster
//!   than they drain (R22 §3.6.5, `nwkNetworkBroadcastDeliveryTime`).
//! - [`indirect_fair_share`]: how many of the indirect queue's slots one sleepy
//!   child may take while other children may still need one.

use crate::{NwkLayer, indirect::MAX_INDIRECT, routing::ConcentratorType};
use zigbee_mac::MacDriver;
use zigbee_types::ShortAddress;

/// Broadcasts a host may originate back to back.
///
/// An `EmberZNet` coordinator refuses a broadcast once its 15-entry broadcast
/// table (`SL_ZIGBEE_BROADCAST_TABLE_SIZE`) is full, every entry living
/// `nwkNetworkBroadcastDeliveryTime` (9 s). Twelve leaves three entries of
/// such a table to the broadcasts the coordinator relays and its own stack's.
pub const HOST_BROADCAST_BURST: u8 = 12;

/// One host broadcast token is earned back every 750 ms: the burst per
/// `nwkNetworkBroadcastDeliveryTime` (12 per 9 s).
pub const HOST_BROADCAST_REFILL_US: u32 = 750_000;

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

/// The host broadcast token bucket.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BroadcastBudget {
    /// Clock (µs) up to which tokens were earned.
    refill_mark_us: u32,
    /// Broadcasts the host may originate now.
    tokens:         u8,
}

impl BroadcastBudget {
    /// A full bucket.
    pub(crate) const fn new() -> Self { Self { refill_mark_us: 0, tokens: HOST_BROADCAST_BURST } }

    /// Earn the tokens due by `now_us`. Called from the maintenance pass as
    /// well, so the wrapping clock never hides more than a second.
    pub(crate) fn refill(&mut self, now_us: u32) {
        if self.tokens >= HOST_BROADCAST_BURST {
            self.refill_mark_us = now_us;
            return;
        }
        let earned = now_us.wrapping_sub(self.refill_mark_us).div_euclid(HOST_BROADCAST_REFILL_US);
        if earned == 0 {
            return;
        }
        let tokens = u32::from(self.tokens).saturating_add(earned);
        self.tokens = u8::try_from(tokens).unwrap_or(HOST_BROADCAST_BURST).min(HOST_BROADCAST_BURST);
        self.refill_mark_us = if self.tokens >= HOST_BROADCAST_BURST {
            now_us
        } else {
            self.refill_mark_us.wrapping_add(earned.saturating_mul(HOST_BROADCAST_REFILL_US))
        };
    }

    /// Take one token at `now_us`; `false` when the bucket is empty.
    pub(crate) fn take(&mut self, now_us: u32) -> bool {
        self.refill(now_us);
        let Some(left) = self.tokens.checked_sub(1) else {
            return false;
        };
        self.tokens = left;
        true
    }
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
    /// Take one of the host's broadcast tokens ([`BroadcastBudget`]): `false`
    /// when the host has used up its burst and has to wait for the next
    /// token. Only for broadcasts and groupcasts the host originates; the
    /// stack's own and relayed broadcasts are not counted.
    #[inline]
    #[must_use = "a refused broadcast must not be sent"]
    pub fn admit_host_broadcast(&mut self) -> bool {
        let now_us = self.mac.monotonic_micros();
        self.host_broadcasts.take(now_us)
    }

    /// Invalidate every source route that runs over the link a Network
    /// Status from `reporter` about `destination` reports broken.
    ///
    /// The relay that sends a source route failure could not hand the frame
    /// to the next hop of the route it was carrying (R22 §3.6.3.3.2): that
    /// link is gone for every destination behind it, not only for the one
    /// named. Each such route is dropped with its routing entry, as the
    /// named destination's is, so the next frame to any of them looks for a
    /// new path instead of dying at the same relay. Returns how many routes
    /// beyond the named one were dropped.
    pub(crate) fn invalidate_source_routes_over(&mut self, reporter: ShortAddress, destination: ShortAddress) -> usize {
        let Some(next) = self.source_route_table.hop_after(destination, reporter) else {
            return 0;
        };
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

    /// Maintenance: earn host broadcast tokens and schedule an early
    /// many-to-one Route Request when [`MtorrPacer::early_due`] says so.
    pub(crate) fn pace_concentrator(&mut self, elapsed_secs: u16) {
        let now_us = self.mac.monotonic_micros();
        self.host_broadcasts.refill(now_us);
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
    fn the_broadcast_budget_allows_a_burst_then_paces() {
        let mut budget = BroadcastBudget::new();
        let mut now = 5_000_000;
        for _ in 0..HOST_BROADCAST_BURST {
            assert!(budget.take(now));
        }
        assert!(!budget.take(now), "the burst is spent");
        now += HOST_BROADCAST_REFILL_US - 1;
        assert!(!budget.take(now), "no token before a refill period");
        now += 1;
        assert!(budget.take(now));
        assert!(!budget.take(now));
        // A long silence refills the burst, never more.
        now += 60_000_000;
        for _ in 0..HOST_BROADCAST_BURST {
            assert!(budget.take(now));
        }
        assert!(!budget.take(now));
    }

    #[test]
    fn the_broadcast_budget_survives_the_clock_wrap() {
        let mut budget = BroadcastBudget::new();
        let start = u32::MAX - 100_000;
        for _ in 0..HOST_BROADCAST_BURST {
            assert!(budget.take(start));
        }
        let later = start.wrapping_add(HOST_BROADCAST_REFILL_US.saturating_mul(2));
        assert!(budget.take(later));
        assert!(budget.take(later));
        assert!(!budget.take(later));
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
