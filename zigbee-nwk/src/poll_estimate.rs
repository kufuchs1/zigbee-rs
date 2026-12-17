//! Observed poll interval of sleepy children (`adaptive-indirect`).
//!
//! A parent buffers frames for a sleepy child only until the child's next
//! MAC Data Request. The default transaction lifetime (≈7.68 s,
//! `macTransactionPersistenceTime` 0x01F4) loses every frame sent to a child
//! whose long-poll interval is longer — a sensor polling every 30 s outside
//! its fast-poll windows cannot be read. With this feature the parent learns
//! each child's poll interval from its Data Requests and keeps that child's
//! indirect frames until the next expected poll, bounded by
//! [`MAX_HOLD_SECS`] and by the child's negotiated End Device Timeout.
//!
//! The estimate is the largest interval seen within [`WINDOW_US`]: a sensor
//! that fast-polls for a few seconds after every exchange keeps its long-poll
//! hold, and a child that permanently polls faster drops to it once the
//! window has passed without a long interval. Holding a frame longer than
//! needed costs only the queue slot: it still goes out at the next poll.
//!
//! The estimates live in RAM. A child restored from the durable child table
//! after a reboot is seeded instead ([`PollEstimates::seed`]): until it is
//! heard to long-poll again, its frames are held up to its End Device
//! Timeout (capped by [`MAX_HOLD_SECS`]). Zigbee leaves a parent's
//! buffering time to its `macTransactionPersistenceTime`; the only bound a
//! sleepy child guarantees is its End Device Timeout, within which it must
//! poll (R21+ keepalive) or be aged out, so a frame held that long reaches
//! a live child at its next poll. Without the seed every frame to a
//! long-polling child after a parent restart expired after the default
//! 7.68 s, and APS retries spaced by that hold all missed its 30 s polls.
//!
//! No hold is shorter than the indirect queue's base lifetime
//! ([`crate::indirect::Queue::hold_ms`]), which an NCP host may set.

use zigbee_types::ShortAddress;

/// The longest hold a poll interval may call for and still count as a fast
/// poll for a seeded child ([`PollEstimates::seed`]): the spec's default
/// transaction lifetime (7.68 s), in whole seconds.
pub const DEFAULT_HOLD_SECS: u8 = 8;
/// Upper bound of an adaptive hold (one queue slot per frame, at most this
/// long; the host's confirm timeout is derived from it, ZRHP 7.3).
pub const MAX_HOLD_SECS: u8 = 64;

/// How long the largest observed interval stays authoritative (10 min).
pub const WINDOW_US: u32 = 600_000_000;

/// Seed interval of a restored child: holds of [`MAX_HOLD_SECS`], bounded
/// by its End Device Timeout.
const SEED_INTERVAL_MS: u32 = MAX_HOLD_SECS.widen::<u32>().saturating_mul(1_000);

/// Children tracked at once (the NCP's `max_children`).
pub const MAX_TRACKED: usize = crate::ncp_capacity_tier(16, 128, 64);

/// The poll-interval estimate of one child.
#[derive(Clone, Copy)]
struct Estimate {
    /// The child's short address.
    child:        ShortAddress,
    /// Largest poll interval (ms) seen since `max_since_us` (0 = one poll).
    interval_ms:  u32,
    /// Time of the child's last Data Request (or of the seeding).
    last_poll_us: u32,
    /// Start of the window in which `interval_ms` was the largest interval.
    max_since_us: u32,
    /// `last_poll_us` is a real poll (not the seeding time).
    polled:       bool,
    /// Conservative seed of a restored child, kept until a long poll is
    /// measured or a whole window passed.
    seeded:       bool,
}

/// What a parent learned of one child's polling, for a host's diagnostics
/// ([`PollEstimates::estimate`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PollEstimate {
    /// The poll interval the hold follows, ms: the largest interval heard in
    /// the window, 0 after a single poll, or the seed ([`MAX_HOLD_SECS`]) of
    /// a restored child not heard to long-poll yet (`learned` false).
    pub interval_ms:  u32,
    /// When the child last polled (or was seeded), µs of the NWK layer's
    /// clock (wrapping).
    pub last_poll_us: u32,
    /// The interval was measured, not seeded.
    pub learned:      bool,
    /// The child has polled since it was tracked.
    pub polled:       bool,
}

/// Per-child poll-interval estimates.
pub struct PollEstimates {
    /// One estimate per tracked child.
    entries: heapless::Vec<Estimate, MAX_TRACKED>,
}

impl PollEstimates {
    /// What is known of `child`'s polling, `None` for a child not tracked.
    #[inline]
    #[must_use = "the estimate is only read"]
    pub fn estimate(&self, child: ShortAddress) -> Option<PollEstimate> {
        self.entries.iter().find(|entry| entry.child == child).map(|entry| PollEstimate {
            interval_ms:  entry.interval_ms,
            last_poll_us: entry.last_poll_us,
            learned:      !entry.seeded,
            polled:       entry.polled,
        })
    }

    /// Forget a child (left or aged out).
    #[inline]
    pub fn forget(&mut self, child: ShortAddress) { self.entries.retain(|entry| entry.child != child); }

    /// Milliseconds to hold an indirect frame for `child`: the estimated
    /// poll interval plus a quarter and one second of margin (whole
    /// seconds), at most [`MAX_HOLD_SECS`] and `timeout_secs` (the child's
    /// End Device Timeout), and never less than `base_ms` (the indirect
    /// queue's base lifetime).
    #[inline]
    #[must_use = "the hold is only computed"]
    pub fn hold_ms(&self, child: ShortAddress, timeout_secs: u32, base_ms: u16) -> u32 {
        let interval_ms = self.entries.iter().find(|entry| entry.child == child).map_or(0, |entry| entry.interval_ms);
        let wanted_secs = wanted_hold_secs(interval_ms).min(timeout_secs).min(u32::from(MAX_HOLD_SECS));
        wanted_secs.saturating_mul(1_000).max(u32::from(base_ms))
    }

    /// Track `estimate`, replacing the child heard from least recently when
    /// the table is full.
    fn insert(&mut self, estimate: Estimate) {
        let now_us = estimate.last_poll_us;
        if self.entries.push(estimate).is_err()
            && let Some(oldest) = self.entries.iter_mut().max_by_key(|entry| now_us.wrapping_sub(entry.last_poll_us))
        {
            *oldest = estimate;
        }
    }

    /// No estimates yet.
    #[inline]
    #[must_use = "the estimates are only built"]
    pub const fn new() -> Self { Self { entries: heapless::Vec::new() } }

    /// Record one Data Request from `child` at `now_us`.
    #[inline]
    pub fn note_poll(&mut self, child: ShortAddress, now_us: u32) {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.child == child) else {
            self.insert(Estimate {
                child,
                last_poll_us: now_us,
                interval_ms: 0,
                max_since_us: now_us,
                polled: true,
                seeded: false,
            });
            return;
        };
        if !entry.polled {
            // The first poll after seeding: no interval yet.
            entry.last_poll_us = now_us;
            entry.polled = true;
            return;
        }
        let interval_ms = now_us.wrapping_sub(entry.last_poll_us).div_euclid(1_000);
        let window_passed = now_us.wrapping_sub(entry.max_since_us) >= WINDOW_US;
        let replace = if entry.seeded {
            // A fast-poll burst does not replace the seed; the first long
            // poll (one that needs more than the default hold) or a whole
            // window without one does.
            wanted_hold_secs(interval_ms) > u32::from(DEFAULT_HOLD_SECS) || window_passed
        } else {
            interval_ms >= entry.interval_ms || window_passed
        };
        if replace {
            entry.seeded = false;
            entry.interval_ms = interval_ms;
            entry.max_since_us = now_us;
        }
        entry.last_poll_us = now_us;
    }

    /// Seed a child restored after a reboot (nothing learned this power
    /// cycle): hold its frames up to its End Device Timeout until it is heard
    /// to long-poll. Replaces any estimate of that address. Out of line: it
    /// runs once per restored child and stays off its callers' frames.
    #[inline(never)]
    pub fn seed(&mut self, child: ShortAddress, now_us: u32) {
        self.forget(child);
        self.insert(Estimate {
            child,
            last_poll_us: now_us,
            interval_ms: SEED_INTERVAL_MS,
            max_since_us: now_us,
            polled: false,
            seeded: true,
        });
    }
}

impl Default for PollEstimates {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Hold for a measured poll interval: the interval plus a quarter and one
/// second (whole seconds), before the timeout/cap bounds.
const fn wanted_hold_secs(interval_ms: u32) -> u32 {
    interval_ms.saturating_add(interval_ms.div_euclid(4)).div_euclid(1_000).saturating_add(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indirect::DEFAULT_HOLD_MS;

    const CHILD: ShortAddress = ShortAddress::new(0x3D7A);
    /// The default base lifetime, ms.
    const BASE: u32 = DEFAULT_HOLD_MS.widen::<u32>();
    /// [`MAX_HOLD_SECS`] in ms.
    const MAX: u32 = MAX_HOLD_SECS.widen::<u32>() * 1_000;

    /// The hold of `child` over the default base lifetime.
    fn hold(estimates: &PollEstimates, child: ShortAddress, timeout_secs: u32) -> u32 {
        estimates.hold_ms(child, timeout_secs, DEFAULT_HOLD_MS)
    }

    #[test]
    fn an_unknown_child_gets_the_default_hold() {
        let estimates = PollEstimates::new();
        assert_eq!(hold(&estimates, CHILD, 60 << 14), BASE);
        assert_eq!(estimates.estimate(CHILD), None);
    }

    #[test]
    fn the_estimate_shows_the_learned_interval_or_the_seed() {
        let mut estimates = PollEstimates::new();
        estimates.seed(CHILD, 5_000_000);
        assert_eq!(
            estimates.estimate(CHILD),
            Some(PollEstimate {
                interval_ms:  SEED_INTERVAL_MS,
                last_poll_us: 5_000_000,
                learned:      false,
                polled:       false,
            })
        );
        estimates.note_poll(CHILD, 6_000_000);
        estimates.note_poll(CHILD, 36_000_000);
        assert_eq!(
            estimates.estimate(CHILD),
            Some(PollEstimate {
                interval_ms:  30_000,
                last_poll_us: 36_000_000,
                learned:      true,
                polled:       true,
            })
        );
    }

    #[test]
    fn a_long_poll_interval_extends_the_hold() {
        let mut estimates = PollEstimates::new();
        estimates.note_poll(CHILD, 1_000_000);
        estimates.note_poll(CHILD, 31_000_000);
        // 30 s + 7.5 s + 1 s.
        assert_eq!(hold(&estimates, CHILD, 60 << 14), 38_000);
        // Bounded by the child's End Device Timeout and the global cap.
        assert_eq!(hold(&estimates, CHILD, 20), 20_000);
        estimates.note_poll(CHILD, 131_000_000);
        assert_eq!(hold(&estimates, CHILD, 60 << 14), MAX);
    }

    #[test]
    fn a_fast_poll_burst_keeps_the_long_poll_hold_for_the_window() {
        let mut estimates = PollEstimates::new();
        estimates.note_poll(CHILD, 0);
        estimates.note_poll(CHILD, 30_000_000);
        // A fast-poll burst (250 ms) after an exchange keeps the hold.
        let mut now = 30_000_000;
        for _ in 0_u32..200 {
            now += 250_000;
            estimates.note_poll(CHILD, now);
        }
        assert_eq!(hold(&estimates, CHILD, 60 << 14), 38_000);
        // Polling only fast for a whole window drops back to the default.
        while now < 30_000_000 + WINDOW_US + 1_000_000 {
            now += 250_000;
            estimates.note_poll(CHILD, now);
        }
        assert_eq!(hold(&estimates, CHILD, 60 << 14), BASE);
    }

    /// A child restored after a reboot is held up to its End Device Timeout
    /// (capped) until it is heard to long-poll; fast polls do not undo the
    /// seed, the first long poll replaces it.
    #[test]
    fn a_restored_child_is_held_until_its_long_poll_is_relearned() {
        let mut estimates = PollEstimates::new();
        estimates.seed(CHILD, 5_000_000);
        assert_eq!(hold(&estimates, CHILD, 60 << 14), MAX);
        assert_eq!(hold(&estimates, CHILD, 20), 20_000, "End Device Timeout");
        assert_eq!(hold(&estimates, CHILD, 2), BASE);
        // First poll 50 s after the restore: no interval measured from the
        // seeding time.
        let mut now = 55_000_000;
        estimates.note_poll(CHILD, now);
        assert_eq!(hold(&estimates, CHILD, 60 << 14), MAX);
        // A fast-poll burst keeps the seed.
        for _ in 0_u32..20 {
            now += 250_000;
            estimates.note_poll(CHILD, now);
        }
        assert_eq!(hold(&estimates, CHILD, 60 << 14), MAX);
        // The first 30 s long poll is learned.
        now += 30_000_000;
        estimates.note_poll(CHILD, now);
        assert_eq!(hold(&estimates, CHILD, 60 << 14), 38_000);
        // From then on the usual window rules: a burst keeps 38 s.
        now += 250_000;
        estimates.note_poll(CHILD, now);
        assert_eq!(hold(&estimates, CHILD, 60 << 14), 38_000);
    }

    #[test]
    fn a_restored_child_that_only_fast_polls_drops_the_seed_after_a_window() {
        let mut estimates = PollEstimates::new();
        estimates.seed(CHILD, 0);
        let mut now = 0;
        while now < WINDOW_US + 1_000_000 {
            now += 1_000_000;
            estimates.note_poll(CHILD, now);
        }
        assert_eq!(hold(&estimates, CHILD, 60 << 14), BASE);
    }

    #[test]
    fn a_full_table_replaces_the_least_recent_child() {
        let mut estimates = PollEstimates::new();
        for index in 0..u16::try_from(MAX_TRACKED).unwrap_or(u16::MAX) {
            estimates.note_poll(ShortAddress::new(index + 1), u32::from(index));
        }
        estimates.note_poll(CHILD, 1_000);
        estimates.note_poll(CHILD, 40_001_000);
        assert!(hold(&estimates, CHILD, 60 << 14) > BASE);
        // Child 1 (the least recent) was replaced.
        assert_eq!(hold(&estimates, ShortAddress::new(1), 60 << 14), BASE);
    }

    /// The base lifetime an NCP host sets is the shortest hold: it lifts an
    /// unknown child, a fast poller and a short End Device Timeout alike,
    /// and a longer learned hold stays.
    #[test]
    fn the_base_lifetime_is_the_shortest_hold() {
        let mut estimates = PollEstimates::new();
        assert_eq!(estimates.hold_ms(CHILD, 60 << 14, 30_000), 30_000);
        assert_eq!(estimates.hold_ms(CHILD, 60 << 14, 2_000), 2_000);
        estimates.note_poll(CHILD, 1_000_000);
        estimates.note_poll(CHILD, 31_000_000);
        assert_eq!(estimates.hold_ms(CHILD, 60 << 14, 30_000), 38_000);
        assert_eq!(estimates.hold_ms(CHILD, 20, 30_000), 30_000, "End Device Timeout below the base");
        assert_eq!(estimates.hold_ms(CHILD, 20, 2_000), 20_000);
    }
}
