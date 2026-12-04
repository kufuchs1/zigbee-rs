//! Adaptive persistence of GPD security frame counters, shared by the Proxy
//! Table and the Sink Table.
//!
//! A protected GPD's frame counter must survive a reboot without ever
//! accepting a counter twice. Two persistence modes trade flash wear against
//! frames rejected after a reboot:
//!
//! - **batched** (the original behaviour): the counter is written only after it
//!   advanced by `stride` since the last write, and a restore skips it ahead by
//!   `stride - 1`, the most that can have been accepted unwritten. Up to
//!   `stride - 1` genuinely new frames are rejected after a reboot; right for
//!   frequent reporters (a sensor every 60 s writes once per ~64 min).
//! - **exact**: every accepted frame is written and a restore uses the written
//!   counter itself, so no new frame is lost after a reboot; right for rare,
//!   user-visible commands (a switch press).
//!
//! The mode is chosen per accepted frame: a GPD *event* command
//! ([`is_event_command`]: anything below the attribute-reporting range
//! 0xA0) uses exact persistence while a shared write budget
//! ([`ExactBudget`]: `exact_burst` writes, refilled one per
//! `exact_refill_ms`) allows it; reports, and events beyond the budget, use
//! batched persistence. Every mode change is itself written together with
//! the counter, so the stored mode always describes the stored counter:
//!
//! - entering exact writes the current counter (nothing is unwritten);
//! - leaving exact writes the current counter as batched, so the restore floor
//!   `counter + stride - 1` covers the frames that follow unwritten.
//!
//! The persistence layer stores the mode next to each counter; journals
//! without it restore as batched, which is always safe.
//!
//! The one remaining window is shared by both modes: a frame accepted (and
//! acted upon) after its write was requested but before that write
//! completed in the same router loop pass can be accepted once more after a
//! power loss in between.

use core::mem;

/// Default [`CounterPolicy::exact_burst`]: up to 16 exact writes in a burst.
pub const DEFAULT_EXACT_COUNTER_BURST: u8 = 16;
/// Default [`CounterPolicy::exact_refill_ms`]: one exact write per minute
/// sustained (at most 1,440 a day per table).
pub const DEFAULT_EXACT_COUNTER_REFILL_MS: u32 = 60_000;

/// Counter persistence policy of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the proxy's and the sink's counter persistence policy; the type name is public API of zigbee-gp"
)]
pub struct CounterPolicy {
    /// Exact writes allowed in a burst; 0 disables exact persistence.
    pub exact_burst:     u8,
    /// One exact write is refilled per this many milliseconds.
    pub exact_refill_ms: u32,
    /// Batched stride (see the module docs); 1 writes every frame.
    pub stride:          u32,
}

impl CounterPolicy {
    /// Lowest counter a restored entry may accept next minus one: the stored
    /// counter itself when it was written exactly, otherwise skipped ahead
    /// by `stride - 1`.
    #[inline]
    #[must_use = "the floor is only computed"]
    pub const fn restore_floor(&self, stored: u32, exact: bool) -> u32 {
        if exact { stored } else { stored.saturating_add(self.stride.saturating_sub(1)) }
    }
}

/// Token bucket bounding exact writes of one table (flash wear).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactBudget {
    /// When `tokens` was last refilled (or found full).
    refilled_ms: u32,
    /// Whether the budget was used before; it starts full on its first use.
    started:     bool,
    /// Exact writes left.
    tokens:      u8,
}

impl Default for ExactBudget {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl ExactBudget {
    /// A budget that starts full on its first use.
    #[inline]
    #[must_use = "the budget is only built"]
    pub const fn new() -> Self { Self { refilled_ms: 0, started: false, tokens: 0 } }

    /// Take one exact write at `now_ms`, if the budget allows it.
    #[inline]
    pub fn take(&mut self, now_ms: u32, policy: &CounterPolicy) -> bool {
        let burst = policy.exact_burst;
        if burst == 0 {
            return false;
        }
        if self.started {
            if let Some(gained) = now_ms.wrapping_sub(self.refilled_ms).checked_div(policy.exact_refill_ms) {
                if gained != 0 {
                    let room = burst.saturating_sub(self.tokens);
                    let refill = u8::try_from(gained).map_or(room, |whole| whole.min(room));
                    self.tokens = burst.min(self.tokens.saturating_add(refill));
                    self.refilled_ms = self.refilled_ms.wrapping_add(gained.wrapping_mul(policy.exact_refill_ms));
                }
                if self.tokens == burst {
                    self.refilled_ms = now_ms;
                }
            }
        } else {
            self.started = true;
            self.tokens = burst;
            self.refilled_ms = now_ms;
        }
        let Some(tokens) = self.tokens.checked_sub(1) else { return false };
        self.tokens = tokens;
        true
    }
}

/// Whether a GPD command is an *event* rather than a report, request or
/// commissioning command.
///
/// Events are the commands below 0xA0 (switch, level, scene, door lock,
/// generic switch, ...); 0xA0..=0xBF are reports, requests and
/// manufacturer-specific commands, 0xE0.. commissioning.
#[inline]
#[must_use = "the command is only classified"]
pub const fn is_event_command(command_id: u8) -> bool { command_id < 0xA0 }

/// Record an accepted protected `counter` of an entry whose last write was
/// `persisted` in mode `exact`. Returns whether the entry must be written
/// now; `persisted` and `exact` then describe that write.
#[inline]
pub fn on_accepted(
    persisted: &mut u32,
    exact: &mut bool,
    counter: u32,
    event: bool,
    budget: &mut ExactBudget,
    policy: &CounterPolicy,
    now_ms: u32,
) -> bool {
    let write = if event && budget.take(now_ms, policy) {
        *exact = true;
        true
    } else {
        // Leaving exact mode writes, so the batched restore floor covers the
        // frames that follow unwritten; batched mode writes once per stride.
        let left_exact = mem::replace(exact, false);
        left_exact || counter.wrapping_sub(*persisted) >= policy.stride.max(1)
    };
    if write {
        *persisted = counter;
    }
    write
}

#[cfg(test)]
mod tests {
    use super::{CounterPolicy, ExactBudget, is_event_command, on_accepted};
    use core::iter;

    const POLICY: CounterPolicy = CounterPolicy { exact_burst: 4, exact_refill_ms: 1_000, stride: 64 };

    /// A table entry backed by a simulated journal: `stored` is what flash
    /// holds (counter, exact).
    struct Entry {
        /// The mode of the last write.
        exact:     bool,
        /// The highest accepted counter.
        live:      u32,
        /// The counter of the last write.
        persisted: u32,
        /// What the journal holds.
        stored:    (u32, bool),
    }

    impl Entry {
        fn new(counter: u32, exact: bool) -> Self {
            Self { exact, live: counter, persisted: counter, stored: (counter, exact) }
        }

        fn reboot(&self) -> Self {
            let floor = POLICY.restore_floor(self.stored.0, self.stored.1);
            Self { exact: self.stored.1, live: floor, persisted: self.stored.0, stored: self.stored }
        }

        /// Accept `counter` if fresh; write it when the policy says so.
        fn rx(&mut self, counter: u32, event: bool, budget: &mut ExactBudget, now: u32) -> bool {
            if counter <= self.live {
                return false;
            }
            self.live = counter;
            if on_accepted(&mut self.persisted, &mut self.exact, counter, event, budget, &POLICY, now) {
                self.stored = (self.live, self.exact);
            }
            true
        }
    }

    #[test]
    fn event_commands_are_below_the_reporting_range() {
        for id in [0x00, 0x20, 0x21, 0x22, 0x34, 0x60, 0x69, 0x9F] {
            assert!(is_event_command(id), "{id:#04x}");
        }
        for id in [0xA0, 0xA2, 0xAF, 0xB0, 0xE0, 0xE2, 0xF0] {
            assert!(!is_event_command(id), "{id:#04x}");
        }
    }

    #[test]
    fn budget_refills_and_caps_at_the_burst() {
        let mut budget = ExactBudget::new();
        for _ in 0_u8..4 {
            assert!(budget.take(0, &POLICY));
        }
        assert!(!budget.take(999, &POLICY));
        assert!(budget.take(1_000, &POLICY));
        assert!(!budget.take(1_500, &POLICY));
        // A long pause refills to the burst only.
        for _ in 0_u8..4 {
            assert!(budget.take(1_000_000, &POLICY));
        }
        assert!(!budget.take(1_000_000, &POLICY));
        // Disabled.
        let off = CounterPolicy { exact_burst: 0, ..POLICY };
        assert!(!ExactBudget::new().take(0, &off));
    }

    #[test]
    fn budget_survives_clock_wrap() {
        let mut budget = ExactBudget::new();
        for _ in 0_u8..4 {
            assert!(budget.take(u32::MAX - 100, &POLICY));
        }
        assert!(!budget.take(u32::MAX, &POLICY));
        assert!(budget.take(1_000, &POLICY));
    }

    /// Reboot after `frames` accepted frames in a mode; every accepted counter
    /// is rejected afterwards and the first new one is accepted when the mode
    /// promises it.
    fn reboot_after(frames: u32, event: bool) {
        let mut budget = ExactBudget::new();
        // Commissioned exactly at 1000 (a new entry is written exactly).
        let mut entry = Entry::new(1000, true);
        let mut now = 0_u32;
        let mut accepted = heapless::Vec::<u32, 128>::new();
        for i in 1..=frames {
            now = now.strict_add(60_000);
            let counter = 1000_u32.strict_add(i);
            assert!(entry.rx(counter, event, &mut budget, now));
            assert_ok!(accepted.push(counter));
        }
        let mut rebooted = entry.reboot();
        for &counter in accepted.iter().chain(iter::once(&1000)) {
            assert!(
                !rebooted.rx(counter, event, &mut ExactBudget::new(), now),
                "{frames} frames, event {event}: replayed {counter} accepted"
            );
        }
        let last = 1000_u32.strict_add(frames);
        if event {
            assert!(
                rebooted.rx(last.strict_add(1), event, &mut ExactBudget::new(), now.strict_add(60_000)),
                "{frames} frames: the next press must be accepted"
            );
        } else {
            // Batched: the floor never undercuts an accepted counter.
            assert!(rebooted.live >= last);
            assert!(rebooted.live < last.strict_add(POLICY.stride));
        }
    }

    #[test]
    fn reboot_after_1_2_64_65_frames_in_both_modes() {
        for frames in [1, 2, 64, 65] {
            reboot_after(frames, true);
            reboot_after(frames, false);
        }
    }

    #[test]
    fn exact_mode_writes_every_event_and_batched_mode_every_stride() {
        let mut budget = ExactBudget::new();
        let mut exact = Entry::new(0, true);
        let mut exact_writes = 0_u32;
        for i in 1..=10 {
            let before = exact.stored;
            exact.rx(i, true, &mut budget, i.strict_mul(60_000));
            exact_writes = exact_writes.strict_add(u32::from(exact.stored != before));
        }
        assert_eq!(exact_writes, 10, "one write per press");
        let mut batched = Entry::new(0, false);
        let mut batched_writes = 0_u32;
        for i in 1..=640 {
            let before = batched.stored;
            batched.rx(i, false, &mut budget, i.strict_mul(60_000));
            batched_writes = batched_writes.strict_add(u32::from(batched.stored != before));
        }
        assert_eq!(batched_writes, 10, "one write per stride");
    }

    #[test]
    fn mode_changes_are_written_and_never_reuse_a_counter() {
        // Events beyond the budget, mixed with reports, with a reboot after
        // every frame: no counter is ever accepted twice.
        let mut budget = ExactBudget::new();
        let mut entry = Entry::new(5000, true);
        let mut seen = heapless::Vec::<u32, 512>::new();
        let mut now = 0_u32;
        for i in 1..=300_u32 {
            // Every seventh frame is a report; 30 frames 10 ms apart alternate
            // with 20 frames 2 s apart.
            let event = !i.is_multiple_of(7);
            let burst = i.checked_rem(50).is_some_and(|phase| phase < 30);
            now = now.wrapping_add(if burst { 10 } else { 2_000 });
            let counter = 5000_u32.strict_add(i);
            assert!(entry.rx(counter, event, &mut budget, now));
            assert_ok!(seen.push(counter));
            let mut rebooted = entry.reboot();
            for &old in &seen {
                assert!(!rebooted.rx(old, event, &mut ExactBudget::new(), now), "frame {i}: replayed {old}");
            }
        }
    }

    #[test]
    fn leaving_exact_mode_writes_the_batched_floor() {
        let mut budget = ExactBudget::new();
        let mut entry = Entry::new(100, true);
        assert!(entry.rx(101, true, &mut budget, 0));
        assert_eq!(entry.stored, (101, true));
        // A report leaves exact mode with a write.
        assert!(entry.rx(102, false, &mut budget, 0));
        assert_eq!(entry.stored, (102, false));
        // Unwritten frames inside the stride are covered by the floor.
        assert!(entry.rx(150, false, &mut budget, 0));
        assert_eq!(entry.stored, (102, false));
        assert_eq!(entry.reboot().live, 102 + 63);
    }
}
