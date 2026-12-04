//! Power management for Zigbee devices.
//!
//! Manages sleep/wake cycles for Sleepy End Devices (SEDs):
//! - Poll Control cluster integration
//! - Sleep scheduling based on reporting intervals
//! - MAC poll timing
//! - Deep sleep with wake-on-timer or wake-on-GPIO

use core::mem;

/// First retry delay after a poll the parent did not acknowledge.
pub const FAILED_POLL_RETRY_BASE_MS: u32 = 1_000;
/// Largest back-off exponent: the retry delay doubles per consecutive failure
/// up to `FAILED_POLL_RETRY_BASE_MS << FAILED_POLL_MAX_SHIFT` and never
/// exceeds the configured poll interval.
const FAILED_POLL_MAX_SHIFT: u8 = 5;

/// Power mode for the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-tests (tests/src/runtime_tests.rs) names `power::PowerMode`; the rename belongs to the integration \
              step"
)]
pub enum PowerMode {
    /// Always on — router or mains-powered end device.
    AlwaysOn,
    /// Deep sleep — wake only on timer or external event.
    DeepSleep {
        /// Wake interval in seconds.
        wake_interval_s: u32,
    },
    /// Sleepy End Device — periodic wake for polling.
    Sleepy {
        /// Poll interval in milliseconds.
        poll_interval_ms: u32,
        /// How long to stay awake after activity (ms).
        wake_duration_ms: u32,
    },
}

/// Sleep decision made by the power manager.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum SleepDecision {
    /// Deep sleep for the given duration (ms). Only RTC + wake sources active.
    DeepSleep(u32),
    /// Light sleep for the given duration (ms). CPU halted, RAM retained.
    LightSleep(u32),
    /// Stay awake — pending work.
    StayAwake,
}

/// Power manager state.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-tests (tests/src/runtime_tests.rs) names `power::PowerManager`; the rename belongs to the \
              integration step"
)]
pub struct PowerManager {
    /// Consecutive polls the parent did not acknowledge. While non-zero the
    /// next poll is due after a bounded exponential back-off instead of the
    /// full poll interval (see [`PowerManager::record_failed_poll`]).
    failed_polls:     u8,
    /// A unicast APS data frame arrived since the application last took it
    /// ([`PowerManager::take_inbound_unicast`]). Fits the padding after the
    /// flags, so the manager does not grow.
    inbound_unicast:  bool,
    /// When the last activity (rx/tx, user input, sensor read) happened.
    last_activity_ms: u32,
    /// When the last MAC poll was attempted.
    last_poll_ms:     u32,
    /// The current power mode.
    mode:             PowerMode,
    /// Attribute reports wait to be sent.
    pending_reports:  bool,
    /// Transmissions wait to be sent.
    pending_tx:       bool,
}

impl PowerManager {
    /// Decide whether to sleep based on current state.
    #[must_use = "the decision is only computed"]
    #[inline]
    pub fn decide(&self, now_ms: u32) -> SleepDecision {
        // Never sleep if pending work
        if self.pending_tx || self.pending_reports {
            return SleepDecision::StayAwake;
        }

        match self.mode {
            PowerMode::AlwaysOn => SleepDecision::StayAwake,

            PowerMode::Sleepy { poll_interval_ms, wake_duration_ms } => {
                let since_activity = now_ms.wrapping_sub(self.last_activity_ms);
                if since_activity < wake_duration_ms {
                    return SleepDecision::StayAwake;
                }

                let effective_interval_ms = self.effective_poll_interval(poll_interval_ms);
                let since_poll = now_ms.wrapping_sub(self.last_poll_ms);
                if since_poll >= effective_interval_ms {
                    // Need to poll soon
                    return SleepDecision::StayAwake;
                }

                SleepDecision::LightSleep(effective_interval_ms.saturating_sub(since_poll))
            },

            PowerMode::DeepSleep { wake_interval_s } => {
                let since_activity = now_ms.wrapping_sub(self.last_activity_ms);
                if since_activity < 1000 {
                    return SleepDecision::StayAwake;
                }
                SleepDecision::DeepSleep(wake_interval_s.saturating_mul(1000))
            },
        }
    }

    /// Delay from the last poll attempt to the next due poll.
    fn effective_poll_interval(&self, poll_interval_ms: u32) -> u32 {
        if self.failed_polls == 0 {
            return poll_interval_ms;
        }
        let shift = self.failed_polls.saturating_sub(1).min(FAILED_POLL_MAX_SHIFT);
        poll_interval_ms.min(FAILED_POLL_RETRY_BASE_MS << shift)
    }

    /// Consecutive unacknowledged polls since the last acknowledged one.
    #[must_use = "the count is only read"]
    #[inline]
    pub const fn failed_polls(&self) -> u8 { self.failed_polls }

    /// Get the current power mode.
    #[must_use = "the mode is only read"]
    #[inline]
    pub const fn mode(&self) -> PowerMode { self.mode }

    /// A manager in `mode`, with no activity, poll or pending work recorded.
    #[must_use = "the manager is only built"]
    #[inline]
    pub const fn new(mode: PowerMode) -> Self {
        Self {
            failed_polls: 0,
            inbound_unicast: false,
            last_activity_ms: 0,
            last_poll_ms: 0,
            mode,
            pending_reports: false,
            pending_tx: false,
        }
    }

    /// Record that activity occurred (rx/tx, user input, sensor read).
    #[inline]
    pub const fn record_activity(&mut self, now_ms: u32) { self.last_activity_ms = now_ms; }

    /// Record a poll the parent did not acknowledge.
    ///
    /// The attempt still counts as a poll for pacing, so retries no longer
    /// depend on how often the caller ticks (a tight tick loop used to re-poll
    /// a silent parent on every tick and drain the battery). The retry is due
    /// after `FAILED_POLL_RETRY_BASE_MS`, doubling per consecutive failure and
    /// capped at the configured poll interval, so a transient miss is retried
    /// quickly while a dead parent costs at most one poll per interval.
    #[inline]
    pub const fn record_failed_poll(&mut self, now_ms: u32) {
        self.last_poll_ms = now_ms;
        self.failed_polls = self.failed_polls.saturating_add(1);
    }

    /// Record a unicast APS data frame addressed to this device: a request,
    /// a command or a response from a peer. APS acknowledgements,
    /// duplicates and broadcast or group frames are not recorded.
    #[inline]
    pub const fn record_inbound_unicast(&mut self) { self.inbound_unicast = true; }

    /// Record that a MAC poll was sent and acknowledged by the parent.
    #[inline]
    pub const fn record_poll(&mut self, now_ms: u32) {
        self.last_poll_ms = now_ms;
        self.failed_polls = 0;
    }

    /// Set a new power mode.
    #[inline]
    pub const fn set_mode(&mut self, mode: PowerMode) { self.mode = mode; }

    /// Set whether there are pending attribute reports.
    #[inline]
    pub const fn set_pending_reports(&mut self, pending: bool) { self.pending_reports = pending; }

    /// Set whether there are pending transmissions.
    #[inline]
    pub const fn set_pending_tx(&mut self, pending: bool) { self.pending_tx = pending; }

    /// Check if it's time to send a MAC poll (for SEDs).
    #[must_use = "the answer is only computed"]
    #[inline]
    pub fn should_poll(&self, now_ms: u32) -> bool {
        match self.mode {
            PowerMode::Sleepy { poll_interval_ms, wake_duration_ms: _ } => {
                now_ms.wrapping_sub(self.last_poll_ms) >= self.effective_poll_interval(poll_interval_ms)
            },
            PowerMode::AlwaysOn | PowerMode::DeepSleep { wake_interval_s: _ } => false,
        }
    }

    /// Whether a unicast APS data frame arrived since the previous call.
    ///
    /// A sleepy application that schedules its own polls uses this to keep
    /// polling fast while a peer — typically a hub interviewing or
    /// configuring the device — is exchanging frames with it, so each next
    /// request waits one fast poll instead of one long poll at the parent.
    #[inline]
    pub const fn take_inbound_unicast(&mut self) -> bool { mem::replace(&mut self.inbound_unicast, false) }
}

impl Default for PowerManager {
    #[inline]
    fn default() -> Self { Self::new(PowerMode::AlwaysOn) }
}

#[cfg(test)]
mod tests {
    use super::{PowerManager, PowerMode, SleepDecision};
    use core::mem::size_of;

    #[test]
    fn sleepy_poll_uses_monotonic_time() {
        let mut power = PowerManager::new(PowerMode::Sleepy { poll_interval_ms: 1_000, wake_duration_ms: 300 });

        assert!(!power.should_poll(0));
        assert!(!power.should_poll(999));
        assert!(power.should_poll(1_000));

        power.record_poll(1_000);
        assert!(!power.should_poll(1_999));
        assert!(power.should_poll(2_000));
    }

    #[test]
    fn inbound_unicast_is_taken_once_and_costs_no_size() {
        let mut power = PowerManager::default();
        assert!(!power.take_inbound_unicast());
        power.record_inbound_unicast();
        power.record_inbound_unicast();
        assert!(power.take_inbound_unicast());
        assert!(!power.take_inbound_unicast());
        // The flag lives in the padding after the other flags.
        assert_eq!(size_of::<PowerManager>(), size_of::<PowerMode>() + 2 * 4 + 4);
    }

    #[test]
    fn failed_polls_back_off_exponentially_up_to_the_poll_interval() {
        let mut power = PowerManager::new(PowerMode::Sleepy { poll_interval_ms: 7_500, wake_duration_ms: 300 });

        power.record_failed_poll(10_000);
        // Re-ticking at the same instant must not re-poll.
        assert!(!power.should_poll(10_000));
        assert!(!power.should_poll(10_999));
        assert!(power.should_poll(11_000));
        assert!(matches!(power.decide(10_500), SleepDecision::LightSleep(500)));

        power.record_failed_poll(11_000);
        assert!(!power.should_poll(12_999));
        assert!(power.should_poll(13_000));

        power.record_failed_poll(13_000);
        assert!(power.should_poll(17_000));

        // 8 s back-off is capped by the 7.5 s poll interval.
        power.record_failed_poll(17_000);
        assert!(!power.should_poll(24_499));
        assert!(power.should_poll(24_500));

        // Saturates instead of overflowing on a long outage.
        for _ in 0_u16..300 {
            power.record_failed_poll(30_000);
        }
        assert_eq!(power.failed_polls(), u8::MAX);
        assert!(!power.should_poll(37_499));
        assert!(power.should_poll(37_500));

        // An acknowledged poll restores the normal cadence.
        power.record_poll(40_000);
        assert_eq!(power.failed_polls(), 0);
        assert!(!power.should_poll(47_499));
        assert!(power.should_poll(47_500));
    }

    #[test]
    fn sleepy_poll_interval_survives_clock_wrap() {
        let mut power = PowerManager::new(PowerMode::Sleepy { poll_interval_ms: 1_000, wake_duration_ms: 300 });

        power.record_poll(u32::MAX - 499);
        assert!(!power.should_poll(400));
        assert!(power.should_poll(500));
    }
}
