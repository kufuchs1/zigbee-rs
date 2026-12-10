//! Per-destination APS acknowledgement wait (`adaptive-policy`).
//!
//! `apscAckWaitDuration` (1.5 s here, R22 Table 2-24) is sized for a
//! destination at the network's maximum depth. Most destinations answer far
//! sooner, so a lost frame to a neighbour waits the whole window before its
//! retry. This table learns, per destination, how long its APS ACKs actually
//! take and waits `SRTT + 4·RTTVAR` (RFC 6298) for them instead — never
//! less than [`MIN_ACK_WAIT_US`] and never more than `apscAckWaitDuration`.
//!
//! - Only an ACK to a first transmission is a sample (Karn's rule): an ACK
//!   after a retry cannot tell which copy it answers.
//! - Each retry doubles the wait of its transaction, and a destination whose
//!   transaction needed a retry keeps the doubled wait until a clean sample
//!   arrives; a destination that suddenly answers slower is therefore not
//!   retried early again and again.
//! - The number of retries (`apscMaxFrameRetries`, 3) is unchanged: the policy
//!   only moves retries earlier, it never adds one.
//! - A sleepy destination is not timed here: its wait is `apscAckWaitDuration`
//!   plus the time its frame waits in an indirect queue (`adaptive-indirect`),
//!   as before.
//!
//! A destination never heard from waits `apscAckWaitDuration`, as without
//! the feature.

use crate::APS_ACK_WAIT_DURATION_US;
use zigbee_types::ShortAddress;

/// Shortest acknowledgement wait.
///
/// A destination's stack may take a few hundred milliseconds to answer
/// (decrypting, a ZCL handler on a host MCU), and a retry sent before its ACK
/// left would only add a duplicate.
pub const MIN_ACK_WAIT_US: u32 = 500_000;

/// Destinations timed at once; the least recently timed one makes room.
const TRACKED: usize = 16;

/// Doublings a destination keeps after its transactions needed retries:
/// 500 ms << 2 is past the 1.5 s ceiling.
const MAX_BACKOFF: u8 = 2;

/// What one destination's acknowledgements took.
#[derive(Debug, Clone, Copy)]
struct Timing {
    /// Doublings since the last clean sample.
    backoff:     u8,
    /// The destination.
    destination: ShortAddress,
    /// Mean deviation of the round trip (µs).
    rttvar_us:   u32,
    /// Smoothed round trip (µs).
    srtt_us:     u32,
    /// Value of the table's use counter when last sampled.
    used:        u32,
}

impl Timing {
    /// The wait for one transmission to this destination.
    const fn wait_us(&self) -> u32 {
        let base = self
            .srtt_us
            .saturating_add(self.rttvar_us.saturating_mul(4))
            .clamp(MIN_ACK_WAIT_US, APS_ACK_WAIT_DURATION_US);
        base.checked_shl(u32::from(self.backoff)).unwrap_or(APS_ACK_WAIT_DURATION_US).min(APS_ACK_WAIT_DURATION_US)
    }
}

/// Learned acknowledgement waits of recent destinations.
pub(crate) struct AckTimers {
    /// One entry per destination.
    entries: heapless::Vec<Timing, TRACKED>,
    /// Monotonic use counter for least-recently-used replacement.
    uses:    u32,
}

impl AckTimers {
    /// A transaction to `destination` needed a retry or ran out of them:
    /// keep a longer wait until a clean sample.
    pub(crate) fn back_off(&mut self, destination: ShortAddress) {
        if let Some(timing) = self.entries.iter_mut().find(|timing| timing.destination == destination) {
            timing.backoff = timing.backoff.saturating_add(1).min(MAX_BACKOFF);
        }
    }

    /// Nothing learned.
    pub(crate) const fn new() -> Self { Self { entries: heapless::Vec::new(), uses: 0 } }

    /// The first transmission to `destination` was acknowledged after
    /// `round_trip_us`.
    pub(crate) fn sample(&mut self, destination: ShortAddress, round_trip_us: u32) {
        self.uses = self.uses.wrapping_add(1);
        let used = self.uses;
        if let Some(timing) = self.entries.iter_mut().find(|timing| timing.destination == destination) {
            // RFC 6298 §2.3 with α = 1/8, β = 1/4.
            let deviation = timing.srtt_us.abs_diff(round_trip_us);
            timing.rttvar_us = timing.rttvar_us.saturating_mul(3).saturating_add(deviation).div_euclid(4);
            timing.srtt_us = timing.srtt_us.saturating_mul(7).saturating_add(round_trip_us).div_euclid(8);
            timing.backoff = 0;
            timing.used = used;
            return;
        }
        // RFC 6298 §2.2: the first sample.
        let timing =
            Timing { backoff: 0, destination, rttvar_us: round_trip_us.div_euclid(2), srtt_us: round_trip_us, used };
        if let Err(unplaced) = self.entries.push(timing)
            && let Some(oldest) = self.entries.iter_mut().max_by_key(|entry| used.wrapping_sub(entry.used))
        {
            *oldest = unplaced;
        }
    }

    /// How long one transmission to `destination` waits for its ACK.
    pub(crate) fn wait_us(&self, destination: ShortAddress) -> u32 {
        self.entries
            .iter()
            .find(|timing| timing.destination == destination)
            .map_or(APS_ACK_WAIT_DURATION_US, Timing::wait_us)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEAR: ShortAddress = ShortAddress::new(0x1001);
    const FAR: ShortAddress = ShortAddress::new(0x1002);

    #[test]
    fn an_unknown_destination_waits_the_spec_window() {
        let timers = AckTimers::new();
        assert_eq!(timers.wait_us(NEAR), APS_ACK_WAIT_DURATION_US);
    }

    #[test]
    fn a_quick_destination_waits_no_less_than_the_floor() {
        let mut timers = AckTimers::new();
        for _ in 0..8_u8 {
            timers.sample(NEAR, 40_000);
        }
        assert_eq!(timers.wait_us(NEAR), MIN_ACK_WAIT_US);
    }

    #[test]
    fn a_slow_or_jittery_destination_waits_longer_up_to_the_spec_window() {
        let mut timers = AckTimers::new();
        timers.sample(NEAR, 300_000);
        // 300 ms + 4 × 150 ms.
        assert_eq!(timers.wait_us(NEAR), 900_000);
        timers.sample(FAR, 1_200_000);
        assert_eq!(timers.wait_us(FAR), APS_ACK_WAIT_DURATION_US);
    }

    #[test]
    fn a_retry_backs_off_until_a_clean_sample() {
        let mut timers = AckTimers::new();
        for _ in 0..8_u8 {
            timers.sample(NEAR, 40_000);
        }
        timers.back_off(NEAR);
        assert_eq!(timers.wait_us(NEAR), 2 * MIN_ACK_WAIT_US);
        timers.back_off(NEAR);
        timers.back_off(NEAR);
        assert_eq!(timers.wait_us(NEAR), APS_ACK_WAIT_DURATION_US, "capped by apscAckWaitDuration");
        timers.sample(NEAR, 40_000);
        assert_eq!(timers.wait_us(NEAR), MIN_ACK_WAIT_US);
        // Backing off an unknown destination changes nothing.
        timers.back_off(FAR);
        assert_eq!(timers.wait_us(FAR), APS_ACK_WAIT_DURATION_US);
    }

    #[test]
    fn the_least_recently_timed_destination_makes_room() {
        let mut timers = AckTimers::new();
        for index in 0..u16::try_from(TRACKED).unwrap_or(u16::MAX) {
            timers.sample(ShortAddress::new(0x2000 + index), 40_000);
        }
        timers.sample(ShortAddress::new(0x2000), 40_000);
        timers.sample(NEAR, 40_000);
        assert_eq!(timers.wait_us(NEAR), MIN_ACK_WAIT_US);
        assert_eq!(timers.wait_us(ShortAddress::new(0x2000)), MIN_ACK_WAIT_US, "refreshed, kept");
        assert_eq!(timers.wait_us(ShortAddress::new(0x2001)), APS_ACK_WAIT_DURATION_US, "the oldest went");
    }
}
