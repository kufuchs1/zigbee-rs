//! Event-driven unique Trust Center link-key (TCLK) exchange state machine.
//!
//! This mirrors the Silicon Labs GSDK 4.5 split between the *network-steering*
//! plugin (scan → join → initial Transport-Key) and the *update-tc-link-key*
//! plugin (`Node_Desc` → APS Request-Key → Verify-Key → Confirm-Key), which the
//! stack advances through scheduled events **after** the network is up.
//!
//! In this crate the pre-network work stays awaited inside
//! [`crate::BdbLayer::network_steering`]. Once the device has the network key,
//! has reserved network security, and has sent `Device_annce`, the post-network
//! unique-TCLK handshake is captured here as an explicit bounded state machine
//! that the application/runtime advances one step per tick/poll (see
//! [`crate::BdbLayer::advance_tclk_exchange`]).
//!
//! The machine performs **at most one non-blocking action per step** — either a
//! single bounded transmit, or a non-blocking check of already-received ZDO /
//! APS security state — so normal ZDO/ZCL processing and sleepy-end-device
//! polling continue between steps instead of being monopolised by one long
//! future.
//!
//! # Retry model (GSDK `emberUpdateTcLinkKey(maxAttempts)`)
//!
//! GSDK budgets attempts **per message type**, not per whole procedure: the
//! `maxAttempts` value is applied independently to the Node Descriptor probe,
//! to the APS Request-Key, and to the Verify-Key, and it is reset when the
//! next message type starts. A lost Confirm-Key therefore retransmits the
//! Verify-Key — it never restarts the Node Descriptor probe, and it never
//! discards the unique key the Trust Center already installed.
//!
//! This module implements exactly that: three independent transmission budgets
//! of `TCLK_MESSAGE_ATTEMPTS` each, a short explicit retry backoff, the
//! BDB-defined five-second response window for every attempt, and one
//! wrapping-safe overall deadline that cannot expire before all attempt
//! budgets have been available.

use crate::BdbStatus;
use zigbee_aps::{
    ApsSecurityHandshakeStats,
    security::{AesKey, DEFAULT_TC_LINK_KEY},
};
use zigbee_types::{IeeeAddress, ShortAddress};

/// Transmissions allowed per message type before that stage's budget is
/// exhausted (GSDK `EMBER_AF_PLUGIN_UPDATE_TC_LINK_KEY_MAX_ATTEMPTS`).
///
/// The budget is *per message type* and is reset when a new message type is
/// started, so `Node_Desc`, Request-Key and Verify-Key each get their own three
/// transmissions.
pub(crate) const TCLK_MESSAGE_ATTEMPTS: u8 = 3;

/// Delay before retransmitting a message after a synchronous transmit failure
/// or a rejected Confirm-Key.
///
/// GSDK advances the update-TCLK procedure from scheduled events rather than
/// retrying on the next application tick. A 250 ms delay is long enough to
/// avoid burning all three budgets on consecutive 50 ms runtime ticks, while
/// remaining far shorter than the old whole-procedure 5 s cooldown.
pub(crate) const TCLK_RETRY_BACKOFF_US: u32 = 250_000;

/// Delay after `Device_annce` before the first `Node_Desc` request.
///
/// GSDK schedules the update-tc-link-key event with a short jitter right after
/// the announce; a fixed short delay keeps the whole first authentication pass
/// inside [`TCLK_EXCHANGE_DEADLINE_US`].
pub(crate) const TCLK_EXCHANGE_START_DELAY_US: u32 = 300_000;

/// `bdbcTCLinkKeyExchangeTimeout` (BDB v3.0.1 Table 1): five seconds.
pub(crate) const BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US: u32 = 5_000_000;

/// Response window for the Trust Center Node Descriptor probe.
pub(crate) const TCLK_NODE_DESC_TIMEOUT_US: u32 = BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US;

/// Response window for APS Request-Key → Transport-Key (unique TCLK install).
pub(crate) const TCLK_REQUEST_KEY_TIMEOUT_US: u32 = BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US;

/// Response window for APS Verify-Key → Confirm-Key.
pub(crate) const TCLK_VERIFY_KEY_TIMEOUT_US: u32 = BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US;

/// Overall deadline for the whole post-announce handshake.
///
/// Measured from the moment the exchange is armed. Expiry is a strict failure:
/// the exchange never silently keeps running or converts a transport
/// acknowledgement into key-verification success. The deadline includes every
/// BDB-permitted response window, every retry backoff, and one second of
/// scheduler margin.
pub(crate) const TCLK_EXCHANGE_DEADLINE_US: u32 =
    TCLK_EXCHANGE_START_DELAY_US + TCLK_MAX_RESPONSE_WINDOW_BUDGET_US + TCLK_MAX_RETRY_BACKOFF_BUDGET_US + 1_000_000;

/// Worst-case duration of the *first* pass through every stage.
///
/// One start delay plus one full response window per message type. This must
/// stay strictly below [`TCLK_EXCHANGE_DEADLINE_US`] so a Trust Center that
/// answers slowly — but answers — is never cut off mid-handshake by the
/// overall deadline.
pub(crate) const TCLK_FIRST_PASS_BUDGET_US: u32 =
    TCLK_EXCHANGE_START_DELAY_US + TCLK_NODE_DESC_TIMEOUT_US + TCLK_REQUEST_KEY_TIMEOUT_US + TCLK_VERIFY_KEY_TIMEOUT_US;

/// Maximum inter-attempt delay when each message type needs all three
/// transmissions before one full response window succeeds.
pub(crate) const TCLK_MAX_RETRY_BACKOFF_BUDGET_US: u32 =
    (TCLK_MESSAGE_ATTEMPTS.widen::<u32>() - 1) * 3 * TCLK_RETRY_BACKOFF_US;

/// Maximum time spent waiting for responses if every message type consumes
/// its complete BDB attempt budget.
pub(crate) const TCLK_MAX_RESPONSE_WINDOW_BUDGET_US: u32 =
    TCLK_MESSAGE_ATTEMPTS.widen::<u32>() * 3 * BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US;

const _: () = assert!(
    TCLK_FIRST_PASS_BUDGET_US < TCLK_EXCHANGE_DEADLINE_US,
    "the first authentication pass must fit inside the overall deadline"
);
const _: () = assert!(
    TCLK_EXCHANGE_START_DELAY_US + TCLK_MAX_RESPONSE_WINDOW_BUDGET_US + TCLK_MAX_RETRY_BACKOFF_BUDGET_US
        < TCLK_EXCHANGE_DEADLINE_US,
    "every permitted attempt must fit inside the overall deadline"
);

/// Stage of the bounded unique-TCLK handshake.
///
/// Each stage advances by a single bounded action per
/// [`crate::BdbLayer::advance_tclk_exchange`] call. `Send*` stages consume one
/// transmission from their message type's budget and perform one transmit;
/// `Retry*` stages wait out the short scheduled retransmission backoff;
/// `Await*` stages check non-blocking state and enforce that message type's
/// response window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TclkStage {
    /// Await a successful Confirm-Key from the Trust Center.
    AwaitConfirmKey,
    /// Await the `Node_Desc_rsp` to determine the Trust Center stack revision.
    AwaitNodeDesc,
    /// Await installation of the unique Trust Center link key.
    AwaitTclk,
    /// Terminal: exchange completed (pre-R21 or confirmed unique key).
    Complete,
    /// Terminal: exchange failed (deadline or an exhausted message budget).
    Failed,
    /// Pace a `Node_Desc_req` retransmission after a synchronous send failure.
    RetryNodeDesc,
    /// Pace a Request-Key retransmission after a synchronous send failure.
    RetryRequestKey,
    /// Pace Verify-Key after a send failure or rejected Confirm-Key.
    RetryVerifyKey,
    /// Send `Node_Desc_req` to the Trust Center.
    SendNodeDesc,
    /// Send the APS Request-Key for a unique Trust Center link key.
    SendRequestKey,
    /// Send the APS Verify-Key proving possession of the unique key.
    SendVerifyKey,
    /// Waiting out the post-announce start delay before the first probe.
    StartDelay,
}

impl TclkStage {
    /// Whether this stage is terminal.
    pub(crate) const fn is_terminal(self) -> bool { matches!(self, Self::Complete | Self::Failed) }

    /// Timing window that applies while this stage is current.
    pub(crate) const fn window_us(self) -> u32 {
        match self {
            Self::StartDelay => TCLK_EXCHANGE_START_DELAY_US,
            Self::RetryNodeDesc | Self::RetryRequestKey | Self::RetryVerifyKey => TCLK_RETRY_BACKOFF_US,
            Self::SendNodeDesc | Self::AwaitNodeDesc => TCLK_NODE_DESC_TIMEOUT_US,
            Self::SendRequestKey | Self::AwaitTclk => TCLK_REQUEST_KEY_TIMEOUT_US,
            Self::SendVerifyKey | Self::AwaitConfirmKey => TCLK_VERIFY_KEY_TIMEOUT_US,
            Self::Complete | Self::Failed => TCLK_EXCHANGE_DEADLINE_US,
        }
    }
}

/// Result of advancing the exchange by one bounded step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime matches every outcome of `advance_tclk_exchange` without a wildcard arm; the wildcard \
              belongs to the integration step"
)]
pub enum TclkProgress {
    /// The unique-TCLK exchange finished successfully (or was not required).
    Complete,
    /// The exchange failed; the device left the network and cleaned up.
    Failed(BdbStatus),
    /// The exchange is still running; call again next tick/poll.
    InProgress,
}

/// Bounded storage for an in-flight unique-TCLK exchange.
///
/// Stored in [`crate::BdbLayer`] between ticks. Contains no heap allocations
/// and no borrows — the driver takes it out, advances one step, and stores it
/// back while `InProgress`. Only the BDB layer arms and advances one, so the
/// type and its fields are crate-internal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TclkExchange {
    /// Monotonic time at which the exchange was armed (overall deadline base).
    pub armed_at_us:              u32,
    /// Per-message transmission budget (`bdbTCLinkKeyExchangeAttemptsMax`,
    /// clamped to `1..=TCLK_MESSAGE_ATTEMPTS`).
    pub attempts_max:             u8,
    /// Confirm-Key rejections counted by the APS layer when this exchange
    /// last looked.
    pub confirm_reject_baseline:  u32,
    /// Confirm-Key successes counted by the APS layer when this exchange
    /// last looked.
    pub confirm_success_baseline: u32,
    /// Initial link key the node joined with (global or install-code
    /// derived). Only a Trust Center link key *different* from this one is a
    /// replacement obtained by the exchange (BDB v3.0.1 §10.2.5).
    pub join_link_key:            AesKey,
    /// `Node_Desc_req` transmissions left.
    pub node_desc_budget:         u8,
    /// ZDO response slot of the in-flight `Node_Desc_req`.
    pub node_desc_slot:           Option<usize>,
    /// APS Request-Key transmissions left.
    pub request_key_budget:       u8,
    /// Current stage of the handshake.
    pub stage:                    TclkStage,
    /// Monotonic time at which the current stage's window started.
    pub stage_started_us:         u32,
    /// Short address of the Trust Center.
    pub tc_addr:                  ShortAddress,
    /// IEEE address of the Trust Center.
    pub tc_ieee:                  IeeeAddress,
    /// APS Verify-Key transmissions left.
    pub verify_key_budget:        u8,
    /// Whether at least one Verify-Key transmission succeeded for this key.
    pub verify_key_was_sent:      bool,
}

impl TclkExchange {
    /// Capture the APS security-handshake counters this exchange is measured
    /// against.
    ///
    /// Those counters are layer-wide and survive a previous exchange, so every
    /// "did something new happen?" test in this state machine is a comparison
    /// against the value observed when *this* exchange was armed.
    pub(crate) const fn baseline_handshake_counters(&mut self, stats: &ApsSecurityHandshakeStats) {
        self.confirm_success_baseline = stats.confirm_key_successes;
        self.confirm_reject_baseline = stats.confirm_key_rejections;
    }

    /// Key-establishment attempts made so far (`bdbTCLinkKeyExchangeAttempts`,
    /// BDB v3.0.1 §10.2.5): the APS Request-Key transmissions for a new
    /// Trust Center link key.
    pub(crate) const fn current_attempts(&self) -> u8 { self.attempts_max.saturating_sub(self.request_key_budget) }

    /// Whether the overall handshake deadline has expired (wrapping-safe).
    pub(crate) const fn deadline_expired(&self, now: u32) -> bool {
        now.wrapping_sub(self.armed_at_us) >= TCLK_EXCHANGE_DEADLINE_US
    }

    /// Enter `stage` and start its response window at `now`.
    pub(crate) const fn enter(&mut self, stage: TclkStage, now: u32) {
        self.stage = stage;
        self.stage_started_us = now;
    }

    /// Whether another `Node_Desc_req` transmission is still allowed.
    pub(crate) const fn has_node_desc_attempt(&self) -> bool { self.node_desc_budget > 0 }

    /// Whether another Request-Key transmission is still allowed.
    pub(crate) const fn has_request_key_attempt(&self) -> bool { self.request_key_budget > 0 }

    /// Whether another Verify-Key transmission is still allowed.
    pub(crate) const fn has_verify_key_attempt(&self) -> bool { self.verify_key_budget > 0 }

    /// Record a successful Verify-Key transmission.
    pub(crate) const fn mark_verify_key_sent(&mut self) { self.verify_key_was_sent = true; }

    /// Arm a fresh exchange immediately after `Device_annce`.
    ///
    /// `now` is the current monotonic time in microseconds.
    pub(crate) const fn new(tc_addr: ShortAddress, tc_ieee: IeeeAddress, now: u32) -> Self {
        Self {
            stage: TclkStage::StartDelay,
            tc_addr,
            tc_ieee,
            node_desc_budget: TCLK_MESSAGE_ATTEMPTS,
            request_key_budget: TCLK_MESSAGE_ATTEMPTS,
            verify_key_budget: TCLK_MESSAGE_ATTEMPTS,
            armed_at_us: now,
            stage_started_us: now,
            node_desc_slot: None,
            confirm_success_baseline: 0,
            confirm_reject_baseline: 0,
            verify_key_was_sent: false,
            attempts_max: TCLK_MESSAGE_ATTEMPTS,
            join_link_key: DEFAULT_TC_LINK_KEY,
        }
    }

    /// Restore the Verify-Key budget when a *new* key establishment starts.
    ///
    /// GSDK applies `maxAttempts` per message type and resets it when the next
    /// message type begins, so a fresh Request-Key gets a fresh Verify-Key
    /// budget for the replacement key.
    pub(crate) const fn reset_verify_key_budget(&mut self) {
        self.verify_key_budget = self.attempts_max;
        self.verify_key_was_sent = false;
    }

    /// Whether the current stage has exhausted its timing window
    /// (wrapping-safe).
    pub(crate) const fn stage_timed_out(&self, now: u32) -> bool {
        now.wrapping_sub(self.stage_started_us) >= self.stage.window_us()
    }

    /// Whether the post-announce start delay has elapsed.
    pub(crate) const fn start_delay_elapsed(&self, now: u32) -> bool {
        now.wrapping_sub(self.armed_at_us) >= TCLK_EXCHANGE_START_DELAY_US
    }

    /// Consume one transmission from `budget`. `false` when exhausted.
    const fn take(budget: &mut u8) -> bool {
        if let Some(left) = budget.checked_sub(1) {
            *budget = left;
            true
        } else {
            false
        }
    }

    /// Consume one `Node_Desc_req` transmission. `false` when exhausted.
    pub(crate) const fn take_node_desc_attempt(&mut self) -> bool { Self::take(&mut self.node_desc_budget) }

    /// Consume one APS Request-Key transmission. `false` when exhausted.
    pub(crate) const fn take_request_key_attempt(&mut self) -> bool { Self::take(&mut self.request_key_budget) }

    /// Consume one APS Verify-Key transmission. `false` when exhausted.
    pub(crate) const fn take_verify_key_attempt(&mut self) -> bool { Self::take(&mut self.verify_key_budget) }

    /// Whether at least one Verify-Key transmission succeeded for this key.
    pub(crate) const fn verify_key_was_sent(&self) -> bool { self.verify_key_was_sent }

    /// Apply `bdbTCLinkKeyExchangeAttemptsMax` to every message budget.
    ///
    /// The value is clamped to `1..=TCLK_MESSAGE_ATTEMPTS` so the strict
    /// overall deadline, which is sized for the maximum budget, always leaves
    /// every permitted attempt its full BDB response window.
    pub(crate) fn with_attempts_max(mut self, attempts_max: u8) -> Self {
        let clamped = attempts_max.clamp(1, TCLK_MESSAGE_ATTEMPTS);
        self.attempts_max = clamped;
        self.node_desc_budget = clamped;
        self.request_key_budget = clamped;
        self.verify_key_budget = clamped;
        self
    }

    /// Record the initial link key the node joined with.
    pub(crate) const fn with_join_link_key(mut self, key: AesKey) -> Self {
        self.join_link_key = key;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TC_ADDR: ShortAddress = ShortAddress::new(0x0000);
    const TC_IEEE: IeeeAddress = [1, 2, 3, 4, 5, 6, 7, 8];

    fn armed(now: u32) -> TclkExchange { TclkExchange::new(TC_ADDR, TC_IEEE, now) }

    #[test]
    fn new_arms_in_start_delay_with_a_full_budget_per_message_type() {
        let ex = armed(1_000);
        assert_eq!(ex.stage, TclkStage::StartDelay);
        assert_eq!(ex.node_desc_budget, TCLK_MESSAGE_ATTEMPTS);
        assert_eq!(ex.request_key_budget, TCLK_MESSAGE_ATTEMPTS);
        assert_eq!(ex.verify_key_budget, TCLK_MESSAGE_ATTEMPTS);
        assert_eq!(ex.node_desc_slot, None);
    }

    #[test]
    fn start_delay_elapses_after_the_configured_window() {
        let ex = armed(1_000);
        assert!(!ex.start_delay_elapsed(1_000));
        assert!(!ex.start_delay_elapsed(1_000 + TCLK_EXCHANGE_START_DELAY_US - 1));
        assert!(ex.start_delay_elapsed(1_000 + TCLK_EXCHANGE_START_DELAY_US));
    }

    #[test]
    fn each_stage_enforces_its_own_response_window() {
        let mut ex = armed(0);
        ex.enter(TclkStage::AwaitNodeDesc, 10_000);
        assert!(!ex.stage_timed_out(10_000 + TCLK_NODE_DESC_TIMEOUT_US - 1));
        assert!(ex.stage_timed_out(10_000 + TCLK_NODE_DESC_TIMEOUT_US));

        ex.enter(TclkStage::AwaitTclk, 10_000);
        assert!(!ex.stage_timed_out(10_000 + TCLK_REQUEST_KEY_TIMEOUT_US - 1));
        assert!(ex.stage_timed_out(10_000 + TCLK_REQUEST_KEY_TIMEOUT_US));

        ex.enter(TclkStage::AwaitConfirmKey, 10_000);
        assert!(!ex.stage_timed_out(10_000 + TCLK_VERIFY_KEY_TIMEOUT_US - 1));
        assert!(ex.stage_timed_out(10_000 + TCLK_VERIFY_KEY_TIMEOUT_US));

        assert_eq!(TCLK_NODE_DESC_TIMEOUT_US, BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US);
        assert_eq!(TCLK_REQUEST_KEY_TIMEOUT_US, BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US);
        assert_eq!(TCLK_VERIFY_KEY_TIMEOUT_US, BDBC_TC_LINK_KEY_EXCHANGE_TIMEOUT_US);
    }

    #[test]
    fn stage_and_deadline_timeouts_use_wrapping_arithmetic() {
        // Arm near the u32 wraparound boundary.
        let start = u32::MAX - 100;
        let mut ex = armed(start);
        ex.enter(TclkStage::AwaitConfirmKey, start);
        assert!(!ex.stage_timed_out(start.wrapping_add(TCLK_VERIFY_KEY_TIMEOUT_US - 1)));
        assert!(ex.stage_timed_out(start.wrapping_add(TCLK_VERIFY_KEY_TIMEOUT_US)));
        assert!(!ex.deadline_expired(start.wrapping_add(TCLK_EXCHANGE_DEADLINE_US - 1)));
        assert!(ex.deadline_expired(start.wrapping_add(TCLK_EXCHANGE_DEADLINE_US)));
    }

    #[test]
    fn retry_backoff_is_short_bounded_and_wrapping_safe() {
        let mut ex = armed(0);
        let start = u32::MAX - 100;
        ex.enter(TclkStage::RetryVerifyKey, start);
        assert!(!ex.stage_timed_out(start.wrapping_add(TCLK_RETRY_BACKOFF_US - 1)));
        assert!(ex.stage_timed_out(start.wrapping_add(TCLK_RETRY_BACKOFF_US)));
        const { assert!(TCLK_RETRY_BACKOFF_US < TCLK_VERIFY_KEY_TIMEOUT_US) };
    }

    #[test]
    fn message_budgets_are_independent_and_saturate() {
        let mut ex = armed(0);
        for _ in 0..TCLK_MESSAGE_ATTEMPTS {
            assert!(ex.take_verify_key_attempt());
        }
        assert!(!ex.take_verify_key_attempt());
        assert_eq!(ex.verify_key_budget, 0);

        // Retrying Verify-Key must not have consumed the other budgets.
        assert_eq!(ex.node_desc_budget, TCLK_MESSAGE_ATTEMPTS);
        assert!(ex.has_request_key_attempt());
        assert!(ex.take_request_key_attempt());
        assert_eq!(ex.request_key_budget, TCLK_MESSAGE_ATTEMPTS - 1);

        // A fresh key establishment restores the Verify-Key budget only.
        ex.reset_verify_key_budget();
        assert_eq!(ex.verify_key_budget, TCLK_MESSAGE_ATTEMPTS);
        assert_eq!(ex.request_key_budget, TCLK_MESSAGE_ATTEMPTS - 1);
    }

    #[test]
    fn configured_attempts_max_bounds_every_message_budget() {
        let ex = armed(0).with_attempts_max(1);
        assert_eq!((ex.node_desc_budget, ex.request_key_budget, ex.verify_key_budget), (1, 1, 1));
        // Zero would make the exchange impossible; larger values would not fit
        // the strict overall deadline.
        assert_eq!(armed(0).with_attempts_max(0).attempts_max, 1);
        assert_eq!(armed(0).with_attempts_max(u8::MAX).attempts_max, TCLK_MESSAGE_ATTEMPTS);

        let mut twice = armed(0).with_attempts_max(2);
        assert_eq!(twice.current_attempts(), 0);
        // Node_Desc probing is not a key-establishment attempt.
        assert!(twice.take_node_desc_attempt());
        assert_eq!(twice.current_attempts(), 0);
        assert!(twice.take_request_key_attempt());
        assert_eq!(twice.current_attempts(), 1);
        assert!(twice.take_request_key_attempt());
        assert!(!twice.take_request_key_attempt());
        assert_eq!(twice.current_attempts(), 2);
        twice.enter(TclkStage::SendVerifyKey, 0);
        assert!(twice.take_verify_key_attempt());
        assert!(twice.take_verify_key_attempt());
        assert!(!twice.take_verify_key_attempt());
        twice.reset_verify_key_budget();
        assert_eq!(twice.verify_key_budget, 2);
    }

    #[test]
    fn every_bdb_attempt_window_fits_inside_the_overall_deadline() {
        const { assert!(TCLK_FIRST_PASS_BUDGET_US < TCLK_EXCHANGE_DEADLINE_US) };
        const {
            assert!(
                TCLK_EXCHANGE_START_DELAY_US + TCLK_MAX_RESPONSE_WINDOW_BUDGET_US + TCLK_MAX_RETRY_BACKOFF_BUDGET_US
                    < TCLK_EXCHANGE_DEADLINE_US
            );
        };
        assert_eq!(TCLK_FIRST_PASS_BUDGET_US, 15_300_000);
        assert_eq!(TCLK_MAX_RESPONSE_WINDOW_BUDGET_US, 45_000_000);
        assert_eq!(TCLK_MAX_RETRY_BACKOFF_BUDGET_US, 1_500_000);
        assert_eq!(TCLK_EXCHANGE_DEADLINE_US, 47_800_000);
    }
}
