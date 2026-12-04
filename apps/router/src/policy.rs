//! Bounded always-on router scheduling policy.

/// The longest relative delay the lifecycle schedules, in microseconds: half
/// the range of the 32-bit microsecond clock, so a deadline never aliases
/// into the past.
const MAX_RELATIVE_DELAY_US: u32 = 0x7FFF_FFFF;

/// The longest retry delay in milliseconds whose microseconds stay within
/// [`MAX_RELATIVE_DELAY_US`].
const MAX_RETRY_DELAY_MS: u32 = MAX_RELATIVE_DELAY_US.div_euclid(1_000);

/// The receive, retry and give-up bounds of the always-on lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "products (kufuchs1/pmg24_rust) and the lifecycle tests build their policy as a struct literal in a static"
)]
pub struct RouterPolicy {
    /// Delay after the first failed fresh commissioning attempt.
    pub join_retry_initial_ms:       u32,
    /// Maximum exponential commissioning retry delay.
    pub join_retry_max_ms:           u32,
    /// Longest single MAC receive window.
    pub max_receive_slice_us:        u32,
    /// Consecutive secured-rejoin failures before the router discards its
    /// network state and commissions afresh.
    ///
    /// `0` (the default) never self-resets: a commissioned router keeps
    /// retrying the secured rejoin on the `join_retry_initial_ms` ..
    /// `join_retry_max_ms` exponential backoff until its network returns.
    /// Network state is then only discarded by a Leave or an explicit user
    /// factory reset. A nonzero value is an opt-in "give up" limit.
    pub secure_rejoin_failure_limit: u8,
}

impl RouterPolicy {
    /// A 20 ms receive slice, commissioning retries from 5 s up to 60 s and
    /// no give-up limit for the secured rejoin.
    pub const DEFAULT: Self = Self {
        join_retry_initial_ms:       5_000,
        join_retry_max_ms:           60_000,
        max_receive_slice_us:        20_000,
        secure_rejoin_failure_limit: 0,
    };

    /// Whether the receive slice and the retry delays are nonzero, ordered and
    /// within the longest relative delay of the 32-bit microsecond clock.
    #[inline]
    #[must_use = "the policy is only checked"]
    pub const fn is_valid(&self) -> bool {
        self.max_receive_slice_us > 0
            && self.max_receive_slice_us <= MAX_RELATIVE_DELAY_US
            && self.join_retry_initial_ms > 0
            && self.join_retry_initial_ms <= self.join_retry_max_ms
            && self.join_retry_max_ms <= MAX_RETRY_DELAY_MS
    }

    /// The longest relative delay the lifecycle schedules, in microseconds.
    pub(crate) const fn max_relative_delay_us() -> u32 { MAX_RELATIVE_DELAY_US }

    /// Whether `failures` consecutive secured-rejoin failures exhaust the
    /// opt-in give-up limit.
    #[inline]
    #[must_use = "the limit is only checked"]
    pub const fn secure_rejoin_limit_reached(&self, failures: u8) -> bool {
        self.secure_rejoin_failure_limit != 0 && failures >= self.secure_rejoin_failure_limit
    }
}
