//! Poll Control cluster (0x0020).
//!
//! Server = sleepy end device; Client = coordinator/gateway.
//! Allows a sleepy device to check in periodically and be told to enter
//! fast-polling mode.

use crate::{
    AttributeId,
    ClusterId,
    CommandId,
    ZclStatus,
    attribute::{AttributeAccess, AttributeDefinition, AttributeStore, AttributeValue},
    clusters::{AttributeStoreAccess, AttributeStoreMutAccess, Cluster, ClusterRole},
    data_types::{ZclDataType, ZclValue},
};

// Attribute IDs
pub const ATTR_CHECK_IN_INTERVAL: AttributeId = AttributeId(0x0000);
pub const ATTR_LONG_POLL_INTERVAL: AttributeId = AttributeId(0x0001);
pub const ATTR_SHORT_POLL_INTERVAL: AttributeId = AttributeId(0x0002);
pub const ATTR_FAST_POLL_TIMEOUT: AttributeId = AttributeId(0x0003);
pub const ATTR_CHECK_IN_INTERVAL_MIN: AttributeId = AttributeId(0x0004);
pub const ATTR_LONG_POLL_INTERVAL_MIN: AttributeId = AttributeId(0x0005);
pub const ATTR_FAST_POLL_TIMEOUT_MAX: AttributeId = AttributeId(0x0006);

// Server→Client command IDs
pub const CMD_CHECK_IN: CommandId = CommandId(0x00);

// Client→Server command IDs
pub const CMD_CHECK_IN_RESPONSE: CommandId = CommandId(0x00);
pub const CMD_FAST_POLL_STOP: CommandId = CommandId(0x01);
pub const CMD_SET_LONG_POLL_INTERVAL: CommandId = CommandId(0x02);
pub const CMD_SET_SHORT_POLL_INTERVAL: CommandId = CommandId(0x03);

/// Largest `LongPollInterval` / `CheckInInterval` (quarter-seconds, ZCL r8
/// §3.16.4).
const MAX_POLL_INTERVAL: u32 = 0x006E_0000;

/// Smallest `LongPollInterval` (quarter-seconds, ZCL r8 §3.16.4).
const MIN_LONG_POLL_INTERVAL: u32 = 4;

/// Product power-on values and limits, all in quarter-seconds.
///
/// The attribute fields are the ZCL attributes' power-on (and factory-reset)
/// values. [`long_poll_interval_max`](Self::long_poll_interval_max) is not an
/// attribute: it is the longest `LongPollInterval` the product can honour
/// (for example its parent child-timeout or bounded sleep), and a
/// `SetLongPollInterval` above it is refused with `INVALID_VALUE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::poll_control::PollControlConfig`; the rename belongs to a follow-up \
              change"
)]
#[non_exhaustive]
pub struct PollControlConfig {
    /// `CheckInInterval`; 0 disables check-ins.
    pub check_in_interval:         u32,
    /// `CheckInIntervalMin`: the shortest `CheckInInterval` a client may set.
    pub check_in_interval_min:     u32,
    /// How long the server fast-polls after its own Check-in while it waits
    /// for the Check-in Response (not an attribute).
    pub check_in_response_timeout: u16,
    /// `FastPollTimeout`: the default fast-poll period.
    pub fast_poll_timeout:         u16,
    /// `FastPollTimeoutMax`: the longest fast-poll period; 0 = no limit.
    pub fast_poll_timeout_max:     u16,
    /// `LongPollInterval`.
    pub long_poll_interval:        u32,
    /// 0 = only the ZCL range limit applies.
    pub long_poll_interval_max:    u32,
    /// `LongPollIntervalMin`: the shortest `LongPollInterval` a client may
    /// set.
    pub long_poll_interval_min:    u32,
    /// `ShortPollInterval`.
    pub short_poll_interval:       u16,
}

impl PollControlConfig {
    /// The cluster's historical defaults: 1 h check-in, 6 s long poll,
    /// 1 s short poll, 10 s fast-poll timeout, no product minimums.
    pub const DEFAULT: Self = Self {
        check_in_interval:         14_400,
        check_in_interval_min:     0,
        check_in_response_timeout: 32,
        fast_poll_timeout:         40,
        fast_poll_timeout_max:     0,
        long_poll_interval:        24,
        long_poll_interval_max:    0,
        long_poll_interval_min:    0,
        short_poll_interval:       4,
    };

    /// Whether the values satisfy the ZCL r8 §3.16.4 ranges and orderings
    /// the cluster itself enforces on remote changes.
    #[inline]
    #[must_use = "the configuration is only checked"]
    pub const fn is_valid(&self) -> bool {
        let long_max = if self.long_poll_interval_max == 0 { MAX_POLL_INTERVAL } else { self.long_poll_interval_max };
        self.long_poll_interval >= MIN_LONG_POLL_INTERVAL
            && self.long_poll_interval <= long_max
            && long_max <= MAX_POLL_INTERVAL
            && self.long_poll_interval >= self.long_poll_interval_min
            && self.short_poll_interval != 0
            && u32::from(self.short_poll_interval) <= self.long_poll_interval
            && (self.check_in_interval == 0
                || (self.check_in_interval <= MAX_POLL_INTERVAL
                    && self.check_in_interval >= self.check_in_interval_min
                    && self.check_in_interval >= self.long_poll_interval))
            && self.fast_poll_timeout != 0
            && (self.fast_poll_timeout_max == 0 || self.fast_poll_timeout <= self.fast_poll_timeout_max)
            && self.check_in_response_timeout != 0
    }

    /// It with `check_in_interval` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_check_in_interval(mut self, value: u32) -> Self {
        self.check_in_interval = value;
        self
    }

    /// It with `check_in_interval_min` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_check_in_interval_min(mut self, value: u32) -> Self {
        self.check_in_interval_min = value;
        self
    }

    /// It with `check_in_response_timeout` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_check_in_response_timeout(mut self, value: u16) -> Self {
        self.check_in_response_timeout = value;
        self
    }

    /// It with `fast_poll_timeout` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_fast_poll_timeout(mut self, value: u16) -> Self {
        self.fast_poll_timeout = value;
        self
    }

    /// It with `fast_poll_timeout_max` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_fast_poll_timeout_max(mut self, value: u16) -> Self {
        self.fast_poll_timeout_max = value;
        self
    }

    /// It with `long_poll_interval` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_long_poll_interval(mut self, value: u32) -> Self {
        self.long_poll_interval = value;
        self
    }

    /// It with `long_poll_interval_max` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_long_poll_interval_max(mut self, value: u32) -> Self {
        self.long_poll_interval_max = value;
        self
    }

    /// It with `long_poll_interval_min` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_long_poll_interval_min(mut self, value: u32) -> Self {
        self.long_poll_interval_min = value;
        self
    }

    /// It with `short_poll_interval` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_short_poll_interval(mut self, value: u16) -> Self {
        self.short_poll_interval = value;
        self
    }
}

impl Default for PollControlConfig {
    #[inline]
    fn default() -> Self { Self::DEFAULT }
}

/// The Poll Control values a client can change remotely, in quarter-seconds.
///
/// `CheckInInterval` and `FastPollTimeout` change by Write Attributes,
/// `LongPollInterval` and `ShortPollInterval` by command; products persist
/// them across a reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::poll_control::PollControlState`; the rename belongs to a follow-up \
              change"
)]
#[non_exhaustive]
pub struct PollControlState {
    /// `CheckInInterval`.
    pub check_in_interval:   u32,
    /// `FastPollTimeout`.
    pub fast_poll_timeout:   u16,
    /// `LongPollInterval`.
    pub long_poll_interval:  u32,
    /// `ShortPollInterval`.
    pub short_poll_interval: u16,
}

impl PollControlState {
    /// Encoded length: two little-endian `u32` and two `u16`.
    pub const ENCODED_LEN: usize = 12;

    /// The state encoded in `bytes`, `None` unless they are exactly
    /// [`Self::ENCODED_LEN`] long.
    #[inline]
    #[must_use = "the state is only decoded"]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let &[ci0, ci1, ci2, ci3, lp0, lp1, lp2, lp3, sp0, sp1, fp0, fp1] =
            <&[u8; Self::ENCODED_LEN]>::try_from(bytes).ok()?;
        Some(Self {
            check_in_interval:   u32::from_le_bytes([ci0, ci1, ci2, ci3]),
            fast_poll_timeout:   u16::from_le_bytes([fp0, fp1]),
            long_poll_interval:  u32::from_le_bytes([lp0, lp1, lp2, lp3]),
            short_poll_interval: u16::from_le_bytes([sp0, sp1]),
        })
    }

    /// The state encoded: `CheckInInterval`, `LongPollInterval`,
    /// `ShortPollInterval` and `FastPollTimeout`, little-endian.
    #[inline]
    #[must_use = "the state is only encoded"]
    pub const fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let [ci0, ci1, ci2, ci3] = self.check_in_interval.to_le_bytes();
        let [lp0, lp1, lp2, lp3] = self.long_poll_interval.to_le_bytes();
        let [sp0, sp1] = self.short_poll_interval.to_le_bytes();
        let [fp0, fp1] = self.fast_poll_timeout.to_le_bytes();
        [ci0, ci1, ci2, ci3, lp0, lp1, lp2, lp3, sp0, sp1, fp0, fp1]
    }

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        check_in_interval: u32,
        fast_poll_timeout: u16,
        long_poll_interval: u32,
        short_poll_interval: u16,
    ) -> Self {
        Self { check_in_interval, fast_poll_timeout, long_poll_interval, short_poll_interval }
    }
}

/// A client's fast-poll decision, for products that run their own poll
/// timing instead of [`PollControlCluster::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FastPollEvent {
    /// Check-in Response asked for fast polling for this many
    /// quarter-seconds (already resolved against `FastPollTimeout` and
    /// `FastPollTimeoutMax`).
    Start {
        /// The fast-poll period in quarter-seconds.
        timeout_qs: u16,
    },
    /// Fast Poll Stop, or a Check-in Response declining fast polling.
    Stop,
}

/// Poll Control cluster implementation.
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime names `clusters::poll_control::PollControlCluster`; the rename belongs to a follow-up \
              change"
)]
pub struct PollControlCluster {
    /// The product's power-on values and limits.
    config:              PollControlConfig,
    /// Latest unconsumed client fast-poll decision.
    fast_poll_event:     Option<FastPollEvent>,
    /// Remaining fast-poll ticks (quarter-seconds).
    fast_poll_remaining: u16,
    /// Whether the device is fast-polling.
    fast_polling:        bool,
    /// The cluster's attributes.
    store:               AttributeStore<7>,
    /// Ticks since last check-in (1 tick = 1 quarter-second = 250ms).
    ticks_since_checkin: u32,
}

impl Default for PollControlCluster {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl PollControlCluster {
    /// `CheckInInterval` in quarter-seconds; 0 = check-ins disabled.
    #[inline]
    #[must_use = "the interval is only read"]
    pub fn check_in_interval_qs(&self) -> u32 { self.u32_attr(ATTR_CHECK_IN_INTERVAL) }

    /// Apply a Check-in Response: fast-poll for its timeout, or stop.
    fn check_in_response(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let &[start_fast_polling, timeout_low, timeout_high] =
            payload.first_chunk::<3>().ok_or(ZclStatus::MalformedCommand)?;
        let requested = u16::from_le_bytes([timeout_low, timeout_high]);
        if start_fast_polling == 0 {
            self.fast_polling = false;
            self.fast_poll_event = Some(FastPollEvent::Stop);
        } else {
            // §3.16.5.1: a zero timeout means "use the FastPollTimeout
            // attribute"; a non-zero one must respect FastPollTimeoutMax.
            let timeout = if requested == 0 {
                self.u16_attr(ATTR_FAST_POLL_TIMEOUT)
            } else if self.fast_poll_timeout_ok(requested) {
                requested
            } else {
                return Err(ZclStatus::InvalidField);
            };
            self.set_fast_polling(timeout);
            self.fast_poll_event = Some(FastPollEvent::Start { timeout_qs: timeout });
        }
        Ok(heapless::Vec::new())
    }

    /// Fast-poll period after a Check-in, waiting for its response.
    #[inline]
    #[must_use = "the timeout is only read"]
    pub const fn check_in_response_timeout_qs(&self) -> u16 { self.config.check_in_response_timeout }

    /// Range/ordering rules for the poll intervals (ZCL r8 §3.16.4).
    fn check_value(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        let ok = match (id, value) {
            // 0 disables check-ins; otherwise within range, not below the
            // product minimum and not shorter than the long poll interval.
            (ATTR_CHECK_IN_INTERVAL, &ZclValue::U32(interval)) => {
                interval == 0
                    || (interval <= MAX_POLL_INTERVAL
                        && interval >= self.u32_attr(ATTR_CHECK_IN_INTERVAL_MIN)
                        && interval >= self.u32_attr(ATTR_LONG_POLL_INTERVAL))
            },
            (ATTR_FAST_POLL_TIMEOUT, &ZclValue::U16(timeout)) => self.fast_poll_timeout_ok(timeout),
            _ => true,
        };
        if ok { Ok(()) } else { Err(ZclStatus::InvalidValue) }
    }

    /// Stop fast polling on the client's Fast Poll Stop.
    const fn fast_poll_stop(&mut self) {
        self.fast_polling = false;
        self.fast_poll_event = Some(FastPollEvent::Stop);
    }

    /// `FastPollTimeout` values must be non-zero and, when the product
    /// advertises a `FastPollTimeoutMax`, not exceed it.
    fn fast_poll_timeout_ok(&self, timeout: u16) -> bool {
        let max = self.u16_attr(ATTR_FAST_POLL_TIMEOUT_MAX);
        timeout != 0 && (max == 0 || timeout <= max)
    }

    /// Whether the device is currently in fast-polling mode.
    #[inline]
    #[must_use = "the mode is only read"]
    pub const fn is_fast_polling(&self) -> bool { self.fast_polling }

    /// The longest `LongPollInterval` this product accepts.
    const fn long_poll_interval_max(&self) -> u32 {
        if self.config.long_poll_interval_max == 0 { MAX_POLL_INTERVAL } else { self.config.long_poll_interval_max }
    }

    /// `LongPollInterval` in quarter-seconds.
    #[inline]
    #[must_use = "the interval is only read"]
    pub fn long_poll_interval_qs(&self) -> u32 { self.u32_attr(ATTR_LONG_POLL_INTERVAL) }

    /// A server with the historical defaults ([`PollControlConfig::DEFAULT`]).
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn new() -> Self { Self::with_config(PollControlConfig::DEFAULT) }

    /// Apply persisted client-changeable values.
    ///
    /// The values are validated together against this product's limits
    /// (the same ranges and orderings [`PollControlConfig::is_valid`]
    /// enforces); an inconsistent or out-of-range state is refused and the
    /// cluster keeps its current values. Returns whether it was applied.
    #[inline]
    pub fn restore_state(&mut self, state: PollControlState) -> bool {
        let candidate = PollControlConfig {
            check_in_interval: state.check_in_interval,
            fast_poll_timeout: state.fast_poll_timeout,
            long_poll_interval: state.long_poll_interval,
            short_poll_interval: state.short_poll_interval,
            ..self.config
        };
        if !candidate.is_valid() {
            return false;
        }
        self.store.update(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(state.check_in_interval));
        self.store.update(ATTR_LONG_POLL_INTERVAL, ZclValue::U32(state.long_poll_interval));
        self.store.update(ATTR_SHORT_POLL_INTERVAL, ZclValue::U16(state.short_poll_interval));
        self.store.update(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(state.fast_poll_timeout));
        true
    }

    /// Enter fast-polling mode with the given timeout (in quarter-seconds).
    ///
    /// The timeout applies to this fast-poll period only; the
    /// `FastPollTimeout` attribute (the default period) is left unchanged.
    #[inline]
    pub const fn set_fast_polling(&mut self, timeout: u16) {
        self.fast_poll_remaining = timeout;
        self.fast_polling = timeout != 0;
    }

    /// Apply Set Long Poll Interval within the ZCL range and the product's
    /// limits.
    fn set_long_poll_interval(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let interval = u32::from_le_bytes(*payload.first_chunk::<4>().ok_or(ZclStatus::MalformedCommand)?);
        // §3.16.5.3: within 0x04..=0x6E0000, not below
        // LongPollIntervalMin or ShortPollInterval, and not above
        // a non-zero CheckInInterval. A product that cannot sleep
        // longer also refuses values above its own maximum.
        let check_in = self.u32_attr(ATTR_CHECK_IN_INTERVAL);
        if !(MIN_LONG_POLL_INTERVAL..=self.long_poll_interval_max()).contains(&interval)
            || interval < self.u32_attr(ATTR_LONG_POLL_INTERVAL_MIN)
            || interval < u32::from(self.u16_attr(ATTR_SHORT_POLL_INTERVAL))
            || (check_in != 0 && interval > check_in)
        {
            return Err(ZclStatus::InvalidValue);
        }
        self.store.set_raw(ATTR_LONG_POLL_INTERVAL, ZclValue::U32(interval))?;
        Ok(heapless::Vec::new())
    }

    /// Apply Set Short Poll Interval: non-zero and not above
    /// `LongPollInterval`.
    fn set_short_poll_interval(&mut self, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        let interval = u16::from_le_bytes(*payload.first_chunk::<2>().ok_or(ZclStatus::MalformedCommand)?);
        // §3.16.5.4: non-zero and not above LongPollInterval.
        if interval == 0 || u32::from(interval) > self.u32_attr(ATTR_LONG_POLL_INTERVAL) {
            return Err(ZclStatus::InvalidValue);
        }
        self.store.set_raw(ATTR_SHORT_POLL_INTERVAL, ZclValue::U16(interval))?;
        Ok(heapless::Vec::new())
    }

    /// `ShortPollInterval` in quarter-seconds.
    #[inline]
    #[must_use = "the interval is only read"]
    pub fn short_poll_interval_qs(&self) -> u16 { self.u16_attr(ATTR_SHORT_POLL_INTERVAL) }

    /// Current client-changeable values; see [`PollControlState`].
    #[inline]
    #[must_use = "the state is only read"]
    pub fn state(&self) -> PollControlState {
        PollControlState {
            check_in_interval:   self.u32_attr(ATTR_CHECK_IN_INTERVAL),
            fast_poll_timeout:   self.u16_attr(ATTR_FAST_POLL_TIMEOUT),
            long_poll_interval:  self.u32_attr(ATTR_LONG_POLL_INTERVAL),
            short_poll_interval: self.u16_attr(ATTR_SHORT_POLL_INTERVAL),
        }
    }

    /// Take the latest client fast-poll decision since the previous call.
    #[inline]
    pub const fn take_fast_poll_event(&mut self) -> Option<FastPollEvent> { self.fast_poll_event.take() }

    /// Tick the poll control cluster (call every quarter-second = 250ms).
    ///
    /// Returns `true` when a `CheckIn` command should be sent to the bound
    /// client.
    #[inline]
    pub fn tick(&mut self) -> bool {
        // Fast-poll timeout countdown
        if self.fast_polling && self.fast_poll_remaining > 0 {
            self.fast_poll_remaining = self.fast_poll_remaining.saturating_sub(1);
            if self.fast_poll_remaining == 0 {
                self.fast_polling = false;
            }
        }

        // Check-in interval countdown
        let check_in_interval = match self.store.get(ATTR_CHECK_IN_INTERVAL) {
            Some(&ZclValue::U32(interval)) => interval,
            _ => PollControlConfig::DEFAULT.check_in_interval,
        };
        if check_in_interval == 0 {
            return false; // disabled
        }

        self.ticks_since_checkin = self.ticks_since_checkin.saturating_add(1);
        if self.ticks_since_checkin >= check_in_interval {
            self.ticks_since_checkin = 0;
            true // time to send CheckIn
        } else {
            false
        }
    }

    /// Build a `CheckIn` command payload (server→client, empty body).
    #[inline]
    #[must_use = "the payload is only built"]
    pub const fn trigger_checkin(&self) -> heapless::Vec<u8, 64> { heapless::Vec::new() }

    /// The value of the 16-bit attribute `id` (0 when unset).
    fn u16_attr(&self, id: AttributeId) -> u16 {
        match self.store.get(id) {
            Some(&ZclValue::U16(value)) => value,
            _ => 0,
        }
    }

    /// The value of the 32-bit or 16-bit attribute `id` (0 when unset).
    fn u32_attr(&self, id: AttributeId) -> u32 {
        match self.store.get(id) {
            Some(&ZclValue::U32(value)) => value,
            Some(&ZclValue::U16(value)) => u32::from(value),
            _ => 0,
        }
    }

    /// A server with product power-on values and limits. An invalid
    /// configuration (see [`PollControlConfig::is_valid`]) is a product bug;
    /// callers should check it at compile time.
    #[inline]
    #[must_use = "the cluster is only built"]
    pub const fn with_config(config: PollControlConfig) -> Self {
        Self {
            config,
            fast_poll_event: None,
            fast_poll_remaining: 0,
            fast_polling: false,
            store: AttributeStore::from_array(attributes(&config)),
            ticks_since_checkin: 0,
        }
    }
}

/// Attribute writes go through the cluster so range/ordering rules are
/// enforced (`INVALID_VALUE`), not just the data type.
impl AttributeStoreMutAccess for PollControlCluster {
    #[inline]
    fn find(&self, id: AttributeId) -> Option<&AttributeDefinition> { self.store.find(id) }

    #[inline]
    fn set(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> {
        AttributeStoreMutAccess::validate_set(self, id, &value)?;
        self.store.set(id, value)
    }

    #[inline]
    fn set_raw(&mut self, id: AttributeId, value: ZclValue) -> Result<(), ZclStatus> { self.store.set_raw(id, value) }

    #[inline]
    fn validate_set(&self, id: AttributeId, value: &ZclValue) -> Result<(), ZclStatus> {
        self.store.validate_set(id, value)?;
        self.check_value(id, value)
    }
}

impl Cluster for PollControlCluster {
    #[inline]
    fn attributes(&self) -> &dyn AttributeStoreAccess { &self.store }

    #[inline]
    fn attributes_mut(&mut self) -> &mut dyn AttributeStoreMutAccess { self }

    #[inline]
    fn cluster_id(&self) -> ClusterId { ClusterId::POLL_CONTROL }

    #[inline]
    fn cluster_role(&mut self) -> ClusterRole<'_> { ClusterRole::None }

    #[inline]
    fn generated_commands(&self) -> heapless::Vec<u8, 32> { heapless::Vec::from_array([CMD_CHECK_IN.0]) }

    #[inline]
    fn handle_command(&mut self, cmd_id: CommandId, payload: &[u8]) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        match cmd_id {
            CMD_CHECK_IN_RESPONSE => self.check_in_response(payload),
            CMD_FAST_POLL_STOP => {
                self.fast_poll_stop();
                Ok(heapless::Vec::new())
            },
            CMD_SET_LONG_POLL_INTERVAL => self.set_long_poll_interval(payload),
            CMD_SET_SHORT_POLL_INTERVAL => self.set_short_poll_interval(payload),
            _ => Err(ZclStatus::UnsupClusterCommand),
        }
    }

    #[inline]
    fn handle_command_from(
        &mut self,
        _src_ieee: Option<u64>,
        cmd_id: CommandId,
        payload: &[u8],
    ) -> Result<heapless::Vec<u8, 64>, ZclStatus> {
        self.handle_command(cmd_id, payload)
    }

    #[inline]
    fn received_commands(&self) -> heapless::Vec<u8, 32> {
        heapless::Vec::from_array([
            CMD_CHECK_IN_RESPONSE.0,
            CMD_FAST_POLL_STOP.0,
            CMD_SET_LONG_POLL_INTERVAL.0,
            CMD_SET_SHORT_POLL_INTERVAL.0,
        ])
    }

    #[inline]
    fn reset_to_factory_defaults(&mut self) {
        let config = self.config;
        self.store.update(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(config.check_in_interval));
        self.store.update(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(config.fast_poll_timeout));
        // LongPollInterval/ShortPollInterval are technically ReadOnly per
        // their access mode but are mutated by SetLongPollInterval/
        // SetShortPollInterval — restore them to their power-on defaults
        // too so a stale negotiated interval cannot survive a reset.
        self.store.update(ATTR_LONG_POLL_INTERVAL, ZclValue::U32(config.long_poll_interval));
        self.store.update(ATTR_SHORT_POLL_INTERVAL, ZclValue::U16(config.short_poll_interval));
        self.fast_poll_event = None;
        self.fast_polling = false;
        self.ticks_since_checkin = 0;
        self.fast_poll_remaining = 0;
    }
}

/// The attributes of a new cluster with the power-on values of `config`, in
/// registration order.
const fn attributes(config: &PollControlConfig) -> [AttributeValue; 7] {
    [
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_CHECK_IN_INTERVAL,
                ZclDataType::U32,
                AttributeAccess::ReadWrite,
                "CheckInInterval",
            ),
            value:      ZclValue::U32(config.check_in_interval),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_LONG_POLL_INTERVAL,
                ZclDataType::U32,
                AttributeAccess::ReadOnly,
                "LongPollInterval",
            ),
            value:      ZclValue::U32(config.long_poll_interval),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_SHORT_POLL_INTERVAL,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "ShortPollInterval",
            ),
            value:      ZclValue::U16(config.short_poll_interval),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_FAST_POLL_TIMEOUT,
                ZclDataType::U16,
                AttributeAccess::ReadWrite,
                "FastPollTimeout",
            ),
            value:      ZclValue::U16(config.fast_poll_timeout),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_CHECK_IN_INTERVAL_MIN,
                ZclDataType::U32,
                AttributeAccess::ReadOnly,
                "CheckInIntervalMin",
            ),
            value:      ZclValue::U32(config.check_in_interval_min),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_LONG_POLL_INTERVAL_MIN,
                ZclDataType::U32,
                AttributeAccess::ReadOnly,
                "LongPollIntervalMin",
            ),
            value:      ZclValue::U32(config.long_poll_interval_min),
        },
        AttributeValue {
            definition: AttributeDefinition::new(
                ATTR_FAST_POLL_TIMEOUT_MAX,
                ZclDataType::U16,
                AttributeAccess::ReadOnly,
                "FastPollTimeoutMax",
            ),
            value:      ZclValue::U16(config.fast_poll_timeout_max),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The answer of a command that has no response payload.
    const DONE: Result<heapless::Vec<u8, 64>, ZclStatus> = Ok(heapless::Vec::new());

    const PRODUCT: PollControlConfig = PollControlConfig {
        check_in_interval:         14_400,
        check_in_interval_min:     480,
        check_in_response_timeout: 32,
        fast_poll_timeout:         40,
        fast_poll_timeout_max:     240,
        long_poll_interval:        120,
        long_poll_interval_max:    240,
        long_poll_interval_min:    120,
        short_poll_interval:       1,
    };

    /// The value of attribute `id` of `cluster`.
    fn get(cluster: &PollControlCluster, id: AttributeId) -> Option<ZclValue> { cluster.attributes().get(id).cloned() }

    #[test]
    fn check_in_response_zero_timeout_uses_fast_poll_timeout_attribute() {
        let mut cluster = PollControlCluster::new();
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 0, 0]), DONE);
        assert!(cluster.is_fast_polling());
        // Default FastPollTimeout is 40 quarter-seconds: ends after 40 ticks.
        for _ in 0..39_u8 {
            cluster.tick();
        }
        assert!(cluster.is_fast_polling());
        cluster.tick();
        assert!(!cluster.is_fast_polling());
        // A per-check-in timeout does not overwrite the attribute.
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 8, 0]), DONE);
        assert_eq!(get(&cluster, ATTR_FAST_POLL_TIMEOUT), Some(ZclValue::U16(40)));
    }

    #[test]
    fn fast_poll_timeout_max_is_enforced() {
        let mut cluster = PollControlCluster::new();
        assert_eq!(cluster.store.set_raw(ATTR_FAST_POLL_TIMEOUT_MAX, ZclValue::U16(100)), Ok(()));
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 101, 0]), Err(ZclStatus::InvalidField));
        assert!(!cluster.is_fast_polling());
        assert_eq!(
            cluster.attributes_mut().set(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(101)),
            Err(ZclStatus::InvalidValue)
        );
        assert_eq!(
            cluster.attributes_mut().set(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(0)),
            Err(ZclStatus::InvalidValue)
        );
        assert_eq!(cluster.attributes_mut().set(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(100)), Ok(()));
    }

    #[test]
    fn poll_interval_commands_validate_range_and_ordering() {
        let mut cluster = PollControlCluster::new();
        let long = |interval: u32| interval.to_le_bytes();
        for bad in [0_u32, 3, 2 /* < short (4) */, 14_401 /* > check-in */] {
            assert_eq!(
                cluster.handle_command(CMD_SET_LONG_POLL_INTERVAL, &long(bad)),
                Err(ZclStatus::InvalidValue),
                "{bad}"
            );
        }
        assert_eq!(cluster.handle_command(CMD_SET_LONG_POLL_INTERVAL, &long(8)), DONE);
        assert_eq!(get(&cluster, ATTR_LONG_POLL_INTERVAL), Some(ZclValue::U32(8)));
        for bad in [0_u16, 9] {
            assert_eq!(
                cluster.handle_command(CMD_SET_SHORT_POLL_INTERVAL, &bad.to_le_bytes()),
                Err(ZclStatus::InvalidValue)
            );
        }
        assert_eq!(cluster.handle_command(CMD_SET_SHORT_POLL_INTERVAL, &8_u16.to_le_bytes()), DONE);
        // CheckInInterval below LongPollInterval is rejected; 0 disables.
        assert_eq!(
            cluster.attributes_mut().set(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(7)),
            Err(ZclStatus::InvalidValue)
        );
        assert_eq!(cluster.attributes_mut().set(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(0)), Ok(()));
    }

    #[test]
    fn product_config_sets_power_on_values_limits_and_factory_defaults() {
        assert!(PRODUCT.is_valid());
        assert!(PollControlConfig::DEFAULT.is_valid());
        let mut cluster = PollControlCluster::with_config(PRODUCT);
        assert_eq!(cluster.check_in_interval_qs(), 14_400);
        assert_eq!(cluster.long_poll_interval_qs(), 120);
        assert_eq!(cluster.short_poll_interval_qs(), 1);
        assert_eq!(get(&cluster, ATTR_CHECK_IN_INTERVAL_MIN), Some(ZclValue::U32(480)));
        assert_eq!(get(&cluster, ATTR_LONG_POLL_INTERVAL_MIN), Some(ZclValue::U32(120)));
        assert_eq!(get(&cluster, ATTR_FAST_POLL_TIMEOUT_MAX), Some(ZclValue::U16(240)));
        // ZHA's 6 s long poll is below the product minimum, 61 s above the
        // product maximum; 60 s is accepted.
        for bad in [24_u32, 244] {
            assert_eq!(
                cluster.handle_command(CMD_SET_LONG_POLL_INTERVAL, &bad.to_le_bytes()),
                Err(ZclStatus::InvalidValue),
                "{bad}"
            );
        }
        assert_eq!(cluster.handle_command(CMD_SET_LONG_POLL_INTERVAL, &240_u32.to_le_bytes()), DONE);
        assert_eq!(cluster.long_poll_interval_qs(), 240);
        // ZHA's 55 min check-in is accepted; below the minimum it is not.
        assert_eq!(cluster.attributes_mut().set(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(13_200)), Ok(()));
        assert_eq!(
            cluster.attributes_mut().set(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(479)),
            Err(ZclStatus::InvalidValue)
        );
        cluster.reset_to_factory_defaults();
        assert_eq!(cluster.check_in_interval_qs(), 14_400);
        assert_eq!(cluster.long_poll_interval_qs(), 120);
        assert_eq!(cluster.short_poll_interval_qs(), 1);
    }

    #[test]
    fn invalid_product_configs_are_detected() {
        for bad in [
            PollControlConfig { long_poll_interval: 3, ..PRODUCT },
            PollControlConfig { long_poll_interval: 241, ..PRODUCT },
            PollControlConfig { long_poll_interval_min: 121, ..PRODUCT },
            PollControlConfig { short_poll_interval: 121, ..PRODUCT },
            PollControlConfig { check_in_interval: 100, check_in_interval_min: 0, ..PRODUCT },
            PollControlConfig { check_in_interval: 479, ..PRODUCT },
            PollControlConfig { fast_poll_timeout: 241, ..PRODUCT },
            PollControlConfig { fast_poll_timeout: 0, ..PRODUCT },
        ] {
            assert!(!bad.is_valid(), "{bad:?}");
        }
        assert!(PollControlConfig { check_in_interval: 0, ..PRODUCT }.is_valid());
    }

    #[test]
    fn client_fast_poll_decisions_are_reported_once() {
        let mut cluster = PollControlCluster::with_config(PRODUCT);
        assert_eq!(cluster.take_fast_poll_event(), None);
        // ZHA: Check-in Response (start, 8 qs), then Fast Poll Stop.
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 8, 0]), DONE);
        assert_eq!(cluster.take_fast_poll_event(), Some(FastPollEvent::Start { timeout_qs: 8 }));
        assert_eq!(cluster.take_fast_poll_event(), None);
        assert_eq!(cluster.handle_command(CMD_FAST_POLL_STOP, &[]), DONE);
        assert_eq!(cluster.take_fast_poll_event(), Some(FastPollEvent::Stop));
        // Zero timeout resolves to FastPollTimeout; a decline is a stop.
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 0, 0]), DONE);
        assert_eq!(cluster.take_fast_poll_event(), Some(FastPollEvent::Start { timeout_qs: 40 }));
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[0, 0, 0]), DONE);
        assert_eq!(cluster.take_fast_poll_event(), Some(FastPollEvent::Stop));
        // A refused timeout produces no event.
        assert_eq!(cluster.handle_command(CMD_CHECK_IN_RESPONSE, &[1, 0xF1, 0]), Err(ZclStatus::InvalidField));
        assert_eq!(cluster.take_fast_poll_event(), None);
    }

    #[test]
    fn client_state_round_trips_and_restores_within_product_limits() {
        let mut cluster = PollControlCluster::with_config(PRODUCT);
        // A coordinator's writes and commands.
        assert_eq!(cluster.set(ATTR_CHECK_IN_INTERVAL, ZclValue::U32(13_200)), Ok(()));
        assert_eq!(cluster.set(ATTR_FAST_POLL_TIMEOUT, ZclValue::U16(80)), Ok(()));
        assert_eq!(cluster.handle_command(CMD_SET_LONG_POLL_INTERVAL, &240_u32.to_le_bytes()), DONE);
        assert_eq!(cluster.handle_command(CMD_SET_SHORT_POLL_INTERVAL, &2_u16.to_le_bytes()), DONE);
        let state = cluster.state();
        assert_eq!(state, PollControlState {
            check_in_interval:   13_200,
            fast_poll_timeout:   80,
            long_poll_interval:  240,
            short_poll_interval: 2,
        });
        let encoded = state.encode();
        assert_eq!(PollControlState::decode(&encoded), Some(state));
        let truncated = encoded.first_chunk::<11>().copied();
        assert_eq!(truncated.map(|bytes| PollControlState::decode(&bytes)), Some(None));

        let mut fresh = PollControlCluster::with_config(PRODUCT);
        assert!(fresh.restore_state(state));
        assert_eq!(fresh.state(), state);
        assert_eq!(fresh.long_poll_interval_qs(), 240);

        // Out of this product's limits (long poll above its maximum, check-in
        // below its minimum, short above long): refused, values unchanged.
        for bad in [
            PollControlState { long_poll_interval: 241, ..state },
            PollControlState { check_in_interval: 479, ..state },
            PollControlState { short_poll_interval: 241, ..state },
            PollControlState { fast_poll_timeout: 0, ..state },
        ] {
            let mut restored = PollControlCluster::with_config(PRODUCT);
            let before = restored.state();
            assert!(!restored.restore_state(bad));
            assert_eq!(restored.state(), before);
        }
    }
}
