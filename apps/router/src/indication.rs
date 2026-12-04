//! Product-configurable status indication for one RGB indicator.
//!
//! [`StatusIndicator`] turns the semantic lifecycle a [`crate::StatusSink`]
//! receives, plus the network's permit-join and OTA state, into a single
//! colour for the current instant. It owns no pin, timer or peripheral:
//! the composition root feeds it a millisecond clock and writes the
//! returned [`Rgb`] to whatever indicator the board fits (an addressable
//! WS2812, three PWM channels, ...). Colours, brightness, blink patterns and
//! the joined hold time come from a product [`StatusPalette`].
//!
//! Indication priority, highest first:
//!
//! 1. [`Indication::Error`] — [`RouterStatus::Fault`];
//! 2. [`Indication::Identify`] — ZCL Identify running on the node endpoint;
//! 3. [`Indication::Ota`] — an OTA download in progress;
//! 4. [`Indication::PermitJoin`] — the node accepts joins (online only);
//! 5. [`Indication::Joined`] — online, then [`Indication::Off`] after
//!    [`StatusPalette::joined_hold_ms`];
//! 6. [`Indication::Searching`] — commissioning, recommissioning or a secured
//!    rejoin;
//! 7. [`Indication::Booting`] — before the first status and while the node
//!    starts or resets to factory-new.

use crate::{RouterStatus, StackEventSummary};

/// 8-bit RGB colour; the indicator driver owns the wire colour order.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Rgb {
    /// The blue drive value.
    pub blue:  u8,
    /// The green drive value.
    pub green: u8,
    /// The red drive value.
    pub red:   u8,
}

impl Rgb {
    /// The dark indicator.
    pub const OFF: Self = Self::new(0, 0, 0);

    /// Whether every channel is dark.
    #[inline]
    #[must_use = "the colour is only inspected"]
    pub const fn is_off(self) -> bool { self.red == 0 && self.green == 0 && self.blue == 0 }

    /// The colour of the drive values `red`, `green` and `blue`.
    #[inline]
    #[must_use = "the colour is only built"]
    pub const fn new(red: u8, green: u8, blue: u8) -> Self { Self { blue, green, red } }
}

/// What the indicator currently shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Indication {
    /// Before the first status and while the node starts or resets.
    Booting,
    /// The lifecycle reported a fault.
    Error,
    /// ZCL Identify runs on the node endpoint.
    Identify,
    /// Online, within the joined hold.
    Joined,
    /// Online after the joined hold expired: the indicator is dark.
    Off,
    /// An OTA download is in progress.
    Ota,
    /// The node accepts joins.
    PermitJoin,
    /// Commissioning, recommissioning or a secured rejoin.
    Searching,
}

/// Temporal pattern of one indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Pattern {
    /// Lit for `on_ms` at the start of every `period_ms`, starting lit when
    /// the indication begins. Requires `0 < on_ms < period_ms`.
    Blink {
        /// How long the indicator is lit in each period.
        on_ms:     u16,
        /// The blink period.
        period_ms: u16,
    },
    /// Lit for as long as the indication lasts.
    Solid,
}

/// Colour and pattern of one indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct IndicationStyle {
    /// The lit colour.
    pub color:   Rgb,
    /// When the colour is lit.
    pub pattern: Pattern,
}

impl IndicationStyle {
    /// `color` lit for `on_ms` at the start of every `period_ms`.
    #[inline]
    #[must_use = "the style is only built"]
    pub const fn blink(color: Rgb, on_ms: u16, period_ms: u16) -> Self {
        Self { color, pattern: Pattern::Blink { on_ms, period_ms } }
    }

    /// Colour `elapsed_ms` after this indication began; dark for a zero
    /// blink period.
    #[inline]
    #[must_use = "the colour is only computed"]
    pub const fn color_at(&self, elapsed_ms: u32) -> Rgb {
        match self.pattern {
            Pattern::Solid => self.color,
            Pattern::Blink { on_ms, period_ms } => match elapsed_ms.checked_rem(period_ms.widen()) {
                Some(phase_ms) if phase_ms < on_ms.widen() => self.color,
                Some(_) | None => Rgb::OFF,
            },
        }
    }

    /// Whether a blink is lit for part of its period only.
    const fn is_valid(&self) -> bool {
        match self.pattern {
            Pattern::Solid => true,
            Pattern::Blink { on_ms, period_ms } => on_ms > 0 && on_ms < period_ms,
        }
    }

    /// `color` lit for as long as the indication lasts.
    #[inline]
    #[must_use = "the style is only built"]
    pub const fn solid(color: Rgb) -> Self { Self { color, pattern: Pattern::Solid } }
}

/// Product indication configuration. Colours are the final drive values,
/// so brightness is chosen here (keep them low for an indoor indicator).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "products build their palette as a struct literal in a static")]
pub struct StatusPalette {
    /// Style of [`Indication::Booting`].
    pub booting:        IndicationStyle,
    /// Style of [`Indication::Error`].
    pub error:          IndicationStyle,
    /// Style of [`Indication::Identify`].
    pub identify:       IndicationStyle,
    /// Style of [`Indication::Joined`].
    pub joined:         IndicationStyle,
    /// How long [`Indication::Joined`] stays lit after the node comes
    /// online; `None` keeps it lit.
    pub joined_hold_ms: Option<u32>,
    /// Style of [`Indication::Ota`].
    pub ota:            IndicationStyle,
    /// Style of [`Indication::PermitJoin`].
    pub permit_join:    IndicationStyle,
    /// Style of [`Indication::Searching`].
    pub searching:      IndicationStyle,
}

impl StatusPalette {
    /// Whether every blink pattern is well formed; check it in a `const`
    /// assertion next to the product palette.
    #[inline]
    #[must_use = "the palette is only checked"]
    pub const fn is_valid(&self) -> bool {
        self.booting.is_valid()
            && self.searching.is_valid()
            && self.joined.is_valid()
            && self.permit_join.is_valid()
            && self.identify.is_valid()
            && self.ota.is_valid()
            && self.error.is_valid()
    }

    /// Style of `indication`; `None` for [`Indication::Off`].
    #[inline]
    #[must_use = "the style is only looked up"]
    pub const fn style(&self, indication: Indication) -> Option<IndicationStyle> {
        match indication {
            Indication::Booting => Some(self.booting),
            Indication::Searching => Some(self.searching),
            Indication::Joined => Some(self.joined),
            Indication::PermitJoin => Some(self.permit_join),
            Indication::Identify => Some(self.identify),
            Indication::Ota => Some(self.ota),
            Indication::Error => Some(self.error),
            Indication::Off => None,
        }
    }
}

/// The lifecycle state the indication follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    /// Starting, resetting or no status yet.
    Booting,
    /// The lifecycle reported a fault.
    Fault,
    /// Joined to a network.
    Online {
        /// Whether ZCL Identify runs on the node endpoint.
        identifying: bool,
    },
    /// Commissioning, recommissioning or rejoining.
    Searching,
}

/// Lifecycle + network state → colour, against a caller-supplied
/// wrapping millisecond clock. Call [`Self::update`] at least every few
/// hundred milliseconds while a blink pattern or the joined hold runs.
#[derive(Debug, Clone)]
pub struct StatusIndicator<'palette> {
    /// The indication shown at the last update.
    active:          Indication,
    /// When the shown indication was selected, for its blink phase.
    active_since_ms: u32,
    /// Latched once the joined hold expired, so a wrapping clock can never
    /// relight the indicator.
    joined_expired:  bool,
    /// The lifecycle state from the last status.
    lifecycle:       Lifecycle,
    /// When the node came online, for the joined hold.
    online_since_ms: u32,
    /// Whether an OTA download is in progress.
    ota:             bool,
    /// The product's colours and patterns.
    palette:         &'palette StatusPalette,
    /// Whether the node accepts joins.
    permit_join:     bool,
}

impl<'palette> StatusIndicator<'palette> {
    /// The indication selected at `now_ms` (without advancing blink phase).
    #[inline]
    #[must_use = "the indication is only computed"]
    pub const fn indication(&self, now_ms: u32) -> Indication {
        match self.lifecycle {
            Lifecycle::Fault => Indication::Error,
            Lifecycle::Booting => Indication::Booting,
            Lifecycle::Searching => Indication::Searching,
            Lifecycle::Online { identifying: true } => Indication::Identify,
            Lifecycle::Online { identifying: _ } if self.ota => Indication::Ota,
            Lifecycle::Online { identifying: _ } if self.permit_join => Indication::PermitJoin,
            Lifecycle::Online { identifying: _ } => {
                if self.joined_hold_expired(now_ms) {
                    Indication::Off
                } else {
                    Indication::Joined
                }
            },
        }
    }

    /// Whether the joined hold expired by `now_ms`.
    const fn joined_hold_expired(&self, now_ms: u32) -> bool {
        self.joined_expired
            || self.palette.joined_hold_ms.is_some_and(const |hold| now_ms.wrapping_sub(self.online_since_ms) >= hold)
    }

    /// Starts in [`Indication::Booting`] at `now_ms`.
    #[inline]
    #[must_use = "the indicator is only built"]
    pub const fn new(palette: &'palette StatusPalette, now_ms: u32) -> Self {
        Self {
            active: Indication::Booting,
            active_since_ms: now_ms,
            joined_expired: false,
            lifecycle: Lifecycle::Booting,
            online_since_ms: now_ms,
            ota: false,
            palette,
            permit_join: false,
        }
    }

    /// Track OTA progress from stack events; every other event is ignored.
    #[inline]
    pub const fn observe(&mut self, event: &StackEventSummary) {
        if matches!(
            *event,
            StackEventSummary::OtaImageAvailable { version: _, size: _ }
                | StackEventSummary::OtaProgress { percent: _ }
        ) {
            self.ota = true;
        } else if matches!(
            *event,
            StackEventSummary::OtaComplete
                | StackEventSummary::OtaFailed
                | StackEventSummary::OtaDelayedActivation { delay_secs: _ }
        ) {
            self.ota = false;
        } else {
            // Every other event leaves the OTA state as it is.
        }
    }

    /// Whether an OTA download is in progress. Ignored unless online.
    #[inline]
    pub const fn set_ota_active(&mut self, active: bool) { self.ota = active; }

    /// Whether the node currently permits joining (read from the NWK NIB;
    /// the stack reports only openings as events, not the timed close).
    /// Ignored unless online.
    #[inline]
    pub const fn set_permit_join(&mut self, open: bool) { self.permit_join = open; }

    /// Apply a lifecycle status from [`crate::StatusSink::set`].
    #[inline]
    pub const fn set_status(&mut self, status: RouterStatus, now_ms: u32) {
        let lifecycle = match status {
            RouterStatus::Starting { archetype: _ } | RouterStatus::Resetting { archetype: _ } => Lifecycle::Booting,
            RouterStatus::Commissioning { archetype: _, attempt: _ }
            | RouterStatus::Recommissioning { archetype: _, attempt: _, retry_in_ms: _ }
            | RouterStatus::Rejoining { archetype: _, failures: _ } => Lifecycle::Searching,
            RouterStatus::Online { identifying, archetype: _, short_address: _ } => Lifecycle::Online { identifying },
            RouterStatus::Fault { archetype: _ } => Lifecycle::Fault,
        };
        let online = matches!(lifecycle, Lifecycle::Online { identifying: _ });
        if online != matches!(self.lifecycle, Lifecycle::Online { identifying: _ }) {
            // Neither carries across joining or leaving a network.
            self.permit_join = false;
            self.ota = false;
            if online {
                self.online_since_ms = now_ms;
                self.joined_expired = false;
            }
        }
        self.lifecycle = lifecycle;
    }

    /// Advance to `now_ms` and return the colour to show. A newly selected
    /// indication restarts its blink phase lit.
    #[inline]
    pub fn update(&mut self, now_ms: u32) -> Rgb {
        if matches!(self.lifecycle, Lifecycle::Online { identifying: _ }) && self.joined_hold_expired(now_ms) {
            self.joined_expired = true;
        }
        let indication = self.indication(now_ms);
        if indication != self.active {
            self.active = indication;
            self.active_since_ms = now_ms;
        }
        match self.palette.style(indication) {
            Some(style) => style.color_at(now_ms.wrapping_sub(self.active_since_ms)),
            None => Rgb::OFF,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::NodeArchetype;

    const ARCHETYPE: NodeArchetype = NodeArchetype::ParentRouter;
    const WHITE: Rgb = Rgb::new(4, 4, 4);
    const AMBER: Rgb = Rgb::new(12, 4, 0);
    const GREEN: Rgb = Rgb::new(0, 8, 0);
    const BLUE: Rgb = Rgb::new(0, 0, 12);
    const MAGENTA: Rgb = Rgb::new(10, 0, 10);
    const CYAN: Rgb = Rgb::new(0, 8, 8);
    const RED: Rgb = Rgb::new(16, 0, 0);

    static PALETTE: StatusPalette = StatusPalette {
        booting:        IndicationStyle::solid(WHITE),
        searching:      IndicationStyle::blink(AMBER, 500, 1_000),
        joined:         IndicationStyle::solid(GREEN),
        permit_join:    IndicationStyle::blink(BLUE, 1_000, 2_000),
        identify:       IndicationStyle::blink(MAGENTA, 250, 500),
        ota:            IndicationStyle::blink(CYAN, 100, 1_000),
        error:          IndicationStyle::solid(RED),
        joined_hold_ms: Some(30_000),
    };
    const _: () = assert!(PALETTE.is_valid());

    fn online(identifying: bool) -> RouterStatus {
        RouterStatus::Online { archetype: ARCHETYPE, short_address: 0x1234, identifying }
    }

    #[test]
    fn boots_lit_before_any_status() {
        let mut ind = StatusIndicator::new(&PALETTE, 7);
        assert_eq!(ind.indication(7), Indication::Booting);
        assert_eq!(ind.update(7), WHITE);
        assert_eq!(ind.update(60_000), WHITE);
    }

    #[test]
    fn lifecycle_statuses_map_to_indications() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        let cases = [
            (RouterStatus::Starting { archetype: ARCHETYPE }, Indication::Booting),
            (RouterStatus::Commissioning { archetype: ARCHETYPE, attempt: 3 }, Indication::Searching),
            (
                RouterStatus::Recommissioning { archetype: ARCHETYPE, attempt: 1, retry_in_ms: 5_000 },
                Indication::Searching,
            ),
            (RouterStatus::Rejoining { archetype: ARCHETYPE, failures: 2 }, Indication::Searching),
            (online(false), Indication::Joined),
            (online(true), Indication::Identify),
            (RouterStatus::Resetting { archetype: ARCHETYPE }, Indication::Booting),
            (RouterStatus::Fault { archetype: ARCHETYPE }, Indication::Error),
        ];
        for (status, expected) in cases {
            ind.set_status(status, 0);
            assert_eq!(ind.indication(0), expected, "{status:?}");
            assert_eq!(Some(ind.update(0)), PALETTE.style(expected).map(|style| style.color), "{status:?}");
        }
    }

    #[test]
    fn blink_restarts_lit_on_each_new_indication() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_status(RouterStatus::Commissioning { archetype: ARCHETYPE, attempt: 1 }, 1_234);
        assert_eq!(ind.update(1_234), AMBER);
        assert_eq!(ind.update(1_733), AMBER);
        assert_eq!(ind.update(1_734), Rgb::OFF);
        assert_eq!(ind.update(2_233), Rgb::OFF);
        assert_eq!(ind.update(2_234), AMBER);
    }

    #[test]
    fn joined_goes_dark_after_hold_and_stays_dark_across_clock_wrap() {
        let start = u32::MAX - 10_000;
        let mut ind = StatusIndicator::new(&PALETTE, start);
        ind.set_status(online(false), start);
        assert_eq!(ind.update(start), GREEN);
        assert_eq!(ind.update(start.wrapping_add(29_999)), GREEN);
        assert_eq!(ind.update(start.wrapping_add(30_000)), Rgb::OFF);
        assert_eq!(ind.indication(start.wrapping_add(30_000)), Indication::Off);
        // A full clock wrap later the raw elapsed time is small again.
        assert_eq!(ind.update(start.wrapping_add(5)), Rgb::OFF);
        // Re-reporting the same online status does not restart the hold.
        ind.set_status(online(false), start.wrapping_add(10));
        assert_eq!(ind.update(start.wrapping_add(10)), Rgb::OFF);
    }

    #[test]
    fn rejoining_the_network_restarts_the_joined_hold() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_status(online(false), 0);
        assert_eq!(ind.update(40_000), Rgb::OFF);
        ind.set_status(RouterStatus::Rejoining { archetype: ARCHETYPE, failures: 0 }, 40_000);
        assert_eq!(ind.update(40_000), AMBER);
        ind.set_status(online(false), 41_000);
        assert_eq!(ind.update(41_000), GREEN);
        assert_eq!(ind.update(71_000), Rgb::OFF);
    }

    #[test]
    fn no_hold_keeps_joined_lit() {
        let palette = StatusPalette { joined_hold_ms: None, ..PALETTE };
        let mut ind = StatusIndicator::new(&palette, 0);
        ind.set_status(online(false), 0);
        assert_eq!(ind.update(u32::MAX), GREEN);
    }

    #[test]
    fn permit_join_shows_only_while_online_and_returns_to_dark() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_permit_join(true);
        assert_eq!(ind.indication(0), Indication::Booting);
        ind.set_status(online(false), 0);
        // Leaving the pre-online state cleared the stale permit-join flag.
        assert_eq!(ind.indication(0), Indication::Joined);
        assert_eq!(ind.update(31_000), Rgb::OFF);
        ind.set_permit_join(true);
        assert_eq!(ind.update(32_000), BLUE);
        assert_eq!(ind.update(33_000), Rgb::OFF);
        assert_eq!(ind.update(34_000), BLUE);
        ind.set_permit_join(false);
        assert_eq!(ind.update(34_001), Rgb::OFF);
        assert_eq!(ind.indication(34_001), Indication::Off);
    }

    #[test]
    fn priorities_error_identify_ota_permit_join() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_status(online(false), 0);
        ind.set_permit_join(true);
        assert_eq!(ind.indication(0), Indication::PermitJoin);
        ind.observe(&StackEventSummary::OtaProgress { percent: 10 });
        assert_eq!(ind.indication(0), Indication::Ota);
        ind.set_status(online(true), 0);
        assert_eq!(ind.indication(0), Indication::Identify);
        assert_eq!(ind.update(0), MAGENTA);
        assert_eq!(ind.update(250), Rgb::OFF);
        ind.set_status(online(false), 300);
        assert_eq!(ind.indication(300), Indication::Ota);
        assert_eq!(ind.update(300), CYAN);
        ind.observe(&StackEventSummary::OtaFailed);
        assert_eq!(ind.indication(300), Indication::PermitJoin);
        ind.set_status(RouterStatus::Fault { archetype: ARCHETYPE }, 400);
        assert_eq!(ind.update(400), RED);
    }

    #[test]
    fn leaving_the_network_clears_ota_and_permit_join() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_status(online(false), 0);
        ind.set_ota_active(true);
        ind.set_permit_join(true);
        ind.set_status(RouterStatus::Resetting { archetype: ARCHETYPE }, 1);
        ind.set_status(online(false), 2);
        assert_eq!(ind.indication(2), Indication::Joined);
    }

    #[test]
    fn non_ota_events_are_ignored() {
        let mut ind = StatusIndicator::new(&PALETTE, 0);
        ind.set_status(online(false), 0);
        ind.observe(&StackEventSummary::PermitJoinChanged { open: true });
        ind.observe(&StackEventSummary::ReportSent);
        assert_eq!(ind.indication(0), Indication::Joined);
        ind.observe(&StackEventSummary::OtaImageAvailable { version: 2, size: 1 });
        assert_eq!(ind.indication(0), Indication::Ota);
        ind.observe(&StackEventSummary::OtaComplete);
        assert_eq!(ind.indication(0), Indication::Joined);
    }

    #[test]
    fn palette_validation_rejects_degenerate_blinks() {
        for (on_ms, period_ms) in [(0, 1_000), (1_000, 1_000), (1_001, 1_000), (0, 0)] {
            let palette = StatusPalette { searching: IndicationStyle::blink(AMBER, on_ms, period_ms), ..PALETTE };
            assert!(!palette.is_valid(), "{on_ms}/{period_ms}");
        }
        assert_eq!(IndicationStyle::blink(AMBER, 1, 0).color_at(5), Rgb::OFF, "a zero period never divides by zero");
    }
}
