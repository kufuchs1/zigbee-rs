//! GPD Application Description collection (`gecko_sdk`
//! `gpCommissioningNotificationApplicationDescriptionGpdf`,
//! `saveReportDescriptor`, the multi-sensor commissioning timeout and GP
//! Pairing Configuration action 0b101).
//!
//! A GPD whose Commissioning command announces "application description
//! follows" is not paired at once: its entry waits in the pending list
//! while the sink collects the report descriptors of its Application
//! Description commands (direct or in GP Commissioning Notifications) for
//! [`APP_DESCRIPTION_TIMEOUT_MS`]. Every frame with new reports becomes a
//! [`SinkEvent::ApplicationDescription`]; once all `total_reports` are known
//! the pairing completes, with a Commissioning Reply when the frame holding
//! the last report asked for one (`RxAfterTx`). One GPD is collected at a
//! time, as `gecko_sdk`'s single multi-sensor timer does. The sink does not
//! interpret the descriptors (no Compact Attribute Reporting translation):
//! the application or host does, from the events.
//!
//! Without the `app-description` feature the hooks below keep the previous
//! behaviour (Application Description commands are unsupported, Pairing
//! Configuration action 0b101 fails) and compile to the same code.

use super::{
    CommissioningPayload,
    CommissioningState,
    ForwardAesProvider,
    GpdId,
    MAX_PENDING_COMMISSIONING,
    Pending,
    Received,
    ReplyParams,
    Sink,
    SinkDrop,
    SinkEntry,
    SinkOutcome,
};
#[cfg(feature = "app-description")]
use super::{SinkEvent, Source, cmd, due};
#[cfg(feature = "app-description")]
use crate::{app_description::ApplicationDescription, frame::MAX_GPD_PAYLOAD};
#[cfg(feature = "app-description")]
use core::{
    ops::{Deref, DerefMut},
    result,
};

/// How long the sink collects report descriptors after the Commissioning
/// command (`gecko_sdk`
/// `EMBER_AF_PLUGIN_GREEN_POWER_SERVER_MULTI_SENSOR_COMMISSIONING_TIMEOUT_IN_SEC`
/// default, 20 s).
#[cfg(feature = "app-description")]
pub const APP_DESCRIPTION_TIMEOUT_MS: u32 = 20_000;

/// Reports one GPD may describe (report identifiers `0..32`).
#[cfg(feature = "app-description")]
pub const MAX_REPORTS: u8 = 32;

/// The pending commissionings: a plain list without collection.
#[cfg(not(feature = "app-description"))]
pub(super) type PendingState = heapless::Vec<Pending, MAX_PENDING_COMMISSIONING>;

/// Report descriptors the sink learned for a GPD.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[cfg(feature = "app-description")]
pub struct ApplicationDescriptionReports {
    /// GPD identity.
    pub gpd_id:        GpdId,
    /// Report descriptors in `reports`.
    pub report_count:  u8,
    /// Report descriptors not reported before, back to back as received
    /// ([`crate::app_description::ApplicationDescription::iter`] parses
    /// them).
    pub reports:       heapless::Vec<u8, MAX_GPD_PAYLOAD>,
    /// Reports the GPD describes in total.
    pub total_reports: u8,
}

/// The GPD whose report descriptors are being collected; its entry waits in
/// the pending list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg(feature = "app-description")]
pub(super) struct Collecting {
    /// When the collection gives up (`APP_DESCRIPTION_TIMEOUT_MS` after the
    /// Commissioning command).
    deadline_ms: u32,
    /// The GPD.
    gpd:         GpdId,
    /// Commissioning Reply contents, sent if the last report asks for one
    /// (with the key a GPD asked for, `key-provisioning`).
    params:      ReplyParams,
    /// Report identifiers received, one bit each.
    received:    u32,
    /// `total_reports` of the first Application Description (0: none).
    total:       u8,
}

/// The pending commissionings plus the GPD being collected.
#[cfg(feature = "app-description")]
pub(super) struct PendingState {
    /// The GPD being collected.
    collecting: Option<Collecting>,
    /// The pending commissionings.
    list:       heapless::Vec<Pending, MAX_PENDING_COMMISSIONING>,
}

#[cfg(feature = "app-description")]
impl PendingState {
    /// Forget every pending commissioning and the collection.
    pub(super) fn clear(&mut self) {
        self.list.clear();
        self.collecting = None;
    }

    /// No pending commissioning, no collection.
    pub(super) const fn new() -> Self { Self { collecting: None, list: heapless::Vec::new() } }
}

#[cfg(feature = "app-description")]
impl Deref for PendingState {
    type Target = heapless::Vec<Pending, MAX_PENDING_COMMISSIONING>;

    #[inline]
    fn deref(&self) -> &Self::Target { &self.list }
}

#[cfg(feature = "app-description")]
impl DerefMut for PendingState {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.list }
}

// `multiple_inherent_impl` keeps the first `impl` block of the sink, which is
// this module's (declared first), and flags the others; the expectation sits
// on the block in `sink.rs`.
#[cfg(not(feature = "app-description"))]
impl<const N: usize, const Q: usize> Sink<N, Q> {
    /// Every pending commissioning may be completed.
    pub(super) fn completable_index(&self, gpd: &GpdId) -> Option<usize> { self.pending_index(gpd) }

    /// No collection: `deadline` alone.
    #[expect(clippy::unused_self, reason = "the hook has the signature of the `app-description` one, which reads it")]
    pub(super) const fn description_deadline(&self, deadline: Option<u32>) -> Option<u32> { deadline }

    /// No collection to expire: the commissioning state.
    pub(super) const fn description_timers(&self, _now_ms: u32) -> Option<&CommissioningState> {
        self.commissioning.as_ref()
    }

    /// Unidirectional Commissioning: pair.
    pub(super) fn finish_unidirectional(
        &mut self,
        entry: SinkEntry,
        _payload: &CommissioningPayload,
        _rx: &Received<'_>,
        _params: ReplyParams,
    ) -> SinkOutcome {
        self.finalize(entry)
    }

    /// Application Descriptions are not supported.
    #[expect(clippy::unused_self, reason = "the hook has the signature of the `app-description` one, which reads it")]
    pub(super) const fn on_application_description<P>(&self, _aes: &mut P, _rx: &Received<'_>) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        SinkOutcome::Dropped(SinkDrop::Unsupported)
    }
}

#[cfg(feature = "app-description")]
impl<const N: usize, const Q: usize> Sink<N, Q> {
    /// Record the reports of `desc` for the GPD being collected and report
    /// the new ones; `Ok(true)` once all are known.
    fn absorb(&mut self, desc: &ApplicationDescription<'_>) -> result::Result<bool, SinkDrop> {
        let Some(collecting) = self.pending.collecting.as_mut() else {
            return Err(SinkDrop::NoEntry);
        };
        let total = desc.total_reports;
        if total > MAX_REPORTS {
            return Err(SinkDrop::Unsupported);
        }
        // A description of no reports describes nothing to wait for; the
        // collection runs into its timeout, as before.
        if total == 0
            || (collecting.total != 0 && collecting.total != total)
            || desc.iter().any(|report| report.report_id >= total)
        {
            return Err(SinkDrop::Invalid);
        }
        collecting.total = total;
        let mut reports = heapless::Vec::new();
        let mut new_reports = 0_u32;
        for report in desc.iter() {
            let bit = 1_u32 << report.report_id;
            if collecting.received & bit == 0 && reports.extend_from_slice(report.raw).is_ok() {
                collecting.received |= bit;
                new_reports |= bit;
            }
        }
        let complete = collecting.received == all_reports(total);
        let gpd_id = collecting.gpd;
        if new_reports != 0 {
            self.event(SinkEvent::ApplicationDescription(ApplicationDescriptionReports {
                gpd_id,
                report_count: new_reports.count_ones().truncate(),
                reports,
                total_reports: total,
            }));
        }
        Ok(complete)
    }

    /// The GPD whose descriptors are being collected, if any.
    #[inline]
    #[must_use = "the collection is only read"]
    pub fn collecting_application_description(&self) -> Option<GpdId> {
        self.pending.collecting.as_ref().map(|collecting| collecting.gpd)
    }

    /// A pending commissioning that other GPD commands may complete: not
    /// one still collecting its Application Description.
    pub(super) fn completable_index(&self, gpd: &GpdId) -> Option<usize> {
        if self.is_collecting(gpd) {
            return None;
        }
        self.pending_index(gpd)
    }

    /// The earlier of `deadline` and the collection's.
    pub(super) const fn description_deadline(&self, deadline: Option<u32>) -> Option<u32> {
        let Some(collecting) = self.pending.collecting.as_ref() else {
            return deadline;
        };
        match deadline {
            Some(earlier) if due(collecting.deadline_ms, earlier) => Some(earlier),
            Some(_) | None => Some(collecting.deadline_ms),
        }
    }

    /// Expire the collection; returns the commissioning state for the
    /// commissioning-window check that follows.
    pub(super) fn description_timers(&mut self, now_ms: u32) -> Option<&CommissioningState> {
        if let Some(collecting) = self.pending.collecting.as_ref()
            && due(now_ms, collecting.deadline_ms)
        {
            let gpd_id = collecting.gpd;
            self.pending.collecting = None;
            self.drop_pending(&gpd_id);
            self.event(SinkEvent::CommissioningFailed { gpd_id, reason: SinkDrop::DescriptionTimeout });
        }
        self.commissioning.as_ref()
    }

    /// Forget the pending commissioning of `gpd`.
    fn drop_pending(&mut self, gpd: &GpdId) {
        if let Some(index) = self.pending_index(gpd) {
            self.pending.swap_remove(index);
        }
    }

    /// Unidirectional Commissioning: pair, or start collecting the
    /// announced Application Description.
    pub(super) fn finish_unidirectional(
        &mut self,
        entry: SinkEntry,
        payload: &CommissioningPayload,
        rx: &Received<'_>,
        params: ReplyParams,
    ) -> SinkOutcome {
        if !payload.app_info.as_ref().is_some_and(|info| info.app_description_follows) {
            return self.finalize(entry);
        }
        let gpd = entry.gpd_id;
        // A repeated Commissioning keeps the reports collected so far
        // (`gecko_sdk` resets them only once its timer has expired).
        let (total, received) = match self.pending.collecting.take() {
            Some(collecting) if collecting.gpd.matches(&gpd) => (collecting.total, collecting.received),
            Some(collecting) => {
                self.drop_pending(&collecting.gpd);
                (0, 0)
            },
            None => (0, 0),
        };
        self.drop_pending(&gpd);
        if self.pending.is_full() {
            self.pending.remove(0);
        }
        // A slot was freed above.
        self.pending.push(Pending { entry }).unwrap_or_else(drop);
        self.pending.collecting = Some(Collecting {
            deadline_ms: rx.now_ms.wrapping_add(APP_DESCRIPTION_TIMEOUT_MS),
            gpd,
            params,
            received,
            total,
        });
        SinkOutcome::CommissioningStep
    }

    /// Whether the descriptors of `gpd` are being collected.
    fn is_collecting(&self, gpd: &GpdId) -> bool {
        self.pending.collecting.as_ref().is_some_and(|collecting| collecting.gpd.matches(gpd))
    }

    /// GPD command 0xE4 (and the unsupported Channel Request).
    pub(super) fn on_application_description<P>(&mut self, aes: &mut P, rx: &Received<'_>) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        if rx.command_id != cmd::APPLICATION_DESCRIPTION {
            return SinkOutcome::Dropped(SinkDrop::Unsupported);
        }
        // `gecko_sdk` processes Application Descriptions received directly
        // or in Commissioning Notifications only.
        if rx.source == Source::Notification {
            return SinkOutcome::Dropped(SinkDrop::NotCommissioning);
        }
        if !self.is_collecting(&rx.gpd) {
            return SinkOutcome::Dropped(SinkDrop::NoEntry);
        }
        let Ok(desc) = ApplicationDescription::decode(rx.payload) else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        match self.absorb(&desc) {
            Err(drop) => SinkOutcome::Dropped(drop),
            Ok(false) => SinkOutcome::CommissioningStep,
            Ok(true) => {
                let Some((entry, params)) = self.take_collected() else {
                    return SinkOutcome::Dropped(SinkDrop::NoEntry);
                };
                if rx.rx_after_tx { self.send_reply(aes, entry, rx, params) } else { self.finalize(entry) }
            },
        }
    }

    /// The entry of a GPD whose commissioning is pending (waiting for its
    /// Application Description or its Success), e.g. to decrypt a frame
    /// for a report.
    #[inline]
    #[must_use = "the entry is only looked up"]
    pub fn pending_entry(&self, gpd: &GpdId) -> Option<&SinkEntry> { self.pending_for(gpd) }

    /// End the collection, taking the waiting entry.
    fn take_collected(&mut self) -> Option<(SinkEntry, ReplyParams)> {
        let collecting = self.pending.collecting.take()?;
        let index = self.pending_index(&collecting.gpd)?;
        Some((self.pending.swap_remove(index).entry, collecting.params))
    }
}

/// The report identifier bits of `total` reports (`1..=MAX_REPORTS`).
#[cfg(feature = "app-description")]
fn all_reports(total: u8) -> u32 {
    MAX_REPORTS.checked_sub(total).and_then(|unused| u32::MAX.checked_shr(u32::from(unused))).unwrap_or(u32::MAX)
}

#[cfg(feature = "app-description")]
#[cfg(test)]
mod tests;
