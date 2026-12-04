//! Explicit resource bundle supplied by the composition root.

/// Concrete status, supervision, and diagnostics capabilities.
///
/// This is only an ownership bundle. It does not acquire peripherals or
/// provide MAC, clock, storage, profile, or platform lookup methods.
#[non_exhaustive]
pub struct RouterParts<St, Sv, D> {
    /// The sink of the lifecycle's diagnostic events.
    pub diagnostics: D,
    /// The sink of the semantic lifecycle status.
    pub status:      St,
    /// The reset and watchdog supervision.
    pub supervisor:  Sv,
}

impl<St, Sv, D> RouterParts<St, Sv, D> {
    /// Bundles the composition root's status sink, supervisor and
    /// diagnostics sink.
    #[inline]
    pub const fn new(status: St, supervisor: Sv, diagnostics: D) -> Self { Self { diagnostics, status, supervisor } }
}
