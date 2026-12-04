//! GPDF duplicate filtering (GP spec A.3.6.1.2).
//!
//! A GPDF is a duplicate if the same GPD sent a frame with the same MAC
//! sequence number (level 0) or security frame counter (levels 2/3) within
//! `gpDuplicateTimeout`. The filter is a fixed-size ring with wrapping
//! millisecond timestamps.

use crate::types::GpdId;

/// Default gpDuplicateTimeout in milliseconds.
pub const DUPLICATE_TIMEOUT_MS: u32 = 2_000;

/// One frame the filter remembers.
#[derive(Debug, Clone, Copy)]
struct Entry {
    /// Its security frame counter or MAC sequence number.
    counter: u32,
    /// The GPD that sent it.
    gpd:     GpdId,
    /// When it was received.
    seen_ms: u32,
}

impl Entry {
    /// Whether the frame is older than `timeout_ms` at `now_ms`.
    const fn expired(&self, now_ms: u32, timeout_ms: u32) -> bool { now_ms.wrapping_sub(self.seen_ms) >= timeout_ms }
}

/// Fixed-capacity duplicate filter.
#[derive(Debug)]
pub struct DuplicateFilter<const N: usize> {
    /// The remembered frames; `None` is a free slot.
    entries:    [Option<Entry>; N],
    /// The slot overwritten next when none is free (the oldest one).
    next:       usize,
    /// gpDuplicateTimeout in milliseconds.
    timeout_ms: u32,
}

impl<const N: usize> Default for DuplicateFilter<N> {
    #[inline]
    fn default() -> Self { Self::new(DUPLICATE_TIMEOUT_MS) }
}

impl<const N: usize> DuplicateFilter<N> {
    /// Returns `true` if the frame is a duplicate; otherwise records it.
    ///
    /// `counter` is the security frame counter for protected frames or the
    /// MAC sequence number for unprotected frames.
    #[inline]
    pub fn check_and_record(&mut self, gpd: &GpdId, counter: u32, now_ms: u32) -> bool {
        let timeout_ms = self.timeout_ms;
        let mut free = None;
        for (index, slot) in self.entries.iter_mut().enumerate() {
            match *slot {
                Some(entry) if entry.expired(now_ms, timeout_ms) => {
                    *slot = None;
                    free.get_or_insert(index);
                },
                Some(entry) if entry.gpd == *gpd && entry.counter == counter => return true,
                Some(_) => {},
                None => {
                    free.get_or_insert(index);
                },
            }
        }
        let index = free.unwrap_or_else(|| {
            let oldest = self.next;
            self.next = self.next.wrapping_add(1).checked_rem(N).unwrap_or(0);
            oldest
        });
        // Without a slot (`N == 0`) nothing is recorded.
        if let Some(slot) = self.entries.get_mut(index) {
            *slot = Some(Entry { counter, gpd: *gpd, seen_ms: now_ms });
        }
        false
    }

    /// Forget all entries for a GPD (e.g. after decommissioning).
    #[inline]
    pub fn forget(&mut self, gpd: &GpdId) {
        for slot in &mut self.entries {
            if slot.is_some_and(|entry| entry.gpd == *gpd) {
                *slot = None;
            }
        }
    }

    /// Create a filter with the given timeout.
    #[inline]
    #[must_use = "the filter is only built"]
    pub const fn new(timeout_ms: u32) -> Self { Self { entries: [None; N], next: 0, timeout_ms } }
}

#[cfg(test)]
mod tests {
    use super::{DuplicateFilter, GpdId};

    #[test]
    fn detects_duplicates_within_timeout() {
        let mut filter = DuplicateFilter::<4>::default();
        let gpd = GpdId::SrcId(1);
        assert!(!filter.check_and_record(&gpd, 5, 0));
        assert!(filter.check_and_record(&gpd, 5, 1999));
        assert!(!filter.check_and_record(&gpd, 6, 10));
        assert!(!filter.check_and_record(&GpdId::SrcId(2), 5, 10));
        assert!(!filter.check_and_record(&gpd, 5, 2000));
    }

    #[test]
    fn wraps_time_and_evicts() {
        let mut filter = DuplicateFilter::<2>::default();
        let gpd = GpdId::SrcId(1);
        assert!(!filter.check_and_record(&gpd, 1, u32::MAX - 10));
        assert!(filter.check_and_record(&gpd, 1, 100));
        assert!(!filter.check_and_record(&gpd, 2, 100));
        assert!(!filter.check_and_record(&gpd, 3, 100));
        // Oldest slot was overwritten; table holds at most N entries.
        assert_eq!(filter.entries.iter().filter(|entry| entry.is_some()).count(), 2);
    }
}
