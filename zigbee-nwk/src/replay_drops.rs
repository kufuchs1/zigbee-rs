//! The sources whose secured frames were dropped as replays, most recent
//! first, for a host's diagnostics.
//!
//! A frame whose frame counter is not above its sender's replay floor is
//! dropped (NWK: the receiver's RAM replay table; APS: the durable floors of
//! the APS layer). A device whose counter went backwards (a router that does
//! not keep its NWK frame counter across a power loss, a battery swap) is
//! then not heard at all until its counter passes the floor again, and a
//! host sees only a count. These records name the source, the floor that
//! refused it and the last refused counter, so that the owner can tell such
//! a device from an attack and clear its floor on purpose.
//!
//! A frame whose counter equals the floor (the last frame accepted from the
//! source, once more: a neighbour's broadcast retransmission, a sender the
//! MAC's duplicate filter no longer remembers) is an exact duplicate, not a
//! replay: it is dropped too, but only counted in the record of a source
//! that already has one ([`RecentDrops::record_duplicate`]), never making
//! one, so benign duplicates do not push the sources of real replays out.
//!
//! Bounded: at most [`RECENT_REPLAY_DROPS`] sources, the least recently
//! refused one making room for a new one; one source's drops update its
//! record. Nothing here admits or refuses a frame.

use zigbee_types::IeeeAddress;

/// Sources kept at once.
pub const RECENT_REPLAY_DROPS: usize = crate::ncp_capacity_tier(4, 8, 8);

/// One source whose frames were dropped as replays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplayDrop {
    /// Frames of the source dropped as replays since the record was made
    /// (saturating): counters below the floor.
    pub count:      u16,
    /// Frames of the source dropped as exact duplicates since the record was
    /// made (saturating): counters equal to the floor.
    pub duplicates: u16,
    /// The replay floor that refused the last of them, when the layer still
    /// keeps it.
    pub floor:      Option<u32>,
    /// When the last of them was dropped, in the layer's microseconds
    /// (wrapping).
    pub last_us:    u32,
    /// The frame counter of the last of them.
    pub received:   u32,
    /// The sender of the frames (the security source address).
    pub source:     IeeeAddress,
}

/// The recent replay drops, most recently refused source last.
#[derive(Debug, Clone, Default)]
pub struct RecentDrops {
    /// One record per source.
    entries: heapless::Vec<ReplayDrop, RECENT_REPLAY_DROPS>,
}

impl RecentDrops {
    /// The record `index` places from the most recent (0).
    #[inline]
    #[must_use = "the record is only read"]
    pub fn get(&self, index: usize) -> Option<&ReplayDrop> {
        let position = self.entries.len().checked_sub(index)?.checked_sub(1)?;
        self.entries.get(position)
    }

    /// Whether no drop was recorded.
    #[inline]
    #[must_use = "the answer is only read"]
    pub const fn is_empty(&self) -> bool { self.entries.is_empty() }

    /// The records, most recent first.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &ReplayDrop> { self.entries.iter().rev() }

    /// The number of sources recorded.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn len(&self) -> usize { self.entries.len() }

    /// No drops recorded.
    #[inline]
    #[must_use = "the records are only built"]
    pub const fn new() -> Self { Self { entries: heapless::Vec::new() } }

    /// Records a frame of `source` with the frame counter `received` dropped
    /// as a replay at `now_us` against `floor`: the source's record moves to
    /// the most recent place and counts one more; a new source takes the
    /// place of the least recently refused one when every place is taken.
    #[inline]
    pub fn record(&mut self, source: IeeeAddress, floor: Option<u32>, received: u32, now_us: u32) {
        let (count, duplicates) = if let Some(position) = self.entries.iter().position(|entry| entry.source == source) {
            let earlier = self.entries.remove(position);
            (earlier.count.saturating_add(1), earlier.duplicates)
        } else {
            if self.entries.is_full() {
                let _least_recent = self.entries.remove(0);
            }
            (1, 0)
        };
        // A place is free: the source's record or the least recent one was
        // removed above, or the table was not full.
        self.entries
            .push(ReplayDrop { count, duplicates, floor, last_us: now_us, received, source })
            .unwrap_or_default();
    }

    /// Records a frame of `source` dropped as an exact duplicate: counted in
    /// the source's record, which keeps its place, its time and its last
    /// replay; a source without a record gets none.
    #[inline]
    pub fn record_duplicate(&mut self, source: IeeeAddress) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.source == source) {
            entry.duplicates = entry.duplicates.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The EUI-64 of test source `n`.
    const fn source(n: u8) -> IeeeAddress { [n, 0, 0, 0, 0, 0, 0, 0x5A] }

    #[test]
    fn a_source_s_drops_update_one_record_and_move_it_first() {
        let mut drops = RecentDrops::new();
        assert!(drops.is_empty());
        drops.record(source(1), Some(100), 90, 1_000);
        drops.record(source(2), None, 7, 2_000);
        drops.record(source(1), Some(100), 95, 3_000);
        assert_eq!(drops.len(), 2);
        assert_eq!(
            drops.get(0),
            Some(&ReplayDrop {
                count:      2,
                duplicates: 0,
                floor:      Some(100),
                last_us:    3_000,
                received:   95,
                source:     source(1),
            })
        );
        assert_eq!(drops.get(1).map(|entry| (entry.source, entry.count)), Some((source(2), 1)));
        assert_eq!(drops.get(2), None);
        let order: heapless::Vec<IeeeAddress, 4> = drops.iter().map(|entry| entry.source).collect();
        assert_eq!(order.as_slice(), [source(1), source(2)]);
    }

    #[test]
    fn a_new_source_replaces_the_least_recently_refused_one() {
        let mut drops = RecentDrops::new();
        for (n, now_us) in (0_u8..).zip(0_u32..).take(RECENT_REPLAY_DROPS) {
            drops.record(source(n), Some(10), 1, now_us);
        }
        // Source 0 is refused again: source 1 is now the least recent.
        drops.record(source(0), Some(10), 2, 100);
        drops.record(source(0xEE), Some(10), 3, 101);
        assert_eq!(drops.len(), RECENT_REPLAY_DROPS);
        assert!(drops.iter().all(|entry| entry.source != source(1)), "the least recent one made room");
        assert!(drops.iter().any(|entry| entry.source == source(0)), "the refreshed one stays");
        assert_eq!(drops.get(0).map(|entry| entry.source), Some(source(0xEE)));
    }

    /// An exact duplicate is counted apart, in a record that exists: it
    /// neither makes one nor moves one, so benign duplicates keep the
    /// sources of real replays listed.
    #[test]
    fn duplicates_are_counted_apart_and_make_no_record() {
        let mut drops = RecentDrops::new();
        drops.record_duplicate(source(1));
        assert!(drops.is_empty(), "a duplicate alone is no replay");
        drops.record(source(1), Some(100), 90, 1_000);
        drops.record(source(2), Some(50), 40, 2_000);
        drops.record_duplicate(source(1));
        drops.record_duplicate(source(1));
        assert_eq!(drops.get(0).map(|entry| entry.source), Some(source(2)), "not moved");
        assert_eq!(
            drops.get(1).map(|entry| (entry.count, entry.duplicates, entry.received, entry.last_us)),
            Some((1, 2, 90, 1_000))
        );
        drops.record(source(1), Some(100), 91, 3_000);
        assert_eq!(drops.get(0).map(|entry| (entry.count, entry.duplicates)), Some((2, 2)), "kept by a replay");
    }

    #[test]
    fn the_count_saturates() {
        let mut drops = RecentDrops::new();
        for now_us in 0..u32::from(u16::MAX).strict_add(5) {
            drops.record(source(1), None, 0, now_us);
        }
        assert_eq!(drops.get(0).map(|entry| entry.count), Some(u16::MAX));
    }
}
