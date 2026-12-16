//! Indirect frame queue for sleeping end device children.
//!
//! Frames are retained until the matching child polls or the bounded
//! transaction lifetime expires. The parent runtime synchronizes this queue
//! with the MAC ACK Frame Pending table.
//!
//! A transaction's lifetime is measured on the MAC's monotonic clock from
//! the moment it is queued: the queue's base hold ([`Queue::hold_ms`], the
//! spec's 7.68 s unless the application sets another, as an NCP host does
//! with `EmberZNet`'s `INDIRECT_TRANSMISSION_TIMEOUT`), or a longer hold for
//! a child that polls slower (`adaptive-indirect`). [`Queue::age`] runs
//! once a second, so an expired transaction leaves the queue at the first
//! pass at or after its lifetime: it waits at least that long, and less
//! than a second more.

use crate::IndirectFrameKind;
#[cfg(feature = "router")]
use crate::ncp_capacity_tier;
use heapless::Vec;
use zigbee_types::ShortAddress;

/// The most indirect transactions a router buffers for its sleeping
/// children at once.
#[cfg(feature = "router")]
pub const MAX_INDIRECT: usize = ncp_capacity_tier(8, 32, 16);
/// A device that parents no children buffers no indirect transaction.
#[cfg(not(feature = "router"))]
pub const MAX_INDIRECT: usize = 0;

/// The largest NWK frame a transaction holds.
const MAX_FRAME_SIZE: usize = 128;

/// The base lifetime of a transaction, ms: the default
/// `macTransactionPersistenceTime` (0x01F4 unit periods of
/// `aBaseSuperframeDuration`, 15.36 ms at 2.4 GHz).
pub const DEFAULT_HOLD_MS: u16 = 7_680;
/// The longest base lifetime [`Queue::set_hold_ms`] takes, ms (the bound
/// `EmberZNet` gives `INDIRECT_TRANSMISSION_TIMEOUT`).
pub const MAX_HOLD_MS: u16 = 30_000;

/// A buffered frame waiting for a sleeping child to poll.
struct Entry {
    /// Whether the slot holds a transaction.
    active:    bool,
    /// The child the frame is for.
    dst_addr:  ShortAddress,
    /// The frame, in its first `len` bytes.
    frame:     [u8; MAX_FRAME_SIZE],
    /// How long the transaction is held, µs.
    hold_us:   u32,
    /// What the frame carries.
    kind:      IndirectFrameKind,
    /// The length of the frame.
    len:       usize,
    /// The enqueue order, which keeps one child's frames in FIFO order
    /// across reused slots.
    order:     u32,
    /// The monotonic time the transaction was queued at, µs.
    queued_us: u32,
}

impl Entry {
    /// The bytes of the frame.
    const fn bytes(&self) -> &[u8] { self.frame.get(..self.len).unwrap_or_default() }

    /// A free slot.
    const fn empty() -> Self {
        Self {
            active:    false,
            dst_addr:  ShortAddress::new(0xFFFF),
            frame:     [0; MAX_FRAME_SIZE],
            hold_us:   0,
            kind:      IndirectFrameKind::Data,
            len:       0,
            order:     0,
            queued_us: 0,
        }
    }

    /// Whether the slot holds a transaction for `child`.
    const fn holds(&self, child: ShortAddress) -> bool { self.active && self.dst_addr == child }
}

/// Owned snapshot of the oldest frame waiting for one child.
pub struct PendingIndirectFrame {
    /// The frame, in its first `len` bytes.
    frame: [u8; MAX_FRAME_SIZE],
    /// What the frame carries.
    kind:  IndirectFrameKind,
    /// The length of the frame.
    len:   usize,
}

impl PendingIndirectFrame {
    /// The bytes of the frame.
    #[inline]
    #[must_use = "the frame is the one to send to the polling child"]
    pub const fn as_slice(&self) -> &[u8] { self.frame.get(..self.len).unwrap_or_default() }

    /// What the frame carries.
    #[inline]
    #[must_use = "the kind decides how the frame is sent"]
    pub const fn kind(&self) -> IndirectFrameKind { self.kind }
}

/// The frames buffered for sleeping end device children until they poll.
pub struct Queue {
    /// The transaction slots.
    entries:    [Entry; MAX_INDIRECT],
    /// The base lifetime of a transaction, ms.
    hold_ms:    u16,
    /// The order stamp of the next transaction.
    next_order: u32,
}

impl Queue {
    /// Expire the transactions whose lifetime has passed at `now_us` (the
    /// MAC's monotonic clock). Call every second.
    ///
    /// Returns the children that lost a transaction to its lifetime.
    #[inline]
    pub fn age(&mut self, now_us: u32) -> Vec<ShortAddress, MAX_INDIRECT> {
        let mut expired_children = Vec::new();
        for entry in &mut self.entries {
            if entry.active && now_us.wrapping_sub(entry.queued_us) >= entry.hold_us {
                entry.active = false;
                if !expired_children.contains(&entry.dst_addr) {
                    // One slot per entry: the list never fills up.
                    expired_children.push(entry.dst_addr).unwrap_or_else(drop);
                }
            }
        }
        expired_children
    }

    /// Complete one successfully transmitted transaction.
    ///
    /// Returns whether more frames wait for `child`, or `None` when none
    /// was queued.
    #[inline]
    pub fn complete_one(&mut self, child: ShortAddress) -> Option<bool> {
        let index = self.oldest_index(child)?;
        self.entries.get_mut(index)?.active = false;
        Some(self.has_pending(child))
    }

    /// Dequeue a pending frame for a child (called when child sends Data
    /// Request). Returns `(frame_slice, has_more_pending)`.
    #[inline]
    pub fn dequeue(&mut self, child: ShortAddress) -> Option<(&[u8], bool)> {
        let index = self.oldest_index(child)?;
        self.entries.get_mut(index)?.active = false;
        let has_more = self.has_pending(child);
        Some((self.entries.get(index)?.bytes(), has_more))
    }

    /// Buffer a frame for a sleeping child, queued at `now_us` for the base
    /// lifetime.
    ///
    /// Returns whether the frame was queued.
    #[inline]
    pub fn enqueue(&mut self, dst: ShortAddress, frame: &[u8], now_us: u32) -> bool {
        self.enqueue_with_slot(dst, frame, now_us).is_some()
    }

    /// Buffer a frame of `kind` for a sleeping child, queued at `now_us` for
    /// the base lifetime, in the slot returned.
    pub(crate) fn enqueue_tagged_with_slot(
        &mut self,
        dst: ShortAddress,
        frame: &[u8],
        kind: IndirectFrameKind,
        now_us: u32,
    ) -> Option<usize> {
        let index = self.entries.iter().position(|entry| !entry.active)?;
        let order = self.next_order;
        let entry = self.entries.get_mut(index)?;
        entry.frame.get_mut(..frame.len())?.copy_from_slice(frame);
        entry.dst_addr = dst;
        entry.len = frame.len();
        entry.kind = kind;
        entry.hold_us = u32::from(self.hold_ms).saturating_mul(1_000);
        entry.queued_us = now_us;
        entry.order = order;
        entry.active = true;
        self.next_order = order.wrapping_add(1);
        Some(index)
    }

    /// Buffer a data frame for a sleeping child, queued at `now_us`, in the
    /// slot returned.
    pub(crate) fn enqueue_with_slot(&mut self, dst: ShortAddress, frame: &[u8], now_us: u32) -> Option<usize> {
        self.enqueue_tagged_with_slot(dst, frame, IndirectFrameKind::Data, now_us)
    }

    /// Slots that hold no transaction (`adaptive-policy`).
    #[cfg(feature = "adaptive-policy")]
    pub(crate) fn free_slots(&self) -> usize { self.entries.iter().filter(|entry| !entry.active).count() }

    /// Check if there are pending frames for a child.
    #[inline]
    #[must_use = "pending frames keep the child's frame pending bit set"]
    pub fn has_pending(&self, child: ShortAddress) -> bool { self.entries.iter().any(|entry| entry.holds(child)) }

    /// Check whether one child has a queued transaction of the requested kind.
    pub(crate) fn has_pending_kind(&self, child: ShortAddress, kind: IndirectFrameKind) -> bool {
        self.entries.iter().any(|entry| entry.holds(child) && entry.kind == kind)
    }

    /// The base lifetime of a transaction queued from now on, ms.
    #[inline]
    #[must_use = "the lifetime is only read"]
    pub const fn hold_ms(&self) -> u16 { self.hold_ms }

    /// An empty queue with the [`DEFAULT_HOLD_MS`] base lifetime.
    #[inline]
    #[must_use = "a queue does nothing until frames are buffered in it"]
    pub const fn new() -> Self {
        Self { entries: [const { Entry::empty() }; MAX_INDIRECT], hold_ms: DEFAULT_HOLD_MS, next_order: 0 }
    }

    /// The slot of the oldest transaction for `child`.
    fn oldest_index(&self, child: ShortAddress) -> Option<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|&(_, entry)| entry.holds(child))
            .max_by_key(|&(_, entry)| self.next_order.wrapping_sub(entry.order))
            .map(|(index, _)| index)
    }

    /// Copy the oldest pending frame without removing it.
    ///
    /// Delivery removes the entry only after the MAC confirms transmission;
    /// failed sends therefore remain available for the child's next poll.
    #[inline]
    #[must_use = "the frame is the one to send to the polling child"]
    pub fn peek(&self, child: ShortAddress) -> Option<PendingIndirectFrame> {
        let entry = self.entries.get(self.oldest_index(child)?)?;
        Some(PendingIndirectFrame { frame: entry.frame, kind: entry.kind, len: entry.len })
    }

    /// Iterate child addresses that currently have queued transactions.
    ///
    /// A child may appear more than once; beacon construction de-duplicates
    /// into its smaller bounded Pending Address list.
    #[inline]
    pub fn pending_children(&self) -> impl Iterator<Item = ShortAddress> + '_ {
        self.entries.iter().filter(|entry| entry.active).map(|entry| entry.dst_addr)
    }

    /// Count pending frames for one child without modifying FIFO order.
    #[inline]
    #[must_use = "the count is the child's queue depth"]
    pub fn pending_count(&self, child: ShortAddress) -> usize {
        self.entries.iter().filter(|entry| entry.holds(child)).count()
    }

    /// Remove every queued transaction for one child.
    #[inline]
    pub fn remove_all(&mut self, child: ShortAddress) {
        for entry in self.entries.iter_mut().filter(|entry| entry.holds(child)) {
            entry.active = false;
        }
    }

    /// Remove only transactions of one kind for one child.
    pub(crate) fn remove_kind(&mut self, child: ShortAddress, kind: IndirectFrameKind) -> bool {
        let mut removed = false;
        for entry in self.entries.iter_mut().filter(|entry| entry.holds(child) && entry.kind == kind) {
            entry.active = false;
            removed = true;
        }
        removed
    }

    /// Free the slot `index`.
    pub(crate) const fn remove_slot(&mut self, index: usize) {
        if let Some(entry) = self.entries.get_mut(index) {
            entry.active = false;
        }
    }

    /// Hold the transaction in slot `index` for `hold_ms` from its queueing
    /// instead (`adaptive-indirect`).
    #[cfg(feature = "adaptive-indirect")]
    pub(crate) const fn set_hold(&mut self, index: usize, hold_ms: u32) {
        if let Some(entry) = self.entries.get_mut(index) {
            entry.hold_us = hold_ms.saturating_mul(1_000);
        }
    }

    /// Set the base lifetime of the transactions queued from now on to
    /// `hold_ms` (1 to [`MAX_HOLD_MS`]); the ones already queued keep theirs.
    /// Returns whether it was taken.
    #[inline]
    #[must_use = "a lifetime out of range is refused"]
    pub const fn set_hold_ms(&mut self, hold_ms: u16) -> bool {
        if !is_hold_ms(hold_ms) {
            return false;
        }
        self.hold_ms = hold_ms;
        true
    }
}

impl Default for Queue {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Whether [`Queue::set_hold_ms`] takes `hold_ms` (1 to [`MAX_HOLD_MS`]).
#[inline]
#[must_use = "the range is only checked"]
pub const fn is_hold_ms(hold_ms: u16) -> bool { hold_ms != 0 && hold_ms <= MAX_HOLD_MS }

#[cfg(test)]
#[cfg(feature = "router")]
mod tests {
    use super::*;

    #[test]
    fn slot_reuse_does_not_reorder_frames_for_one_child() {
        let child = ShortAddress::new(0x1234);
        let mut queue = Queue::new();
        assert!(queue.enqueue(child, &[1], 0));
        assert!(queue.enqueue(child, &[2], 0));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[1]);
        assert_eq!(queue.complete_one(child), Some(true));

        // Reuses the lower-numbered array slot freed by frame 1.
        assert!(queue.enqueue(child, &[3], 0));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[2], "array slot order must not overtake FIFO order");
        assert_eq!(queue.complete_one(child), Some(true));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[3]);
    }

    #[test]
    fn pending_count_is_scoped_to_one_child() {
        let child = ShortAddress::new(0x1234);
        let other = ShortAddress::new(0x5678);
        let mut queue = Queue::new();
        assert!(queue.enqueue(child, &[1], 0));
        assert!(queue.enqueue(other, &[2], 0));
        assert!(queue.enqueue(child, &[3], 0));

        assert_eq!(queue.pending_count(child), 2);
        assert_eq!(queue.pending_count(other), 1);
        assert_eq!(queue.pending_count(ShortAddress::new(0x9ABC)), 0);
    }

    /// A transaction waits its whole lifetime, measured from its queueing on
    /// the monotonic clock (not in whole passes of [`Queue::age`]), and
    /// leaves at the first pass at or after it; a lifetime set later applies
    /// to the transactions queued after it.
    #[test]
    fn a_transaction_is_held_for_the_base_lifetime_from_its_queueing() {
        let child = ShortAddress::new(0x1234);
        let mut queue = Queue::new();
        assert_eq!(queue.hold_ms(), DEFAULT_HOLD_MS);
        // Queued 0.9 s before a pass: the default 7.68 s would have expired
        // at the eighth pass of a per-pass countdown (7.9 s), and at the
        // seventh of a countdown from 7 (6.9 s, too early).
        let queued_us = 100_000;
        assert!(queue.enqueue(child, &[1], queued_us));
        for pass in 1_u32..=7 {
            assert!(queue.age(pass * 1_000_000).is_empty(), "pass {pass}");
        }
        assert!(queue.age(queued_us + 7_679_999).is_empty(), "7.68 s not yet passed");
        assert_eq!(queue.age(queued_us + 7_680_000).as_slice(), &[child]);
        assert!(!queue.has_pending(child));

        assert!(queue.set_hold_ms(2_500));
        assert!(queue.enqueue(child, &[2], 10_000_000));
        assert!(queue.age(12_499_999).is_empty());
        assert_eq!(queue.age(12_500_000).as_slice(), &[child]);
    }

    /// The base lifetime takes 1 ms to 30 s, and a refused one changes
    /// nothing; the clock may wrap while a transaction waits.
    #[test]
    fn the_base_lifetime_is_bounded_and_survives_a_clock_wrap() {
        let child = ShortAddress::new(0x1234);
        let mut queue = Queue::new();
        assert!(!queue.set_hold_ms(0));
        assert!(!queue.set_hold_ms(MAX_HOLD_MS + 1));
        assert_eq!(queue.hold_ms(), DEFAULT_HOLD_MS);
        assert!(queue.set_hold_ms(MAX_HOLD_MS));
        assert_eq!(queue.hold_ms(), MAX_HOLD_MS);
        let queued_us = u32::MAX - 1_000_000;
        assert!(queue.enqueue(child, &[1], queued_us));
        assert!(queue.age(queued_us.wrapping_add(29_999_999)).is_empty());
        assert_eq!(queue.age(queued_us.wrapping_add(30_000_000)).as_slice(), &[child]);
    }
}
