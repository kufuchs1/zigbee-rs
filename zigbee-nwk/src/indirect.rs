//! Indirect frame queue for sleeping end device children.
//!
//! Frames are retained until the matching child polls or the bounded
//! transaction lifetime expires. The parent runtime synchronizes this queue
//! with the MAC ACK Frame Pending table.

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

/// The lifetime of a transaction in seconds, about the 7.68 s of
/// `nwkIndirectPollTimeout`.
const TRANSACTION_TTL_SECS: u8 = 8;

/// A buffered frame waiting for a sleeping child to poll.
struct Entry {
    /// Whether the slot holds a transaction.
    active:   bool,
    /// The child the frame is for.
    dst_addr: ShortAddress,
    /// The frame, in its first `len` bytes.
    frame:    [u8; MAX_FRAME_SIZE],
    /// What the frame carries.
    kind:     IndirectFrameKind,
    /// The length of the frame.
    len:      usize,
    /// The enqueue order, which keeps one child's frames in FIFO order
    /// across reused slots.
    order:    u32,
    /// Remaining lifetime in seconds.
    ttl:      u8,
}

impl Entry {
    /// The bytes of the frame.
    const fn bytes(&self) -> &[u8] { self.frame.get(..self.len).unwrap_or_default() }

    /// A free slot.
    const fn empty() -> Self {
        Self {
            active:   false,
            dst_addr: ShortAddress::new(0xFFFF),
            frame:    [0; MAX_FRAME_SIZE],
            kind:     IndirectFrameKind::Data,
            len:      0,
            order:    0,
            ttl:      0,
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
    /// The order stamp of the next transaction.
    next_order: u32,
}

impl Queue {
    /// Age entries. Call every second.
    ///
    /// Returns the children that lost a transaction to its lifetime.
    #[inline]
    pub fn age(&mut self) -> Vec<ShortAddress, MAX_INDIRECT> {
        let mut expired_children = Vec::new();
        for entry in &mut self.entries {
            if entry.active {
                entry.ttl = entry.ttl.saturating_sub(1);
                if entry.ttl == 0 {
                    entry.active = false;
                    if !expired_children.contains(&entry.dst_addr) {
                        // One slot per entry: the list never fills up.
                        expired_children.push(entry.dst_addr).unwrap_or_else(drop);
                    }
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

    /// Buffer a frame for a sleeping child.
    ///
    /// Returns whether the frame was queued.
    #[inline]
    pub fn enqueue(&mut self, dst: ShortAddress, frame: &[u8]) -> bool { self.enqueue_with_slot(dst, frame).is_some() }

    /// Buffer a frame of `kind` for a sleeping child, in the slot returned.
    pub(crate) fn enqueue_tagged_with_slot(
        &mut self,
        dst: ShortAddress,
        frame: &[u8],
        kind: IndirectFrameKind,
    ) -> Option<usize> {
        let index = self.entries.iter().position(|entry| !entry.active)?;
        let order = self.next_order;
        let entry = self.entries.get_mut(index)?;
        entry.frame.get_mut(..frame.len())?.copy_from_slice(frame);
        entry.dst_addr = dst;
        entry.len = frame.len();
        entry.kind = kind;
        entry.ttl = TRANSACTION_TTL_SECS;
        entry.order = order;
        entry.active = true;
        self.next_order = order.wrapping_add(1);
        Some(index)
    }

    /// Buffer a data frame for a sleeping child, in the slot returned.
    pub(crate) fn enqueue_with_slot(&mut self, dst: ShortAddress, frame: &[u8]) -> Option<usize> {
        self.enqueue_tagged_with_slot(dst, frame, IndirectFrameKind::Data)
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

    /// An empty queue.
    #[inline]
    #[must_use = "a queue does nothing until frames are buffered in it"]
    pub const fn new() -> Self { Self { entries: [const { Entry::empty() }; MAX_INDIRECT], next_order: 0 } }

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

    /// Override the lifetime of one queued transaction (`adaptive-indirect`).
    #[cfg(feature = "adaptive-indirect")]
    pub(crate) const fn set_ttl(&mut self, index: usize, ttl_secs: u8) {
        if let Some(entry) = self.entries.get_mut(index) {
            entry.ttl = ttl_secs;
        }
    }
}

impl Default for Queue {
    #[inline]
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
#[cfg(feature = "router")]
mod tests {
    use super::*;

    #[test]
    fn slot_reuse_does_not_reorder_frames_for_one_child() {
        let child = ShortAddress::new(0x1234);
        let mut queue = Queue::new();
        assert!(queue.enqueue(child, &[1]));
        assert!(queue.enqueue(child, &[2]));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[1]);
        assert_eq!(queue.complete_one(child), Some(true));

        // Reuses the lower-numbered array slot freed by frame 1.
        assert!(queue.enqueue(child, &[3]));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[2], "array slot order must not overtake FIFO order");
        assert_eq!(queue.complete_one(child), Some(true));
        assert_eq!(assert_some!(queue.peek(child)).as_slice(), &[3]);
    }

    #[test]
    fn pending_count_is_scoped_to_one_child() {
        let child = ShortAddress::new(0x1234);
        let other = ShortAddress::new(0x5678);
        let mut queue = Queue::new();
        assert!(queue.enqueue(child, &[1]));
        assert!(queue.enqueue(other, &[2]));
        assert!(queue.enqueue(child, &[3]));

        assert_eq!(queue.pending_count(child), 2);
        assert_eq!(queue.pending_count(other), 1);
        assert_eq!(queue.pending_count(ShortAddress::new(0x9ABC)), 0);
    }
}
