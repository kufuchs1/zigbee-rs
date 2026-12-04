//! APS fragmentation (Zigbee PRO R22 §2.2.8.4.5).
//!
//! This module holds the *receive* side: bounded reassembly sessions that
//! place every block by its block number (never by arrival order), track the
//! R22 receive window and compute the windowed acknowledgement
//! (block number + ACK bitfield, R22 §2.2.8.4.5.2). The transmit state machine
//! lives in [`crate::apsde`] because it needs the NWK data service and APS
//! security; it shares the limits defined here.
//!
//! Sessions are only compiled in with the `fragmentation` feature (implied by
//! `router`). Without it the reassembly table has no slots, so a sleepy or
//! end-device image pays no RAM for it, and fragmented frames are dropped
//! with the R22 `DEFRAG_UNSUPPORTED` semantics.

use crate::{
    APS_ACK_WAIT_DURATION_US,
    frames::{FRAG_FIRST, FRAG_SUBSEQUENT},
};
use zigbee_types::IeeeAddress;

/// Largest ASDU this stack transmits or reassembles with fragmentation.
///
/// The reassembled ASDU is delivered through
/// [`crate::apsde::ApsFrameBuffer`], whose capacity is this same constant, so
/// a completed transaction can never be truncated on delivery.
#[cfg(feature = "fragmentation")]
pub const APS_MAX_FRAGMENTED_ASDU: usize = 256;
/// Without the `fragmentation` feature nothing larger than one frame exists.
#[cfg(not(feature = "fragmentation"))]
pub const APS_MAX_FRAGMENTED_ASDU: usize = 128;

/// Upper bound on the number of blocks of one fragmented transaction.
///
/// R22 lets the block-count octet reach 255, but a transaction can never
/// carry more than [`APS_MAX_FRAGMENTED_ASDU`] octets here; 16 blocks of the
/// smallest block size this stack sends already cover it. Larger counts are
/// "parameters outside the bounds of this protocol" and are rejected
/// (R22 §2.2.8.4.5.1), which also keeps every block bit inside a `u16`.
pub const APS_MAX_FRAGMENT_BLOCKS: u8 = 16;

/// Largest `apsMaxWindowSize` (R22 Table 2-26: 1..=8).
pub const APS_MAX_WINDOW_SIZE: u8 = 8;

/// `apscMaxFrameRetries` (R22 Table 2-23).
pub const APSC_MAX_FRAME_RETRIES: u8 = 3;

/// Receive-side transaction timeout.
///
/// R22 §2.2.8.4.5.2: a transaction whose receive window does not move forward
/// within `apscAckWaitDuration * (1 + apscMaxFrameRetries)` has failed.
pub const APS_FRAGMENT_RX_TIMEOUT_US: u32 = APS_ACK_WAIT_DURATION_US * (1 + APSC_MAX_FRAME_RETRIES).widen::<u32>();

/// Concurrent reassembly sessions of a router.
#[cfg(all(feature = "fragmentation", feature = "router"))]
const MAX_ENTRIES: usize = 4;
/// Concurrent reassembly sessions of an end device.
#[cfg(all(feature = "fragmentation", not(feature = "router")))]
const MAX_ENTRIES: usize = 1;
/// Without the `fragmentation` feature there are no reassembly sessions.
#[cfg(not(feature = "fragmentation"))]
const MAX_ENTRIES: usize = 0;

/// Blocks one reassembly session holds.
const MAX_BLOCKS: usize = APS_MAX_FRAGMENT_BLOCKS.widen::<usize>();

/// Windowed acknowledgement for a fragmented transaction
/// (R22 §2.2.5.2.3 / §2.2.8.4.5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ack {
    /// Bit *n* = block `window_start + n` received. Bits beyond
    /// `apsMaxWindowSize` (and beyond the last block) are set to 1.
    pub bitfield:      u8,
    /// Fragmentation sub-field echoed from the acknowledged frame.
    pub fragmentation: u8,
    /// Lowest block number of the acknowledged receive window.
    pub window_start:  u8,
}

impl Ack {
    /// The acknowledgement of the receive window that starts at block
    /// `window_start`, with the received blocks `bitfield`, for a frame whose
    /// fragmentation sub-field is `fragmentation`.
    #[inline]
    #[must_use = "the acknowledgement is only built"]
    pub const fn new(fragmentation: u8, window_start: u8, bitfield: u8) -> Self {
        Self { bitfield, fragmentation, window_start }
    }
}

/// Result of offering one fragment to [`Reassembly::insert_block`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Every block is present; read the ASDU with
    /// [`Reassembly::take_reassembled`].
    Complete {
        /// The windowed acknowledgement of the final block.
        ack: Ack,
    },
    /// Block accepted (or recognised as a retransmission); more blocks are
    /// needed.
    Pending {
        /// The windowed acknowledgement R22 requires now, if any.
        ack:    Option<Ack>,
        /// Whether this call recorded a new block.
        stored: bool,
    },
    /// Outside the protocol bounds, inconsistent with the session, too large
    /// for the reassembly buffer or no session available: drop without
    /// acknowledging.
    Rejected,
}

/// The fragmented transaction a block belongs to: its originator and the APS
/// counter all its blocks share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Transaction {
    /// APS counter of every block of the transaction.
    pub aps_counter: u8,
    /// Network address of the originator.
    pub src_addr:    u16,
    /// Originator IEEE address when known; a different device that reuses the
    /// short address never joins this transaction.
    pub src_ieee:    Option<IeeeAddress>,
}

impl Transaction {
    /// The transaction with the APS counter `aps_counter` of the originator
    /// `src_addr` (IEEE address `src_ieee`, when known).
    #[inline]
    #[must_use = "the transaction is only named"]
    pub const fn new(src_addr: u16, src_ieee: Option<IeeeAddress>, aps_counter: u8) -> Self {
        Self { aps_counter, src_addr, src_ieee }
    }
}

/// One received block of a fragmented transaction.
struct Block<'payload> {
    /// Fragmentation sub-field of the frame.
    fragmentation: u8,
    /// Block number.
    number:        u8,
    /// The block's ASDU octets.
    payload:       &'payload [u8],
    /// Length of `payload`.
    payload_len:   u8,
    /// Total block count, announced by block 0 only.
    total:         Option<u8>,
}

/// A single fragment reassembly slot.
struct ReassemblyEntry {
    /// The slot holds a session.
    active:           bool,
    /// APS counter of the session.
    aps_counter:      u8,
    /// Length of each block in `data`.
    block_len:        [u8; MAX_BLOCKS],
    /// Storage offset of each block in `data`.
    block_offset:     [u16; MAX_BLOCKS],
    /// Blocks are appended in arrival order and reordered by block number
    /// only when the ASDU is read out.
    data:             [u8; APS_MAX_FRAGMENTED_ASDU],
    /// Octets of `data` in use.
    data_len:         u16,
    /// Handed to the caller; kept only until the frame's durable commit so an
    /// abort can roll the final block back.
    delivered:        bool,
    /// Monotonic timestamp of the last receive-window progress.
    last_progress_us: u32,
    /// Bit *n* = block *n* stored.
    received:         u16,
    /// Network address of the originator.
    src_addr:         u16,
    /// Originator IEEE address when known; a different device that reuses the
    /// short address never joins this session.
    src_ieee:         Option<IeeeAddress>,
    /// Total block count from the first block, 0 until block 0 arrives.
    total_blocks:     u8,
    /// Lowest block number of the current receive window.
    window_start:     u8,
}

impl ReassemblyEntry {
    /// Offer `block` to this session with the receive window `window`.
    fn accept(&mut self, now_us: u32, window: u8, block: &Block<'_>) -> Outcome {
        if self.delivered {
            // Already handed up; the caller's duplicate table answers repeats.
            return Outcome::Pending { ack: None, stored: false };
        }
        if let Some(announced) = block.total {
            if self.total_blocks != 0 && self.total_blocks != announced {
                return Outcome::Rejected;
            }
            if self.total_blocks == 0 {
                // Every block already stored must fit the announced total.
                if u32::from(self.received) >> announced != 0 {
                    self.reset();
                    return Outcome::Rejected;
                }
                self.total_blocks = announced;
            }
        }
        if self.total_blocks != 0 && block.number >= self.total_blocks {
            return Outcome::Rejected;
        }

        // Receive-window handling (R22 §2.2.8.4.5.2).
        if block.number < self.window_start {
            // Belongs to a window that was already acknowledged and passed.
            return Outcome::Pending { ack: None, stored: false };
        }
        if u16::from(block.number) >= u16::from(self.window_start).saturating_add(u16::from(window)) {
            if !self.window_complete(window) {
                // Outside the current window: no acknowledgement.
                return Outcome::Pending { ack: None, stored: false };
            }
            let next_start = self.window_start.saturating_add(window);
            if u16::from(block.number) >= u16::from(next_start).saturating_add(u16::from(window)) {
                return Outcome::Pending { ack: None, stored: false };
            }
            self.window_start = next_start;
            self.last_progress_us = now_us;
        }

        let stored = !self.has(block.number);
        if stored && self.store(now_us, block).is_none() {
            // The ASDU is larger than this device can reassemble.
            self.reset();
            return Outcome::Rejected;
        }

        if self.is_complete() {
            return Outcome::Complete { ack: self.ack(block.fragmentation, window) };
        }
        // Acknowledge when every later block of the window is present: that
        // covers the last block of the window or transaction, and a
        // retransmission that fills the last gap (R22 §2.2.8.4.5.2 (1)-(3)).
        let window_end = self.window_end(window);
        let ack = (block.number.saturating_add(1)..window_end)
            .all(|later| self.has(later))
            .then(|| self.ack(block.fragmentation, window));
        Outcome::Pending { ack, stored }
    }

    /// The acknowledgement of the current receive window, for a frame whose
    /// fragmentation sub-field is `fragmentation`.
    fn ack(&self, fragmentation: u8, window_size: u8) -> Ack {
        let mut bitfield = 0_u8;
        for bit in 0..APS_MAX_WINDOW_SIZE {
            let block = u16::from(self.window_start).saturating_add(u16::from(bit));
            let set = bit >= window_size
                || (self.total_blocks != 0 && block >= u16::from(self.total_blocks))
                || u8::try_from(block).is_ok_and(|number| self.has(number));
            if set {
                bitfield |= 1 << bit;
            }
        }
        Ack { bitfield, fragmentation, window_start: self.window_start }
    }

    /// The ASDU of the complete session, in block order, copied into `out`;
    /// `None` when a block does not fit `out`.
    fn copy_out(&self, out: &mut [u8]) -> Option<usize> {
        let mut written = 0_usize;
        let blocks = self.block_offset.iter().zip(&self.block_len).take(usize::from(self.total_blocks));
        for (&stored_at, &stored_len) in blocks {
            let offset = usize::from(stored_at);
            let len = usize::from(stored_len);
            let end = written.checked_add(len)?;
            out.get_mut(written..end)?.copy_from_slice(self.data.get(offset..offset.checked_add(len)?)?);
            written = end;
        }
        Some(written)
    }

    /// An empty slot.
    const fn empty() -> Self {
        Self {
            active:           false,
            aps_counter:      0,
            block_len:        [0; MAX_BLOCKS],
            block_offset:     [0; MAX_BLOCKS],
            data:             [0; APS_MAX_FRAGMENTED_ASDU],
            data_len:         0,
            delivered:        false,
            last_progress_us: 0,
            received:         0,
            src_addr:         0,
            src_ieee:         None,
            total_blocks:     0,
            window_start:     0,
        }
    }

    /// Whether the session holds `block`.
    const fn has(&self, block: u8) -> bool { usize::from(block) < MAX_BLOCKS && self.received & (1_u16 << block) != 0 }

    /// Whether the session holds every block of the transaction.
    fn is_complete(&self) -> bool { self.total_blocks != 0 && (0..self.total_blocks).all(|block| self.has(block)) }

    /// Whether the slot holds the session of the transaction `transaction`.
    const fn matches(&self, transaction: &Transaction) -> bool {
        self.active
            && self.src_addr == transaction.src_addr
            && self.aps_counter == transaction.aps_counter
            && match (self.src_ieee.as_ref(), transaction.src_ieee.as_ref()) {
                (Some(known), Some(offered)) => known == offered,
                (None, _) | (_, None) => true,
            }
    }

    /// Whether the slot holds a session of `src_addr` with the APS counter
    /// `aps_counter`, whatever its IEEE address.
    const fn matches_short(&self, src_addr: u16, aps_counter: u8) -> bool {
        self.active && self.src_addr == src_addr && self.aps_counter == aps_counter
    }

    /// Open a session of `transaction` in this (free) slot.
    fn open(&mut self, now_us: u32, transaction: &Transaction) {
        self.reset();
        self.active = true;
        self.src_addr = transaction.src_addr;
        self.src_ieee = transaction.src_ieee;
        self.aps_counter = transaction.aps_counter;
        self.last_progress_us = now_us;
    }

    /// Free the slot and wipe its data.
    fn reset(&mut self) {
        self.active = false;
        self.delivered = false;
        self.received = 0;
        self.total_blocks = 0;
        self.window_start = 0;
        self.data_len = 0;
        crate::zeroize(&mut self.data);
    }

    /// Forget the reception of `block`, so its retransmission is accepted
    /// again.
    fn roll_back(&mut self, block: u8) {
        self.delivered = false;
        if self.has(block) {
            self.received &= !(1_u16 << block);
            // The rolled-back block is the most recently stored one; reclaim
            // its storage so the retransmission fits again.
            let index = usize::from(block);
            if let (Some(&offset), Some(&len)) = (self.block_offset.get(index), self.block_len.get(index))
                && offset.checked_add(u16::from(len)) == Some(self.data_len)
            {
                self.data_len = offset;
            }
        }
        if self.received == 0 {
            self.reset();
        }
    }

    /// Append `block` to the session's data, `None` when it does not fit.
    const fn store(&mut self, now_us: u32, block: &Block<'_>) -> Option<()> {
        let index = usize::from(block.number);
        let offset = self.data_len;
        let end = offset.checked_add(u16::from(block.payload_len))?;
        self.data.get_mut(usize::from(offset)..usize::from(end))?.copy_from_slice(block.payload);
        *self.block_offset.get_mut(index)? = offset;
        *self.block_len.get_mut(index)? = block.payload_len;
        self.data_len = end;
        self.received |= 1_u16 << block.number;
        self.last_progress_us = now_us;
        Some(())
    }

    /// Whether the session holds every block of the current receive window.
    fn window_complete(&self, window_size: u8) -> bool {
        // Without block 0 the total is unknown and window 0 cannot be full.
        self.total_blocks != 0 && (self.window_start..self.window_end(window_size)).all(|block| self.has(block))
    }

    /// End (exclusive) of the current receive window.
    const fn window_end(&self, window_size: u8) -> u8 {
        let end = self.window_start.saturating_add(window_size);
        if self.total_blocks != 0 { end.min(self.total_blocks) } else { end.min(APS_MAX_FRAGMENT_BLOCKS) }
    }
}

/// APS fragment reassembly context.
///
/// Used by `ApsLayer` to reassemble incoming fragmented data frames.
#[cfg_attr(
    not(feature = "fragmentation"),
    expect(
        clippy::trailing_empty_array,
        reason = "without the `fragmentation` feature the table has no slots, so an end-device image pays no RAM for \
                  it; the type stays the same so that every image runs the same receive path"
    )
)]
pub struct Reassembly {
    /// The reassembly slots.
    entries: [ReassemblyEntry; MAX_ENTRIES],
}

impl Default for Reassembly {
    #[inline]
    fn default() -> Self { Self::new() }
}

impl Reassembly {
    /// Number of active (incomplete or undelivered) sessions.
    #[inline]
    #[must_use = "the sessions are only counted"]
    pub fn active_sessions(&self) -> usize { self.entries.iter().filter(|entry| entry.active).count() }

    /// Compatibility shim for the former tick-counted ageing.
    ///
    /// Expiry is now time-based: [`crate::ApsLayer::age_dup_table`] expires
    /// sessions against the platform monotonic clock, so this call does
    /// nothing and is kept only so existing maintenance loops still compile.
    #[inline]
    pub const fn age_entries(&mut self) {}

    /// Mark a completed entry as inactive so the slot can be reused.
    #[inline]
    pub fn complete_entry(&mut self, src_addr: u16, aps_counter: u8) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.matches_short(src_addr, aps_counter)) {
            entry.reset();
        }
    }

    /// Expire transactions whose receive window has not moved for
    /// [`APS_FRAGMENT_RX_TIMEOUT_US`] (R22 §2.2.8.4.5.2), using the platform
    /// monotonic clock.
    #[inline]
    pub fn expire(&mut self, now_us: u32) {
        for entry in &mut self.entries {
            if entry.active
                && !entry.delivered
                && now_us.wrapping_sub(entry.last_progress_us) >= APS_FRAGMENT_RX_TIMEOUT_US
            {
                log::debug!(
                    "[APS frag] Expiring stale reassembly: src=0x{:04X} counter={} ({}/{} blocks)",
                    entry.src_addr,
                    entry.aps_counter,
                    entry.received.count_ones(),
                    entry.total_blocks,
                );
                entry.reset();
            }
        }
    }

    /// Free every session whose ASDU has been delivered and committed.
    #[inline]
    pub fn finalize_delivered(&mut self) {
        for entry in &mut self.entries {
            if entry.active && entry.delivered {
                entry.reset();
            }
        }
    }

    /// Offer one received fragment of `transaction`.
    ///
    /// * `fragmentation` / `block_field` — the extended-header sub-fields: for
    ///   [`FRAG_FIRST`] the block field is the *total block count* and the
    ///   block is block 0; for [`FRAG_SUBSEQUENT`] it is the block number.
    /// * `window_size` — `apsMaxWindowSize` (clamped to 1..=8).
    /// * `now_us` — platform monotonic time.
    ///
    /// Each block is stored by block number, so arrival order is irrelevant;
    /// a repeated block (including a repeated block 0) never resets or
    /// rewrites the session.
    #[inline]
    pub fn insert_block(
        &mut self,
        now_us: u32,
        window_size: u8,
        transaction: &Transaction,
        fragmentation: u8,
        block_field: u8,
        payload: &[u8],
    ) -> Outcome {
        let outcome = self.insert_block_inner(now_us, window_size, transaction, fragmentation, block_field, payload);
        if outcome == Outcome::Rejected {
            // Never leave a session holding no block behind.
            for entry in &mut self.entries {
                if entry.active && entry.received == 0 {
                    entry.reset();
                }
            }
        }
        outcome
    }

    /// [`Self::insert_block`] without the clean-up of a rejected block.
    fn insert_block_inner(
        &mut self,
        now_us: u32,
        window_size: u8,
        transaction: &Transaction,
        fragmentation: u8,
        block_field: u8,
        payload: &[u8],
    ) -> Outcome {
        if self.entries.is_empty() {
            return Outcome::Rejected;
        }
        let window = clamp_window_size(window_size);
        let (number, total) = match fragmentation {
            FRAG_FIRST => (0_u8, Some(block_field)),
            FRAG_SUBSEQUENT => (block_field, None),
            _ => return Outcome::Rejected,
        };
        if total.is_some_and(|announced| announced == 0 || announced > APS_MAX_FRAGMENT_BLOCKS) {
            return Outcome::Rejected;
        }
        // A subsequent block is numbered from 1; its number must also be a
        // valid bit index.
        if (fragmentation == FRAG_SUBSEQUENT && number == 0) || number >= APS_MAX_FRAGMENT_BLOCKS {
            return Outcome::Rejected;
        }
        let Ok(payload_len) = u8::try_from(payload.len()) else {
            return Outcome::Rejected;
        };
        let Some(entry) = self.session_for(now_us, transaction) else {
            // R22 §2.2.8.4.5.2 permits rejecting a further concurrent
            // transaction; never evict one that is still progressing.
            return Outcome::Rejected;
        };
        if !entry.delivered && entry.src_ieee.is_none() {
            entry.src_ieee = transaction.src_ieee;
        }
        entry.accept(now_us, window, &Block { fragmentation, number, payload, payload_len, total })
    }

    /// An empty reassembly table.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self { Self { entries: [const { ReassemblyEntry::empty() }; MAX_ENTRIES] } }

    /// Undo the reception of `block` after its frame's durable commit failed,
    /// so the sender's retransmission is accepted again.
    #[inline]
    pub fn rollback_block(&mut self, src_addr: u16, aps_counter: u8, block: u8) {
        if usize::from(block) >= MAX_BLOCKS {
            return;
        }
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.matches_short(src_addr, aps_counter)) {
            entry.roll_back(block);
        }
    }

    /// The session of `transaction`, opened in a free slot when there is
    /// none yet; `None` when every slot is taken.
    fn session_for(&mut self, now_us: u32, transaction: &Transaction) -> Option<&mut ReassemblyEntry> {
        if let Some(index) = self.entries.iter().position(|entry| entry.matches(transaction)) {
            return self.entries.get_mut(index);
        }
        let entry = self.entries.iter_mut().find(|entry| !entry.active)?;
        entry.open(now_us, transaction);
        Some(entry)
    }

    /// Whether this build can reassemble fragmented transmissions.
    #[inline]
    #[must_use = "the build is only queried"]
    pub const fn supported() -> bool { MAX_ENTRIES != 0 }

    /// Copy a completed ASDU of `transaction`, in block order, into `out`.
    ///
    /// Returns the ASDU length, or `None` if no completed session matches or
    /// `out` is too small — a truncated ASDU is never produced. The session
    /// is kept (marked delivered) until [`Self::finalize_delivered`] or
    /// [`Self::rollback_block`].
    #[inline]
    pub fn take_reassembled(&mut self, transaction: &Transaction, out: &mut [u8]) -> Option<usize> {
        let entry = self.entries.iter_mut().find(|entry| entry.matches(transaction) && !entry.delivered)?;
        if !entry.is_complete() || usize::from(entry.data_len) > out.len() {
            return None;
        }
        let written = entry.copy_out(out)?;
        entry.delivered = true;
        Some(written)
    }
}

/// Clamp an AIB `apsMaxWindowSize` value into the R22 range 1..=8.
#[inline]
#[must_use = "the clamped window size is to be used"]
pub const fn clamp_window_size(window_size: u8) -> u8 {
    if window_size == 0 {
        1
    } else if window_size > APS_MAX_WINDOW_SIZE {
        APS_MAX_WINDOW_SIZE
    } else {
        window_size
    }
}

#[cfg(test)]
#[cfg(feature = "fragmentation")]
mod tests {
    use super::{
        APS_FRAGMENT_RX_TIMEOUT_US,
        APS_MAX_FRAGMENT_BLOCKS,
        APS_MAX_FRAGMENTED_ASDU,
        FRAG_FIRST,
        FRAG_SUBSEQUENT,
        MAX_ENTRIES,
        Outcome,
        Reassembly,
        Transaction,
    };
    use zigbee_types::IeeeAddress;

    const SRC: u16 = 0x1234;
    const IEEE: IeeeAddress = [0xAB; 8];
    const TRANSACTION: Transaction = Transaction::new(SRC, Some(IEEE), 7);

    fn insert(rx: &mut Reassembly, now: u32, window: u8, frag: u8, field: u8, payload: &[u8]) -> Outcome {
        rx.insert_block(now, window, &TRANSACTION, frag, field, payload)
    }

    #[test]
    fn blocks_are_placed_by_number_not_arrival_order() {
        let mut rx = Reassembly::new();
        // Block 2 (last), then block 1, then block 0.
        assert_eq!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 2, b"CC"), Outcome::Pending { ack: None, stored: true });
        assert!(matches!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"BBB"), Outcome::Pending {
            ack:    _,
            stored: true,
        }));
        let outcome = insert(&mut rx, 0, 8, FRAG_FIRST, 3, b"A");
        assert!(matches!(outcome, Outcome::Complete { ack: _ }), "block 0 completes the transaction");
        let Outcome::Complete { ack } = outcome else { return };
        assert_eq!(ack.window_start, 0);
        assert_eq!(ack.bitfield, 0xFF);
        let mut out = [0_u8; APS_MAX_FRAGMENTED_ASDU];
        let len = assert_some!(rx.take_reassembled(&TRANSACTION, &mut out));
        assert_eq!(out.get(..len), Some(&b"ABBBCC"[..]));
    }

    #[test]
    fn repeated_first_block_does_not_reset_the_session() {
        let mut rx = Reassembly::new();
        insert(&mut rx, 0, 8, FRAG_FIRST, 3, b"A");
        insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"B");
        // A retransmitted block 0 (lost ACK) and a conflicting total.
        assert!(matches!(insert(&mut rx, 0, 8, FRAG_FIRST, 3, b"A"), Outcome::Pending { ack: _, stored: false }));
        assert_eq!(insert(&mut rx, 0, 8, FRAG_FIRST, 4, b"A"), Outcome::Rejected);
        assert!(matches!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 2, b"C"), Outcome::Complete { ack: _ }));
        let mut out = [0_u8; 8];
        let len = assert_some!(rx.take_reassembled(&TRANSACTION, &mut out));
        assert_eq!(out.get(..len), Some(&b"ABC"[..]));
    }

    #[test]
    fn out_of_bounds_block_numbers_are_rejected_without_overflow() {
        let mut rx = Reassembly::new();
        for field in [APS_MAX_FRAGMENT_BLOCKS, 200, 255] {
            // Block numbers are 1..total-1 and bit indices of a u16 mask.
            assert_eq!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, field, b"x"), Outcome::Rejected);
        }
        for field in [APS_MAX_FRAGMENT_BLOCKS.saturating_add(1), 200, 255] {
            assert_eq!(insert(&mut rx, 0, 8, FRAG_FIRST, field, b"x"), Outcome::Rejected);
        }
        assert_eq!(rx.active_sessions(), 0, "a rejected block opens no session");
        assert_eq!(insert(&mut rx, 0, 8, FRAG_FIRST, 0, b"x"), Outcome::Rejected);
        assert_eq!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 0, b"x"), Outcome::Rejected);
        // A block at or beyond the announced total is rejected.
        insert(&mut rx, 0, 8, FRAG_FIRST, 2, b"x");
        assert_eq!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 2, b"x"), Outcome::Rejected);
        assert_eq!(rx.active_sessions(), 1);
    }

    #[test]
    fn an_asdu_larger_than_the_buffer_is_rejected_not_truncated() {
        let mut rx = Reassembly::new();
        let block = [0x55_u8; 100];
        insert(&mut rx, 0, 8, FRAG_FIRST, 3, &block);
        insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, &block);
        assert_eq!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 2, &block), Outcome::Rejected);
        assert_eq!(rx.active_sessions(), 0, "the session is abandoned");
    }

    #[test]
    fn take_reassembled_refuses_a_short_output_buffer() {
        let mut rx = Reassembly::new();
        insert(&mut rx, 0, 8, FRAG_FIRST, 2, b"AAAA");
        insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"BBBB");
        let mut small = [0_u8; 7];
        assert_eq!(rx.take_reassembled(&TRANSACTION, &mut small), None);
    }

    #[test]
    fn window_acks_follow_r22_with_window_size_two() {
        let mut rx = Reassembly::new();
        // 5 blocks, window 2: [0,1] [2,3] [4]
        assert_eq!(insert(&mut rx, 0, 2, FRAG_FIRST, 5, b"0"), Outcome::Pending { ack: None, stored: true });
        let first_window = insert(&mut rx, 0, 2, FRAG_SUBSEQUENT, 1, b"1");
        assert!(
            matches!(first_window, Outcome::Pending { ack: Some(_), stored: _ }),
            "last block of the window is acknowledged"
        );
        let Outcome::Pending { ack: Some(first_ack), stored: _ } = first_window else { return };
        assert_eq!(first_ack.window_start, 0);
        assert_eq!(first_ack.bitfield, 0xFF, "unused bits beyond the window are 1");
        // Block 3 before 2: outside nothing, inside window [2,3] → ACK with
        // gap.
        let second_window = insert(&mut rx, 0, 2, FRAG_SUBSEQUENT, 3, b"3");
        assert!(
            matches!(second_window, Outcome::Pending { ack: Some(_), stored: _ }),
            "last block of window 2 is acknowledged"
        );
        let Outcome::Pending { ack: Some(gap_ack), stored: _ } = second_window else { return };
        assert_eq!(gap_ack.window_start, 2);
        assert_eq!(gap_ack.bitfield, 0b1111_1110, "block 2 is missing");
        // Block 4 is outside the incomplete window: no ACK, not stored.
        assert_eq!(insert(&mut rx, 0, 2, FRAG_SUBSEQUENT, 4, b"4"), Outcome::Pending { ack: None, stored: false });
        // Retransmitted block 2 fills the gap → ACK.
        let gap_fill = insert(&mut rx, 0, 2, FRAG_SUBSEQUENT, 2, b"2");
        assert!(matches!(gap_fill, Outcome::Pending { ack: Some(_), stored: _ }), "gap fill is acknowledged");
        let Outcome::Pending { ack: Some(fill_ack), stored: _ } = gap_fill else { return };
        assert_eq!(fill_ack.bitfield, 0xFF);
        let last = insert(&mut rx, 0, 2, FRAG_SUBSEQUENT, 4, b"4");
        assert!(matches!(last, Outcome::Complete { ack: _ }), "final block completes");
        let Outcome::Complete { ack: final_ack } = last else { return };
        assert_eq!(final_ack.window_start, 4);
        assert_eq!(final_ack.bitfield, 0xFF);
        let mut out = [0_u8; 8];
        let len = assert_some!(rx.take_reassembled(&TRANSACTION, &mut out));
        assert_eq!(out.get(..len), Some(&b"01234"[..]));
    }

    #[test]
    fn a_different_device_reusing_the_short_address_gets_its_own_session() {
        let mut rx = Reassembly::new();
        insert(&mut rx, 0, 8, FRAG_FIRST, 2, b"A");
        let other = rx.insert_block(0, 8, &Transaction::new(SRC, Some([0xCD; 8]), 7), FRAG_SUBSEQUENT, 1, b"Z");
        // Single-slot ED builds reject it; router builds open a second session.
        if MAX_ENTRIES == 1 {
            assert_eq!(other, Outcome::Rejected);
        } else {
            assert!(matches!(other, Outcome::Pending { ack: _, stored: true }));
        }
        assert!(matches!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"B"), Outcome::Complete { ack: _ }));
    }

    #[test]
    fn sessions_expire_by_elapsed_time() {
        let mut rx = Reassembly::new();
        insert(&mut rx, 1_000, 8, FRAG_FIRST, 2, b"A");
        rx.expire(1_000 + APS_FRAGMENT_RX_TIMEOUT_US - 1);
        assert_eq!(rx.active_sessions(), 1);
        // Calling the old tick API any number of times changes nothing.
        for _ in 0_u32..100 {
            rx.age_entries();
        }
        assert_eq!(rx.active_sessions(), 1);
        rx.expire(1_000 + APS_FRAGMENT_RX_TIMEOUT_US);
        assert_eq!(rx.active_sessions(), 0);
    }

    #[test]
    fn rollback_reopens_the_final_block() {
        let mut rx = Reassembly::new();
        insert(&mut rx, 0, 8, FRAG_FIRST, 2, b"A");
        insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"B");
        let mut out = [0_u8; 4];
        assert!(rx.take_reassembled(&TRANSACTION, &mut out).is_some());
        rx.rollback_block(SRC, 7, 1);
        assert!(matches!(insert(&mut rx, 0, 8, FRAG_SUBSEQUENT, 1, b"B"), Outcome::Complete { ack: _ }));
        assert!(rx.take_reassembled(&TRANSACTION, &mut out).is_some());
        rx.finalize_delivered();
        assert_eq!(rx.active_sessions(), 0);
    }
}
