//! Bounded source table for Frame Pending in hardware auto-ACKs.
//!
//! A parent whose radio sends the Imm-Ack itself (hardware auto-ACK) has to
//! decide the ACK's Frame Pending bit in the receive interrupt, before the
//! turnaround elapses. [`Table`] is the heap-free set of armed child
//! identities that a PHY consults there; [`data_request_source`] extracts the
//! exact child identity from a received MAC Data Request.
//!
//! The parent MAC core arms an entry through
//! [`RadioPhy::set_ack_frame_pending`](crate::RadioPhy::set_ack_frame_pending)
//! with exactly one owner: the PHY. The core's software pending queue for
//! this ACK path stays at `PENDING = 0`.
//!
//! [`PollAckLog`] carries each ACK's decision to the frame it answered, for a
//! PHY whose interrupt cannot mark the queued frame itself
//! ([`PhyRxFrame::acked_without_frame_pending`](crate::PhyRxFrame::acked_without_frame_pending)).

use zigbee_types::{MacAddress, PanId, ShortAddress};

/// MAC command identifier of a Data Request (IEEE 802.15.4-2015 §7.5.5).
const CMD_DATA_REQUEST: u8 = 0x04;

/// The address of a free slot.
const EMPTY: MacAddress = MacAddress::Short(PanId::new(0), ShortAddress::new(0));

/// Why an entry could not be armed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Broadcast PAN, broadcast/reserved short address or all-ones EUI-64.
    InvalidAddress,
    /// Every slot is armed; the caller must report a transaction overflow.
    TableFull,
}

/// Fixed-capacity set of child addresses whose Data Requests are acknowledged
/// with Frame Pending = 1.
///
/// Entries are kept in a contiguous prefix; lookup is a bounded linear scan
/// of at most `N` entries, which keeps the interrupt-time cost fixed.
#[derive(Debug, Clone)]
pub struct Table<const N: usize> {
    /// The armed sources in `entries[..len]`, free slots after them.
    entries: [MacAddress; N],
    /// Number of armed sources.
    len:     usize,
}

impl<const N: usize> Table<N> {
    /// The armed sources.
    const fn armed(&self) -> &[MacAddress] { self.entries.get(..self.len).unwrap_or_default() }

    /// Disarm every source (MLME-RESET).
    #[inline]
    pub const fn clear(&mut self) {
        self.entries = [EMPTY; N];
        self.len = 0;
    }

    /// Whether `address` is armed.
    #[inline]
    #[must_use = "the membership is only read"]
    pub fn contains(&self, address: &MacAddress) -> bool { self.armed().contains(address) }

    /// Frame Pending for the ACK of `frame` (MHR + payload, no FCS): true
    /// only for a valid, unsecured Data Request from an armed source.
    #[inline]
    #[must_use = "the Frame Pending bit is only computed"]
    pub fn frame_pending(&self, frame: &[u8]) -> bool {
        data_request_source(frame).is_some_and(|source| self.contains(&source))
    }

    /// Whether no source is armed.
    #[inline]
    #[must_use = "the emptiness is only read"]
    pub const fn is_empty(&self) -> bool { self.len == 0 }

    /// Number of armed sources.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn len(&self) -> usize { self.len }

    /// An empty table.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self { Self { entries: [EMPTY; N], len: 0 } }

    /// Arm (`pending`) or disarm one source. Disarming an unknown source
    /// succeeds; arming an already armed source is idempotent.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidAddress`] for a broadcast PAN, a broadcast or
    /// reserved short address or the all-ones EUI-64, [`Error::TableFull`]
    /// when a new source finds every slot armed.
    #[inline]
    pub fn set(&mut self, address: MacAddress, pending: bool) -> Result<(), Error> {
        if !valid_address(&address) {
            return Err(Error::InvalidAddress);
        }
        match (self.armed().iter().position(|entry| *entry == address), pending) {
            (Some(_), true) | (None, false) => {},
            (Some(index), false) => {
                // The last armed entry moves into the freed slot.
                if let Some((last, others)) = self.entries.get_mut(..self.len).and_then(<[_]>::split_last_mut) {
                    if let Some(slot) = others.get_mut(index) {
                        *slot = *last;
                    }
                    *last = EMPTY;
                    self.len = others.len();
                }
            },
            (None, true) => {
                let slot = self.entries.get_mut(self.len).ok_or(Error::TableFull)?;
                *slot = address;
                self.len = self.len.strict_add(1);
            },
        }
        Ok(())
    }
}

impl<const N: usize> Default for Table<N> {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// One acknowledged Data Request and its ACK's Frame Pending bit.
#[derive(Debug, Clone, Copy)]
struct Decision {
    /// Frame Pending in the ACK.
    frame_pending: bool,
    /// Sequence number of the Data Request.
    sequence:      u8,
    /// Source of the Data Request.
    source:        MacAddress,
}

impl Decision {
    /// Whether this is the decision for the Data Request `sequence` from
    /// `source`.
    const fn answered(&self, source: &MacAddress, sequence: u8) -> bool {
        self.source == *source && self.sequence == sequence
    }
}

/// The Frame Pending decisions of the auto-ACKs to received Data Requests,
/// in reception order, until the task dequeues the polls they answered.
///
/// The interrupt [`record`](Self::record)s every acknowledged Data Request;
/// the task [`take`](Self::take)s the decision when the same frame (source
/// and sequence number) comes out of the radio's receive queue. Entries
/// ahead of the match belong to frames the radio's queue dropped and are
/// discarded with it. Nothing is kept per child, so any number of children
/// is covered; `N` only has to cover the polls one receive queue can hold.
/// When it is exceeded the oldest decision is overwritten and its poll
/// reports `None` (the decision is unknown).
#[derive(Debug, Clone)]
pub struct PollAckLog<const N: usize> {
    /// Ring of `len` decisions from `head` on.
    entries: [Decision; N],
    /// Index of the oldest entry.
    head:    usize,
    /// Number of recorded decisions.
    len:     usize,
}

impl<const N: usize> PollAckLog<N> {
    /// Forget every decision (MLME-RESET).
    #[inline]
    pub const fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    /// The `nth` oldest decision, if recorded.
    const fn entry(&self, nth: usize) -> Option<&Decision> { self.entries.get(self.slot(nth)?) }

    /// An empty log.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self {
        Self { entries: [Decision { frame_pending: false, sequence: 0, source: EMPTY }; N], head: 0, len: 0 }
    }

    /// The ACK to the Data Request `sequence` from `source` carried
    /// `frame_pending` (interrupt side).
    #[inline]
    pub fn record(&mut self, source: MacAddress, sequence: u8, frame_pending: bool) {
        if self.len == N {
            // Full: the oldest decision makes room (none in a log for N = 0).
            let Some(next) = self.slot(1) else {
                return;
            };
            self.head = next;
            self.len = N.strict_sub(1);
        }
        if let Some(entry) = self.slot(self.len).and_then(|slot| self.entries.get_mut(slot)) {
            *entry = Decision { frame_pending, sequence, source };
            self.len = self.len.strict_add(1);
        }
    }

    /// The index in `entries` of the `nth` oldest decision; `None` for
    /// N = 0.
    const fn slot(&self, nth: usize) -> Option<usize> { self.head.strict_add(nth).checked_rem(N) }

    /// The Frame Pending bit of the ACK to the Data Request `sequence` from
    /// `source`, now out of the receive queue.
    ///
    /// `None` if it was not recorded, was overwritten, or cannot be told
    /// apart: a later record of the same poll (a MAC retransmission after a
    /// lost ACK) with the other decision, which this frame is if the queue
    /// dropped the first copy.
    #[inline]
    pub fn take(&mut self, source: &MacAddress, sequence: u8) -> Option<bool> {
        let answered = |nth: usize| self.entry(nth).is_some_and(|entry| entry.answered(source, sequence));
        let skip = (0..self.len).find(|nth| answered(*nth))?;
        let frame_pending = self.entry(skip)?.frame_pending;
        let taken = skip.strict_add(1);
        let ambiguous = (taken..self.len)
            .any(|nth| answered(nth) && self.entry(nth).is_some_and(|entry| entry.frame_pending != frame_pending));
        self.head = self.slot(taken)?;
        self.len = self.len.strict_sub(taken);
        (!ambiguous).then_some(frame_pending)
    }
}

impl<const N: usize> Default for PollAckLog<N> {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Exact source identity of a valid, unsecured, ACK-requesting MAC Data
/// Request.
///
/// `frame` is MHR + payload without FCS. The source PAN is the destination
/// PAN under PAN-ID compression and must otherwise equal it.
#[inline]
#[must_use = "the source is only parsed"]
pub const fn data_request_source(frame: &[u8]) -> Option<MacAddress> {
    let (&frame_control, header) = frame.split_first_chunk::<2>()?;
    let fc = u16::from_le_bytes(frame_control);
    // A MAC command (type 3) without security (bit 3) and with the ACK
    // request (bit 5).
    if fc & 0x0007 != 0x0003 || fc & 0x0008 != 0 || fc & 0x0020 == 0 {
        return None;
    }
    // Both addressing modes short (2) or extended (3).
    let dst_mode = (fc >> 10_u8) & 0x03;
    let src_mode = (fc >> 14_u8) & 0x03;
    if !matches!(dst_mode, 2 | 3) || !matches!(src_mode, 2 | 3) {
        return None;
    }

    // The sequence number, the destination PAN ID and address.
    let (&dst_pan, after_dst_pan) = header.get(1..)?.split_first_chunk::<2>()?;
    let src_fields = after_dst_pan.get(if dst_mode == 2 { 2 } else { 8 }..)?;
    let (src_pan, src_address) =
        if fc & 0x0040 == 0 { src_fields.split_first_chunk::<2>()? } else { (&dst_pan, src_fields) };
    if *src_pan != dst_pan {
        return None;
    }
    let pan = PanId::new(u16::from_le_bytes(dst_pan));
    let (source, payload) = if src_mode == 2 {
        let (&short, command) = src_address.split_first_chunk::<2>()?;
        (MacAddress::Short(pan, ShortAddress::new(u16::from_le_bytes(short))), command)
    } else {
        let (&ieee, command) = src_address.split_first_chunk::<8>()?;
        (MacAddress::Extended(pan, ieee), command)
    };
    (payload == [CMD_DATA_REQUEST] && valid_address(&source)).then_some(source)
}

/// Whether `address` can be armed: neither the broadcast PAN nor a
/// broadcast/reserved short address or the all-ones EUI-64.
const fn valid_address(address: &MacAddress) -> bool {
    match *address {
        MacAddress::Short(pan, short) => pan.get() != PanId::BROADCAST.get() && short.get() < 0xFFF8,
        MacAddress::Extended(pan, ieee) => pan.get() != PanId::BROADCAST.get() && ieee != [0xFF; 8],
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAN: u16 = 0x5A3C;
    const CHILD_EXT: [u8; 8] = [0x7C, 0xB9, 0x4C, 0x0D, 0x0E, 0x0F, 0x00, 0x00];

    fn short(address: u16) -> MacAddress { MacAddress::Short(PanId::new(PAN), ShortAddress::new(address)) }

    /// Data Request, PAN-ID compressed, dst short parent, src short child.
    fn request_short(seq: u8, parent: u16, child: u16) -> [u8; 10] {
        let [p0, p1] = PAN.to_le_bytes();
        let [d0, d1] = parent.to_le_bytes();
        let [s0, s1] = child.to_le_bytes();
        [0x63, 0x88, seq, p0, p1, d0, d1, s0, s1, CMD_DATA_REQUEST]
    }

    /// Data Request during association: dst short parent, src EUI-64.
    fn request_extended(parent: u16, child: [u8; 8]) -> [u8; 16] {
        let [p0, p1] = PAN.to_le_bytes();
        let [d0, d1] = parent.to_le_bytes();
        let mut frame = [0_u8; 16];
        frame[..7].copy_from_slice(&[0x63, 0xC8, 7, p0, p1, d0, d1]);
        frame[7..15].copy_from_slice(&child);
        frame[15] = CMD_DATA_REQUEST;
        frame
    }

    #[test]
    fn matches_only_armed_data_request_source() {
        let mut table = Table::<4>::new();
        assert_ok!(table.set(short(0x3344), true));

        assert!(table.frame_pending(&request_short(1, 0x0001, 0x3344)));
        assert!(!table.frame_pending(&request_short(2, 0x0001, 0x3345)));

        // Data frame from the same source: never Frame Pending.
        let mut data = request_short(3, 0x0001, 0x3344);
        data[0] = 0x61;
        assert!(!table.frame_pending(&data));

        assert_ok!(table.set(short(0x3344), false));
        assert!(!table.frame_pending(&request_short(1, 0x0001, 0x3344)));
        assert!(table.is_empty());
    }

    #[test]
    fn extended_source_and_pan_must_match() {
        let mut table = Table::<4>::new();
        assert_ok!(table.set(MacAddress::Extended(PanId::new(PAN), CHILD_EXT), true));
        assert!(table.frame_pending(&request_extended(0x0001, CHILD_EXT)));

        let mut other = CHILD_EXT;
        other[0] ^= 1;
        assert!(!table.frame_pending(&request_extended(0x0001, other)));

        // Same short address on another PAN is a different source.
        assert_ok!(table.set(short(0x1111), true));
        let mut foreign = request_short(1, 0x0001, 0x1111);
        foreign[3] ^= 1;
        assert!(!table.frame_pending(&foreign));
    }

    // The source of a Data Request is read the same way in a const context.
    const _: () = {
        let [p0, p1] = PAN.to_le_bytes();
        let request = [0x63, 0x88, 1, p0, p1, 0x01, 0x00, 0x44, 0x33, CMD_DATA_REQUEST];
        assert!(
            data_request_source(&request) == Some(MacAddress::Short(PanId::new(PAN), ShortAddress::new(0x3344))),
            "a Data Request's source is read differently at compile time"
        );
        let secured = [0x6B, 0x88, 1, p0, p1, 0x01, 0x00, 0x44, 0x33, CMD_DATA_REQUEST];
        assert!(data_request_source(&secured).is_none(), "a secured Data Request is accepted at compile time");
    };

    #[test]
    fn rejects_secured_unacknowledged_and_malformed_requests() {
        let request = request_short(1, 0x0001, 0x3344);
        assert_eq!(data_request_source(&request), Some(short(0x3344)));

        let mut secured = request;
        secured[0] |= 0x08;
        assert_eq!(data_request_source(&secured), None);

        let mut no_ack = request;
        no_ack[0] &= !0x20;
        assert_eq!(data_request_source(&no_ack), None);

        let mut other_command = request;
        other_command[9] = 0x01;
        assert_eq!(data_request_source(&other_command), None);

        // FCS (or RSSI/LQI) left attached: not an exact Data Request.
        let mut with_fcs = [0_u8; 12];
        with_fcs[..10].copy_from_slice(&request);
        assert_eq!(data_request_source(&with_fcs), None);

        for prefix in (0..request.len()).filter_map(|len| request.get(..len)) {
            assert_eq!(data_request_source(prefix), None);
        }
    }

    #[test]
    fn association_request_never_matches() {
        // Association Request from the BL702 -> TLSR8258 parent capture:
        // source PAN 0xFFFF and command ID 0x01.
        let association_request = [
            0x23, 0xC8, 0x9F, 0x3C, 0x5A, 0x1F, 0x6E, 0xFF, 0xFF, 0x7C, 0xB9, 0x4C, 0x0D, 0x0E, 0x0F, 0x00, 0x00, 0x01,
            0x80,
        ];
        assert_eq!(data_request_source(&association_request), None);
        let mut table = Table::<4>::new();
        assert_ok!(table.set(MacAddress::Extended(PanId::new(PAN), CHILD_EXT), true));
        assert!(!table.frame_pending(&association_request));
    }

    #[test]
    fn bounded_validated_and_clearable() {
        let mut table = Table::<3>::new();
        for address in 0..3 {
            assert_ok!(table.set(short(address), true));
        }
        // Re-arming an armed source does not consume a slot.
        assert_ok!(table.set(short(1), true));
        assert_eq!(table.set(short(9), true), Err(Error::TableFull));
        assert_eq!(table.len(), 3);

        // Removing from the middle keeps the remaining entries.
        assert_ok!(table.set(short(1), false));
        assert!(table.contains(&short(0)) && table.contains(&short(2)));
        assert!(!table.contains(&short(1)));
        assert_ok!(table.set(short(9), true));

        assert_eq!(table.set(short(0xFFFF), true), Err(Error::InvalidAddress));
        assert_eq!(
            table.set(MacAddress::Short(PanId::BROADCAST, ShortAddress::new(1)), true),
            Err(Error::InvalidAddress)
        );
        assert_eq!(table.set(MacAddress::Extended(PanId::new(PAN), [0xFF; 8]), true), Err(Error::InvalidAddress));

        table.clear();
        assert!(table.is_empty());
        assert!(!table.frame_pending(&request_short(1, 0x0001, 0x0000)));
    }

    #[test]
    fn poll_ack_log_matches_each_poll_with_its_own_ack() {
        let mut log = PollAckLog::<4>::new();
        // Polls of more children than the log holds, each taken in turn:
        // nothing accumulates per child.
        for sequence in 0_u8..0x40 {
            let child = 0x1000 | u16::from(sequence);
            log.record(short(child), sequence, false);
            assert_eq!(log.take(&short(child), sequence), Some(false));
        }
        // Two polls queued before the task reads them: the stale one
        // (FP = 0) and the next one (FP = 1, the response armed meanwhile).
        log.record(short(0x3C5B), 7, false);
        log.record(short(0x3C5B), 8, true);
        assert_eq!(log.take(&short(0x3C5B), 7), Some(false));
        assert_eq!(log.take(&short(0x3C5B), 8), Some(true));
        // A MAC retransmission (same sequence) with the same decision is
        // matched in order.
        log.record(short(0x3C5B), 9, true);
        log.record(short(0x3C5B), 9, true);
        assert_eq!(log.take(&short(0x3C5B), 9), Some(true));
        assert_eq!(log.take(&short(0x3C5B), 9), Some(true));
        assert_eq!(log.take(&short(0x3C5B), 9), None);
    }

    /// A retransmitted poll whose two ACKs differ: the first copy cannot be
    /// told from the second when the radio queue may have dropped the first,
    /// so it is unknown; the second (the last record) is not.
    #[test]
    fn poll_ack_log_never_guesses_between_retransmissions() {
        let mut log = PollAckLog::<4>::new();
        // Both copies dequeued.
        log.record(short(0x3C5B), 9, false);
        log.record(short(0x3C5B), 9, true);
        assert_eq!(log.take(&short(0x3C5B), 9), None);
        assert_eq!(log.take(&short(0x3C5B), 9), Some(true));
        // The first copy was dropped by the radio queue: the one dequeued
        // (the retransmission, FP = 1) is not given the first ACK's FP = 0.
        log.record(short(0x3C5B), 10, false);
        log.record(short(0x3C5B), 10, true);
        log.record(short(0x0003), 3, false);
        assert_eq!(log.take(&short(0x3C5B), 10), None);
        // The lingering record is discarded with the next poll's match.
        assert_eq!(log.take(&short(0x0003), 3), Some(false));
        assert_eq!(log.take(&short(0x3C5B), 10), None);
    }

    #[test]
    fn poll_ack_log_discards_polls_the_queue_dropped_and_bounds_itself() {
        let mut log = PollAckLog::<4>::new();
        let ext = MacAddress::Extended(PanId::new(PAN), CHILD_EXT);
        log.record(short(0x0001), 1, false); // dropped by the radio queue
        log.record(ext, 2, false);
        log.record(short(0x0003), 3, true);
        // A frame without a record (not a poll, or not acknowledged) takes
        // nothing.
        assert_eq!(log.take(&short(0x0009), 1), None);
        assert_eq!(log.take(&ext, 2), Some(false));
        // The dropped poll's decision went with it.
        assert_eq!(log.take(&short(0x0001), 1), None);
        assert_eq!(log.take(&short(0x0003), 3), Some(true));
        // Full: the oldest decision is overwritten, its poll is unknown.
        for seq in 10..15 {
            log.record(short(0x0004), seq, false);
        }
        assert_eq!(log.take(&short(0x0004), 10), None);
        assert_eq!(log.take(&short(0x0004), 11), Some(false));
        log.clear();
        assert_eq!(log.take(&short(0x0004), 12), None);
        // An empty log never panics.
        let mut none = PollAckLog::<0>::new();
        none.record(short(0x0001), 1, false);
        assert_eq!(none.take(&short(0x0001), 1), None);
    }
}
