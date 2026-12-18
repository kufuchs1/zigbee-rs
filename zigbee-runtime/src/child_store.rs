//! Durable, crash-safe persistence for a router/coordinator child table.
//!
//! This is deliberately a **separate** durable store from
//! [`crate::security_store`]: the security-state record must stay small and is
//! rewritten on every frame-counter reservation, whereas the child table is a
//! larger, lower-frequency snapshot. Bloating the security record with a
//! variable-length child list would enlarge every counter write and couple two
//! concerns with very different durability rhythms, so the two live in
//! independent journals. Nothing here touches NWK/APS frame counters or the
//! security journal, so restoring or discarding the child table can never
//! replay a secured frame.
//!
//! # What is persisted
//!
//! For each authenticated child: its IEEE identity, assigned short address,
//! capability/configuration (rx-on-when-idle, security-capable, router vs
//! end device) and its accepted R22 End Device Timeout enumeration. The live
//! aging countdown is **not** persisted — on restore each end-device child's
//! deadline is re-armed to the full window of its accepted enumeration. That
//! is the safe direction: a restored child is granted a fresh full window to
//! prove liveness rather than being evicted immediately after a reboot, and it
//! avoids rewriting flash every time a countdown ticks. The window therefore
//! starts at the restore: a child that never keeps alive again is aged out one
//! window of uptime later, and a snapshot never re-persists a child whose
//! window has elapsed (`NwkLayer::child_is_live`), even before the aging pass
//! evicts it — unless a durable removal or reassignment transaction still owns
//! it.
//!
//! # Network binding
//!
//! Every record also stores the **extended PAN ID** the children belong to.
//! A restore whose stored EPID does not match the network the device is
//! currently on is rejected with [`Error::ForeignNetwork`] rather
//! than being applied, so a child table left over from a previous network
//! (after a factory reset and rejoin, or after moving a device between
//! networks) can never re-admit devices that are not this parent's children,
//! and can never seed an orphan/realignment answer for a stranger.
//!
//! # Record versions and downgrade
//!
//! | version | encoded child table                                |
//! |---------|----------------------------------------------------|
//! | 1       | count + per-child identity/timeout (no EPID binding) |
//! | 2       | extended PAN ID + count + per-child identity/timeout |
//! | 3       | v2 + crash-safe pending Remove-Device state per child |
//! | 4       | v3 + pending child-address reassignment intent         |
//! | 5       | v4 + `DeviceLeft` notification and remove-children intents |
//!
//! # Slot geometry
//!
//! Records sit in fixed-size slots ([`CHILD_JOURNAL_SLOT_SIZE`]). The
//! coordinator NCP (`ncp-capacity`) keeps 128 children in 2 048-byte slots;
//! before, it kept 64 in 1 024-byte slots. The record format is the same in
//! both (header, encoded table, CRC 12 bytes and commit marker 8 bytes before
//! the slot's end), so the scan reads the earlier geometry as well: a record
//! committed in a 1 024-byte slot is a candidate like any other, and the
//! newest generation of either geometry is the table. The next store writes
//! a 2 048-byte record behind every programmed byte of the sector, or rolls
//! over, so the earlier records are superseded, never rewritten. A record of
//! one geometry never validates in the other: its commit marker and CRC are
//! not where the other geometry looks for them.
//!
//! **Downgrading** after the first 2 048-byte store: firmware of the earlier
//! geometry skips the 2 048-byte records, but the 1 024-byte records the
//! migration left in front of them in the same sector are still there. Until
//! the new geometry rolls over to the other sector (erasing them), the
//! earlier firmware therefore loads the **last pre-upgrade child table**:
//! children that left since come back until they age out, and the ones that
//! joined since are missing until they rejoin. Once both sectors hold only
//! 2 048-byte records it finds none and starts with an empty child table,
//! as with an unknown version (below).
//!
//! A record whose version this firmware does not recognise is skipped while
//! scanning, exactly like a corrupt one, so **downgrading** to firmware that
//! predates a version simply drops the persisted child table: children then
//! re-appear through normal association/rejoin and keepalive, and no security
//! counter is affected because child state is independent of the security
//! journal. Version 1 is deliberately *not* accepted by this firmware: it
//! carries no network binding, so it cannot be validated against the current
//! network and is discarded rather than trusted.

#[cfg(feature = "journal-pre-erase")]
use crate::spare_erase::SpareErase;
use crate::{
    ncp_capacity,
    nv_crc::{crc32_checked, crc32_matches},
};
use embedded_storage::nor_flash::NorFlash;
use heapless::Vec;
use zigbee_aps::ApsStatus;
use zigbee_nwk::{
    NwkStatus,
    RejoinResponseDelivery,
    frames::{ED_TIMEOUT_ENUM_DEFAULT, ED_TIMEOUT_ENUM_MAX},
};
use zigbee_types::IeeeAddress;

/// Largest child table this store persists.
///
/// Matches the router's child capacity so a full child table always fits
/// (128 children in 2 048-byte slots with `ncp-capacity`, ZRHP spec 8.9);
/// the encoded form still fits one journal slot (see the layout asserts below).
pub const MAX_PERSISTED_CHILDREN: usize = ncp_capacity(32, 128);

/// Encoded size of one version-2/version-3 child record.
const LEGACY_CHILD_ENTRY_LEN: usize = 12;
/// Encoded size of one current child record: the legacy fields plus a
/// two-byte pending replacement address.
const CHILD_ENTRY_LEN: usize = 14;
/// Encoded size of the version-5 table header: the 8-byte extended PAN ID
/// binding, the table flags and the child count.
const TABLE_HEADER_LEN: usize = 8 + 2;

/// Encoded size of the largest child table: the 8-byte extended PAN ID
/// binding, a one-byte count, then the entries.
pub const MAX_ENCODED_CHILD_TABLE_LEN: usize = 8 + 2 + MAX_PERSISTED_CHILDREN * CHILD_ENTRY_LEN;

/// Table flag: a remove-children Leave cascade is pending.
const TABLE_FLAG_LEAVE_CASCADE_PENDING: u8 = 1 << 0;
/// Table flag: the parent rejoins once the cascade completes.
const TABLE_FLAG_LEAVE_CASCADE_REJOIN: u8 = 1 << 1;
/// Every defined table flag.
const TABLE_FLAG_MASK: u8 = TABLE_FLAG_LEAVE_CASCADE_PENDING | TABLE_FLAG_LEAVE_CASCADE_REJOIN;

/// Child flag: the child listens when idle.
const CHILD_FLAG_RX_ON_WHEN_IDLE: u8 = 1 << 0;
/// Child flag: the child advertised the security-capable bit.
const CHILD_FLAG_SECURITY_CAPABLE: u8 = 1 << 1;
/// Child flag: the child is a router.
const CHILD_FLAG_ROUTER: u8 = 1 << 2;
/// Child flag: a Remove-Device transaction is pending (version 3 onwards).
const CHILD_FLAG_REMOVAL_PENDING: u8 = 1 << 3;
/// Position of the committed failed-Leave count in the child flags.
const CHILD_REMOVAL_ATTEMPTS_SHIFT: u8 = 4;
/// The committed failed-Leave count in the child flags.
const CHILD_REMOVAL_ATTEMPTS_MASK: u8 = 0b11 << CHILD_REMOVAL_ATTEMPTS_SHIFT;
/// Child flag: an address reassignment is pending (version 4 onwards).
const CHILD_FLAG_REASSIGNMENT_PENDING: u8 = 1 << 6;
/// Child flag: a `DeviceLeft` notification is pending (version 5).
const CHILD_FLAG_DEPARTURE_PENDING: u8 = 1 << 7;
/// Every child flag a version-2 record may carry.
const CHILD_FLAG_V2_MASK: u8 = CHILD_FLAG_RX_ON_WHEN_IDLE | CHILD_FLAG_SECURITY_CAPABLE | CHILD_FLAG_ROUTER;
/// Every child flag a version-3 record may carry.
const CHILD_FLAG_V3_MASK: u8 = CHILD_FLAG_V2_MASK | CHILD_FLAG_REMOVAL_PENDING | CHILD_REMOVAL_ATTEMPTS_MASK;
/// The encoding of "no pending replacement address".
const NO_REASSIGNMENT: u16 = 0xFFFF;

/// Failed NWK Leave transmissions attempted before the parent removes the
/// child locally anyway.
///
/// The Trust Center has already revoked the device, so retaining an
/// unreachable child indefinitely is less safe than bounded best-effort
/// delivery.
pub const MAX_CHILD_REMOVAL_ATTEMPTS: u8 = 3;

/// The R22 default timeout enumeration, re-exported so callers can construct a
/// [`PersistentChild`] for a never-negotiated child without depending on the
/// NWK crate directly.
pub const DEFAULT_END_DEVICE_TIMEOUT: u8 = ED_TIMEOUT_ENUM_DEFAULT;

// ── Two-sector crash-safe flash journal ─────────────────────────

/// Erase-unit size the journal assumes for each of its two sectors.
pub const CHILD_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Size of one journal record slot.
pub const CHILD_JOURNAL_SLOT_SIZE: usize = ncp_capacity(512, 2048);
/// Size of the slots of the records the journal reads but no longer writes:
/// the coordinator NCP's 1 024-byte slots of 64 children (`ncp-capacity`).
/// Without `ncp-capacity` the slot never changed and there is no earlier
/// geometry.
const LEGACY_SLOT_SIZE: usize = ncp_capacity(CHILD_JOURNAL_SLOT_SIZE, 1024);
/// Slots that fit in one sector.
pub const CHILD_JOURNAL_SLOTS_PER_SECTOR: usize = CHILD_JOURNAL_SECTOR_SIZE.div_euclid(CHILD_JOURNAL_SLOT_SIZE);

/// Magic number at the start of every record.
const RECORD_MAGIC: [u8; 4] = *b"ZBCT";
/// Version of the records this firmware writes.
const RECORD_VERSION: u8 = 5;
/// Encoded table starts here (magic 4 + version 1 + len 2 + reserved 1 +
/// generation 4).
const RECORD_ENCODED_OFFSET: usize = 12;
/// Bytes behind the encoded table at the end of a slot: the CRC, the commit
/// marker and 4 erased bytes.
const SLOT_TAIL_LEN: usize = 12;
/// Offset of the CRC over everything before it.
const RECORD_CRC_OFFSET: usize = CHILD_JOURNAL_SLOT_SIZE - SLOT_TAIL_LEN;
/// Bytes programmed before the commit marker.
const RECORD_PREFIX_LEN: usize = CHILD_JOURNAL_SLOT_SIZE - 8;
/// Offset of the commit marker, programmed last.
const RECORD_COMMIT_OFFSET: usize = CHILD_JOURNAL_SLOT_SIZE - 8;
/// Commit marker of a complete record.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";
/// Read-back granularity for slot scans and post-commit verification.
const READBACK_CHUNK: usize = 128;

// The encoded table must fit between its start and the CRC field, and the
// commit marker must fit inside the slot.
const _: () =
    assert!(RECORD_ENCODED_OFFSET + MAX_ENCODED_CHILD_TABLE_LEN <= RECORD_CRC_OFFSET, "the largest table fits a slot");
const _: () = assert!(RECORD_COMMIT_OFFSET + RECORD_COMMIT.len() <= CHILD_JOURNAL_SLOT_SIZE, "the marker fits a slot");
const _: () = assert!(RECORD_CRC_OFFSET + 4 <= RECORD_PREFIX_LEN + 4, "the CRC is programmed with the prefix");
const _: () = assert!(CHILD_JOURNAL_SLOT_SIZE.is_multiple_of(READBACK_CHUNK), "chunks tile a slot");
const _: () = assert!(MAX_PERSISTED_CHILDREN <= 0xFF, "the child count fits its count byte");
const _: () = assert!(LEGACY_SLOT_SIZE <= CHILD_JOURNAL_SLOT_SIZE, "a slot buffer holds an earlier slot");
const _: () = assert!(LEGACY_SLOT_SIZE.is_multiple_of(READBACK_CHUNK), "chunks tile an earlier slot");

/// Errors from the child-table store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A decoded record failed structural validation.
    Corrupt,
    /// The stored table belongs to a different network than the one this
    /// device is currently commissioned on.
    ForeignNetwork,
    /// The table cannot hold another child.
    Full,
    /// The two-sector generation counter would wrap.
    GenerationExhausted,
    /// Underlying storage read/write/erase failed.
    Hardware,
}

/// Result of one bounded pending Remove-Device service attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildRemovalOutcome {
    /// The child was evicted and the durable transaction was cleared.
    Completed { child_address: IeeeAddress, short_address: u16, attempts: u8, delivered: bool },
    /// No durable removal transaction is pending.
    None,
    /// Delivery is queued for a sleepy child and awaits its next MAC poll.
    Pending { child_address: IeeeAddress, short_address: u16, attempts: u8 },
    /// NWK Leave delivery failed and the transaction remains durable.
    Retry { child_address: IeeeAddress, short_address: u16, attempts: u8, error: NwkStatus },
}

/// Result of one pending child-address reassignment service attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildReassignmentOutcome {
    /// The response was accepted by the NWK delivery path and the new child
    /// address was committed.
    Completed {
        child_address:     IeeeAddress,
        old_short_address: u16,
        new_short_address: u16,
        delivery:          RejoinResponseDelivery,
    },
    /// No durable reassignment transaction is pending.
    None,
    /// A sleepy child's response is queued and awaits an actual poll delivery.
    Pending { child_address: IeeeAddress, old_short_address: u16, new_short_address: u16 },
    /// The unsolicited Rejoin Response could not be sent; the intent remains
    /// durable and will be retried.
    Retry {
        child_address:     IeeeAddress,
        old_short_address: u16,
        new_short_address: u16,
        error:             NwkStatus,
    },
}

/// Result of one durable child-departure notification service attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildDepartureOutcome {
    /// Local notification handling or remote command submission completed,
    /// and the departure record was removed from the child journal.
    /// Remote submission is not proof of Trust Center receipt.
    Completed { child_address: IeeeAddress, short_address: u16 },
    /// No child departure is waiting for Trust Center notification.
    None,
    /// A local Trust Center indication was queued and must be durably handled
    /// by the coordinator composition before the child record is cleared.
    PendingLocal { child_address: IeeeAddress, short_address: u16 },
    /// Trust Center delivery could not be started; the durable record remains.
    Retry { child_address: IeeeAddress, short_address: u16, error: ApsStatus },
}

/// Result of one durable remove-children Leave cascade service pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChildLeaveCascadeOutcome {
    /// Every child was checkpointed as removed; the parent may now honour its
    /// own Leave/Rejoin request.
    Completed { rejoin: bool },
    /// No cascade transaction is pending.
    None,
    /// At least one child still has a bounded Leave/eviction transaction.
    Progress,
}

/// One authenticated child as persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one public field per persisted child attribute, read by name in zigbee-runtime, the router \
              application and kufuchs1/pmg24_rust (ncp-core child table)"
)]
#[non_exhaustive]
pub struct PersistentChild {
    /// The child has left the live neighbor table but its Update-Device
    /// (`DeviceLeft`) notification is not yet complete.
    pub departure_pending:    bool,
    /// Accepted R22 End Device Timeout enumeration (0..=14).
    pub end_device_timeout:   u8,
    /// Extended (IEEE) identity of the child.
    pub ieee_address:         IeeeAddress,
    /// Whether the child is a router (true) or an end device (false).
    pub is_router:            bool,
    /// Replacement short address selected for a crash-safe child-address
    /// conflict transaction. The current `short_address` remains the response
    /// destination until the unsolicited Rejoin Response is sent.
    pub reassignment_address: Option<u16>,
    /// Failed NWK Leave transmissions already committed for the pending
    /// removal.
    pub removal_attempts:     u8,
    /// A Trust Center Remove-Device command was durably accepted for this
    /// child and still needs its parent-side NWK Leave/eviction transaction.
    pub removal_pending:      bool,
    /// Whether the child listens when idle (false = sleepy).
    pub rx_on_when_idle:      bool,
    /// Security-capable bit the child advertised.
    pub security_capable:     bool,
    /// Assigned short (network) address.
    pub short_address:        u16,
}

impl PersistentChild {
    /// Decode a current (version 4 and 5) child record.
    const fn decode(bytes: &[u8; CHILD_ENTRY_LEN]) -> Result<Self, Error> {
        let flags = bytes[10];
        let reassignment_pending = flags & CHILD_FLAG_REASSIGNMENT_PENDING != 0;
        let departure_pending = flags & CHILD_FLAG_DEPARTURE_PENDING != 0;
        let reassignment_raw = u16::from_le_bytes([bytes[12], bytes[13]]);
        if reassignment_pending != (reassignment_raw != NO_REASSIGNMENT) {
            return Err(Error::Corrupt);
        }
        let mut legacy = [0_u8; LEGACY_CHILD_ENTRY_LEN];
        legacy.copy_from_slice(&bytes[..LEGACY_CHILD_ENTRY_LEN]);
        legacy[10] &= !CHILD_FLAG_REASSIGNMENT_PENDING;
        legacy[10] &= !CHILD_FLAG_DEPARTURE_PENDING;
        let mut child = Self::decode_fields(&legacy, true, reassignment_pending.then_some(reassignment_raw))?;
        child.departure_pending = departure_pending;
        child.validate()?;
        Ok(child)
    }

    /// Decode the fields shared by every record version.
    const fn decode_fields(
        bytes: &[u8; LEGACY_CHILD_ENTRY_LEN],
        removal_state_supported: bool,
        reassignment_address: Option<u16>,
    ) -> Result<Self, Error> {
        let flags = bytes[10];
        let allowed_flags = if removal_state_supported { CHILD_FLAG_V3_MASK } else { CHILD_FLAG_V2_MASK };
        if flags & !allowed_flags != 0 {
            return Err(Error::Corrupt);
        }
        let mut ieee_address = [0_u8; 8];
        ieee_address.copy_from_slice(&bytes[0..8]);
        let short_address = u16::from_le_bytes([bytes[8], bytes[9]]);
        let end_device_timeout = bytes[11];
        let removal_pending = removal_state_supported && flags & CHILD_FLAG_REMOVAL_PENDING != 0;
        let removal_attempts =
            if removal_pending { (flags & CHILD_REMOVAL_ATTEMPTS_MASK) >> CHILD_REMOVAL_ATTEMPTS_SHIFT } else { 0 };
        let child = Self {
            departure_pending: false,
            end_device_timeout,
            ieee_address,
            is_router: flags & CHILD_FLAG_ROUTER != 0,
            reassignment_address,
            removal_attempts,
            removal_pending,
            rx_on_when_idle: flags & CHILD_FLAG_RX_ON_WHEN_IDLE != 0,
            security_capable: flags & CHILD_FLAG_SECURITY_CAPABLE != 0,
            short_address,
        };
        child.validate()?;
        Ok(child)
    }

    /// Decode a version-2 child record (no removal state).
    const fn decode_v2(bytes: &[u8; LEGACY_CHILD_ENTRY_LEN]) -> Result<Self, Error> {
        Self::decode_fields(bytes, false, None)
    }

    /// Decode a version-3 child record (no reassignment intent).
    const fn decode_v3(bytes: &[u8; LEGACY_CHILD_ENTRY_LEN]) -> Result<Self, Error> {
        Self::decode_fields(bytes, true, None)
    }

    /// Encode as a current child record.
    const fn encode(&self, out: &mut [u8; CHILD_ENTRY_LEN]) {
        out[0..8].copy_from_slice(&self.ieee_address);
        out[8..10].copy_from_slice(&self.short_address.to_le_bytes());
        let mut flags = flag(self.rx_on_when_idle, CHILD_FLAG_RX_ON_WHEN_IDLE)
            | flag(self.security_capable, CHILD_FLAG_SECURITY_CAPABLE)
            | flag(self.is_router, CHILD_FLAG_ROUTER)
            | flag(self.reassignment_address.is_some(), CHILD_FLAG_REASSIGNMENT_PENDING)
            | flag(self.departure_pending, CHILD_FLAG_DEPARTURE_PENDING);
        if self.removal_pending {
            flags |= CHILD_FLAG_REMOVAL_PENDING;
            flags |= self.removal_attempts << CHILD_REMOVAL_ATTEMPTS_SHIFT;
        }
        out[10] = flags;
        out[11] = self.end_device_timeout;
        out[12..14].copy_from_slice(&self.reassignment_address.unwrap_or(NO_REASSIGNMENT).to_le_bytes());
    }

    /// The child `ieee_address` at `short_address`: an end device with no
    /// capability flag, timeout or pending change until set.
    #[inline]
    #[must_use = "the child is only built"]
    pub const fn new(ieee_address: IeeeAddress, short_address: u16) -> Self {
        Self {
            departure_pending: false,
            end_device_timeout: 0,
            ieee_address,
            is_router: false,
            reassignment_address: None,
            removal_attempts: 0,
            removal_pending: false,
            rx_on_when_idle: false,
            security_capable: false,
            short_address,
        }
    }

    /// Check the structural invariants of one child.
    const fn validate(&self) -> Result<(), Error> {
        // A child that never negotiated is stored at the R22 default; anything
        // above the highest defined enumeration is a corrupt record rather
        // than a value to clamp.
        if self.end_device_timeout > ED_TIMEOUT_ENUM_MAX {
            return Err(Error::Corrupt);
        }
        // Only allocated unicast short addresses name a child.
        if !(0x0001..=0xFFF7).contains(&self.short_address) {
            return Err(Error::Corrupt);
        }
        // A child with no IEEE identity cannot be authenticated or announced.
        if self.ieee_address == [0_u8; 8] {
            return Err(Error::Corrupt);
        }
        if self.removal_attempts > MAX_CHILD_REMOVAL_ATTEMPTS || (!self.removal_pending && self.removal_attempts != 0) {
            return Err(Error::Corrupt);
        }
        if let Some(reassignment_address) = self.reassignment_address
            && (self.removal_pending
                || self.departure_pending
                || reassignment_address == self.short_address
                || !(0x0001..=0xFFF7).contains(&reassignment_address))
        {
            return Err(Error::Corrupt);
        }
        if self.departure_pending && self.removal_pending {
            return Err(Error::Corrupt);
        }
        Ok(())
    }

    /// It with `departure_pending` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_departure_pending(mut self, value: bool) -> Self {
        self.departure_pending = value;
        self
    }

    /// It with `end_device_timeout` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_end_device_timeout(mut self, value: u8) -> Self {
        self.end_device_timeout = value;
        self
    }

    /// It with `is_router` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_is_router(mut self, value: bool) -> Self {
        self.is_router = value;
        self
    }

    /// It with `reassignment_address` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_reassignment_address(mut self, value: Option<u16>) -> Self {
        self.reassignment_address = value;
        self
    }

    /// It with `removal_attempts` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_removal_attempts(mut self, value: u8) -> Self {
        self.removal_attempts = value;
        self
    }

    /// It with `removal_pending` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_removal_pending(mut self, value: bool) -> Self {
        self.removal_pending = value;
        self
    }

    /// It with `rx_on_when_idle` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_rx_on_when_idle(mut self, value: bool) -> Self {
        self.rx_on_when_idle = value;
        self
    }

    /// It with `security_capable` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_security_capable(mut self, value: bool) -> Self {
        self.security_capable = value;
        self
    }
}

/// A crash-safe snapshot of a router/coordinator's authenticated child table.
///
/// The snapshot is bound to the extended PAN ID the children belong to. A
/// restore validates that binding against the network the device is actually
/// on, so a table from a previous network can never re-admit strangers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentChildTable {
    /// The stored children, in stable order.
    children:              Vec<PersistentChild, MAX_PERSISTED_CHILDREN>,
    /// The network the children belong to.
    extended_pan_id:       IeeeAddress,
    /// A remove-children Leave cascade is pending.
    leave_cascade_pending: bool,
    /// The parent rejoins once the cascade completes.
    leave_cascade_rejoin:  bool,
}

impl PersistentChildTable {
    /// Find a child by its IEEE identity.
    #[inline]
    #[must_use = "the child is only looked up"]
    pub fn child(&self, ieee_address: &IeeeAddress) -> Option<&PersistentChild> {
        self.children.iter().find(|child| child.ieee_address == *ieee_address)
    }

    /// Iterate the stored children.
    #[inline]
    pub fn children(&self) -> impl Iterator<Item = &PersistentChild> { self.children.iter() }

    /// Remove a completed child-departure notification.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child has no pending departure.
    #[inline]
    pub fn complete_departure(&mut self, ieee_address: &IeeeAddress) -> Result<bool, Error> {
        let Some(index) = self.children.iter().position(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        if !self.children.get(index).is_some_and(|child| child.departure_pending) {
            return Err(Error::Corrupt);
        }
        self.children.remove(index);
        Ok(true)
    }

    /// Clear a completed cascade after every child record has been removed.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] while child records remain.
    #[inline]
    pub const fn complete_leave_cascade(&mut self) -> Result<bool, Error> {
        if !self.leave_cascade_pending {
            return Ok(false);
        }
        if !self.children.is_empty() {
            return Err(Error::Corrupt);
        }
        self.leave_cascade_pending = false;
        self.leave_cascade_rejoin = false;
        Ok(true)
    }

    /// Commit a delivered child-address reassignment.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child has no pending
    /// reassignment or the committed table does not validate.
    #[inline]
    pub fn complete_reassignment(&mut self, ieee_address: &IeeeAddress) -> Result<bool, Error> {
        let Some(child) = self.children.iter_mut().find(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        let Some(new_short_address) = child.reassignment_address.take() else {
            return Err(Error::Corrupt);
        };
        child.short_address = new_short_address;
        self.validate()?;
        Ok(true)
    }

    /// Remove a completed pending transaction and its child snapshot.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child has no pending removal.
    #[inline]
    pub fn complete_removal(&mut self, ieee_address: &IeeeAddress) -> Result<bool, Error> {
        let Some(index) = self.children.iter().position(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        if !self.children.get(index).is_some_and(|child| child.removal_pending) {
            return Err(Error::Corrupt);
        }
        self.children.remove(index);
        Ok(true)
    }

    /// Convert a completed remove-children Leave into the durable
    /// Update-Device(DeviceLeft) phase without losing the child identity.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child has no pending removal or
    /// the updated table does not validate.
    #[inline]
    pub fn complete_removal_with_departure(&mut self, ieee_address: &IeeeAddress) -> Result<bool, Error> {
        let Some(child) = self.children.iter_mut().find(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        if !child.removal_pending {
            return Err(Error::Corrupt);
        }
        child.removal_pending = false;
        child.removal_attempts = 0;
        child.reassignment_address = None;
        child.departure_pending = true;
        self.validate()?;
        Ok(true)
    }

    /// Make `self` a copy of `source` in place: unlike `clone_from` (which
    /// for the bounded vector builds the copy as a temporary and moves it),
    /// no second table lands on the stack.
    fn copy_from(&mut self, source: &Self) {
        self.children.clear();
        // Both tables hold at most `MAX_PERSISTED_CHILDREN`: it always fits.
        if self.children.extend_from_slice(&source.children).is_err() {
            self.children.clear();
        }
        self.extended_pan_id = source.extended_pan_id;
        self.leave_cascade_pending = source.leave_cascade_pending;
        self.leave_cascade_rejoin = source.leave_cascade_rejoin;
    }

    /// Decode a version-5 encoded table, validating structure and length.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when `bytes` is not a valid table.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> { Self::decode_version(bytes, 5) }

    /// Decode a table encoded in record `version` (2 to 5).
    fn decode_version(bytes: &[u8], version: u8) -> Result<Self, Error> {
        let mut table = Self::new([0; 8]);
        table.decode_version_into(bytes, version)?;
        Ok(table)
    }

    /// Decode a table encoded in record `version` (2 to 5) into `self`,
    /// replacing its contents, without a second table on the stack (the
    /// journal's scan decodes straight into its cache). On an error `self`
    /// holds an unspecified, partly decoded table.
    fn decode_version_into(&mut self, bytes: &[u8], version: u8) -> Result<(), Error> {
        let (extended_pan_id, after_binding) = bytes.split_first_chunk::<8>().ok_or(Error::Corrupt)?;
        let (table_flags, counted) = if version >= 5 {
            let (&flags, after_flags) = after_binding.split_first().ok_or(Error::Corrupt)?;
            if flags & !TABLE_FLAG_MASK != 0 {
                return Err(Error::Corrupt);
            }
            (flags, after_flags)
        } else {
            (0, after_binding)
        };
        let (&count_byte, entries) = counted.split_first().ok_or(Error::Corrupt)?;
        let count = usize::from(count_byte);
        if count > MAX_PERSISTED_CHILDREN {
            return Err(Error::Corrupt);
        }
        let entry_len = if version >= 4 { CHILD_ENTRY_LEN } else { LEGACY_CHILD_ENTRY_LEN };
        if count.checked_mul(entry_len) != Some(entries.len()) {
            return Err(Error::Corrupt);
        }
        self.children.clear();
        self.extended_pan_id = *extended_pan_id;
        self.leave_cascade_pending = table_flags & TABLE_FLAG_LEAVE_CASCADE_PENDING != 0;
        self.leave_cascade_rejoin = table_flags & TABLE_FLAG_LEAVE_CASCADE_REJOIN != 0;
        if version >= 4 {
            for entry in entries.as_chunks::<CHILD_ENTRY_LEN>().0 {
                self.push(PersistentChild::decode(entry)?)?;
            }
        } else {
            for entry in entries.as_chunks::<LEGACY_CHILD_ENTRY_LEN>().0 {
                let child =
                    if version == 3 { PersistentChild::decode_v3(entry)? } else { PersistentChild::decode_v2(entry)? };
                self.push(child)?;
            }
        }
        self.validate()
    }

    /// Encode into `out`, returning the used length.
    ///
    /// Layout (version 5): extended PAN ID (8), table flags (1), `count` (1),
    /// then `count` fixed-size child records.
    #[inline]
    pub fn encode(&self, out: &mut [u8; MAX_ENCODED_CHILD_TABLE_LEN]) -> usize {
        out[0..8].copy_from_slice(&self.extended_pan_id);
        out[8] = flag(self.leave_cascade_pending, TABLE_FLAG_LEAVE_CASCADE_PENDING)
            | flag(self.leave_cascade_rejoin, TABLE_FLAG_LEAVE_CASCADE_REJOIN);
        out[9] = low_byte(self.children.len());
        let (_, entries) = out.split_at_mut(TABLE_HEADER_LEN);
        for (entry, child) in entries.as_chunks_mut::<CHILD_ENTRY_LEN>().0.iter_mut().zip(&self.children) {
            child.encode(entry);
        }
        // At most `MAX_PERSISTED_CHILDREN` entries, so this never saturates.
        TABLE_HEADER_LEN.saturating_add(self.children.len().saturating_mul(CHILD_ENTRY_LEN))
    }

    /// Extended PAN ID this table's children belong to.
    #[inline]
    #[must_use = "the extended PAN ID is only read"]
    pub const fn extended_pan_id(&self) -> IeeeAddress { self.extended_pan_id }

    /// Whether the table is empty.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn is_empty(&self) -> bool { self.children.is_empty() }

    /// Whether a parent Leave must wait for child Leave/eviction checkpoints.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn leave_cascade_pending(&self) -> bool { self.leave_cascade_pending }

    /// Rejoin bit carried by the parent-directed Leave request.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn leave_cascade_rejoin(&self) -> bool { self.leave_cascade_rejoin }

    /// Number of stored children.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn len(&self) -> usize { self.children.len() }

    /// Whether this table describes children of `extended_pan_id`.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn matches_network(&self, extended_pan_id: &IeeeAddress) -> bool {
        self.extended_pan_id == *extended_pan_id
    }

    /// An empty table (no children) bound to `extended_pan_id`.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new(extended_pan_id: IeeeAddress) -> Self {
        Self { children: Vec::new(), extended_pan_id, leave_cascade_pending: false, leave_cascade_rejoin: false }
    }

    /// First child waiting for Update-Device(DeviceLeft).
    #[inline]
    #[must_use = "the child is only looked up"]
    pub fn pending_departure(&self) -> Option<&PersistentChild> {
        self.children.iter().find(|child| child.departure_pending)
    }

    /// Iterate all durable departure records.
    #[inline]
    pub fn pending_departures(&self) -> impl Iterator<Item = &PersistentChild> {
        self.children.iter().filter(|child| child.departure_pending)
    }

    /// First pending address reassignment, in stable child-table order.
    #[inline]
    #[must_use = "the child is only looked up"]
    pub fn pending_reassignment(&self) -> Option<&PersistentChild> {
        self.children.iter().find(|child| child.reassignment_address.is_some())
    }

    /// First pending removal, in stable child-table order.
    #[inline]
    #[must_use = "the child is only looked up"]
    pub fn pending_removal(&self) -> Option<&PersistentChild> {
        self.children.iter().find(|child| child.removal_pending)
    }

    /// Append a child, failing once the table is full.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] when the table holds
    /// [`MAX_PERSISTED_CHILDREN`] children.
    #[inline]
    pub fn push(&mut self, child: PersistentChild) -> Result<(), Error> {
        self.children.push(child).or(Err(Error::Full))
    }

    /// Commit one failed NWK Leave attempt.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child is unknown or has no
    /// pending removal.
    #[inline]
    pub fn record_removal_failure(&mut self, ieee_address: &IeeeAddress) -> Result<u8, Error> {
        let child = self.children.iter_mut().find(|child| child.ieee_address == *ieee_address).ok_or(Error::Corrupt)?;
        if !child.removal_pending {
            return Err(Error::Corrupt);
        }
        child.removal_attempts = child.removal_attempts.saturating_add(1).min(MAX_CHILD_REMOVAL_ATTEMPTS);
        Ok(child.removal_attempts)
    }

    /// Retain a departed child until its parent has notified the centralized
    /// Trust Center with Update-Device(DeviceLeft).
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the child has a pending removal or
    /// reassignment, [`Error::Full`] when a new record does not
    /// fit.
    #[inline]
    pub fn stage_departure(&mut self, mut departed: PersistentChild) -> Result<bool, Error> {
        if let Some(child) = self.children.iter_mut().find(|child| child.ieee_address == departed.ieee_address) {
            if child.departure_pending {
                return Ok(false);
            }
            if child.removal_pending || child.reassignment_address.is_some() {
                return Err(Error::Corrupt);
            }
            child.departure_pending = true;
            self.validate()?;
            return Ok(true);
        }
        departed.removal_pending = false;
        departed.removal_attempts = 0;
        departed.reassignment_address = None;
        departed.departure_pending = true;
        self.push(departed)?;
        self.validate()?;
        Ok(true)
    }

    /// Stage a durable remove-children cascade. Existing per-child transactions
    /// are superseded because leaving the network removes every child.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when a cascade with the other rejoin bit
    /// is already pending or the updated table does not validate.
    #[inline]
    pub fn stage_leave_cascade(&mut self, rejoin: bool) -> Result<bool, Error> {
        if self.leave_cascade_pending {
            if self.leave_cascade_rejoin != rejoin {
                return Err(Error::Corrupt);
            }
            return Ok(false);
        }
        self.leave_cascade_pending = true;
        self.leave_cascade_rejoin = rejoin;
        for child in &mut self.children {
            if child.departure_pending {
                continue;
            }
            child.removal_pending = true;
            child.removal_attempts = 0;
            child.reassignment_address = None;
        }
        self.validate()?;
        Ok(true)
    }

    /// Durably stage a replacement address before sending the unsolicited
    /// Rejoin Response required for a child-address conflict.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when another reassignment or a removal is
    /// pending for the child, or the updated table does not validate.
    #[inline]
    pub fn stage_reassignment(&mut self, ieee_address: &IeeeAddress, new_short_address: u16) -> Result<bool, Error> {
        let Some(child) = self.children.iter_mut().find(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        if child.reassignment_address == Some(new_short_address) {
            return Ok(false);
        }
        if child.reassignment_address.is_some() || child.removal_pending {
            return Err(Error::Corrupt);
        }
        child.reassignment_address = Some(new_short_address);
        self.validate()?;
        Ok(true)
    }

    /// Mark one stored child for crash-safe parent-side removal.
    ///
    /// Replaying the same authenticated Remove-Device command is idempotent
    /// and preserves the already committed retry count.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the updated table does not validate.
    #[inline]
    pub fn stage_removal(&mut self, ieee_address: &IeeeAddress) -> Result<bool, Error> {
        let Some(child) = self.children.iter_mut().find(|child| child.ieee_address == *ieee_address) else {
            return Ok(false);
        };
        if child.departure_pending {
            return Ok(false);
        }
        if child.removal_pending {
            return Ok(false);
        }
        // Remove-Device supersedes an address-conflict reassignment. Keeping
        // both intents would persist an invalid child and reboot forever.
        child.reassignment_address = None;
        child.removal_pending = true;
        child.removal_attempts = 0;
        self.validate()?;
        Ok(true)
    }

    /// Validate the whole table: it names a real network, every child is
    /// structurally valid, and no two children share a short address or IEEE
    /// identity.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when any of these does not hold.
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        if self.children.len() > MAX_PERSISTED_CHILDREN {
            return Err(Error::Corrupt);
        }
        // An all-zero or all-ones EPID is not a commissioned network, so a
        // record carrying one could never be validated against a live NIB.
        // Reject it as corrupt instead of storing an unusable binding.
        if (!self.children.is_empty() || self.leave_cascade_pending)
            && (self.extended_pan_id == [0_u8; 8] || self.extended_pan_id == [0xFF_u8; 8])
        {
            return Err(Error::Corrupt);
        }
        if self.leave_cascade_rejoin && !self.leave_cascade_pending {
            return Err(Error::Corrupt);
        }
        let mut rest = self.children.as_slice();
        while let Some((child, others)) = rest.split_first() {
            child.validate()?;
            for other in others {
                if child.short_address == other.short_address
                    || child.ieee_address == other.ieee_address
                    || child.reassignment_address.is_some_and(|address| address == other.short_address)
                    || other.reassignment_address.is_some_and(|address| address == child.short_address)
                    || child.reassignment_address.is_some() && child.reassignment_address == other.reassignment_address
                {
                    return Err(Error::Corrupt);
                }
            }
            rest = others;
        }
        Ok(())
    }
}

impl Default for PersistentChildTable {
    /// An empty, unbound table. Only useful as a placeholder — an empty table
    /// carries no children, so its (zero) network binding is never applied.
    #[inline]
    fn default() -> Self { Self::new([0_u8; 8]) }
}

/// A durable child-table store.
///
/// A product with a dedicated flash partition uses [`ChildTableJournal`]; a
/// product without one uses [`RamChildTableStore`], which keeps the table only
/// for the current power cycle. The runtime restore/refresh hooks work against
/// either, so a product opts in without inventing board flash geometry and no
/// hardware-persistence claim is implied where no partition is configured.
pub trait ChildTableStore {
    /// Load the persisted table, or `None` if nothing is stored yet.
    ///
    /// # Errors
    ///
    /// The store's error, e.g. [`Error::Hardware`] when the storage
    /// cannot be read.
    fn load(&mut self) -> Result<Option<PersistentChildTable>, Error>;

    /// Erase one more unit of the sector the next rollover will need, ahead
    /// of time (`journal-pre-erase`; see `ChildTableJournal`). Call it only
    /// when an erase may stall the caller. Returns whether it erased (call
    /// again later); stores without a spare sector do nothing.
    ///
    /// # Errors
    ///
    /// The store's error, e.g. [`Error::Hardware`] when the erase
    /// fails.
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, Error> { Ok(false) }

    /// Persist `table`, superseding any previous snapshot.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when `table` does not validate, or the
    /// store's error, e.g. [`Error::Hardware`].
    fn store(&mut self, table: &PersistentChildTable) -> Result<(), Error>;
}

/// Volatile child-table store: keeps a snapshot for the current power cycle
/// only.
///
/// Suitable as a complete generic backend for a router without a configured
/// child-table partition — it never claims durable persistence.
#[derive(Debug, Default)]
pub struct RamChildTableStore {
    /// The snapshot of the current power cycle.
    table: Option<PersistentChildTable>,
}

impl RamChildTableStore {
    /// A store with no snapshot yet.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn new() -> Self { Self { table: None } }
}

impl ChildTableStore for RamChildTableStore {
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentChildTable>, Error> { Ok(self.table.clone()) }

    /// Nothing to erase: the store has no spare sector.
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, Error> { Ok(false) }

    #[inline]
    fn store(&mut self, table: &PersistentChildTable) -> Result<(), Error> {
        table.validate()?;
        self.table = Some(table.clone());
        Ok(())
    }
}

/// Atomic two-sector journal for the persistent child table.
///
/// Mirrors [`SecurityStateJournal`](crate::security_journal::SecurityStateJournal):
/// monotonically increasing generation numbers, a CRC over the record prefix
/// and a trailing commit marker written last, so an interrupted write is
/// skipped on the next scan and the previous generation survives. It runs on
/// its **own** two sectors, entirely separate from the security journal's.
pub struct ChildTableJournal<S, const SECTOR_SIZE: usize = CHILD_JOURNAL_SECTOR_SIZE> {
    /// The newest decodable record, once scanned.
    cached:  Option<LocatedTable>,
    /// Whether `cached` reflects the storage.
    scanned: bool,
    /// Start addresses of the two logical sectors.
    sectors: [u32; 2],
    /// Pre-erase of the sector not holding `cached`.
    #[cfg(feature = "journal-pre-erase")]
    spare:   SpareErase,
    /// The flash the journal lives in.
    storage: S,
}

/// A decoded record and where it was committed.
struct LocatedTable {
    /// The record's generation.
    generation: u32,
    /// The logical sector (0 or 1) holding the record.
    sector:     usize,
    /// The decoded table.
    table:      PersistentChildTable,
}

impl LocatedTable {
    /// An empty table at `generation` in `sector`, which the caller fills in
    /// place.
    const fn empty(generation: u32, sector: usize) -> Self {
        Self { generation, sector, table: PersistentChildTable::new([0; 8]) }
    }
}

impl<S, const SECTOR_SIZE: usize> ChildTableJournal<S, SECTOR_SIZE> {
    /// Slots of the earlier geometry ([`LEGACY_SLOT_SIZE`]) in one sector,
    /// none where the geometry never changed.
    const LEGACY_SLOTS_PER_SECTOR: usize =
        if LEGACY_SLOT_SIZE == CHILD_JOURNAL_SLOT_SIZE { 0 } else { SECTOR_SIZE.div_euclid(LEGACY_SLOT_SIZE) };
    /// Bytes in one configured logical journal sector.
    pub const SECTOR_SIZE: usize = SECTOR_SIZE;
    /// Committed-record slots in one configured journal sector.
    pub const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(CHILD_JOURNAL_SLOT_SIZE);
}

impl<S: NorFlash> ChildTableJournal<S> {
    /// Create a default 4 KiB-sector journal spanning two distinct erase
    /// sectors of `storage`.
    ///
    /// Products whose erase unit is larger select it in the type and use
    /// [`Self::new_with_sector_size`], mirroring
    /// [`SecurityStateJournal`](crate::security_journal::SecurityStateJournal).
    #[inline]
    #[must_use = "the journal is only built"]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        Self::new_with_sector_size(storage, first_sector, second_sector)
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ChildTableJournal<S, SECTOR_SIZE> {
    /// Commit the outcome of a store of `table` as `generation` into
    /// `sector`: the cache follows a committed record, and anything else
    /// forces a rescan.
    fn cache_result(&mut self, committed: bool, generation: u32, sector: usize, table: &PersistentChildTable) {
        if committed {
            match self.cached.as_mut() {
                Some(located) => {
                    located.generation = generation;
                    located.sector = sector;
                    located.table.copy_from(table);
                },
                None => {
                    self.cached.insert(LocatedTable::empty(generation, sector)).table.copy_from(table);
                },
            }
        } else {
            self.cached = None;
            self.scanned = false;
            #[cfg(feature = "journal-pre-erase")]
            self.spare.forget();
        }
    }

    /// Generation and sector of the newest committed record, without
    /// copying the table.
    fn current_location(&mut self) -> Result<Option<(u32, usize)>, Error> {
        self.ensure_scanned()?;
        Ok(self.cached.as_ref().map(|located| (located.generation, located.sector)))
    }

    /// Scan once; any scan error leaves no cached state and forces a rescan.
    fn ensure_scanned(&mut self) -> Result<(), Error> {
        if !self.geometry_ok() {
            return Err(Error::Hardware);
        }
        if !self.scanned {
            if let Err(error) = self.scan_into_cache() {
                self.cached = None;
                return Err(error);
            }
            self.scanned = true;
        }
        Ok(())
    }

    /// Erase the logical `target` sector before its first record.
    fn erase_sector(&mut self, target: usize) -> Result<(), Error> {
        let start = self.sector_start(target)?;
        #[cfg(feature = "journal-pre-erase")]
        {
            let size = u32::try_from(SECTOR_SIZE).or(Err(Error::Hardware))?;
            self.spare.erase_for_rollover(&mut self.storage, target, start, size).or(Err(Error::Hardware))
        }
        #[cfg(not(feature = "journal-pre-erase"))]
        {
            let end = offset_address(start, SECTOR_SIZE)?;
            self.storage.erase(start, end).or(Err(Error::Hardware))
        }
    }

    /// The first slot of the logical `sector` that is still erased.
    fn first_erased_slot(&mut self, sector: usize) -> Result<Option<usize>, Error> {
        let mut chunk = [0_u8; READBACK_CHUNK];
        'slots: for slot in 0..Self::SLOTS_PER_SECTOR {
            let base = self.slot_address(sector, slot, CHILD_JOURNAL_SLOT_SIZE)?;
            for offset in (0..CHILD_JOURNAL_SLOT_SIZE).step_by(READBACK_CHUNK) {
                self.storage.read(offset_address(base, offset)?, &mut chunk).or(Err(Error::Hardware))?;
                if chunk.iter().any(|byte| *byte != 0xFF) {
                    continue 'slots;
                }
            }
            return Ok(Some(slot));
        }
        Ok(None)
    }

    /// Whether the two sectors are distinct, aligned, inside the storage and
    /// compatible with its read, write and erase granularity.
    fn geometry_ok(&self) -> bool {
        let [first, second] = self.sectors;
        first != second
            && u32::try_from(SECTOR_SIZE).is_ok_and(|sector_size| first.abs_diff(second) >= sector_size)
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && CHILD_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
            && CHILD_JOURNAL_SLOT_SIZE.is_multiple_of(S::WRITE_SIZE)
            && SECTOR_SIZE.is_multiple_of(S::ERASE_SIZE)
            && RECORD_PREFIX_LEN.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && self.sectors.iter().all(|sector| {
                usize::try_from(*sector).is_ok_and(|start| {
                    start.is_multiple_of(S::ERASE_SIZE)
                        && start.checked_add(SECTOR_SIZE).is_some_and(|end| end <= self.storage.capacity())
                })
            })
    }

    /// Recover the backing storage, consuming the journal.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// Create a journal whose two logical sectors are `SECTOR_SIZE` bytes.
    ///
    /// `SECTOR_SIZE` must be a whole number of journal slots. The check runs at
    /// compile time, when the journal is instantiated: a journal of another
    /// sector size does not build.
    #[inline]
    #[must_use = "the journal is only built"]
    pub const fn new_with_sector_size(storage: S, first_sector: u32, second_sector: u32) -> Self {
        const {
            assert!(SECTOR_SIZE >= CHILD_JOURNAL_SLOT_SIZE, "a sector holds at least one slot");
            assert!(SECTOR_SIZE.is_multiple_of(CHILD_JOURNAL_SLOT_SIZE), "slots tile a sector");
        }
        Self {
            cached: None,
            scanned: false,
            sectors: [first_sector, second_sector],
            #[cfg(feature = "journal-pre-erase")]
            spare: SpareErase::new(),
            storage,
        }
    }

    /// The best candidate after `passed` (all candidates when `None`): the
    /// highest generation, the first in scan order among equal ones, of the
    /// committed records with a valid header and CRC that come after
    /// `passed` in that order. `buffer` holds each slot as it is read.
    fn next_candidate(
        &mut self,
        buffer: &mut [u8; CHILD_JOURNAL_SLOT_SIZE],
        passed: Option<(u32, usize)>,
    ) -> Result<Option<(u32, usize)>, Error> {
        let mut best: Option<(u32, usize)> = None;
        let mut index = 0_usize;
        while let Some((slot_size, sector, slot)) = Self::scan_slot(index) {
            let this = index;
            index = index.saturating_add(1);
            let Some((record, _)) = buffer.split_at_mut_checked(slot_size) else {
                continue;
            };
            self.read_slot(sector, slot, record)?;
            let Some((generation, _, _)) = record_header(record) else {
                continue;
            };
            let after_passed = passed.is_none_or(|(failed_generation, failed_index)| {
                generation < failed_generation || (generation == failed_generation && this > failed_index)
            });
            if after_passed && best.is_none_or(|(best_generation, _)| generation > best_generation) {
                best = Some((generation, this));
            }
        }
        Ok(best)
    }

    /// Read `slot` of the logical `sector`, in the geometry of `output.len()`
    /// byte slots, into `output`.
    fn read_slot(&mut self, sector: usize, slot: usize, output: &mut [u8]) -> Result<(), Error> {
        let address = self.slot_address(sector, slot, output.len())?;
        self.storage.read(address, output).or(Err(Error::Hardware))
    }

    /// Scan both sectors straight into `cached` with one reusable slot
    /// buffer (HW-04), decoding the chosen record in place.
    ///
    /// The table is the first record, in scan order, of the highest
    /// generation among the records that decode: the candidates (committed
    /// records with a valid header and CRC) are tried from the highest
    /// generation down, the first in scan order before a later one of the
    /// same generation, and the first that decodes is kept. A candidate that
    /// does not decode is passed over exactly as before; it costs one more
    /// pass over the headers, which only a record with a valid CRC and an
    /// invalid table makes.
    ///
    /// The slots of the current geometry are scanned first, then those of
    /// the earlier one ([`LEGACY_SLOT_SIZE`]), so a record of the current
    /// geometry wins a tie.
    ///
    /// Only the slot buffer is on the stack: the table is decoded straight
    /// into the cache, not into a temporary that is then moved there (a
    /// 128-child table is 5.7 KiB, and this scan runs below the deepest
    /// path of the coordinator NCP's loop).
    #[inline(never)]
    fn scan_into_cache(&mut self) -> Result<(), Error> {
        self.cached = None;
        let mut buffer = [0_u8; CHILD_JOURNAL_SLOT_SIZE];
        // The candidate (generation, scan index) that last failed to decode:
        // the next one is the best one after it.
        let mut passed: Option<(u32, usize)> = None;
        while let Some((generation, index)) = self.next_candidate(&mut buffer, passed)? {
            let Some((slot_size, sector, slot)) = Self::scan_slot(index) else {
                return Ok(());
            };
            let Some((record, _)) = buffer.split_at_mut_checked(slot_size) else {
                return Ok(());
            };
            self.read_slot(sector, slot, record)?;
            if let Some((_, version, encoded_len)) = record_header(record) {
                let located = self.cached.insert(LocatedTable::empty(generation, sector));
                if decode_table_into(&mut located.table, record, version, encoded_len) {
                    return Ok(());
                }
            }
            self.cached = None;
            passed = Some((generation, index));
        }
        Ok(())
    }

    /// The slot size, logical sector and slot of the scan's `index`-th
    /// slot: the current geometry's slots, sector 0 then 1, then the
    /// earlier geometry's (where the storage reads them); `None` past the
    /// last.
    fn scan_slot(index: usize) -> Option<(usize, usize, usize)> {
        let legacy_readable = LEGACY_SLOT_SIZE.is_multiple_of(S::READ_SIZE);
        let geometries = [
            (CHILD_JOURNAL_SLOT_SIZE, Self::SLOTS_PER_SECTOR),
            (LEGACY_SLOT_SIZE, if legacy_readable { Self::LEGACY_SLOTS_PER_SECTOR } else { 0 }),
        ];
        let mut rest = index;
        for (slot_size, slots) in geometries {
            let in_geometry = slots.checked_mul(2)?;
            if rest < in_geometry {
                return Some((slot_size, rest.checked_div(slots)?, rest.checked_rem(slots)?));
            }
            rest = rest.checked_sub(in_geometry)?;
        }
        None
    }

    /// Start address of the logical `sector`.
    const fn sector_start(&self, sector: usize) -> Result<u32, Error> {
        self.sectors.get(sector).copied().ok_or(Error::Hardware)
    }

    /// Address of `slot` of `slot_size` bytes in the logical `sector`.
    const fn slot_address(&self, sector: usize, slot: usize, slot_size: usize) -> Result<u32, Error> {
        let offset = slot.checked_mul(slot_size).ok_or(Error::Hardware)?;
        offset_address(self.sector_start(sector)?, offset)
    }

    /// Borrow the backing storage.
    #[inline]
    #[must_use = "the storage is only borrowed"]
    pub const fn storage(&self) -> &S { &self.storage }

    /// Commit `table` as `generation` into `slot` of the logical `sector`
    /// and verify it byte by byte.
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        table: &PersistentChildTable,
    ) -> Result<(), Error> {
        table.validate()?;

        let mut record = [0xFF_u8; CHILD_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = RECORD_VERSION;
        // `encode` writes only its first `encoded_len` bytes, so encoding in
        // place leaves the unused payload erased exactly as before.
        let (payload, _) = record[RECORD_ENCODED_OFFSET..]
            .split_first_chunk_mut::<MAX_ENCODED_CHILD_TABLE_LEN>()
            .ok_or(Error::Corrupt)?;
        let encoded_len = u16::try_from(table.encode(payload)).or(Err(Error::Corrupt))?;
        record[5..7].copy_from_slice(&encoded_len.to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        let crc = crc32_checked(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let address = self.slot_address(sector, slot, CHILD_JOURNAL_SLOT_SIZE)?;
        // The commit marker is written *after* the prefix, so a crash between
        // the two leaves an uncommitted record that the scan ignores.
        self.storage.write(address, &record[..RECORD_PREFIX_LEN]).or(Err(Error::Hardware))?;
        // TLSR8258 can only program from SRAM; stage the marker on the stack.
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, RECORD_COMMIT_OFFSET)?,
                &record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4],
            )
            .or(Err(Error::Hardware))?;

        // Byte-exact read-back of the whole committed slot against the staged
        // record (header, payload, erased tail, CRC and commit marker).
        let mut chunk = [0_u8; READBACK_CHUNK];
        for (expected, offset) in record.as_chunks::<READBACK_CHUNK>().0.iter().zip((0..).step_by(READBACK_CHUNK)) {
            self.storage.read(offset_address(address, offset)?, &mut chunk).or(Err(Error::Hardware))?;
            if chunk != *expected {
                return Err(Error::Hardware);
            }
        }
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ChildTableStore for ChildTableJournal<S, SECTOR_SIZE> {
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentChildTable>, Error> {
        self.ensure_scanned()?;
        Ok(self.cached.as_ref().map(|located| located.table.clone()))
    }

    /// Pre-erase the sector that does not hold the current, validated table
    /// (it only holds older generations), one erase unit per call.
    #[cfg(feature = "journal-pre-erase")]
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, Error> {
        let Some(current) = self.cached.as_ref().map(|located| located.sector) else {
            return Ok(false);
        };
        let spare = other_sector(current);
        let start = self.sector_start(spare)?;
        let size = u32::try_from(SECTOR_SIZE).or(Err(Error::Hardware))?;
        self.spare.step(&mut self.storage, spare, start, size).or(Err(Error::Hardware))
    }

    /// Without `journal-pre-erase` the rollover erases the spare sector
    /// itself.
    #[cfg(not(feature = "journal-pre-erase"))]
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, Error> { Ok(false) }

    #[inline]
    fn store(&mut self, table: &PersistentChildTable) -> Result<(), Error> {
        let current = self.current_location()?;
        let generation = match current {
            Some((generation, _)) => generation.checked_add(1).ok_or(Error::GenerationExhausted)?,
            None => 0,
        };

        if let Some((_, current_sector)) = current {
            if let Some(slot) = self.first_erased_slot(current_sector)? {
                let result = self.write_record(current_sector, slot, generation, table);
                self.cache_result(result.is_ok(), generation, current_sector, table);
                return result;
            }
            let target = other_sector(current_sector);
            let result = self.erase_sector(target).and_then(|()| self.write_record(target, 0, generation, table));
            self.cache_result(result.is_ok(), generation, target, table);
            return result;
        }

        let result = self.erase_sector(0).and_then(|()| self.write_record(0, 0, generation, table));
        self.cache_result(result.is_ok(), generation, 0, table);
        result
    }
}

/// Decode the table of a committed record whose header announced `version`
/// and `encoded_len` into `table`; whether it decoded (else `table` holds
/// an unspecified, partly decoded table).
fn decode_table_into(table: &mut PersistentChildTable, record: &[u8], version: u8, encoded_len: usize) -> bool {
    let Some(encoded) = record.get(RECORD_ENCODED_OFFSET..).and_then(|payload| payload.get(..encoded_len)) else {
        return false;
    };
    // Versions 2 to 4 are the earlier encodings; anything else the header
    // admits is the current one.
    let encoding = if matches!(version, 2..=4) { version } else { RECORD_VERSION };
    table.decode_version_into(encoded, encoding).is_ok()
}

/// `bit` when `set`, else no bit.
const fn flag(set: bool, bit: u8) -> u8 { if set { bit } else { 0 } }

/// The low byte of `value`: the count byte of the bounded child table.
const fn low_byte(value: usize) -> u8 {
    let [low, ..] = value.to_le_bytes();
    low
}

/// `offset` bytes after the flash address `base`.
const fn offset_address(base: u32, offset: usize) -> Result<u32, Error> {
    u32::try_from(offset).ok().and_then(const |delta| base.checked_add(delta)).ok_or(Error::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

/// Validate a committed record's framing and CRC, returning its
/// generation, version and encoded length without decoding the table.
///
/// `record` is one whole slot, of either geometry: the CRC and the commit
/// marker sit 12 and 8 bytes before its end.
fn record_header(record: &[u8]) -> Option<(u32, u8, usize)> {
    let crc_offset = record.len().checked_sub(SLOT_TAIL_LEN)?;
    // The commit marker follows the 4-byte CRC.
    let commit_offset = crc_offset.checked_add(4)?;
    let (Some(magic), Some(commit)) = (record.first_chunk::<4>(), record.get(commit_offset..)?.first_chunk::<4>())
    else {
        return None;
    };
    if *commit != RECORD_COMMIT || *magic != RECORD_MAGIC {
        return None;
    }
    let version = *record.get(4)?;
    if !matches!(version, 2..=4 | RECORD_VERSION) {
        return None;
    }
    let encoded_len = usize::from(u16::from_le_bytes(*record.get(5..)?.first_chunk::<2>()?));
    if encoded_len > MAX_ENCODED_CHILD_TABLE_LEN || RECORD_ENCODED_OFFSET.checked_add(encoded_len)? > crc_offset {
        return None;
    }
    let expected_crc = u32::from_le_bytes(*record.get(crc_offset..)?.first_chunk::<4>()?);
    if !crc32_matches(record.get(..crc_offset)?, expected_crc) {
        return None;
    }
    let generation = u32::from_le_bytes(*record.get(8..)?.first_chunk::<4>()?);
    Some((generation, version, encoded_len))
}

#[cfg(test)]
mod tests {
    use super::{
        CHILD_ENTRY_LEN,
        CHILD_JOURNAL_SECTOR_SIZE,
        CHILD_JOURNAL_SLOT_SIZE,
        ChildTableJournal,
        ChildTableStore as _,
        Error,
        LEGACY_CHILD_ENTRY_LEN,
        MAX_ENCODED_CHILD_TABLE_LEN,
        MAX_PERSISTED_CHILDREN,
        PersistentChild,
        PersistentChildTable,
        RECORD_COMMIT,
        RECORD_COMMIT_OFFSET,
        RECORD_CRC_OFFSET,
        RECORD_ENCODED_OFFSET,
        RECORD_MAGIC,
        RECORD_VERSION,
        RamChildTableStore,
        TABLE_HEADER_LEN,
        crc32_checked,
    };
    use crate::flash_source_guard::StaticSourceGuard;
    use core::{ops::Range, str::from_utf8};
    use embedded_storage::nor_flash::{ErrorType, NorFlash, NorFlashErrorKind, ReadNorFlash};
    use heapless::Vec;
    use std::{env, fs};
    use zigbee_types::IeeeAddress;

    /// The value inside the `Option` `$option`, asserted to be `Some`.
    macro_rules! assert_some {
        ($option:expr, $($message:tt)+) => {{
            let option = $option;
            assert!(option.is_some(), $($message)+);
            let Some(value) = option else { return };
            value
        }};
    }

    /// The value inside the `Result` `$result`, asserted to be `Ok`.
    macro_rules! assert_ok {
        ($result:expr $(,)?) => {
            assert_some!($result.ok(), "{} is an error", stringify!($result))
        };
    }

    /// Extended PAN ID every test table is bound to.
    const EPID: IeeeAddress = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
    /// Byte size of the 8 KiB erase pages of the EFR32 Series 2 flash.
    const PAGE_8K: usize = 8 * 1024;
    /// Start address of the second sector of a default journal.
    const SECOND_SECTOR: u32 = 4096;
    /// Start address of the second sector of an 8 KiB-page journal.
    const SECOND_PAGE: u32 = 8192;
    /// Slot size of the earlier `ncp-capacity` geometry.
    #[cfg(feature = "ncp-capacity")]
    const LEGACY_SLOT: usize = 1024;

    /// An 8 KiB-page journal.
    type Journal8K = ChildTableJournal<PageFlash8K, PAGE_8K>;

    // ── Flash journal crash-safety ──────────────────────────

    /// Two 4 KiB sectors of byte-programmable flash with fault injection.
    struct MockFlash {
        /// The flash contents.
        data:                    [u8; CHILD_JOURNAL_SECTOR_SIZE * 2],
        /// This absolute byte silently keeps its old value when programmed
        /// (HW-04 read-back verification coverage).
        drop_program_at:         Option<usize>,
        /// Erase calls (pre-erase coverage).
        erases:                  usize,
        /// Every read fails (HW-04 scan-error coverage).
        fail_reads:              bool,
        /// Programs that succeed before every further one fails.
        programs_before_failure: Option<usize>,
    }

    impl MockFlash {
        /// Erased flash without faults.
        const fn new() -> Self {
            Self {
                data:                    [0xFF; CHILD_JOURNAL_SECTOR_SIZE * 2],
                drop_program_at:         None,
                erases:                  0,
                fail_reads:              false,
                programs_before_failure: None,
            }
        }

        /// The byte offset of the flash `address`, if it is inside the flash.
        fn offset(address: u32) -> Result<usize, NorFlashErrorKind> {
            usize::try_from(address)
                .ok()
                .filter(|offset| *offset < CHILD_JOURNAL_SECTOR_SIZE * 2)
                .ok_or(NorFlashErrorKind::OutOfBounds)
        }
    }

    impl ErrorType for MockFlash {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            if self.fail_reads {
                return Err(NorFlashErrorKind::Other);
            }
            let start = Self::offset(offset)?;
            let end = start.checked_add(bytes.len()).ok_or(NorFlashErrorKind::OutOfBounds)?;
            bytes.copy_from_slice(self.data.get(start..end).ok_or(NorFlashErrorKind::OutOfBounds)?);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = CHILD_JOURNAL_SECTOR_SIZE;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let start = Self::offset(from)?;
            let end = usize::try_from(to).or(Err(NorFlashErrorKind::OutOfBounds))?;
            if !start.is_multiple_of(CHILD_JOURNAL_SECTOR_SIZE)
                || !end.is_multiple_of(CHILD_JOURNAL_SECTOR_SIZE)
                || start >= end
                || end > self.data.len()
            {
                return Err(NorFlashErrorKind::NotAligned);
            }
            self.erases = self.erases.saturating_add(1);
            self.data.get_mut(start..end).ok_or(NorFlashErrorKind::OutOfBounds)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if let Some(remaining) = self.programs_before_failure.as_mut() {
                *remaining = remaining.checked_sub(1).ok_or(NorFlashErrorKind::Other)?;
            }
            let start = Self::offset(offset)?;
            let end = start.checked_add(bytes.len()).ok_or(NorFlashErrorKind::OutOfBounds)?;
            let drop_at = self.drop_program_at;
            let destination = self.data.get_mut(start..end).ok_or(NorFlashErrorKind::OutOfBounds)?;
            for (position, (old, new)) in destination.iter_mut().zip(bytes).enumerate() {
                if (*old & *new) != *new {
                    return Err(NorFlashErrorKind::Other);
                }
                if drop_at != start.checked_add(position) {
                    *old &= *new;
                }
            }
            Ok(())
        }
    }

    // ── 8 KiB erase pages (EFR32 Series 2 internal flash) ──────────

    /// Word-programmed flash with 8 KiB erase pages and an optional
    /// injected program failure.
    struct PageFlash8K {
        /// The flash contents.
        data:                    [u8; PAGE_8K * 2],
        /// Programs that succeed before every further one fails.
        programs_before_failure: Option<usize>,
    }

    impl PageFlash8K {
        /// Erased flash without faults.
        const fn new() -> Self { Self { data: [0xFF; PAGE_8K * 2], programs_before_failure: None } }
    }

    impl ErrorType for PageFlash8K {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for PageFlash8K {
        const READ_SIZE: usize = 4;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let start = usize::try_from(offset).or(Err(NorFlashErrorKind::OutOfBounds))?;
            let end = start.checked_add(bytes.len()).ok_or(NorFlashErrorKind::OutOfBounds)?;
            bytes.copy_from_slice(self.data.get(start..end).ok_or(NorFlashErrorKind::OutOfBounds)?);
            Ok(())
        }
    }

    impl NorFlash for PageFlash8K {
        const ERASE_SIZE: usize = PAGE_8K;
        const WRITE_SIZE: usize = 4;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let start = usize::try_from(from).or(Err(NorFlashErrorKind::NotAligned))?;
            let end = usize::try_from(to).or(Err(NorFlashErrorKind::NotAligned))?;
            if !start.is_multiple_of(PAGE_8K) || !end.is_multiple_of(PAGE_8K) || start >= end || end > self.data.len() {
                return Err(NorFlashErrorKind::NotAligned);
            }
            self.data.get_mut(start..end).ok_or(NorFlashErrorKind::NotAligned)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if let Some(remaining) = self.programs_before_failure.as_mut() {
                *remaining = remaining.checked_sub(1).ok_or(NorFlashErrorKind::Other)?;
            }
            let start = usize::try_from(offset).or(Err(NorFlashErrorKind::NotAligned))?;
            let end = start.checked_add(bytes.len()).ok_or(NorFlashErrorKind::NotAligned)?;
            if end > self.data.len() || !start.is_multiple_of(4) || !bytes.len().is_multiple_of(4) {
                return Err(NorFlashErrorKind::NotAligned);
            }
            let destination = self.data.get_mut(start..end).ok_or(NorFlashErrorKind::NotAligned)?;
            for (old, new) in destination.iter_mut().zip(bytes) {
                *old &= *new;
            }
            Ok(())
        }
    }

    /// `journal-pre-erase`: the sector not holding the current table is
    /// erased ahead of time and the rollover writes without erasing.
    #[test]
    #[cfg(feature = "journal-pre-erase")]
    fn a_pre_erased_spare_sector_takes_the_erase_out_of_the_rollover() {
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&table(&[child(1, 0x0002, 8)])));
        assert_eq!(store.pre_erase_step(), Ok(true), "one erase unit");
        assert_eq!(store.pre_erase_step(), Ok(false), "done");
        let erases = store.storage().erases;
        let mut last = table(&[]);
        for short in (0x0100_u16..).take(ChildTableJournal::<MockFlash>::SLOTS_PER_SECTOR) {
            last = table(&[child(1, 0x0002, 8), child(2, short, 8)]);
            assert_ok!(store.store(&last));
        }
        assert_eq!(store.cached.as_ref().map(|located| located.sector), Some(1));
        assert_eq!(store.storage().erases, erases, "rollover without an erase");
        // After a reboot nothing is pre-erased until the table is loaded.
        let mut reopened = journal(store.into_storage());
        let reopened_erases = reopened.storage().erases;
        assert_eq!(reopened.pre_erase_step(), Ok(false));
        assert_eq!(reopened.storage().erases, reopened_erases);
        assert_eq!(reopened.load(), Ok(Some(last)));
        assert_eq!(reopened.pre_erase_step(), Ok(true));
        assert_eq!(Some(reopened.storage().erases), reopened_erases.checked_add(1));
    }

    #[test]
    fn a_misconfigured_geometry_is_reported_rather_than_silently_accepted() {
        // Overlapping sectors: no durable persistence is possible.
        let mut store = ChildTableJournal::new(MockFlash::new(), 0, 0);
        assert_eq!(store.load(), Err(Error::Hardware));
    }

    #[test]
    fn an_interrupted_commit_preserves_the_previous_generation() {
        // Two committed generations first.
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&table(&[child(1, 0x0002, 8)])));
        assert_ok!(store.store(&table(&[child(1, 0x0002, 14)])));
        let mut flash = store.into_storage();
        // Fail the *commit* write (the second program of the next store).
        flash.programs_before_failure = Some(1);
        let mut failing = journal(flash);
        assert_eq!(failing.store(&table(&[child(9, 0x0009, 0)])), Err(Error::Hardware));
        // Reopen: the interrupted record has no commit marker, so the last
        // good generation survives intact.
        let mut reopened = journal(failing.into_storage());
        assert_eq!(
            reopened.load(),
            Ok(Some(table(&[child(1, 0x0002, 14)]))),
            "an interrupted write must never destroy committed child state"
        );
    }

    #[test]
    fn an_unknown_version_is_skipped_like_a_corrupt_record() {
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&table(&[child(1, 0x0002, 8)])));
        let mut flash = store.into_storage();
        // Corrupt the version byte of the only committed slot.
        flash.data[4] = 0xEE;
        let mut reopened = journal(flash);
        assert_eq!(
            reopened.load(),
            Ok(None),
            "a record from an unrecognised (e.g. downgraded/newer) format is ignored"
        );
    }

    /// A child with identity `seed`, short address `short` and the timeout
    /// enumeration `timeout`.
    const fn child(seed: u8, short: u16, timeout: u8) -> PersistentChild {
        PersistentChild {
            departure_pending:    false,
            end_device_timeout:   timeout,
            ieee_address:         [seed; 8],
            is_router:            seed & 2 == 0,
            reassignment_address: None,
            removal_attempts:     0,
            removal_pending:      false,
            rx_on_when_idle:      seed & 1 == 0,
            security_capable:     true,
            short_address:        short,
        }
    }

    #[test]
    fn decode_rejects_corrupt_records() {
        // Undefined enumeration.
        let mut undefined_timeout = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let undefined_len = table(&[child(1, 0x0002, 8)]).encode(&mut undefined_timeout);
        undefined_timeout[21] = 15;
        assert_eq!(
            PersistentChildTable::decode(assert_some!(undefined_timeout.get(..undefined_len), "the table fits")),
            Err(Error::Corrupt),
            "timeout enumeration 15 is undefined"
        );

        // Reserved short address 0x0000.
        let mut zero_short = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let zero_len = table(&[child(1, 0x0002, 8)]).encode(&mut zero_short);
        zero_short[18] = 0;
        zero_short[19] = 0; // clear the short low/high bytes
        assert_eq!(
            PersistentChildTable::decode(assert_some!(zero_short.get(..zero_len), "the table fits")),
            Err(Error::Corrupt)
        );

        // Truncated payload / wrong length.
        let mut good = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let good_len = table(&[child(1, 0x0002, 8)]).encode(&mut good);
        let truncated = assert_some!(good_len.checked_sub(1).and_then(|end| good.get(..end)), "the table fits");
        assert_eq!(PersistentChildTable::decode(truncated), Err(Error::Corrupt));

        // Duplicate short address is rejected by table validation.
        let dup = table(&[child(1, 0x0002, 8), child(2, 0x0002, 8)]);
        assert_eq!(dup.validate(), Err(Error::Corrupt));
    }

    #[test]
    fn default_journal_rejects_8k_erase_pages() {
        let mut store = ChildTableJournal::new(PageFlash8K::new(), 0, SECOND_PAGE);
        assert_eq!(store.load(), Err(Error::Hardware));
    }

    #[test]
    fn empty_and_populated_tables_round_trip_through_the_encoding() {
        for children in
            [&[][..], &[child(1, 0x0002, 8)][..], &[child(1, 0x0002, 0), child(2, 0x0003, 14), child(3, 0x1234, 8)][..]]
        {
            let original = table(children);
            let mut encoded = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
            let len = original.encode(&mut encoded);
            assert_eq!(
                Some(len),
                children.len().checked_mul(CHILD_ENTRY_LEN).and_then(|entries| entries.checked_add(TABLE_HEADER_LEN))
            );
            assert_eq!(PersistentChildTable::decode(assert_some!(encoded.get(..len), "the table fits")), Ok(original));
        }
    }

    #[test]
    fn hw03_commit_marker_is_not_programmed_from_static_constant() {
        static FORBIDDEN: [&[u8]; 1] = [&RECORD_COMMIT];
        let mut store = ChildTableJournal::new(StaticSourceGuard::new(MockFlash::new(), &FORBIDDEN), 0, SECOND_SECTOR);
        let expected = table(&[child(1, 0x0002, 8)]);
        assert_ok!(store.store(&expected));
        assert_eq!(store.storage().rejected, 0);
        assert_eq!(store.load(), Ok(Some(expected)));
    }

    /// HW-04 HIL fixture: an 8 KiB child journal partition image with
    /// `HW04_CHILD_COUNT` (default 4) short-timeout end-device children bound
    /// to `HW04_CHILD_EPID` (16 hex digits, on-air byte order).
    #[test]
    #[ignore = "writes a HIL fixture to $HW04_CHILD_IMAGE"]
    fn hw04_dump_child_image() {
        let path = assert_ok!(env::var("HW04_CHILD_IMAGE"));
        let hex = assert_ok!(env::var("HW04_CHILD_EPID"));
        let count: u8 = assert_ok!(env::var("HW04_CHILD_COUNT").map_or(Ok(4), |count| count.parse()));
        assert_eq!(hex.len(), 16, "HW04_CHILD_EPID is 16 hex digits");
        let mut epid = [0_u8; 8];
        for (byte, pair) in epid.iter_mut().zip(hex.as_bytes().as_chunks::<2>().0) {
            let digits = assert_ok!(from_utf8(pair));
            *byte = assert_ok!(u8::from_str_radix(digits, 16));
        }
        let mut fixture = PersistentChildTable::new(epid);
        for (seed, short) in (0xC0_u8..).zip(0x7A00_u16..).take(usize::from(count)) {
            let mut entry = child(seed, short, 0);
            entry.rx_on_when_idle = false;
            entry.is_router = false;
            assert_ok!(fixture.push(entry));
        }
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&fixture));
        assert_ok!(fs::write(path, store.into_storage().data));
    }

    #[test]
    fn hw04_in_place_encoding_keeps_exact_on_flash_bytes() {
        for expected in [table(&[]), table(&[child(1, 0x0002, 8)]), maximal_table()] {
            let mut store = journal(MockFlash::new());
            assert_ok!(store.store(&expected));
            assert_ok!(store.store(&expected));
            let flash = store.into_storage();
            let first = assert_some!(reference_record(0, &expected), "the table fits a slot");
            let second = assert_some!(reference_record(1, &expected), "the table fits a slot");
            assert_eq!(slot_bytes(&flash, 0, 0), Some(&first[..]));
            assert_eq!(slot_bytes(&flash, 0, 1), Some(&second[..]));
            assert_eq!(journal(flash).load(), Ok(Some(expected)));
        }
    }

    #[test]
    fn hw04_scan_keeps_first_of_equal_generations_and_skips_malformed_newest() {
        let first = table(&[child(1, 0x0002, 8)]);
        let second = table(&[child(2, 0x0003, 8)]);
        let mut flash = MockFlash::new();
        let second_record = assert_some!(reference_record(4, &second), "the table fits a slot");
        assert_some!(place(&mut flash, 1, 0, &second_record), "the slot exists");
        let first_record = assert_some!(reference_record(4, &first), "the table fits a slot");
        // The last slot of sector 0, behind erased ones: the next store takes
        // slot 0 (`ncp-capacity` has two 2 048-byte slots per 4 KiB sector).
        let last_slot = ChildTableJournal::<MockFlash>::SLOTS_PER_SECTOR.saturating_sub(1);
        assert_some!(place(&mut flash, 0, last_slot, &first_record), "the slot exists");
        // A newer record with a valid CRC whose payload does not decode.
        let mut malformed = [0_u8; 10];
        malformed[..8].copy_from_slice(&EPID);
        malformed[9] = 3;
        let malformed_record = assert_some!(raw_record(9, RECORD_VERSION, &malformed), "the payload fits a slot");
        assert_some!(place(&mut flash, 1, 1, &malformed_record), "the slot exists");
        let mut store = journal(flash);
        assert_eq!(store.load(), Ok(Some(first)));
        // The next store supersedes generation 4 in the selected sector.
        let next = table(&[child(3, 0x0004, 8)]);
        assert_ok!(store.store(&next));
        let stored = store.into_storage();
        let next_record = assert_some!(reference_record(5, &next), "the table fits a slot");
        assert_eq!(slot_bytes(&stored, 0, 0), Some(&next_record[..]));
        assert_eq!(journal(stored).load(), Ok(Some(next)));
    }

    #[test]
    fn hw04_scan_passes_over_undecodable_candidates_in_preference_order() {
        let newer = table(&[child(1, 0x0002, 8)]);
        let older = table(&[child(2, 0x0003, 8)]);
        // A payload with a valid CRC that does not decode (three children
        // announced, none present).
        let mut malformed = [0_u8; 10];
        malformed[..8].copy_from_slice(&EPID);
        malformed[9] = 3;
        let mut flash = MockFlash::new();
        // Generation 7 twice: the first in scan order does not decode, so
        // the second of the same generation is the table, not the older
        // generation 6 nor the undecodable generation 9.
        let bad_seven = assert_some!(raw_record(7, RECORD_VERSION, &malformed), "the payload fits a slot");
        assert_some!(place(&mut flash, 0, 0, &bad_seven), "the slot exists");
        let good_seven = assert_some!(reference_record(7, &newer), "the table fits a slot");
        assert_some!(place(&mut flash, 1, 0, &good_seven), "the slot exists");
        let last_slot = ChildTableJournal::<MockFlash>::SLOTS_PER_SECTOR.saturating_sub(1);
        let six = assert_some!(reference_record(6, &older), "the table fits a slot");
        assert_some!(place(&mut flash, 0, last_slot, &six), "the slot exists");
        let bad_nine = assert_some!(raw_record(9, RECORD_VERSION, &malformed), "the payload fits a slot");
        assert_some!(place(&mut flash, 1, 1, &bad_nine), "the slot exists");
        let mut store = journal(flash);
        assert_eq!(store.load(), Ok(Some(newer)));
        assert_eq!(store.current_location(), Ok(Some((7, 1))), "generation 7 in sector 1");
        // Nothing decodes: no table, and no cached remnant of a failed decode.
        let mut empty = MockFlash::new();
        assert_some!(place(&mut empty, 0, 0, &bad_seven), "the slot exists");
        assert_some!(place(&mut empty, 1, 1, &bad_nine), "the slot exists");
        let mut nothing = journal(empty);
        assert_eq!(nothing.load(), Ok(None));
        assert!(nothing.cached.is_none(), "a failed decode leaves no cache");
    }

    #[test]
    fn hw04_scan_read_error_leaves_no_cache() {
        let good = table(&[child(1, 0x0002, 8)]);
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&good));
        let mut flash = store.into_storage();
        flash.fail_reads = true;
        let mut reopened = journal(flash);
        assert_eq!(reopened.load(), Err(Error::Hardware));
        assert!(reopened.cached.is_none() && !reopened.scanned, "a failed scan caches nothing");
        assert_eq!(reopened.store(&good), Err(Error::Hardware));
        reopened.storage.fail_reads = false;
        assert_eq!(reopened.load(), Ok(Some(good)));
    }

    #[test]
    fn hw04_verify_mismatch_is_a_hardware_error_and_drops_the_cache() {
        let good = table(&[child(1, 0x0002, 8)]);
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&good));
        // Corrupt one payload byte of the next record (slot 1) silently.
        store.storage.drop_program_at = Some(CHILD_JOURNAL_SLOT_SIZE + RECORD_ENCODED_OFFSET);
        assert_eq!(store.store(&table(&[child(2, 0x0003, 8)])), Err(Error::Hardware));
        assert!(store.cached.is_none() && !store.scanned, "a failed verification drops the cache");
        store.storage.drop_program_at = None;
        assert_eq!(store.load(), Ok(Some(good.clone())));
        assert_eq!(journal(store.into_storage()).load(), Ok(Some(good)));
    }

    /// A default 4 KiB-sector journal over `flash`.
    const fn journal(flash: MockFlash) -> ChildTableJournal<MockFlash> {
        ChildTableJournal::new(flash, 0, SECOND_SECTOR)
    }

    #[test]
    fn journal_8k_erased_and_corrupt_records_are_ignored() {
        let mut store = journal_8k(PageFlash8K::new());
        let good = table(&[child(2, 0x0003, 8)]);
        assert_ok!(store.store(&good));
        // Corrupt a CRC-covered byte of a second, otherwise valid record.
        let mut second = journal_8k(store.into_storage());
        assert_ok!(second.store(&table(&[child(3, 0x0004, 8)])));
        let mut flash = second.into_storage();
        flash.data[CHILD_JOURNAL_SLOT_SIZE + RECORD_ENCODED_OFFSET] ^= 0x01;
        let mut reopened = journal_8k(flash);
        assert_eq!(reopened.load(), Ok(Some(good)));
    }

    #[test]
    fn journal_8k_interrupted_commit_keeps_previous_generation() {
        let mut store = journal_8k(PageFlash8K::new());
        let good = table(&[child(1, 0x0002, 14)]);
        assert_ok!(store.store(&good));
        let mut flash = store.into_storage();
        flash.programs_before_failure = Some(1);
        let mut failing = journal_8k(flash);
        assert_eq!(failing.store(&table(&[child(9, 0x0009, 0)])), Err(Error::Hardware));
        let mut recovered = failing.into_storage();
        recovered.programs_before_failure = None;
        let mut reopened = journal_8k(recovered);
        assert_eq!(reopened.load(), Ok(Some(good)));
    }

    #[test]
    fn journal_8k_survives_rollover_and_reopen() {
        assert_eq!(Journal8K::SLOTS_PER_SECTOR, PAGE_8K.div_euclid(CHILD_JOURNAL_SLOT_SIZE));
        let mut store = journal_8k(PageFlash8K::new());
        assert_eq!(store.load(), Ok(None));
        // Three full sectors' worth of commits forces two rollovers.
        let mut last = table(&[]);
        for (short, timeout) in (0x0002_u16..).zip((0..=14_u8).cycle()).take(Journal8K::SLOTS_PER_SECTOR * 3) {
            last = table(&[child(1, short, timeout)]);
            assert_ok!(store.store(&last));
        }
        let mut reopened = journal_8k(store.into_storage());
        assert_eq!(reopened.load(), Ok(Some(last)));
    }

    /// An 8 KiB-page journal over `flash`.
    const fn journal_8k(flash: PageFlash8K) -> Journal8K { Journal8K::new_with_sector_size(flash, 0, SECOND_PAGE) }

    #[test]
    fn journal_migrates_version_two_without_inventing_pending_removals() {
        /// Length of the version-2 encoding of one child.
        const LEGACY_LEN: usize = 9 + LEGACY_CHILD_ENTRY_LEN;
        let original = table(&[child(1, 0x0002, 8)]);
        let mut store = journal(MockFlash::new());
        assert_ok!(store.store(&original));
        let mut flash = store.into_storage();

        let current_len = usize::from(u16::from_le_bytes([flash.data[5], flash.data[6]]));
        assert_eq!(current_len, 10 + CHILD_ENTRY_LEN);
        flash.data[5..7].copy_from_slice(&assert_ok!(u16::try_from(LEGACY_LEN)).to_le_bytes());
        let count = flash.data[RECORD_ENCODED_OFFSET + 9];
        flash.data.copy_within(
            RECORD_ENCODED_OFFSET + 10..RECORD_ENCODED_OFFSET + 10 + LEGACY_CHILD_ENTRY_LEN,
            RECORD_ENCODED_OFFSET + 9,
        );
        flash.data[RECORD_ENCODED_OFFSET + 8] = count;
        flash.data[RECORD_ENCODED_OFFSET + LEGACY_LEN..RECORD_ENCODED_OFFSET + 10 + CHILD_ENTRY_LEN].fill(0xFF);
        flash.data[4] = 2;
        let crc = crc32_checked(&flash.data[..RECORD_CRC_OFFSET]);
        flash.data[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let mut reopened = journal(flash);
        let migrated = assert_some!(assert_ok!(reopened.load()), "the migrated table is stored");
        assert_eq!(migrated, original);
        assert!(migrated.pending_removal().is_none(), "a version-2 record has no pending removal");
    }

    #[test]
    fn journal_round_trips_and_supersedes_generations() {
        let mut store = journal(MockFlash::new());
        assert_eq!(store.load(), Ok(None));

        let first = table(&[child(1, 0x0002, 8)]);
        assert_ok!(store.store(&first));
        assert_eq!(store.load(), Ok(Some(first)));

        let second = table(&[child(1, 0x0002, 14), child(2, 0x0003, 8)]);
        assert_ok!(store.store(&second));
        assert_eq!(store.load(), Ok(Some(second.clone())));

        // A fresh journal over the same flash reads the newest generation.
        let flash = store.into_storage();
        let mut reopened = journal(flash);
        assert_eq!(reopened.load(), Ok(Some(second)));
    }

    #[test]
    fn leave_cascade_marks_every_child_and_retains_the_rejoin_bit() {
        let mut original = table(&[child(1, 0x0002, 8), child(2, 0x0003, 14)]);
        assert!(assert_ok!(original.stage_leave_cascade(true)), "the cascade is staged");
        assert!(original.leave_cascade_pending(), "the cascade is pending");
        assert!(original.leave_cascade_rejoin(), "the rejoin bit is kept");
        assert!(original.children().all(|stored| stored.removal_pending), "every child is being removed");

        let decoded = assert_ok!(reencode(&original));
        assert!(decoded.leave_cascade_pending(), "the cascade survives the encoding");
        assert!(decoded.leave_cascade_rejoin(), "the rejoin bit survives the encoding");
        assert!(decoded.children().all(|stored| stored.removal_pending), "the removals survive the encoding");
    }

    #[test]
    fn leave_cascade_preserves_and_adds_device_left_transactions() {
        let departed = child(1, 0x0002, 8);
        let leaving = child(2, 0x0003, 14);
        let mut original = table(&[leaving]);
        assert!(assert_ok!(original.stage_departure(departed)), "the departure is staged");

        assert!(assert_ok!(original.stage_leave_cascade(true)), "the cascade is staged");
        assert!(
            original.child(&departed.ieee_address).is_some_and(|stored| stored.departure_pending),
            "the departure is kept"
        );
        assert!(
            original.child(&leaving.ieee_address).is_some_and(|stored| stored.removal_pending),
            "the leaving child is being removed"
        );

        assert!(
            assert_ok!(original.complete_removal_with_departure(&leaving.ieee_address)),
            "the removal turns into a departure"
        );
        assert_eq!(original.pending_departures().count(), 2);
        assert!(original.pending_removal().is_none(), "no removal is left");
        assert!(original.leave_cascade_pending(), "the cascade is still pending");
    }

    /// A committed record of the earlier `ncp-capacity` geometry (64
    /// children in 1 024-byte slots), as that firmware wrote it.
    #[cfg(feature = "ncp-capacity")]
    fn legacy_record(generation: u32, table: &PersistentChildTable) -> Option<[u8; LEGACY_SLOT]> {
        let mut encoded = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let encoded_len = table.encode(&mut encoded);
        let mut record = [0xFF_u8; LEGACY_SLOT];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = RECORD_VERSION;
        record[5..7].copy_from_slice(&u16::try_from(encoded_len).ok()?.to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        record.get_mut(RECORD_ENCODED_OFFSET..)?.get_mut(..encoded_len)?.copy_from_slice(encoded.get(..encoded_len)?);
        let crc = crc32_checked(&record[..LEGACY_SLOT - 12]);
        record[LEGACY_SLOT - 12..LEGACY_SLOT - 8].copy_from_slice(&crc.to_le_bytes());
        record[LEGACY_SLOT - 8..LEGACY_SLOT - 4].copy_from_slice(&RECORD_COMMIT);
        Some(record)
    }

    /// `len` distinct children, the last IEEE byte `tag`.
    #[cfg(feature = "ncp-capacity")]
    fn ncp_table(len: usize, tag: u8) -> PersistentChildTable {
        let children: Vec<PersistentChild, MAX_PERSISTED_CHILDREN> = (0_u8..)
            .zip(0x0100_u16..)
            .zip((0..=14_u8).cycle())
            .take(len)
            .map(|((seed, short), timeout)| {
                let mut entry = child(seed, short, timeout);
                entry.ieee_address[7] = tag;
                entry
            })
            .collect();
        table(&children)
    }

    /// A full table of distinct children.
    fn maximal_table() -> PersistentChildTable {
        let children: Vec<PersistentChild, MAX_PERSISTED_CHILDREN> = (1_u8..)
            .zip(0x0100_u16..)
            .zip((0..=14_u8).cycle())
            .take(MAX_PERSISTED_CHILDREN)
            .map(|((seed, short), timeout)| child(seed, short, timeout))
            .collect();
        table(&children)
    }

    /// Coordinator NCP: 128 children in one 2 048-byte slot (ZRHP spec 8.9).
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn ncp_capacity_persists_128_children_in_2048_byte_slots() {
        assert_eq!(MAX_PERSISTED_CHILDREN, 128);
        assert_eq!(CHILD_JOURNAL_SLOT_SIZE, 2048);
        assert_eq!(MAX_ENCODED_CHILD_TABLE_LEN, 1802);
        const { assert!(RECORD_ENCODED_OFFSET + MAX_ENCODED_CHILD_TABLE_LEN <= RECORD_CRC_OFFSET) };
        let full = ncp_table(MAX_PERSISTED_CHILDREN, 0x5C);
        let mut overflow = full.clone();
        let mut extra = child(0xFE, 0x7FFE, 8);
        extra.ieee_address[7] = 0x5D;
        assert_eq!(overflow.push(extra), Err(Error::Full));

        let mut store = journal_8k(PageFlash8K::new());
        for _ in 0..=Journal8K::SLOTS_PER_SECTOR * 2 {
            assert_ok!(store.store(&full));
        }
        let mut reopened = journal_8k(store.into_storage());
        assert_eq!(reopened.load(), Ok(Some(full)));
    }

    /// Coordinator NCP: the 1 024-byte records of 64 children that the
    /// earlier geometry wrote are read; the next store writes a 2 048-byte
    /// record behind them and leaves them as they are, and a later one rolls
    /// over to the other sector.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn ncp_capacity_reads_the_1024_byte_records_of_64_children() {
        let mut earlier_flash = PageFlash8K::new();
        // Generations 0..=5 in the first six earlier slots of sector 0; the
        // newest holds the 64 children the earlier build kept at most.
        let earlier = ncp_table(64, 0x5C);
        for generation in 0..6_u8 {
            let stored = if generation == 5 { earlier.clone() } else { table(&[child(generation, 0x0100, 8)]) };
            let record = assert_some!(legacy_record(u32::from(generation), &stored), "the table fits an earlier slot");
            let start = usize::from(generation).saturating_mul(LEGACY_SLOT);
            assert_some!(earlier_flash.data.get_mut(start..start.saturating_add(LEGACY_SLOT)), "the slot exists")
                .copy_from_slice(&record);
        }
        let programmed = assert_some!(earlier_flash.data.get(..6 * LEGACY_SLOT), "six earlier slots").to_vec();
        let mut migrating = journal_8k(earlier_flash);
        assert_eq!(migrating.load(), Ok(Some(earlier)));

        // 128 children: the first 2 048-byte slot behind the earlier records
        // (bytes 6 144..8 192) takes generation 6.
        let full = ncp_table(MAX_PERSISTED_CHILDREN, 0x5D);
        assert_ok!(migrating.store(&full));
        let migrated = migrating.into_storage();
        assert_eq!(migrated.data.get(..6 * LEGACY_SLOT), Some(programmed.as_slice()), "earlier records untouched");
        let record = assert_some!(migrated.data.get(3 * CHILD_JOURNAL_SLOT_SIZE..PAGE_8K), "slot 3 of sector 0");
        assert_eq!(super::record_header(record).map(|(generation, ..)| generation), Some(6));
        let mut reopened = journal_8k(migrated);
        assert_eq!(reopened.load(), Ok(Some(full)));

        // Sector 0 has no erased slot left: generation 7 rolls over.
        let next = ncp_table(MAX_PERSISTED_CHILDREN, 0x5E);
        assert_ok!(reopened.store(&next));
        let rolled_over = reopened.into_storage();
        let rolled =
            assert_some!(rolled_over.data.get(PAGE_8K..PAGE_8K + CHILD_JOURNAL_SLOT_SIZE), "slot 0 of sector 1");
        assert_eq!(super::record_header(rolled).map(|(generation, ..)| generation), Some(7));
        assert_eq!(journal_8k(rolled_over).load(), Ok(Some(next)));
    }

    /// Coordinator NCP: the newest generation wins across the geometries, and
    /// a record of one geometry never validates in the other.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn ncp_capacity_geometries_never_mistake_each_other() {
        let current = ncp_table(MAX_PERSISTED_CHILDREN, 0x5C);
        let earlier = ncp_table(64, 0x5D);
        // Generations 0..=3 in the 2 048-byte slots of sector 0, generation 4
        // in an earlier slot of sector 1: the earlier record is the newer.
        let mut writer = journal_8k(PageFlash8K::new());
        for _ in 0..4_u8 {
            assert_ok!(writer.store(&current));
        }
        let mut flash = writer.into_storage();
        let record = assert_some!(legacy_record(4, &earlier), "the table fits an earlier slot");
        assert_some!(flash.data.get_mut(PAGE_8K..PAGE_8K + LEGACY_SLOT), "sector 1").copy_from_slice(&record);
        let mut reader = journal_8k(flash);
        assert_eq!(reader.load(), Ok(Some(earlier)));

        // Firmware of the earlier geometry finds no record in a 2 048-byte
        // slot, and the current geometry none in a pair of earlier slots.
        let scanned = reader.into_storage();
        for (slot, bytes) in assert_some!(scanned.data.get(..PAGE_8K), "sector 0").chunks(LEGACY_SLOT).enumerate() {
            assert_eq!(super::record_header(bytes), None, "earlier slot {slot}");
        }
        let pair = assert_some!(scanned.data.get(PAGE_8K..PAGE_8K + CHILD_JOURNAL_SLOT_SIZE), "sector 1");
        assert_eq!(super::record_header(pair), None);
    }

    #[test]
    fn pending_departure_round_trips_without_restoring_a_live_child() {
        let departed = child(1, 0x0002, 8);
        let mut original = table(&[]);
        assert!(assert_ok!(original.stage_departure(departed)), "the departure is staged");

        let mut decoded = assert_ok!(reencode(&original));
        let pending = assert_some!(decoded.pending_departure(), "the departure survives the encoding");
        assert_eq!(pending.ieee_address, departed.ieee_address);
        assert_eq!(pending.short_address, departed.short_address);

        assert!(assert_ok!(decoded.complete_departure(&departed.ieee_address)), "the departure completes");
        assert!(decoded.is_empty(), "no child is restored");
    }

    #[test]
    fn pending_reassignment_round_trips_and_commits() {
        let mut original = table(&[child(1, 0x0002, 8), child(2, 0x0003, 14)]);
        assert!(assert_ok!(original.stage_reassignment(&[1; 8], 0x1234)), "the reassignment is staged");

        let mut decoded = assert_ok!(reencode(&original));
        let pending = assert_some!(decoded.pending_reassignment(), "the reassignment survives the encoding");
        assert_eq!(pending.ieee_address, [1; 8]);
        assert_eq!(pending.short_address, 0x0002);
        assert_eq!(pending.reassignment_address, Some(0x1234));

        assert!(assert_ok!(decoded.complete_reassignment(&[1; 8])), "the reassignment completes");
        assert_eq!(decoded.child(&[1; 8]).map(|stored| stored.short_address), Some(0x1234));
        assert_eq!(decoded.child(&[1; 8]).map(|stored| stored.reassignment_address), Some(None));
    }

    #[test]
    fn pending_removal_state_round_trips_through_current_version() {
        let mut original = table(&[child(1, 0x0002, 8), child(2, 0x0003, 14)]);
        assert!(assert_ok!(original.stage_removal(&[1; 8])), "the removal is staged");
        assert_eq!(original.record_removal_failure(&[1; 8]), Ok(1));

        let decoded = assert_ok!(reencode(&original));
        assert_eq!(decoded, original);
        let pending = assert_some!(decoded.pending_removal(), "the removal survives the encoding");
        assert_eq!(pending.ieee_address, [1; 8]);
        assert_eq!(pending.removal_attempts, 1);
    }

    /// Copy `record` into `slot` of the logical `sector` of `flash`.
    fn place(flash: &mut MockFlash, sector: usize, slot: usize, record: &[u8; CHILD_JOURNAL_SLOT_SIZE]) -> Option<()> {
        flash.data.get_mut(slot_range(sector, slot)?)?.copy_from_slice(record);
        Some(())
    }

    #[test]
    fn ram_store_round_trips_and_rejects_invalid_tables() {
        let mut store = RamChildTableStore::new();
        assert_eq!(store.load(), Ok(None));
        let original = table(&[child(1, 0x0002, 8), child(2, 0x0003, 14)]);
        assert_ok!(store.store(&original));
        assert_eq!(store.load(), Ok(Some(original)));
    }

    /// A committed record of `version` carrying `encoded` as `generation`.
    fn raw_record(generation: u32, version: u8, encoded: &[u8]) -> Option<[u8; CHILD_JOURNAL_SLOT_SIZE]> {
        let mut record = [0xFF_u8; CHILD_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = version;
        record[5..7].copy_from_slice(&u16::try_from(encoded.len()).ok()?.to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        record[RECORD_ENCODED_OFFSET..].get_mut(..encoded.len())?.copy_from_slice(encoded);
        let crc = crc32_checked(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        Some(record)
    }

    /// The pre-HW-04 record construction: separately encoded table copied
    /// into an erased slot, CRC, then the commit marker.
    fn reference_record(generation: u32, table: &PersistentChildTable) -> Option<[u8; CHILD_JOURNAL_SLOT_SIZE]> {
        let mut encoded = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let encoded_len = table.encode(&mut encoded);
        raw_record(generation, RECORD_VERSION, encoded.get(..encoded_len)?)
    }

    #[test]
    fn remove_device_is_a_noop_for_an_already_departed_child() {
        let address = [1; 8];
        let mut original = table(&[child(1, 0x0002, 8)]);
        let departed = *assert_some!(original.child(&address), "the child is stored");
        assert!(assert_ok!(original.stage_departure(departed)), "the departure is staged");

        assert!(!assert_ok!(original.stage_removal(&address)), "a departed child is not removed again");
        let pending = assert_some!(original.child(&address), "the child is stored");
        assert!(pending.departure_pending, "the departure is kept");
        assert!(!pending.removal_pending, "no removal is staged");
    }

    #[test]
    fn remove_device_supersedes_a_pending_reassignment_atomically() {
        let address = [1; 8];
        let mut original = table(&[child(1, 0x0002, 8)]);
        assert!(assert_ok!(original.stage_reassignment(&address, 0x1234)), "the reassignment is staged");

        assert!(assert_ok!(original.stage_removal(&address)), "the removal is staged");
        let pending = assert_some!(original.child(&address), "the child is stored");
        assert!(pending.removal_pending, "the removal is pending");
        assert_eq!(pending.removal_attempts, 0);
        assert!(pending.reassignment_address.is_none(), "the reassignment is superseded");
        assert_eq!(original.validate(), Ok(()));

        let decoded = assert_ok!(reencode(&original));
        let stored = assert_some!(decoded.child(&address), "the child survives the encoding");
        assert!(stored.removal_pending, "the removal survives the encoding");
        assert!(stored.reassignment_address.is_none(), "no reassignment is restored");
    }

    /// `table` encoded and decoded again.
    fn reencode(table: &PersistentChildTable) -> Result<PersistentChildTable, Error> {
        let mut encoded = [0_u8; MAX_ENCODED_CHILD_TABLE_LEN];
        let len = table.encode(&mut encoded);
        PersistentChildTable::decode(encoded.get(..len).ok_or(Error::Corrupt)?)
    }

    /// The bytes of `slot` in the logical `sector` of `flash`.
    fn slot_bytes(flash: &MockFlash, sector: usize, slot: usize) -> Option<&[u8]> {
        flash.data.get(slot_range(sector, slot)?)
    }

    /// The byte range of `slot` in the logical `sector` of a default journal.
    fn slot_range(sector: usize, slot: usize) -> Option<Range<usize>> {
        let start =
            sector.checked_mul(CHILD_JOURNAL_SECTOR_SIZE)?.checked_add(slot.checked_mul(CHILD_JOURNAL_SLOT_SIZE)?)?;
        Some(start..start.checked_add(CHILD_JOURNAL_SLOT_SIZE)?)
    }

    /// A table bound to [`EPID`] holding `children`.
    fn table(children: &[PersistentChild]) -> PersistentChildTable {
        let mut table = PersistentChildTable::new(EPID);
        for entry in children {
            assert_eq!(table.push(*entry), Ok(()), "the test table fits");
        }
        table
    }
}
