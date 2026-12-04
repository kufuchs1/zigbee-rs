//! Network-bound, crash-safe Trust Center device/key persistence.

use crate::security_journal::crc32;
use embedded_storage::nor_flash::NorFlash;
use heapless::Vec;
use zigbee_bdb::{
    attributes::NetworkKeyUpdateMethod,
    trust_center::{MAX_TRUST_CENTER_DEVICES, TrustCenterDevice, TrustCenterKeyAttributes, TrustCenterKeyOrigin},
};
use zigbee_types::{IeeeAddress, ShortAddress};

/// Encoded size of one device record.
const DEVICE_ENCODED_LEN: usize = 75;
/// Encoded size of the state header (extended PAN ID, device count and the
/// pending application link key).
const STATE_HEADER_LEN: usize = 43;
/// Encoded size of one application-key allowlist entry.
const APPLICATION_KEY_REQUEST_ENTRY_LEN: usize = 16;
/// Encoded size of the network-key rotation trailer.
const ROTATION_TRAILER_LEN: usize = 3;
/// Encoded size of one unknown-device removal intent.
const UNKNOWN_REMOVAL_ENTRY_LEN: usize = 16;
/// Encoded size of the removal intent count.
const UNKNOWN_REMOVAL_HEADER_LEN: usize = 1;
/// Encoded size of the global outgoing APS counter limit (version 5).
const GLOBAL_APS_LIMIT_LEN: usize = 4;
/// Encoded size of the device count's high byte (version 6).
const COUNT_HIGH_LEN: usize = 1;
/// Directional application-key allowlist entries the state holds.
pub const MAX_APPLICATION_KEY_REQUESTS: usize = 8;
/// Parent-directed removal intents for rejected (unknown) devices. The
/// coordinator NCP (`ncp-capacity`) bounds them at 32 (ZRHP spec 8.9);
/// other builds keep one per Trust Center device slot.
#[cfg(not(feature = "ncp-capacity"))]
pub const MAX_PENDING_UNKNOWN_REMOVALS: usize = MAX_TRUST_CENTER_DEVICES;
/// Parent-directed removal intents for rejected (unknown) devices. The
/// coordinator NCP (`ncp-capacity`) bounds them at 32 (ZRHP spec 8.9);
/// other builds keep one per Trust Center device slot.
#[cfg(feature = "ncp-capacity")]
pub const MAX_PENDING_UNKNOWN_REMOVALS: usize = 32;
/// Version-7 trailer: `u8 present (0/1)`, `[16] root` (zero when absent).
const HASHED_ROOT_TRAILER_LEN: usize = 17;
/// Trailer the current record version appends to the version-4 encoding:
/// the durable global outgoing APS counter limit (version 5,
/// `global-aps-counter`), preceded by the high byte of the device count
/// (version 6, `ncp-capacity`: up to 256 devices) and followed by the EZSP
/// hashed link-key root (version 7, `ncp-capacity`: a flag byte and 16
/// bytes, [`HASHED_ROOT_TRAILER_LEN`]).
#[cfg(all(feature = "global-aps-counter", not(feature = "ncp-capacity")))]
const GLOBAL_APS_TRAILER_LEN: usize = GLOBAL_APS_LIMIT_LEN;
/// Trailer the current record version appends to the version-4 encoding
/// (see the `global-aps-counter` variant).
#[cfg(feature = "ncp-capacity")]
const GLOBAL_APS_TRAILER_LEN: usize = COUNT_HIGH_LEN + GLOBAL_APS_LIMIT_LEN + HASHED_ROOT_TRAILER_LEN;
/// Trailer the current record version appends to the version-4 encoding:
/// none without `global-aps-counter`.
#[cfg(not(feature = "global-aps-counter"))]
const GLOBAL_APS_TRAILER_LEN: usize = 0;
/// Encoded size of a state without devices, allowlist entries or removal
/// intents.
const FIXED_ENCODED_LEN: usize =
    STATE_HEADER_LEN + 1 + ROTATION_TRAILER_LEN + UNKNOWN_REMOVAL_HEADER_LEN + GLOBAL_APS_TRAILER_LEN;
/// Largest encoded Trust Center state.
pub const MAX_ENCODED_TRUST_CENTER_STATE_LEN: usize = STATE_HEADER_LEN
    + MAX_TRUST_CENTER_DEVICES * DEVICE_ENCODED_LEN
    + 1
    + MAX_APPLICATION_KEY_REQUESTS * APPLICATION_KEY_REQUEST_ENTRY_LEN
    + ROTATION_TRAILER_LEN
    + UNKNOWN_REMOVAL_HEADER_LEN
    + MAX_PENDING_UNKNOWN_REMOVALS * UNKNOWN_REMOVAL_ENTRY_LEN
    + GLOBAL_APS_TRAILER_LEN;

/// Size of each of the two logical sectors of the single-slot journal.
pub const TRUST_CENTER_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Size of one record slot of the single-slot journal.
pub const TRUST_CENTER_JOURNAL_SLOT_SIZE: usize = 4096;
/// Record slots in one logical sector.
pub const TRUST_CENTER_JOURNAL_SLOTS_PER_SECTOR: usize =
    TRUST_CENTER_JOURNAL_SECTOR_SIZE.div_euclid(TRUST_CENTER_JOURNAL_SLOT_SIZE);

/// Magic of a Trust Center record.
pub(crate) const RECORD_MAGIC: [u8; 4] = *b"ZBTC";
/// Record version of the initial layout.
const LEGACY_RECORD_VERSION: u8 = 1;
/// Record version that added the network-key rotation trailer.
const ROTATION_RECORD_VERSION: u8 = 2;
/// Record version that added the unknown-device removal intents.
const UNKNOWN_REMOVAL_RECORD_VERSION: u8 = 3;
/// Record version 4: the router capability flag of each device; the last
/// version without the global APS limit.
const GLOBAL_APS_RECORD_VERSION_PREDECESSOR: u8 = 4;
/// Record version that added the global outgoing APS limit.
const GLOBAL_APS_RECORD_VERSION: u8 = 5;
/// Trust Center journal epoch that production Coordinator rollback policy
/// must not cross after committing this format.
#[cfg(not(feature = "global-aps-counter"))]
pub const TRUST_CENTER_JOURNAL_FORMAT_VERSION: u8 = 4;
/// Version 5 (`global-aps-counter`) appends the global outgoing APS limit.
///
/// Firmware without the feature does not recognize it and starts with an
/// empty Trust Center table rather than reusing a counter (spec 8.4).
#[cfg(all(feature = "global-aps-counter", not(feature = "ncp-capacity")))]
pub const TRUST_CENTER_JOURNAL_FORMAT_VERSION: u8 = 5;
/// Version 7 (`ncp-capacity`, coordinator NCP).
///
/// Version 6 inserts the high byte of a 16-bit device count (up to 256
/// devices) before the global APS limit and bounds removal intents at
/// [`MAX_PENDING_UNKNOWN_REMOVALS`]. Its full snapshot no longer fits one
/// 4 KiB slot; the NCP stores it with the streamed multi-slot
/// `trust_center_stream::TrustCenterStreamJournal`. Version 7 appends the
/// EZSP hashed link-key root kept from a restored `EmberZNet` backup;
/// version 6 snapshots stay readable.
#[cfg(feature = "ncp-capacity")]
pub const TRUST_CENTER_JOURNAL_FORMAT_VERSION: u8 = 7;
/// The `ncp-capacity` format before the hashed link-key root.
pub(crate) const NCP_COUNT_HIGH_RECORD_VERSION: u8 = 6;
/// Record version that added the EZSP hashed link-key root.
const HASHED_ROOT_RECORD_VERSION: u8 = 7;
/// Record version this firmware writes.
pub(crate) const RECORD_VERSION: u8 = TRUST_CENTER_JOURNAL_FORMAT_VERSION;
/// Offset of the encoded state in a record.
const RECORD_ENCODED_OFFSET: usize = 12;
/// Offset of the CRC in a record.
const RECORD_CRC_OFFSET: usize = TRUST_CENTER_JOURNAL_SLOT_SIZE - 12;
/// Bytes of a record programmed before its commit marker.
const RECORD_PREFIX_LEN: usize = TRUST_CENTER_JOURNAL_SLOT_SIZE - 8;
/// Offset of the commit marker in a record.
const RECORD_COMMIT_OFFSET: usize = TRUST_CENTER_JOURNAL_SLOT_SIZE - 8;
/// Commit marker of a record.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";
/// Bytes of encoded state one single-slot record holds.
const RECORD_ENCODED_CAPACITY: usize = RECORD_CRC_OFFSET - RECORD_ENCODED_OFFSET;
/// Read-back granularity of the write verification.
const RECORD_READBACK: usize = 128;

const _: () = assert!(MAX_PENDING_UNKNOWN_REMOVALS < 1 << u8::BITS, "the removal count is one byte");
const _: () = assert!(MAX_APPLICATION_KEY_REQUESTS < 1 << u8::BITS, "the allowlist count is one byte");
#[cfg(not(feature = "ncp-capacity"))]
const _: () = assert!(MAX_TRUST_CENTER_DEVICES < 1 << u8::BITS, "the device count is one byte");
#[cfg(feature = "ncp-capacity")]
const _: () = assert!(MAX_TRUST_CENTER_DEVICES < 1 << u16::BITS, "the device count is two bytes");
// Without `ncp-capacity` every state fits one slot. The 256-device NCP state
// does not: this journal then refuses (`Full`) a state that does not fit,
// and the NCP uses the streamed journal instead.
#[cfg(not(feature = "ncp-capacity"))]
const _: () =
    assert!(MAX_ENCODED_TRUST_CENTER_STATE_LEN <= RECORD_ENCODED_CAPACITY, "every state fits one record slot");
const _: () =
    assert!(TRUST_CENTER_JOURNAL_SLOT_SIZE.is_multiple_of(RECORD_READBACK), "a slot is read back in whole chunks");

/// Phase of a network key rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum NetworkKeyRotationPhase {
    /// The new key is being distributed.
    Distributing = 1,
    /// The key switch is being broadcast.
    Switching    = 2,
    /// The new key is being activated locally.
    Activating   = 3,
    /// Waiting for the switch to propagate before the rotation ends.
    WaitingForPropagation = 4,
}

/// A network key rotation in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkKeyRotation {
    /// How the new key is distributed.
    pub method:          NetworkKeyUpdateMethod,
    /// The rotation's phase.
    pub phase:           NetworkKeyRotationPhase,
    /// Sequence number of the new key.
    pub target_sequence: u8,
}

/// The durable Trust Center state of one device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "trust_center_runtime and trust_center_stream read and write the flags as public fields; folding them \
              into a flag set belongs to the integration step"
)]
pub struct PersistentTrustCenterDevice {
    /// Confirm-Key local submission has not been durably recorded.
    pub confirm_key_pending: Option<u8>,
    /// The device's Trust Center table entry.
    pub device: TrustCenterDevice,
    /// The highest incoming APS frame counter accepted from the device.
    pub incoming_frame_counter: u32,
    /// `incoming_frame_counter` holds a received counter.
    pub incoming_frame_counter_valid: bool,
    /// Router capability learned from an authenticated `Device_annce`.
    pub is_router: Option<bool>,
    /// Initial Network-Key transport has not completed yet.
    pub network_key_pending: bool,
    /// The router's unicast update was transmitted, not a receipt confirmation.
    pub new_network_key_delivered: bool,
    /// The next outgoing APS frame counter of the device's link key.
    pub outgoing_frame_counter: u32,
    /// Exclusive, durably reserved limit of `outgoing_frame_counter`.
    pub outgoing_frame_counter_limit: u32,
    /// New TCLK durably staged before its Transport-Key is transmitted.
    pub pending_link_key: Option<PendingTrustCenterLinkKey>,
    /// Parent-directed removal/local revocation intent, not proof of departure.
    pub removal_pending: bool,
}

/// A new Trust Center link key staged for a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingTrustCenterLinkKey {
    /// The new key.
    pub key: [u8; 16],
    /// The next outgoing APS frame counter of the new key.
    pub outgoing_frame_counter: u32,
    /// Exclusive, durably reserved limit of `outgoing_frame_counter`.
    pub outgoing_frame_counter_limit: u32,
    /// Transport-Key was sent; the old key remains current until Verify-Key.
    pub transported: bool,
}

/// The application link key being handed to a pair of devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingApplicationLinkKey {
    /// Local send progress only; AR=0 supplies no peer installation receipt.
    pub delivered_to_initiator: bool,
    /// Local send progress only; AR=0 supplies no peer installation receipt.
    pub delivered_to_responder: bool,
    /// The device that asked for the key.
    pub initiator_address:      IeeeAddress,
    /// The key.
    pub key:                    [u8; 16],
    /// The device's partner.
    pub responder_address:      IeeeAddress,
}

/// A directional application-key allowlist entry: `initiator_address` may
/// ask for a key with `responder_address`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ApplicationKeyRequestEntry {
    /// The device that may ask.
    pub initiator_address: IeeeAddress,
    /// Its partner.
    pub responder_address: IeeeAddress,
}

/// A rejected peer is not an admitted device and owns no Trust Center key.
/// Keep its parent-directed removal durable without inventing a device entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingUnknownRemoval {
    /// The rejected device.
    pub device_address: IeeeAddress,
    /// Its parent, which is asked to remove it.
    pub parent_address: IeeeAddress,
}

/// The durable state of the Trust Center: its devices and pending
/// transactions, bound to one network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistentTrustCenterState {
    /// The directional application-key allowlist.
    application_key_requests:  Vec<ApplicationKeyRequestEntry, MAX_APPLICATION_KEY_REQUESTS>,
    /// The Trust Center devices.
    devices:                   Vec<PersistentTrustCenterDevice, MAX_TRUST_CENTER_DEVICES>,
    /// The network the state belongs to.
    extended_pan_id:           IeeeAddress,
    /// Root key of an `EmberZNet` Trust Center in hashed link-key mode, kept
    /// from a restored EZSP backup (`ncp-capacity`, record version 7): every
    /// device the table does not know gets the key that Trust Center gave
    /// it (`zigbee_aps::security::derive_ezsp_hashed_link_key`).
    #[cfg(feature = "ncp-capacity")]
    ezsp_hashed_link_key_root: Option<[u8; 16]>,
    /// Exclusive, durably reserved limit of the global outgoing APS counter
    /// (`global-aps-counter`); 0 = never reserved (a record written before
    /// the migration, version <= 4).
    #[cfg(feature = "global-aps-counter")]
    global_aps_limit:          u32,
    /// The application link key being handed out.
    pending_application_key:   Option<PendingApplicationLinkKey>,
    /// Removal intents for rejected devices.
    pending_unknown_removals:  Vec<PendingUnknownRemoval, MAX_PENDING_UNKNOWN_REMOVALS>,
    /// The network key rotation in progress.
    rotation:                  Option<NetworkKeyRotation>,
}

/// Why a Trust Center store operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "router-app (apps/router tests) and kufuchs1/pmg24_rust (crates/ezsp-ncp, crates/ncp-core tests) name \
              `trust_center_store::TrustCenterStoreError`; the rename belongs to the integration step"
)]
pub enum TrustCenterStoreError {
    /// A record or the state is malformed.
    Corrupt,
    /// A frame counter range is exhausted.
    CounterExhausted,
    /// The state belongs to another network.
    ForeignNetwork,
    /// A table or the record is full.
    Full,
    /// Every record generation is used.
    GenerationExhausted,
    /// The flash failed, or the journal does not fit it.
    Hardware,
}

/// Durable backend of the Trust Center state.
///
/// The state is large (about 23 KiB with `ncp-capacity`), so the backend
/// decodes into caller-owned storage instead of returning it by value.
pub trait TrustCenterDeviceStore {
    /// Forget the committed state.
    ///
    /// # Errors
    ///
    /// The backend's error if the state cannot be erased.
    fn clear(&mut self) -> Result<(), TrustCenterStoreError>;

    /// Store `state` into the spare sector even if the current one has room
    /// (see [`Self::wants_compaction`]); same durability as [`Self::store`].
    ///
    /// # Errors
    ///
    /// As [`Self::store`].
    #[inline]
    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError> { self.store(state) }

    /// By-value [`Self::load_into`] for hosts and tests. Embedded stack
    /// paths must use [`Self::load_into`]: this returns the whole state on
    /// the stack.
    ///
    /// # Errors
    ///
    /// As [`Self::load_into`].
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, TrustCenterStoreError> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    /// Decode the newest committed state into `state` in place. `Ok(false)`
    /// when nothing is committed. Unless `Ok(true)` is returned, `state`
    /// holds unspecified contents (a backend may use it as decode scratch)
    /// and the caller must reset or discard it.
    ///
    /// # Errors
    ///
    /// The backend's error if the state cannot be read, or a committed state
    /// no longer decodes.
    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, TrustCenterStoreError>;

    /// Erase one more unit of the sector the next rollover will need, ahead
    /// of time (`journal-pre-erase`; see `TrustCenterStreamJournal`). Call it
    /// only when an erase may stall the caller. Returns whether it erased
    /// (call again later); stores without a spare sector do nothing.
    ///
    /// # Errors
    ///
    /// The backend's error if the erase fails.
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, TrustCenterStoreError> { Ok(false) }

    /// Commit `state` durably.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Corrupt`] for an invalid state, or the
    /// backend's error; the previously committed state is kept.
    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError>;

    /// The current sector is half used and the spare one is fully
    /// pre-erased: re-storing the current state now (in a quiet window)
    /// rolls over without an erase and leaves a whole free sector plus a
    /// spare for the next burst of stores (a join stores about ten
    /// snapshots). Stores without a spare sector never ask.
    #[inline]
    fn wants_compaction(&self) -> bool { false }
}

/// A Trust Center store in RAM (lost on reset), for hosts and tests.
#[derive(Debug, Default)]
pub struct RamTrustCenterDeviceStore {
    /// The committed state.
    state: Option<PersistentTrustCenterState>,
}

/// Crash-safe single-slot Trust Center journal with two independently
/// erasable sectors.
pub struct TrustCenterDeviceJournal<S> {
    /// Location of the current record (the state itself is not cached).
    current: Option<LocatedRecord>,
    /// `current` holds the result of a scan.
    scanned: bool,
    /// Start offsets of the two logical sectors.
    sectors: [u32; 2],
    /// The flash.
    storage: S,
}

/// Where a committed record is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocatedRecord {
    /// The record's generation.
    generation: u32,
    /// The logical sector (0/1) holding it.
    sector:     usize,
    /// The record slot in the sector.
    slot:       usize,
}

/// The sections of one record version's encoding, each present from the
/// version that added it on.
#[derive(Debug, Clone, Copy)]
struct Layout {
    /// The record version.
    version: u8,
}

/// Sequential byte sink of the snapshot encoder.
pub(crate) trait SnapshotSink {
    /// Append `bytes`; `Full` when the destination cannot hold them.
    fn put(&mut self, bytes: &[u8]) -> Result<(), TrustCenterStoreError>;
}

/// Byte source of the snapshot decoder: sequential reads plus one look-ahead
/// at an absolute position (the version-6 device-count high byte).
pub(crate) trait SnapshotSource {
    /// The next byte; `Corrupt` if none remains.
    fn byte(&mut self) -> Result<u8, TrustCenterStoreError> {
        let mut byte = [0_u8];
        self.take(&mut byte)?;
        let [value] = byte;
        Ok(value)
    }
    /// The byte at `index` counted from the current position, without
    /// consuming anything.
    fn byte_at(&mut self, index: usize) -> Result<u8, TrustCenterStoreError>;
    /// Bytes not consumed yet.
    fn remaining(&self) -> usize;
    /// Copy the next `out.len()` bytes; `Corrupt` if fewer remain.
    fn take(&mut self, out: &mut [u8]) -> Result<(), TrustCenterStoreError>;
}

/// [`SnapshotSink`] over a bounded byte slice.
pub(crate) struct SliceSink<'bytes> {
    /// Bytes written so far.
    len:    usize,
    /// The destination.
    output: &'bytes mut [u8],
}

/// [`SnapshotSource`] over a byte slice.
pub(crate) struct SliceSource<'bytes> {
    /// The bytes not consumed yet.
    bytes: &'bytes [u8],
}

impl NetworkKeyRotationPhase {
    /// The persisted code of the phase.
    const fn code(self) -> u8 {
        match self {
            Self::Distributing => 1,
            Self::Switching => 2,
            Self::Activating => 3,
            Self::WaitingForPropagation => 4,
        }
    }

    /// The phase of the persisted code `value`.
    const fn from_u8(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Distributing),
            2 => Some(Self::Switching),
            3 => Some(Self::Activating),
            4 => Some(Self::WaitingForPropagation),
            _ => None,
        }
    }
}

impl PersistentTrustCenterState {
    /// Allow `initiator_address` to ask for an application link key with
    /// `responder_address`.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Full`] when the allowlist is full,
    /// [`TrustCenterStoreError::Corrupt`] when the entry is invalid.
    #[inline]
    pub fn allow_application_key_request(
        &mut self,
        initiator_address: IeeeAddress,
        responder_address: IeeeAddress,
    ) -> Result<(), TrustCenterStoreError> {
        let entry = ApplicationKeyRequestEntry { initiator_address, responder_address };
        if !self.application_key_requests.contains(&entry) {
            self.application_key_requests.push(entry).map_err(|_full| TrustCenterStoreError::Full)?;
        }
        self.validate()
    }

    /// Whether `initiator_address` may ask for an application link key with
    /// `responder_address`.
    #[inline]
    #[must_use = "the allowlist is only queried"]
    pub fn application_key_request_allowed(
        &self,
        initiator_address: &IeeeAddress,
        responder_address: &IeeeAddress,
    ) -> bool {
        self.application_key_requests
            .iter()
            .any(|entry| entry.initiator_address == *initiator_address && entry.responder_address == *responder_address)
    }

    /// The directional application-key allowlist.
    #[inline]
    #[must_use = "the allowlist is only queried"]
    pub fn application_key_requests(&self) -> &[ApplicationKeyRequestEntry] { self.application_key_requests.as_slice() }

    /// Overwrite `self` with `other` element by element (no whole-state
    /// temporary, unlike `*self = other.clone()`).
    #[inline]
    pub fn copy_from(&mut self, other: &Self) {
        self.reset(other.extended_pan_id);
        self.pending_application_key = other.pending_application_key;
        self.rotation = other.rotation;
        // Same capacities: these never reach the capacity, past which
        // `extend` would panic.
        self.application_key_requests.extend(other.application_key_requests.iter().copied());
        self.devices.extend(other.devices.iter().copied());
        self.pending_unknown_removals.extend(other.pending_unknown_removals.iter().copied());
        #[cfg(feature = "global-aps-counter")]
        self.set_global_aps_limit_unchecked(other.global_aps_limit);
        #[cfg(feature = "ncp-capacity")]
        self.set_ezsp_hashed_link_key_root(other.ezsp_hashed_link_key_root);
    }

    /// Decode the current record version's encoding (by value; host and
    /// test convenience; embedded paths use [`Self::decode_into`]).
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Corrupt`] if `bytes` is not a valid
    /// encoding.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, TrustCenterStoreError> {
        let mut state = Self::new([0; 8]);
        state.decode_into(bytes)?;
        Ok(state)
    }

    /// Decode the allowlist of a record without the rotation trailer
    /// (version 1), which ends the body if present.
    fn decode_allowlist_only(
        &mut self,
        source: &mut impl SnapshotSource,
        rest: usize,
    ) -> Result<(), TrustCenterStoreError> {
        if rest == 0 {
            return Ok(());
        }
        let allow_count = usize::from(source.byte()?);
        if allow_count > MAX_APPLICATION_KEY_REQUESTS
            || allow_count.checked_mul(APPLICATION_KEY_REQUEST_ENTRY_LEN).and_then(|len| len.checked_add(1))
                != Some(rest)
        {
            return Err(TrustCenterStoreError::Corrupt);
        }
        self.decode_application_key_requests(source, allow_count)
    }

    /// Decode `count` allowlist entries.
    fn decode_application_key_requests(
        &mut self,
        source: &mut impl SnapshotSource,
        count: usize,
    ) -> Result<(), TrustCenterStoreError> {
        let mut entry = [0_u8; APPLICATION_KEY_REQUEST_ENTRY_LEN];
        for _ in 0..count {
            source.take(&mut entry)?;
            let mut initiator_address = [0_u8; 8];
            initiator_address.copy_from_slice(&entry[0..8]);
            let mut responder_address = [0_u8; 8];
            responder_address.copy_from_slice(&entry[8..16]);
            self.application_key_requests
                .push(ApplicationKeyRequestEntry { initiator_address, responder_address })
                .map_err(|_full| TrustCenterStoreError::Full)?;
        }
        Ok(())
    }

    /// Decode the current record version's encoding into `self` in place,
    /// without a whole-state temporary. On error `self` holds an
    /// unspecified (partially decoded) state.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Corrupt`] if `bytes` is not a valid
    /// encoding.
    #[inline]
    pub fn decode_into(&mut self, bytes: &[u8]) -> Result<(), TrustCenterStoreError> {
        self.decode_version_into(&mut SliceSource::new(bytes), Layout::CURRENT)
    }

    /// Decode an encoding of `layout`.
    #[cfg(test)]
    fn decode_layout(bytes: &[u8], layout: Layout) -> Result<Self, TrustCenterStoreError> {
        let mut state = Self::new([0; 8]);
        state.decode_version_into(&mut SliceSource::new(bytes), layout)?;
        Ok(state)
    }

    /// Decode a record of `version`'s layout into `self` in place; `None`
    /// for a version this build cannot read.
    pub(crate) fn decode_record_version_into(
        &mut self,
        version: u8,
        bytes: &[u8],
    ) -> Option<Result<(), TrustCenterStoreError>> {
        Some(self.decode_version_into(&mut SliceSource::new(bytes), Layout::of(version)?))
    }

    /// Decode the allowlist, the rotation trailer and (version 3 on) the
    /// removal intents: the `rest` body bytes after the device records.
    fn decode_rotation_sections(
        &mut self,
        source: &mut impl SnapshotSource,
        layout: Layout,
        rest: usize,
    ) -> Result<(), TrustCenterStoreError> {
        if rest == 0 {
            return Err(TrustCenterStoreError::Corrupt);
        }
        let allow_count = usize::from(source.byte()?);
        let removal_offset = allow_count
            .checked_mul(APPLICATION_KEY_REQUEST_ENTRY_LEN)
            .and_then(|len| len.checked_add(1 + ROTATION_TRAILER_LEN))
            .ok_or(TrustCenterStoreError::Corrupt)?;
        if allow_count > MAX_APPLICATION_KEY_REQUESTS
            || rest < removal_offset
            || (!layout.unknown_removals() && rest != removal_offset)
        {
            return Err(TrustCenterStoreError::Corrupt);
        }
        self.decode_application_key_requests(source, allow_count)?;
        let mut rotation = [0_u8; ROTATION_TRAILER_LEN];
        source.take(&mut rotation)?;
        self.rotation = decode_rotation(rotation)?;
        if layout.unknown_removals() {
            self.decode_unknown_removals(source, rest.saturating_sub(removal_offset))?;
        }
        Ok(())
    }

    /// Decode a snapshot of `version`'s layout from `source` (the streamed
    /// journal); `None` for a version this build cannot read.
    #[cfg(feature = "ncp-capacity")]
    pub(crate) fn decode_source_version_into(
        &mut self,
        version: u8,
        source: &mut impl SnapshotSource,
    ) -> Option<Result<(), TrustCenterStoreError>> {
        Some(self.decode_version_into(source, Layout::of(version)?))
    }

    /// Decode `remaining` bytes of removal intents: their count, then the
    /// intents.
    fn decode_unknown_removals(
        &mut self,
        source: &mut impl SnapshotSource,
        remaining: usize,
    ) -> Result<(), TrustCenterStoreError> {
        if remaining == 0 {
            return Err(TrustCenterStoreError::Corrupt);
        }
        let removal_count = usize::from(source.byte()?);
        if removal_count > MAX_PENDING_UNKNOWN_REMOVALS
            || removal_count
                .checked_mul(UNKNOWN_REMOVAL_ENTRY_LEN)
                .and_then(|len| len.checked_add(UNKNOWN_REMOVAL_HEADER_LEN))
                != Some(remaining)
        {
            return Err(TrustCenterStoreError::Corrupt);
        }
        let mut entry = [0_u8; UNKNOWN_REMOVAL_ENTRY_LEN];
        for _ in 0..removal_count {
            source.take(&mut entry)?;
            let mut parent_address = [0; 8];
            parent_address.copy_from_slice(&entry[0..8]);
            let mut device_address = [0; 8];
            device_address.copy_from_slice(&entry[8..16]);
            self.pending_unknown_removals
                .push(PendingUnknownRemoval { device_address, parent_address })
                .map_err(|_full| TrustCenterStoreError::Full)?;
        }
        Ok(())
    }

    /// Version 1: no rotation trailer.
    #[cfg(test)]
    fn decode_v1(bytes: &[u8]) -> Result<Self, TrustCenterStoreError> {
        Self::decode_layout(bytes, Layout { version: LEGACY_RECORD_VERSION })
    }

    /// Version 3: no router capability flag.
    #[cfg(test)]
    fn decode_v3(bytes: &[u8]) -> Result<Self, TrustCenterStoreError> {
        Self::decode_layout(bytes, Layout { version: UNKNOWN_REMOVAL_RECORD_VERSION })
    }

    /// Version 4: no global APS limit (migrated on the first global-mode
    /// start).
    #[cfg(all(test, feature = "global-aps-counter"))]
    fn decode_v4(bytes: &[u8]) -> Result<Self, TrustCenterStoreError> {
        Self::decode_layout(bytes, Layout { version: GLOBAL_APS_RECORD_VERSION_PREDECESSOR })
    }

    /// Decode into `self` in place: every field is overwritten, nothing of
    /// the previous contents survives a successful decode.
    fn decode_version_into(
        &mut self,
        source: &mut impl SnapshotSource,
        layout: Layout,
    ) -> Result<(), TrustCenterStoreError> {
        let body_len = source.remaining().checked_sub(layout.trailer_len()).ok_or(TrustCenterStoreError::Corrupt)?;
        let count_high = if layout.count_high() { source.byte_at(body_len)? } else { 0 };
        let mut header = [0_u8; STATE_HEADER_LEN];
        if body_len < STATE_HEADER_LEN {
            return Err(TrustCenterStoreError::Corrupt);
        }
        source.take(&mut header)?;
        let mut extended_pan_id = [0_u8; 8];
        extended_pan_id.copy_from_slice(&header[0..8]);
        let count = usize::from(u16::from_le_bytes([header[8], count_high]));
        let device_bytes_len = count
            .checked_mul(DEVICE_ENCODED_LEN)
            .and_then(|len| len.checked_add(STATE_HEADER_LEN))
            .ok_or(TrustCenterStoreError::Corrupt)?;
        if count > MAX_TRUST_CENTER_DEVICES || body_len < device_bytes_len {
            return Err(TrustCenterStoreError::Corrupt);
        }
        self.reset(extended_pan_id);
        self.pending_application_key = decode_pending_application_key(&header)?;
        let mut encoded = [0_u8; DEVICE_ENCODED_LEN];
        for _ in 0..count {
            source.take(&mut encoded)?;
            self.devices.push(decode_device(&encoded, layout)?).map_err(|_full| TrustCenterStoreError::Full)?;
        }
        // Body bytes after the device records.
        let rest = body_len.saturating_sub(device_bytes_len);
        if layout.rotation() {
            self.decode_rotation_sections(source, layout, rest)?;
        } else {
            self.decode_allowlist_only(source, rest)?;
        }
        let (global_aps_limit, hashed_root) = decode_trailer(source, layout)?;
        #[cfg(feature = "global-aps-counter")]
        self.set_global_aps_limit_unchecked(global_aps_limit);
        #[cfg(not(feature = "global-aps-counter"))]
        let _: u32 = global_aps_limit;
        #[cfg(feature = "ncp-capacity")]
        self.set_ezsp_hashed_link_key_root(hashed_root);
        #[cfg(not(feature = "ncp-capacity"))]
        let _: Option<[u8; 16]> = hashed_root;
        if source.remaining() != 0 {
            return Err(TrustCenterStoreError::Corrupt);
        }
        self.validate()
    }

    /// Withdraw the allowlist entry of `initiator_address` and
    /// `responder_address`; whether there was one.
    #[inline]
    pub fn deny_application_key_request(
        &mut self,
        initiator_address: &IeeeAddress,
        responder_address: &IeeeAddress,
    ) -> bool {
        let Some(index) = self.application_key_requests.iter().position(|entry| {
            entry.initiator_address == *initiator_address && entry.responder_address == *responder_address
        }) else {
            return false;
        };
        self.application_key_requests.swap_remove(index);
        true
    }

    /// The device `address`, if the Trust Center knows it.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn device(&self, address: &IeeeAddress) -> Option<&PersistentTrustCenterDevice> {
        self.devices.iter().find(|device| device.device.ieee_address == *address)
    }

    /// The device `address`, for changes, if the Trust Center knows it.
    #[inline]
    pub fn device_mut(&mut self, address: &IeeeAddress) -> Option<&mut PersistentTrustCenterDevice> {
        self.devices.iter_mut().find(|device| device.device.ieee_address == *address)
    }

    /// The Trust Center devices.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn devices(&self) -> &[PersistentTrustCenterDevice] { self.devices.as_slice() }

    /// The Trust Center devices, for changes.
    pub(crate) fn devices_mut(&mut self) -> &mut [PersistentTrustCenterDevice] { self.devices.as_mut_slice() }

    /// Encode in the current record version's layout.
    #[inline]
    pub fn encode(&self, output: &mut [u8; MAX_ENCODED_TRUST_CENTER_STATE_LEN]) -> usize {
        output.fill(0);
        let mut sink = SliceSink::new(output);
        // The bounded tables never encode past `MAX_ENCODED_...`.
        self.encode_into(&mut sink).unwrap_or_default()
    }

    /// Stream the encoding of `version` (the current one, or with
    /// `ncp-capacity` version 6, [`Self::record_version`]) into `sink`; the
    /// journals write [`Self::record_version`] (the streamed multi-slot
    /// journal encodes without a full-size buffer).
    pub(crate) fn encode_as(&self, sink: &mut impl SnapshotSink, version: u8) -> Result<usize, TrustCenterStoreError> {
        if version != RECORD_VERSION && version != self.record_version() {
            return Err(TrustCenterStoreError::Corrupt);
        }
        // Low byte here; version 6 appends the high byte (see the trailer
        // below).
        let [count_low, count_high, ..] = self.devices.len().to_le_bytes();
        let mut header = [0_u8; STATE_HEADER_LEN];
        header[0..8].copy_from_slice(&self.extended_pan_id);
        header[8] = count_low;
        if let Some(pending) = self.pending_application_key {
            header[9] = 1;
            header[10..18].copy_from_slice(&pending.initiator_address);
            header[18..26].copy_from_slice(&pending.responder_address);
            header[26..42].copy_from_slice(&pending.key);
            header[42] = u8::from(pending.delivered_to_initiator) | (u8::from(pending.delivered_to_responder) << 1_u32);
        }
        sink.put(&header)?;
        for stored in &self.devices {
            sink.put(&encode_device(stored))?;
        }
        sink.put(&[
            u8::try_from(self.application_key_requests.len()).map_err(|_overflow| TrustCenterStoreError::Full)?
        ])?;
        for entry in &self.application_key_requests {
            let mut encoded = [0_u8; APPLICATION_KEY_REQUEST_ENTRY_LEN];
            encoded[0..8].copy_from_slice(&entry.initiator_address);
            encoded[8..16].copy_from_slice(&entry.responder_address);
            sink.put(&encoded)?;
        }
        let rotation = self.rotation.map_or([0_u8; ROTATION_TRAILER_LEN], |active| {
            [active.phase.code(), active.target_sequence, update_method_code(active.method)]
        });
        sink.put(&rotation)?;
        sink.put(&[
            u8::try_from(self.pending_unknown_removals.len()).map_err(|_overflow| TrustCenterStoreError::Full)?
        ])?;
        for pending in &self.pending_unknown_removals {
            let mut encoded = [0_u8; UNKNOWN_REMOVAL_ENTRY_LEN];
            encoded[0..8].copy_from_slice(&pending.parent_address);
            encoded[8..16].copy_from_slice(&pending.device_address);
            sink.put(&encoded)?;
        }
        if Layout::CURRENT.count_high() {
            sink.put(&[count_high])?;
        }
        #[cfg(feature = "global-aps-counter")]
        sink.put(&self.global_aps_limit.to_le_bytes())?;
        #[cfg(feature = "ncp-capacity")]
        if version == RECORD_VERSION {
            let mut trailer = [0_u8; HASHED_ROOT_TRAILER_LEN];
            if let Some(root) = self.ezsp_hashed_link_key_root {
                trailer[0] = 1;
                trailer[1..].copy_from_slice(&root);
            }
            sink.put(&trailer)?;
        }
        Ok(self.encoded_len_as(version))
    }

    /// Stream the current record version's encoding into `sink`.
    pub(crate) fn encode_into(&self, sink: &mut impl SnapshotSink) -> Result<usize, TrustCenterStoreError> {
        self.encode_as(sink, RECORD_VERSION)
    }

    /// Encoded length of [`Self::encode`] for this state.
    #[inline]
    #[must_use = "the length is only computed"]
    pub const fn encoded_len(&self) -> usize { self.encoded_len_as(RECORD_VERSION) }

    /// Encoded length in the layout of `version` (the current one, or with
    /// `ncp-capacity` version 6).
    pub(crate) const fn encoded_len_as(&self, version: u8) -> usize {
        let omitted_root = if cfg!(feature = "ncp-capacity") && version == NCP_COUNT_HIGH_RECORD_VERSION {
            HASHED_ROOT_TRAILER_LEN
        } else {
            0
        };
        FIXED_ENCODED_LEN
            .saturating_add(self.devices.len().saturating_mul(DEVICE_ENCODED_LEN))
            .saturating_add(self.application_key_requests.len().saturating_mul(APPLICATION_KEY_REQUEST_ENTRY_LEN))
            .saturating_add(self.pending_unknown_removals.len().saturating_mul(UNKNOWN_REMOVAL_ENTRY_LEN))
            .saturating_sub(omitted_root)
    }

    /// The network the state belongs to.
    #[inline]
    #[must_use = "the state is only queried"]
    pub const fn extended_pan_id(&self) -> IeeeAddress { self.extended_pan_id }

    /// The EZSP hashed link-key root kept from a restore, if any.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    #[must_use = "the state is only queried"]
    pub const fn ezsp_hashed_link_key_root(&self) -> Option<[u8; 16]> { self.ezsp_hashed_link_key_root }

    /// Durable limit of the global outgoing APS counter (0 = none yet).
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    #[must_use = "the state is only queried"]
    pub const fn global_aps_limit(&self) -> u32 { self.global_aps_limit }

    /// Record that the router `address` was sent the new network key.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Corrupt`] if the device is unknown or no
    /// rotation is in progress.
    #[inline]
    pub fn mark_network_key_delivered(&mut self, address: &IeeeAddress) -> Result<(), TrustCenterStoreError> {
        let stored = self.device_mut(address).ok_or(TrustCenterStoreError::Corrupt)?;
        stored.new_network_key_delivered = true;
        self.validate()
    }

    /// Whether the state belongs to the network `extended_pan_id`.
    #[inline]
    #[must_use = "the state is only queried"]
    pub fn matches_network(&self, extended_pan_id: &IeeeAddress) -> bool { self.extended_pan_id == *extended_pan_id }

    /// Whether the state holds what record version 6 cannot (an EZSP
    /// hashed-TCLK root, an EZSP-hashed or unknown key).
    fn needs_hashed_root_layout(&self) -> bool {
        #[cfg(feature = "ncp-capacity")]
        if self.ezsp_hashed_link_key_root.is_some() {
            return true;
        }
        self.devices.iter().any(|stored| {
            matches!(stored.device.key_origin, TrustCenterKeyOrigin::EzspHashed | TrustCenterKeyOrigin::Unknown)
        })
    }

    /// The empty state of the network `extended_pan_id`.
    #[inline]
    #[must_use = "the state is only built"]
    pub const fn new(extended_pan_id: IeeeAddress) -> Self {
        Self {
            application_key_requests: Vec::new(),
            devices: Vec::new(),
            extended_pan_id,
            #[cfg(feature = "ncp-capacity")]
            ezsp_hashed_link_key_root: None,
            #[cfg(feature = "global-aps-counter")]
            global_aps_limit: 0,
            pending_application_key: None,
            pending_unknown_removals: Vec::new(),
            rotation: None,
        }
    }

    /// The application link key being handed out.
    #[inline]
    #[must_use = "the state is only queried"]
    pub const fn pending_application_key(&self) -> Option<PendingApplicationLinkKey> { self.pending_application_key }

    /// Removal intents for rejected devices.
    #[inline]
    #[must_use = "the state is only queried"]
    pub fn pending_unknown_removals(&self) -> &[PendingUnknownRemoval] { &self.pending_unknown_removals }

    /// The record version this state is written with. With `ncp-capacity`,
    /// version 7 only once the state holds what version 6 cannot (an EZSP
    /// hashed-TCLK root, an EZSP-hashed or unknown key); otherwise version
    /// 6, so firmware that predates version 7 keeps reading the table.
    pub(crate) fn record_version(&self) -> u8 {
        if cfg!(feature = "ncp-capacity") && !self.needs_hashed_root_layout() {
            NCP_COUNT_HIGH_RECORD_VERSION
        } else {
            RECORD_VERSION
        }
    }

    /// Forget the device `address`; whether it was known.
    #[inline]
    pub fn remove(&mut self, address: &IeeeAddress) -> bool {
        let Some(index) = self.devices.iter().position(|device| device.device.ieee_address == *address) else {
            return false;
        };
        self.devices.swap_remove(index);
        true
    }

    /// Withdraw every allowlist entry naming `address`; whether there was
    /// one.
    #[inline]
    pub fn remove_application_key_requests_for(&mut self, address: &IeeeAddress) -> bool {
        let mut changed = false;
        let mut index = 0;
        while let Some(entry) = self.application_key_requests.get(index) {
            if entry.initiator_address == *address || entry.responder_address == *address {
                self.application_key_requests.swap_remove(index);
                changed = true;
            } else {
                index = index.saturating_add(1);
            }
        }
        changed
    }

    /// Withdraw the removal intent of `address`; whether there was one.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(
            clippy::trivially_copy_pass_by_ref,
            reason = "trust_center_runtime passes the address by reference; taking it by value belongs to the \
                      integration step (an 8-byte address is no trivial copy for 32-bit targets)"
        )
    )]
    pub(crate) fn remove_unknown_removal(&mut self, address: &IeeeAddress) -> bool {
        let Some(index) = self.pending_unknown_removals.iter().position(|pending| pending.device_address == *address)
        else {
            return false;
        };
        self.pending_unknown_removals.swap_remove(index);
        true
    }

    /// Reset `self` in place to the empty state of `extended_pan_id`.
    #[inline]
    pub fn reset(&mut self, extended_pan_id: IeeeAddress) {
        self.extended_pan_id = extended_pan_id;
        self.pending_application_key = None;
        self.rotation = None;
        self.application_key_requests.clear();
        self.devices.clear();
        self.pending_unknown_removals.clear();
        #[cfg(feature = "global-aps-counter")]
        self.set_global_aps_limit_unchecked(0);
        #[cfg(feature = "ncp-capacity")]
        self.set_ezsp_hashed_link_key_root(None);
    }

    /// The network key rotation in progress.
    #[inline]
    #[must_use = "the state is only queried"]
    pub const fn rotation(&self) -> Option<NetworkKeyRotation> { self.rotation }

    /// Keep (or forget) the EZSP hashed link-key root.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    pub const fn set_ezsp_hashed_link_key_root(&mut self, root: Option<[u8; 16]>) {
        self.ezsp_hashed_link_key_root = root;
    }

    /// Record a new durable global APS limit; it never moves backwards.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub const fn set_global_aps_limit(&mut self, limit: u32) -> bool {
        if limit < self.global_aps_limit {
            return false;
        }
        self.global_aps_limit = limit;
        true
    }

    /// Set the global APS limit as decoded, copied or reset.
    #[cfg(feature = "global-aps-counter")]
    const fn set_global_aps_limit_unchecked(&mut self, limit: u32) { self.global_aps_limit = limit; }

    /// Start (or end, with `None`) handing out an application link key.
    #[inline]
    pub const fn set_pending_application_key(&mut self, pending: Option<PendingApplicationLinkKey>) {
        self.pending_application_key = pending;
    }

    /// Start, advance or end (with `None`) a network key rotation; ending
    /// it clears every device's delivery mark.
    #[inline]
    pub fn set_rotation(&mut self, rotation: Option<NetworkKeyRotation>) {
        self.rotation = rotation;
        if rotation.is_none() {
            for stored in &mut self.devices {
                stored.new_network_key_delivered = false;
            }
        }
    }

    /// Record (or refresh) the removal intent of the rejected device of
    /// `pending`.
    pub(crate) fn stage_unknown_removal(
        &mut self,
        pending: PendingUnknownRemoval,
    ) -> Result<(), TrustCenterStoreError> {
        if pending.parent_address == [0; 8]
            || pending.parent_address == [0xFF; 8]
            || pending.device_address == [0; 8]
            || pending.device_address == [0xFF; 8]
            || self.device(&pending.device_address).is_some()
        {
            return Err(TrustCenterStoreError::Corrupt);
        }
        if let Some(existing) =
            self.pending_unknown_removals.iter_mut().find(|existing| existing.device_address == pending.device_address)
        {
            *existing = pending;
        } else {
            self.pending_unknown_removals.push(pending).map_err(|_full| TrustCenterStoreError::Full)?;
        }
        Ok(())
    }

    /// Add the device of `device`, or replace its entry.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Full`] when the table is full,
    /// [`TrustCenterStoreError::Corrupt`] when the result is invalid.
    #[inline]
    pub fn upsert(&mut self, device: PersistentTrustCenterDevice) -> Result<(), TrustCenterStoreError> {
        if let Some(existing) = self.device_mut(&device.device.ieee_address) {
            *existing = device;
        } else {
            self.devices.push(device).map_err(|_full| TrustCenterStoreError::Full)?;
        }
        self.validate()
    }

    /// Check every invariant of the state.
    ///
    /// # Errors
    ///
    /// [`TrustCenterStoreError::Corrupt`] if one does not hold.
    #[inline]
    pub fn validate(&self) -> Result<(), TrustCenterStoreError> {
        if self.extended_pan_id == [0_u8; 8] || self.extended_pan_id == [0xFF_u8; 8] {
            return Err(TrustCenterStoreError::Corrupt);
        }
        let mut removals = self.pending_unknown_removals.as_slice();
        while let Some((pending, later)) = removals.split_first() {
            if pending.parent_address == [0; 8]
                || pending.parent_address == [0xFF; 8]
                || pending.device_address == [0; 8]
                || pending.device_address == [0xFF; 8]
                || self.device(&pending.device_address).is_some()
                || later.iter().any(|other| other.device_address == pending.device_address)
            {
                return Err(TrustCenterStoreError::Corrupt);
            }
            removals = later;
        }
        if self.pending_application_key.is_some_and(|pending| {
            pending.initiator_address == [0_u8; 8]
                || pending.initiator_address == [0xFF_u8; 8]
                || pending.responder_address == [0_u8; 8]
                || pending.responder_address == [0xFF_u8; 8]
                || pending.initiator_address == pending.responder_address
                || self.device(&pending.initiator_address).is_none()
                || self.device(&pending.responder_address).is_none()
        }) {
            return Err(TrustCenterStoreError::Corrupt);
        }
        if self.rotation.is_none() && self.devices.iter().any(|stored| stored.new_network_key_delivered) {
            return Err(TrustCenterStoreError::Corrupt);
        }
        let mut requests = self.application_key_requests.as_slice();
        while let Some((entry, later)) = requests.split_first() {
            if entry.initiator_address == [0_u8; 8]
                || entry.initiator_address == [0xFF_u8; 8]
                || entry.responder_address == [0_u8; 8]
                || entry.responder_address == [0xFF_u8; 8]
                || entry.initiator_address == entry.responder_address
                || later.contains(entry)
            {
                return Err(TrustCenterStoreError::Corrupt);
            }
            requests = later;
        }
        let mut devices = self.devices.as_slice();
        while let Some((stored, later)) = devices.split_first() {
            if !device_is_valid(stored)
                || later.iter().any(|other| other.device.ieee_address == stored.device.ieee_address)
            {
                return Err(TrustCenterStoreError::Corrupt);
            }
            devices = later;
        }
        Ok(())
    }

    /// [`Self::new`] directly into caller-provided storage (no whole-state
    /// temporary on the stack).
    ///
    /// # Safety
    /// `slot` must point to valid, properly aligned, uninitialized storage for
    /// `Self`.
    #[inline]
    pub unsafe fn write_into(slot: *mut Self, extended_pan_id: IeeeAddress) {
        // Every field is written below; a new field must be added there (the
        // test `in_place_construction_copy_reset_and_decode_match_the_by_value_forms`
        // names them all).
        macro_rules! write_field {
            ($field:ident, $value:expr) => {{
                // SAFETY: the caller guarantees that `slot` is valid and
                // aligned, so is the place of each of its fields.
                let field = unsafe { &raw mut (*slot).$field };
                // SAFETY: `field` is valid and aligned for a write of its type.
                unsafe { field.write($value) }
            }};
        }
        write_field!(application_key_requests, Vec::new());
        write_field!(devices, Vec::new());
        write_field!(extended_pan_id, extended_pan_id);
        #[cfg(feature = "ncp-capacity")]
        write_field!(ezsp_hashed_link_key_root, None);
        #[cfg(feature = "global-aps-counter")]
        write_field!(global_aps_limit, 0);
        write_field!(pending_application_key, None);
        write_field!(pending_unknown_removals, Vec::new());
        write_field!(rotation, None);
    }
}

impl RamTrustCenterDeviceStore {
    /// An empty store.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn new() -> Self { Self { state: None } }
}

impl TrustCenterDeviceStore for RamTrustCenterDeviceStore {
    #[inline]
    fn clear(&mut self) -> Result<(), TrustCenterStoreError> {
        self.state = None;
        Ok(())
    }

    #[inline]
    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError> { self.store(state) }

    #[inline]
    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, TrustCenterStoreError> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    #[inline]
    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, TrustCenterStoreError> {
        let Some(stored) = self.state.as_ref() else {
            return Ok(false);
        };
        state.copy_from(stored);
        Ok(true)
    }

    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, TrustCenterStoreError> { Ok(false) }

    #[inline]
    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError> {
        state.validate()?;
        self.state = Some(state.clone());
        Ok(())
    }

    #[inline]
    fn wants_compaction(&self) -> bool { false }
}

impl<S: NorFlash> TrustCenterDeviceJournal<S> {
    /// Remember the outcome of a record write at `located`: the new current
    /// record, or a rescan on the next access.
    const fn cache_result(&mut self, stored: bool, located: LocatedRecord) {
        if stored {
            self.current = Some(located);
        } else {
            self.current = None;
            self.scanned = false;
        }
    }

    /// The current record for a store. Without a prior [`Self::load_into`]
    /// scan, the newest committed record by framing and CRC: its generation
    /// is at least that of the newest decodable one, so the next record is
    /// still ordered after every survivor.
    fn current(&mut self) -> Result<Option<LocatedRecord>, TrustCenterStoreError> {
        if !self.geometry_ok() {
            return Err(TrustCenterStoreError::Hardware);
        }
        if !self.scanned {
            self.current = self.newest_framed(None)?;
            self.scanned = true;
        }
        Ok(self.current)
    }

    /// Decode the record at `located` into `state`; `false` if it no longer
    /// decodes.
    fn decode_at(
        &mut self,
        located: LocatedRecord,
        state: &mut PersistentTrustCenterState,
    ) -> Result<bool, TrustCenterStoreError> {
        let mut record = [0_u8; TRUST_CENTER_JOURNAL_SLOT_SIZE];
        self.read_slot(located.sector, located.slot, &mut record)?;
        Ok(Self::decode_record_into(&record, state) == Some(located.generation))
    }

    /// Validate and decode one record into `state` in place; its generation,
    /// or `None` (with `state` unspecified) if it is not a complete,
    /// committed, decodable record.
    pub(crate) fn decode_record_into(
        record: &[u8; TRUST_CENTER_JOURNAL_SLOT_SIZE],
        state: &mut PersistentTrustCenterState,
    ) -> Option<u32> {
        let generation = Self::frame_record(record)?;
        let encoded_len = usize::from(u16::from_le_bytes([record[5], record[6]]));
        let encoded = record.get(RECORD_ENCODED_OFFSET..)?.get(..encoded_len)?;
        state.decode_record_version_into(record[4], encoded)?.ok()?;
        Some(generation)
    }

    /// The first slot of `sector` that is erased throughout.
    fn first_erased_slot(&mut self, sector: usize) -> Result<Option<usize>, TrustCenterStoreError> {
        let mut chunk = [0_u8; RECORD_READBACK];
        'slots: for slot in 0..TRUST_CENTER_JOURNAL_SLOTS_PER_SECTOR {
            let base = self.slot_address(sector, slot)?;
            for offset in (0..TRUST_CENTER_JOURNAL_SLOT_SIZE).step_by(RECORD_READBACK) {
                self.storage
                    .read(offset_address(base, offset)?, &mut chunk)
                    .map_err(|_flash| TrustCenterStoreError::Hardware)?;
                if chunk.iter().any(|byte| *byte != 0xFF) {
                    continue 'slots;
                }
            }
            return Ok(Some(slot));
        }
        Ok(None)
    }

    /// Generation of a committed record whose framing (magic, known version,
    /// commit marker, length) and CRC are valid, without decoding the state.
    pub(crate) fn frame_record(record: &[u8; TRUST_CENTER_JOURNAL_SLOT_SIZE]) -> Option<u32> {
        if record[0..4] != RECORD_MAGIC
            || Layout::of(record[4]).is_none()
            || record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4] != RECORD_COMMIT
        {
            return None;
        }
        let encoded_len = usize::from(u16::from_le_bytes([record[5], record[6]]));
        if encoded_len > MAX_ENCODED_TRUST_CENTER_STATE_LEN || encoded_len > RECORD_ENCODED_CAPACITY {
            return None;
        }
        let expected_crc = u32::from_le_bytes([
            record[RECORD_CRC_OFFSET],
            record[RECORD_CRC_OFFSET + 1],
            record[RECORD_CRC_OFFSET + 2],
            record[RECORD_CRC_OFFSET + 3],
        ]);
        if crc32(&record[..RECORD_CRC_OFFSET]) != expected_crc {
            return None;
        }
        Some(u32::from_le_bytes([record[8], record[9], record[10], record[11]]))
    }

    /// Whether the two logical sectors fit the flash and its program, read
    /// and erase units.
    fn geometry_ok(&self) -> bool {
        let [first, second] = self.sectors;
        u32::try_from(TRUST_CENTER_JOURNAL_SECTOR_SIZE).is_ok_and(|sector_len| first.abs_diff(second) >= sector_len)
            && first != second
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && TRUST_CENTER_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
            && RECORD_READBACK.is_multiple_of(S::READ_SIZE)
            && TRUST_CENTER_JOURNAL_SLOT_SIZE.is_multiple_of(S::WRITE_SIZE)
            && TRUST_CENTER_JOURNAL_SECTOR_SIZE.is_multiple_of(S::ERASE_SIZE)
            && RECORD_PREFIX_LEN.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && self.sectors.iter().all(|sector| {
                usize::try_from(*sector).is_ok_and(|start| {
                    start.is_multiple_of(S::ERASE_SIZE)
                        && start
                            .checked_add(TRUST_CENTER_JOURNAL_SECTOR_SIZE)
                            .is_some_and(|end| end <= self.storage.capacity())
                })
            })
    }

    /// The journal's flash.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// A journal on the two logical sectors at `first_sector` and
    /// `second_sector` of `storage`.
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        Self { current: None, scanned: false, sectors: [first_sector, second_sector], storage }
    }

    /// Newest committed record by framing and CRC only (no decode), with a
    /// generation below `below` when given.
    fn newest_framed(&mut self, below: Option<u32>) -> Result<Option<LocatedRecord>, TrustCenterStoreError> {
        let mut newest: Option<LocatedRecord> = None;
        let mut record = [0_u8; TRUST_CENTER_JOURNAL_SLOT_SIZE];
        for sector in 0..2 {
            for slot in 0..TRUST_CENTER_JOURNAL_SLOTS_PER_SECTOR {
                self.read_slot(sector, slot, &mut record)?;
                let Some(generation) = Self::frame_record(&record) else {
                    continue;
                };
                if below.is_none_or(|bound| generation < bound)
                    && newest.is_none_or(|current| generation > current.generation)
                {
                    newest = Some(LocatedRecord { generation, sector, slot });
                }
            }
        }
        Ok(newest)
    }

    /// Read slot `slot` of `sector` into `output`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        output: &mut [u8; TRUST_CENTER_JOURNAL_SLOT_SIZE],
    ) -> Result<(), TrustCenterStoreError> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, output).map_err(|_flash| TrustCenterStoreError::Hardware)
    }

    /// Flash address of slot `slot` of `sector`.
    fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, TrustCenterStoreError> {
        let start = self.sectors.get(sector).copied().ok_or(TrustCenterStoreError::Hardware)?;
        offset_address(start, slot.checked_mul(TRUST_CENTER_JOURNAL_SLOT_SIZE).ok_or(TrustCenterStoreError::Hardware)?)
    }

    /// The journal's flash.
    #[inline]
    pub const fn storage(&self) -> &S { &self.storage }

    /// Write `state` as `generation` into slot `slot` of the freshly erased
    /// `sector`.
    fn write_erased_sector(
        &mut self,
        sector: usize,
        generation: u32,
        state: &PersistentTrustCenterState,
    ) -> Result<(), TrustCenterStoreError> {
        let start = self.slot_address(sector, 0)?;
        let end = offset_address(start, TRUST_CENTER_JOURNAL_SECTOR_SIZE)?;
        self.storage.erase(start, end).map_err(|_flash| TrustCenterStoreError::Hardware)?;
        self.write_record(sector, 0, generation, state)
    }

    /// Write and verify `state` as `generation` into slot `slot` of
    /// `sector`: the record's prefix first, then its commit marker.
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        state: &PersistentTrustCenterState,
    ) -> Result<(), TrustCenterStoreError> {
        state.validate()?;
        let mut record = [0xFF_u8; TRUST_CENTER_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        let version = state.record_version();
        record[4] = version;
        // Encode in place: the bytes after the encoding stay erased.
        let encoded_len =
            state.encode_as(&mut SliceSink::new(&mut record[RECORD_ENCODED_OFFSET..RECORD_CRC_OFFSET]), version)?;
        record[5..7].copy_from_slice(
            &u16::try_from(encoded_len).map_err(|_overflow| TrustCenterStoreError::Full)?.to_le_bytes(),
        );
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        let crc = crc32(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let address = self.slot_address(sector, slot)?;
        self.storage.write(address, &record[..RECORD_PREFIX_LEN]).map_err(|_flash| TrustCenterStoreError::Hardware)?;
        // TLSR8258 can only program from SRAM; stage the marker on the stack.
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, RECORD_COMMIT_OFFSET)?,
                &record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4],
            )
            .map_err(|_flash| TrustCenterStoreError::Hardware)?;

        // Byte-compare the whole programmed slot with the record: identical
        // bytes decode to the identical state.
        let mut chunk = [0_u8; RECORD_READBACK];
        for (index, expected) in record.as_chunks::<RECORD_READBACK>().0.iter().enumerate() {
            let offset = index.checked_mul(RECORD_READBACK).ok_or(TrustCenterStoreError::Hardware)?;
            self.storage
                .read(offset_address(address, offset)?, &mut chunk)
                .map_err(|_flash| TrustCenterStoreError::Hardware)?;
            if chunk != *expected {
                return Err(TrustCenterStoreError::Hardware);
            }
        }
        Ok(())
    }
}

impl<S: NorFlash> TrustCenterDeviceStore for TrustCenterDeviceJournal<S> {
    #[inline]
    fn clear(&mut self) -> Result<(), TrustCenterStoreError> {
        if !self.geometry_ok() {
            return Err(TrustCenterStoreError::Hardware);
        }
        for sector in self.sectors {
            self.storage
                .erase(sector, offset_address(sector, TRUST_CENTER_JOURNAL_SECTOR_SIZE)?)
                .map_err(|_flash| TrustCenterStoreError::Hardware)?;
        }
        self.current = None;
        self.scanned = true;
        Ok(())
    }

    #[inline]
    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError> { self.store(state) }

    #[inline]
    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, TrustCenterStoreError> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    #[inline]
    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, TrustCenterStoreError> {
        if !self.geometry_ok() {
            return Err(TrustCenterStoreError::Hardware);
        }
        if self.scanned {
            let Some(located) = self.current else {
                return Ok(false);
            };
            if self.decode_at(located, state)? {
                return Ok(true);
            }
            // The flash changed under the cache: rescan on the next call.
            self.current = None;
            self.scanned = false;
            return Err(TrustCenterStoreError::Corrupt);
        }
        // Newest decodable record: candidates newest first, `state` is the
        // decode scratch.
        let mut below = None;
        loop {
            let Some(located) = self.newest_framed(below)? else {
                self.current = None;
                self.scanned = true;
                return Ok(false);
            };
            if self.decode_at(located, state)? {
                self.current = Some(located);
                self.scanned = true;
                return Ok(true);
            }
            below = Some(located.generation);
        }
    }

    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, TrustCenterStoreError> { Ok(false) }

    #[inline]
    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), TrustCenterStoreError> {
        // Refuse before any erase: a state larger than one slot (possible only
        // with `ncp-capacity`) belongs in the streamed journal.
        if state.encoded_len() > RECORD_ENCODED_CAPACITY {
            return Err(TrustCenterStoreError::Full);
        }
        let current = self.current()?;
        let generation = match current {
            Some(located) => located.generation.checked_add(1).ok_or(TrustCenterStoreError::GenerationExhausted)?,
            None => 0,
        };

        if let Some(located) = current {
            if let Some(slot) = self.first_erased_slot(located.sector)? {
                let result = self.write_record(located.sector, slot, generation, state);
                self.cache_result(result.is_ok(), LocatedRecord { generation, sector: located.sector, slot });
                return result;
            }
            let target = other_sector(located.sector);
            let result = self.write_erased_sector(target, generation, state);
            self.cache_result(result.is_ok(), LocatedRecord { generation, sector: target, slot: 0 });
            return result;
        }

        let result = self.write_erased_sector(0, generation, state);
        self.cache_result(result.is_ok(), LocatedRecord { generation, sector: 0, slot: 0 });
        result
    }

    #[inline]
    fn wants_compaction(&self) -> bool { false }
}

impl Layout {
    /// The layout this build writes.
    const CURRENT: Self = Self { version: RECORD_VERSION };

    /// Version 6: high byte of the device count before the APS limit.
    const fn count_high(self) -> bool { self.version >= NCP_COUNT_HIGH_RECORD_VERSION }

    /// Version 5: durable global outgoing APS limit.
    const fn global_limit(self) -> bool { self.version >= GLOBAL_APS_RECORD_VERSION }

    /// Version 7: EZSP hashed link-key root after the global limit.
    const fn hashed_root(self) -> bool { self.version >= HASHED_ROOT_RECORD_VERSION }

    /// The layout of record `version`; `None` for one this build cannot
    /// read (none newer than the one it writes).
    const fn of(version: u8) -> Option<Self> {
        if version >= LEGACY_RECORD_VERSION && version <= RECORD_VERSION { Some(Self { version }) } else { None }
    }

    /// Version 2: application-key allowlist count is mandatory, followed by
    /// the network-key rotation trailer.
    const fn rotation(self) -> bool { self.version >= ROTATION_RECORD_VERSION }

    /// Version 4: router capability flag in each device record.
    const fn router_capability(self) -> bool { self.version >= GLOBAL_APS_RECORD_VERSION_PREDECESSOR }

    /// Bytes of the trailer sections after the body.
    const fn trailer_len(self) -> usize {
        if self.hashed_root() {
            COUNT_HIGH_LEN + GLOBAL_APS_LIMIT_LEN + HASHED_ROOT_TRAILER_LEN
        } else if self.count_high() {
            COUNT_HIGH_LEN + GLOBAL_APS_LIMIT_LEN
        } else if self.global_limit() {
            GLOBAL_APS_LIMIT_LEN
        } else {
            0
        }
    }

    /// Version 3: parent-directed removal intents for unknown devices.
    const fn unknown_removals(self) -> bool { self.version >= UNKNOWN_REMOVAL_RECORD_VERSION }
}

impl<'bytes> SliceSink<'bytes> {
    /// A sink writing `output` from its start.
    pub(crate) const fn new(output: &'bytes mut [u8]) -> Self { Self { len: 0, output } }
}

impl SnapshotSink for SliceSink<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), TrustCenterStoreError> {
        let end = self.len.checked_add(bytes.len()).ok_or(TrustCenterStoreError::Full)?;
        self.output.get_mut(self.len..end).ok_or(TrustCenterStoreError::Full)?.copy_from_slice(bytes);
        self.len = end;
        Ok(())
    }
}

impl<'bytes> SliceSource<'bytes> {
    /// A source reading `bytes` from their start.
    pub(crate) const fn new(bytes: &'bytes [u8]) -> Self { Self { bytes } }
}

impl SnapshotSource for SliceSource<'_> {
    fn byte(&mut self) -> Result<u8, TrustCenterStoreError> {
        let (first, rest) = self.bytes.split_first().ok_or(TrustCenterStoreError::Corrupt)?;
        self.bytes = rest;
        Ok(*first)
    }

    fn byte_at(&mut self, index: usize) -> Result<u8, TrustCenterStoreError> {
        self.bytes.get(index).copied().ok_or(TrustCenterStoreError::Corrupt)
    }

    fn remaining(&self) -> usize { self.bytes.len() }

    fn take(&mut self, out: &mut [u8]) -> Result<(), TrustCenterStoreError> {
        let (head, tail) = self.bytes.split_at_checked(out.len()).ok_or(TrustCenterStoreError::Corrupt)?;
        out.copy_from_slice(head);
        self.bytes = tail;
        Ok(())
    }
}

/// Key attribute codes of a device record.
const fn decode_attributes(value: u8) -> Result<TrustCenterKeyAttributes, TrustCenterStoreError> {
    match value {
        0 => Ok(TrustCenterKeyAttributes::Provisional),
        1 => Ok(TrustCenterKeyAttributes::Unverified),
        2 => Ok(TrustCenterKeyAttributes::Verified),
        _ => Err(TrustCenterStoreError::Corrupt),
    }
}

/// Decode one device record of `layout`.
fn decode_device(
    encoded: &[u8; DEVICE_ENCODED_LEN],
    layout: Layout,
) -> Result<PersistentTrustCenterDevice, TrustCenterStoreError> {
    let mut ieee_address = [0_u8; 8];
    ieee_address.copy_from_slice(&encoded[0..8]);
    let mut parent_address = [0_u8; 8];
    parent_address.copy_from_slice(&encoded[8..16]);
    let mut link_key = [0_u8; 16];
    link_key.copy_from_slice(&encoded[18..34]);
    let key_origin = decode_origin(encoded[34])?;
    let key_attributes = decode_attributes(encoded[35])?;
    let flags = encoded[37];
    let allowed_flags = if layout.router_capability() {
        0xFF
    } else if layout.rotation() {
        0x7F
    } else {
        0x3F
    };
    if flags & !allowed_flags != 0 || (flags & 0x20 != 0 && flags & 0x02 == 0) {
        return Err(TrustCenterStoreError::Corrupt);
    }
    let pending_link_key = if flags & 0x02 != 0 {
        let mut key = [0_u8; 16];
        key.copy_from_slice(&encoded[50..66]);
        Some(PendingTrustCenterLinkKey {
            key,
            outgoing_frame_counter: u32::from_le_bytes([encoded[66], encoded[67], encoded[68], encoded[69]]),
            outgoing_frame_counter_limit: u32::from_le_bytes([encoded[70], encoded[71], encoded[72], encoded[73]]),
            transported: flags & 0x20 != 0,
        })
    } else {
        if encoded[50..74].iter().any(|byte| *byte != 0) {
            return Err(TrustCenterStoreError::Corrupt);
        }
        None
    };
    let is_router = if layout.router_capability() && flags & 0x80 != 0 {
        Some(encoded[74] & 0x40 != 0)
    } else {
        if encoded[74] & 0x40 != 0 {
            return Err(TrustCenterStoreError::Corrupt);
        }
        None
    };
    let status = encoded[74] & !0x40;
    let confirm_key_pending = if flags & 0x08 != 0 {
        Some(status)
    } else {
        if status != 0 {
            return Err(TrustCenterStoreError::Corrupt);
        }
        None
    };
    Ok(PersistentTrustCenterDevice {
        confirm_key_pending,
        device: TrustCenterDevice {
            ieee_address,
            parent_address,
            short_address: ShortAddress::new(u16::from_le_bytes([encoded[16], encoded[17]])),
            link_key,
            key_origin,
            key_attributes,
            join_timeout_remaining_secs: encoded[36],
            active: true,
        },
        incoming_frame_counter: u32::from_le_bytes([encoded[46], encoded[47], encoded[48], encoded[49]]),
        incoming_frame_counter_valid: flags & 0x01 != 0,
        is_router,
        network_key_pending: flags & 0x04 != 0,
        new_network_key_delivered: layout.rotation() && flags & 0x40 != 0,
        outgoing_frame_counter: u32::from_le_bytes([encoded[38], encoded[39], encoded[40], encoded[41]]),
        outgoing_frame_counter_limit: u32::from_le_bytes([encoded[42], encoded[43], encoded[44], encoded[45]]),
        pending_link_key,
        removal_pending: flags & 0x10 != 0,
    })
}

/// Key origin codes of a device record. 4 and 5 (EZSP-hashed, unknown)
/// appear only once a device of a restored `EmberZNet` network or one
/// admitted by a secured rejoin exists; earlier firmware reads such a
/// snapshot as corrupt.
const fn decode_origin(value: u8) -> Result<TrustCenterKeyOrigin, TrustCenterStoreError> {
    match value {
        0 => Ok(TrustCenterKeyOrigin::DefaultGlobal),
        1 => Ok(TrustCenterKeyOrigin::InstallCode),
        2 => Ok(TrustCenterKeyOrigin::ApplicationProvisioned),
        3 => Ok(TrustCenterKeyOrigin::GeneratedUnique),
        4 => Ok(TrustCenterKeyOrigin::EzspHashed),
        5 => Ok(TrustCenterKeyOrigin::Unknown),
        _ => Err(TrustCenterStoreError::Corrupt),
    }
}

/// The pending application link key of a state header.
fn decode_pending_application_key(
    header: &[u8; STATE_HEADER_LEN],
) -> Result<Option<PendingApplicationLinkKey>, TrustCenterStoreError> {
    match header[9] {
        0 => {
            if header[10..43].iter().any(|byte| *byte != 0) {
                return Err(TrustCenterStoreError::Corrupt);
            }
            Ok(None)
        },
        1 => {
            if header[42] & !0x03 != 0 {
                return Err(TrustCenterStoreError::Corrupt);
            }
            let mut initiator_address = [0_u8; 8];
            initiator_address.copy_from_slice(&header[10..18]);
            let mut responder_address = [0_u8; 8];
            responder_address.copy_from_slice(&header[18..26]);
            let mut key = [0_u8; 16];
            key.copy_from_slice(&header[26..42]);
            Ok(Some(PendingApplicationLinkKey {
                delivered_to_initiator: header[42] & 0x01 != 0,
                delivered_to_responder: header[42] & 0x02 != 0,
                initiator_address,
                key,
                responder_address,
            }))
        },
        _ => Err(TrustCenterStoreError::Corrupt),
    }
}

/// The network key rotation of a rotation trailer.
fn decode_rotation(rotation: [u8; ROTATION_TRAILER_LEN]) -> Result<Option<NetworkKeyRotation>, TrustCenterStoreError> {
    match rotation {
        [0, 0, 0] => Ok(None),
        [0, _, _] => Err(TrustCenterStoreError::Corrupt),
        [phase, target_sequence, method] => Ok(Some(NetworkKeyRotation {
            method: NetworkKeyUpdateMethod::from_u8(method).ok_or(TrustCenterStoreError::Corrupt)?,
            phase: NetworkKeyRotationPhase::from_u8(phase).ok_or(TrustCenterStoreError::Corrupt)?,
            target_sequence,
        })),
    }
}

/// The trailer sections of `layout` after the body: the count high byte
/// (already applied, peeked before the devices), the global APS limit (0
/// when absent) and the hashed link-key root.
fn decode_trailer(
    source: &mut impl SnapshotSource,
    layout: Layout,
) -> Result<(u32, Option<[u8; 16]>), TrustCenterStoreError> {
    if layout.count_high() {
        source.byte()?;
    }
    let global_aps_limit = if layout.global_limit() {
        let mut limit = [0_u8; GLOBAL_APS_LIMIT_LEN];
        source.take(&mut limit)?;
        u32::from_le_bytes(limit)
    } else {
        0
    };
    let hashed_root = if layout.hashed_root() {
        let mut trailer = [0_u8; HASHED_ROOT_TRAILER_LEN];
        source.take(&mut trailer)?;
        let [present, root @ ..] = trailer;
        match present {
            0 if root == [0; 16] => None,
            1 => Some(root),
            _ => return Err(TrustCenterStoreError::Corrupt),
        }
    } else {
        None
    };
    Ok((global_aps_limit, hashed_root))
}

/// Whether one device entry holds its invariants.
fn device_is_valid(stored: &PersistentTrustCenterDevice) -> bool {
    let device = stored.device;
    let provisioned = device.parent_address == [0_u8; 8] && device.short_address == ShortAddress::new(0xFFFF);
    let joined = device.parent_address != [0_u8; 8]
        && device.parent_address != [0xFF_u8; 8]
        && device.short_address.get() <= 0xFFF7;
    device.active
        && device.ieee_address != [0_u8; 8]
        && device.ieee_address != [0xFF_u8; 8]
        && stored.outgoing_frame_counter < stored.outgoing_frame_counter_limit
        && stored
            .pending_link_key
            .is_none_or(|pending| pending.outgoing_frame_counter < pending.outgoing_frame_counter_limit)
        && stored.confirm_key_pending.is_none_or(|status| status == 0x00 || status == 0xAD)
        && (provisioned || joined)
}

/// Key attribute codes of a device record.
const fn encode_attributes(attributes: TrustCenterKeyAttributes) -> u8 {
    match attributes {
        TrustCenterKeyAttributes::Provisional => 0,
        TrustCenterKeyAttributes::Unverified => 1,
        TrustCenterKeyAttributes::Verified => 2,
    }
}

/// Encode one device record.
fn encode_device(stored: &PersistentTrustCenterDevice) -> [u8; DEVICE_ENCODED_LEN] {
    let mut output = [0_u8; DEVICE_ENCODED_LEN];
    let device = stored.device;
    output[0..8].copy_from_slice(&device.ieee_address);
    output[8..16].copy_from_slice(&device.parent_address);
    output[16..18].copy_from_slice(&device.short_address.get().to_le_bytes());
    output[18..34].copy_from_slice(&device.link_key);
    output[34] = encode_origin(device.key_origin);
    output[35] = encode_attributes(device.key_attributes);
    output[36] = device.join_timeout_remaining_secs;
    output[37] = u8::from(stored.incoming_frame_counter_valid)
        | (u8::from(stored.pending_link_key.is_some()) << 1_u32)
        | (u8::from(stored.network_key_pending) << 2_u32)
        | (u8::from(stored.confirm_key_pending.is_some()) << 3_u32)
        | (u8::from(stored.removal_pending) << 4_u32)
        | (u8::from(stored.pending_link_key.is_some_and(|pending| pending.transported)) << 5_u32)
        | (u8::from(stored.new_network_key_delivered) << 6_u32)
        | (u8::from(stored.is_router.is_some()) << 7_u32);
    output[38..42].copy_from_slice(&stored.outgoing_frame_counter.to_le_bytes());
    output[42..46].copy_from_slice(&stored.outgoing_frame_counter_limit.to_le_bytes());
    output[46..50].copy_from_slice(&stored.incoming_frame_counter.to_le_bytes());
    if let Some(pending) = stored.pending_link_key {
        output[50..66].copy_from_slice(&pending.key);
        output[66..70].copy_from_slice(&pending.outgoing_frame_counter.to_le_bytes());
        output[70..74].copy_from_slice(&pending.outgoing_frame_counter_limit.to_le_bytes());
    }
    output[74] = stored.confirm_key_pending.unwrap_or(0) | (u8::from(stored.is_router == Some(true)) << 6_u32);
    output
}

/// Key origin codes of a device record (see [`decode_origin`]).
const fn encode_origin(origin: TrustCenterKeyOrigin) -> u8 {
    match origin {
        TrustCenterKeyOrigin::DefaultGlobal => 0,
        TrustCenterKeyOrigin::InstallCode => 1,
        TrustCenterKeyOrigin::ApplicationProvisioned => 2,
        TrustCenterKeyOrigin::GeneratedUnique => 3,
        TrustCenterKeyOrigin::EzspHashed => 4,
        TrustCenterKeyOrigin::Unknown => 5,
    }
}

/// `base + offset` as a flash address.
fn offset_address(base: u32, offset: usize) -> Result<u32, TrustCenterStoreError> {
    u32::try_from(offset).ok().and_then(|delta| base.checked_add(delta)).ok_or(TrustCenterStoreError::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

/// The persisted code of a network key update method.
#[expect(
    clippy::as_conversions,
    reason = "zigbee-bdb's `NetworkKeyUpdateMethod` is a non-exhaustive `#[repr(u8)]` enum without a code accessor; \
              adding one there belongs to the integration step"
)]
const fn update_method_code(method: NetworkKeyUpdateMethod) -> u8 { method as u8 }

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::flash_source_guard::StaticSourceGuard;
    use alloc::{vec, vec::Vec};
    use core::mem::MaybeUninit;
    use embedded_storage::nor_flash::{ErrorType, NorFlashErrorKind, ReadNorFlash};

    const DEVICE: IeeeAddress = [0x22; 8];
    /// Offset of the flags byte of the first device record.
    const DEVICE_FLAGS: usize = STATE_HEADER_LEN + 37;
    const EPID: IeeeAddress = [0x11; 8];
    const PARENT: IeeeAddress = [0x33; 8];
    /// Bytes a version-1 encoding lacks at the end of the current one (no
    /// removal intents of the plain state).
    const VERSION_1_OMITTED: usize = GLOBAL_APS_TRAILER_LEN + ROTATION_TRAILER_LEN + UNKNOWN_REMOVAL_HEADER_LEN;

    /// An encoding in a full-size, zero-filled buffer.
    #[derive(Clone)]
    struct Encoded {
        /// A full-size, zero-filled buffer.
        buffer: Vec<u8>,
        /// Bytes of the encoding at its start.
        len:    usize,
    }

    #[derive(Clone)]
    struct MockFlash {
        bytes:                   [u8; TRUST_CENTER_JOURNAL_SECTOR_SIZE * 2],
        programs_before_failure: Option<usize>,
    }

    impl Encoded {
        /// The encoding.
        fn bytes(&self) -> &[u8] { self.buffer.get(..self.len).unwrap_or_default() }

        /// The encoding, for changes.
        fn bytes_mut(&mut self) -> &mut [u8] { self.buffer.get_mut(..self.len).unwrap_or_default() }
    }

    impl MockFlash {
        const fn new() -> Self {
            Self {
                bytes:                   [0xFF; TRUST_CENTER_JOURNAL_SECTOR_SIZE * 2],
                programs_before_failure: None,
            }
        }

        /// The bytes at `address..address + len`.
        fn range(&mut self, address: u32, len: usize) -> Result<&mut [u8], NorFlashErrorKind> {
            let start = usize::try_from(address).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            let end = start.checked_add(len).ok_or(NorFlashErrorKind::OutOfBounds)?;
            self.bytes.get_mut(start..end).ok_or(NorFlashErrorKind::OutOfBounds)
        }
    }

    impl ErrorType for MockFlash {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.bytes.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            bytes.copy_from_slice(self.range(offset, bytes.len())?);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = TRUST_CENTER_JOURNAL_SECTOR_SIZE;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let len = usize::try_from(to.checked_sub(from).ok_or(NorFlashErrorKind::OutOfBounds)?)
                .map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            self.range(from, len)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if let Some(remaining) = self.programs_before_failure.as_mut() {
                if *remaining == 0 {
                    return Err(NorFlashErrorKind::Other);
                }
                *remaining = remaining.saturating_sub(1);
            }
            for (old, new) in self.range(offset, bytes.len())?.iter_mut().zip(bytes) {
                if (*old & *new) != *new {
                    return Err(NorFlashErrorKind::Other);
                }
                *old &= *new;
            }
            Ok(())
        }
    }

    /// The current encoding of `state`.
    fn encode_state(state: &PersistentTrustCenterState) -> Encoded {
        let mut buffer = vec![0_u8; MAX_ENCODED_TRUST_CENTER_STATE_LEN];
        let len = <&mut [u8; MAX_ENCODED_TRUST_CENTER_STATE_LEN]>::try_from(buffer.as_mut_slice())
            .map_or(0, |full| state.encode(full));
        assert!(len > 0, "the buffer holds a full-size encoding");
        Encoded { buffer, len }
    }

    /// A journal on `flash`, its second sector right after the first.
    fn open_journal<F>(flash: F) -> TrustCenterDeviceJournal<F>
    where
        F: NorFlash,
    {
        TrustCenterDeviceJournal::new(flash, 0, second_sector())
    }

    /// Start of the second logical sector.
    fn second_sector() -> u32 { u32::try_from(TRUST_CENTER_JOURNAL_SECTOR_SIZE).unwrap_or(u32::MAX) }

    fn state() -> PersistentTrustCenterState {
        let mut state = PersistentTrustCenterState::new(EPID);
        assert_eq!(
            state.upsert(PersistentTrustCenterDevice {
                confirm_key_pending: None,
                device: TrustCenterDevice {
                    ieee_address: DEVICE,
                    parent_address: PARENT,
                    short_address: ShortAddress::new(0x1234),
                    link_key: [0x44; 16],
                    key_origin: TrustCenterKeyOrigin::GeneratedUnique,
                    key_attributes: TrustCenterKeyAttributes::Verified,
                    join_timeout_remaining_secs: 0,
                    active: true,
                },
                incoming_frame_counter: 0x200,
                incoming_frame_counter_valid: true,
                is_router: None,
                network_key_pending: false,
                new_network_key_delivered: false,
                outgoing_frame_counter: 0x1000,
                outgoing_frame_counter_limit: 0x1400,
                pending_link_key: None,
                removal_pending: false,
            }),
            Ok(())
        );
        state
    }

    /// `state()` plus every optional section, so in-place copies and decodes
    /// are checked field by field.
    fn rich_state() -> PersistentTrustCenterState {
        let mut state = state();
        state.set_rotation(Some(NetworkKeyRotation {
            method:          NetworkKeyUpdateMethod::Broadcast,
            phase:           NetworkKeyRotationPhase::Distributing,
            target_sequence: 3,
        }));
        assert_eq!(state.allow_application_key_request(DEVICE, PARENT), Ok(()));
        assert_eq!(
            state.stage_unknown_removal(PendingUnknownRemoval { device_address: [0x55; 8], parent_address: PARENT }),
            Ok(())
        );
        #[cfg(feature = "global-aps-counter")]
        assert!(state.set_global_aps_limit(0x8000));
        state
    }

    /// `bytes` without its last `omitted` bytes.
    fn without_last(bytes: &[u8], omitted: usize) -> &[u8] {
        bytes.get(..bytes.len().saturating_sub(omitted)).unwrap_or_default()
    }

    /// A committed single-slot record of `state` in the layout of the older
    /// `version`, as firmware of that version wrote it.
    fn write_legacy_record(
        record: &mut [u8; TRUST_CENTER_JOURNAL_SLOT_SIZE],
        state: &PersistentTrustCenterState,
        version: u8,
    ) {
        record.fill(0xFF);
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = version;
        let mut encoded = vec![0_u8; MAX_ENCODED_TRUST_CENTER_STATE_LEN];
        let current_len = state.encode(assert_ok!(encoded.as_mut_slice().try_into()));
        let omitted = (if version < RECORD_VERSION { GLOBAL_APS_TRAILER_LEN } else { 0 })
            .saturating_add(if version < UNKNOWN_REMOVAL_RECORD_VERSION { UNKNOWN_REMOVAL_HEADER_LEN } else { 0 })
            .saturating_add(if version == LEGACY_RECORD_VERSION { ROTATION_TRAILER_LEN } else { 0 });
        let body_len = current_len.saturating_sub(omitted);
        let region = &mut record[RECORD_ENCODED_OFFSET..RECORD_CRC_OFFSET];
        assert_some!(region.get_mut(..body_len)).copy_from_slice(assert_some!(encoded.get(..body_len)));
        // Version 5 is the version-4 body plus the APS limit, without the
        // version-6 device-count high byte.
        #[cfg(feature = "ncp-capacity")]
        let encoded_len = if version == GLOBAL_APS_RECORD_VERSION {
            let limit = assert_some!(encoded.get(..current_len).and_then(<[u8]>::last_chunk::<GLOBAL_APS_LIMIT_LEN>));
            *assert_some!(region.get_mut(body_len..).and_then(<[u8]>::first_chunk_mut::<GLOBAL_APS_LIMIT_LEN>)) =
                *limit;
            body_len.saturating_add(GLOBAL_APS_LIMIT_LEN)
        } else {
            body_len
        };
        #[cfg(not(feature = "ncp-capacity"))]
        let encoded_len = body_len;
        record[5..7].copy_from_slice(&assert_ok!(u16::try_from(encoded_len)).to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&1_u32.to_le_bytes());
        let crc = crc32(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
    }

    #[test]
    fn hashed_and_unknown_key_origins_round_trip() {
        for origin in [TrustCenterKeyOrigin::EzspHashed, TrustCenterKeyOrigin::Unknown] {
            let mut state = state();
            assert_some!(state.device_mut(&DEVICE)).device.key_origin = origin;
            let decoded = assert_ok!(PersistentTrustCenterState::decode(encode_state(&state).bytes()));
            assert_eq!(assert_some!(decoded.device(&DEVICE)).device.key_origin, origin);
        }
    }

    #[test]
    fn hw03_commit_marker_is_not_programmed_from_static_constant() {
        static FORBIDDEN: [&[u8]; 1] = [&RECORD_COMMIT];
        let mut journal = open_journal(StaticSourceGuard::new(MockFlash::new(), &FORBIDDEN));
        let expected = state();
        assert_eq!(journal.store(&expected), Ok(()));
        assert_eq!(journal.storage().rejected, 0);
        assert_eq!(journal.load(), Ok(Some(expected)));
    }

    #[test]
    fn in_place_construction_copy_reset_and_decode_match_the_by_value_forms() {
        let mut storage = MaybeUninit::<PersistentTrustCenterState>::uninit();
        let slot = storage.as_mut_ptr();
        // Poison: every field must be written, nothing read first.
        // SAFETY: `slot` is valid for writes of one state.
        unsafe { slot.write_bytes(0xA5, 1) }
        // SAFETY: `slot` is valid, aligned storage for a state.
        unsafe { PersistentTrustCenterState::write_into(slot, EPID) }
        // SAFETY: `write_into` initialized every field.
        let in_place = unsafe { storage.assume_init_mut() };
        // `write_into` writes every field: a new field must be added there.
        let PersistentTrustCenterState {
            application_key_requests: _,
            devices: _,
            extended_pan_id: _,
            #[cfg(feature = "ncp-capacity")]
                ezsp_hashed_link_key_root: _,
            #[cfg(feature = "global-aps-counter")]
                global_aps_limit: _,
            pending_application_key: _,
            pending_unknown_removals: _,
            rotation: _,
        } = *in_place;
        assert_eq!(*in_place, PersistentTrustCenterState::new(EPID));

        let rich = rich_state();
        in_place.copy_from(&rich);
        assert_eq!(*in_place, rich);
        in_place.reset([0x66; 8]);
        assert_eq!(*in_place, PersistentTrustCenterState::new([0x66; 8]));

        // Decoding overwrites every field of a non-empty destination.
        let plain = state();
        let mut destination = rich_state();
        assert_eq!(destination.decode_into(encode_state(&plain).bytes()), Ok(()));
        assert_eq!(destination, plain);
        assert_eq!(destination.decode_into(encode_state(&rich).bytes()), Ok(()));
        assert_eq!(destination, rich);
        // SAFETY: the state is initialized and not used afterwards.
        unsafe { storage.assume_init_drop() }
    }

    #[test]
    fn interrupted_commit_preserves_the_previous_device_database() {
        let mut journal = open_journal(MockFlash::new());
        let expected = state();
        assert_eq!(journal.store(&expected), Ok(()));

        let mut failing = journal.into_storage();
        failing.programs_before_failure = Some(1);
        let mut interrupted = open_journal(failing);
        let mut replacement = expected.clone();
        assert_some!(replacement.device_mut(&DEVICE)).incoming_frame_counter = 0x333;
        assert_eq!(interrupted.store(&replacement), Err(TrustCenterStoreError::Hardware));

        let mut reopened = open_journal(interrupted.into_storage());
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn journal_checks_crc_and_refuses_generation_wraparound() {
        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.load(), Ok(None), "erased journal");
        let expected = state();
        assert_eq!(journal.store(&expected), Ok(()));
        let flash = journal.into_storage();
        let mut bad_crc = flash.clone();
        bad_crc.bytes[RECORD_ENCODED_OFFSET] ^= 1;
        let mut corrupt = open_journal(bad_crc);
        assert_eq!(corrupt.load(), Ok(None), "an invalid CRC cannot restore keys or intents");

        let mut exhausted = flash;
        exhausted.bytes[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = crc32(&exhausted.bytes[..RECORD_CRC_OFFSET]);
        exhausted.bytes[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        let before = exhausted.bytes;
        let mut exhausted_journal = open_journal(exhausted);
        assert_eq!(exhausted_journal.load(), Ok(Some(expected.clone())));
        assert_eq!(exhausted_journal.store(&expected), Err(TrustCenterStoreError::GenerationExhausted));
        assert_eq!(exhausted_journal.storage().bytes, before, "exhaustion must not erase the last valid snapshot");
    }

    #[test]
    fn journal_migrates_previous_versions_and_rewrites_current_version() {
        for version in [
            LEGACY_RECORD_VERSION,
            ROTATION_RECORD_VERSION,
            UNKNOWN_REMOVAL_RECORD_VERSION,
            #[cfg(feature = "global-aps-counter")]
            GLOBAL_APS_RECORD_VERSION_PREDECESSOR,
            #[cfg(feature = "ncp-capacity")]
            GLOBAL_APS_RECORD_VERSION,
        ] {
            let expected = state();
            let mut legacy = MockFlash::new();
            write_legacy_record(assert_some!(legacy.bytes.first_chunk_mut()), &expected, version);
            let mut journal = open_journal(legacy);
            assert_eq!(journal.load(), Ok(Some(expected.clone())));

            let mut updated = expected;
            assert_some!(updated.device_mut(&DEVICE)).incoming_frame_counter = 0x345;
            assert_eq!(journal.store(&updated), Ok(()));
            let migrated = journal.into_storage();
            assert_eq!(migrated.bytes[TRUST_CENTER_JOURNAL_SECTOR_SIZE + 4], updated.record_version());

            let mut reopened = open_journal(migrated);
            assert_eq!(reopened.load(), Ok(Some(updated)));
        }
    }

    #[test]
    fn journal_rollover_restores_the_latest_committed_generation() {
        let mut journal = open_journal(MockFlash::new());
        let mut expected = state();
        for counter in 0x1000_u32..0x1005 {
            let device = assert_some!(expected.device_mut(&DEVICE));
            device.outgoing_frame_counter = counter;
            device.outgoing_frame_counter_limit = counter.saturating_add(0x400);
            assert_eq!(journal.store(&expected), Ok(()));
        }

        let mut reopened = open_journal(journal.into_storage());
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn previous_journal_does_not_infer_an_end_device_from_unknown_capability() {
        let state = state();
        let mut encoded = encode_state(&state);
        let decoded =
            assert_ok!(PersistentTrustCenterState::decode_v3(without_last(encoded.bytes(), GLOBAL_APS_TRAILER_LEN)));
        assert_eq!(assert_some!(decoded.device(&DEVICE)).is_router, None);
        *assert_some!(encoded.bytes_mut().get_mut(DEVICE_FLAGS)) |= 0x80;
        assert_eq!(
            PersistentTrustCenterState::decode_v3(without_last(encoded.bytes(), GLOBAL_APS_TRAILER_LEN)),
            Err(TrustCenterStoreError::Corrupt)
        );
    }

    #[test]
    fn ram_store_rejects_invalid_counter_ranges_and_clears_atomically() {
        let mut invalid = state();
        let device = assert_some!(invalid.device_mut(&DEVICE));
        device.outgoing_frame_counter = device.outgoing_frame_counter_limit;
        let mut store = RamTrustCenterDeviceStore::new();
        assert_eq!(store.store(&invalid), Err(TrustCenterStoreError::Corrupt));

        let valid = state();
        assert_eq!(store.store(&valid), Ok(()));
        assert_eq!(store.load(), Ok(Some(valid)));
        assert_eq!(store.clear(), Ok(()));
        assert_eq!(store.load(), Ok(None));
    }

    #[test]
    fn router_capability_round_trips_without_corrupting_confirm_key_status() {
        for is_router in [None, Some(false), Some(true)] {
            for status in [None, Some(0x00), Some(0xAD)] {
                let mut state = state();
                let device = assert_some!(state.device_mut(&DEVICE));
                device.is_router = is_router;
                device.confirm_key_pending = status;
                assert_eq!(PersistentTrustCenterState::decode(encode_state(&state).bytes()), Ok(state));
            }
        }
    }

    #[test]
    fn snapshot_rejects_rotation_progress_without_a_unicast_transaction() {
        let mut encoded = encode_state(&state());
        *assert_some!(encoded.bytes_mut().get_mut(DEVICE_FLAGS)) |= 0x40;
        assert_eq!(PersistentTrustCenterState::decode(encoded.bytes()), Err(TrustCenterStoreError::Corrupt));
    }

    #[test]
    fn snapshot_round_trip_preserves_device_security_state() {
        let state = state();
        let encoded = encode_state(&state);
        assert_eq!(PersistentTrustCenterState::decode(encoded.bytes()), Ok(state.clone()));
        assert_eq!(
            PersistentTrustCenterState::decode_v1(without_last(encoded.bytes(), VERSION_1_OMITTED)),
            Ok(state),
            "the version-1 snapshot layout remains readable"
        );
    }

    #[test]
    fn snapshot_round_trip_preserves_directional_application_key_allowlist() {
        let mut state = state();
        assert_eq!(state.allow_application_key_request(DEVICE, [0x55; 8]), Ok(()));

        let decoded = assert_ok!(PersistentTrustCenterState::decode(encode_state(&state).bytes()));
        assert!(decoded.application_key_request_allowed(&DEVICE, &[0x55; 8]));
        assert!(!decoded.application_key_request_allowed(&[0x55; 8], &DEVICE));
    }

    #[test]
    fn snapshot_round_trip_preserves_unicast_rotation_progress() {
        let mut state = state();
        state.set_rotation(Some(NetworkKeyRotation {
            method:          NetworkKeyUpdateMethod::Unicast,
            phase:           NetworkKeyRotationPhase::Distributing,
            target_sequence: 0,
        }));
        assert_eq!(state.mark_network_key_delivered(&DEVICE), Ok(()));
        let mut encoded = encode_state(&state);

        assert_eq!(PersistentTrustCenterState::decode(encoded.bytes()), Ok(state));
        *assert_some!(encoded.bytes_mut().get_mut(DEVICE_FLAGS)) &= !0x40;
        let version_1 =
            assert_ok!(PersistentTrustCenterState::decode_v1(without_last(encoded.bytes(), VERSION_1_OMITTED)));
        assert!(
            !assert_some!(version_1.device(&DEVICE)).new_network_key_delivered,
            "version-1 records never reinterpret the formerly reserved flag bit"
        );
    }

    #[test]
    fn unknown_removal_decoder_rejects_truncation_duplicates_and_invalid_addresses() {
        /// Bytes from the removal count to the end of the encoding.
        const REMOVALS_TAIL: usize =
            GLOBAL_APS_TRAILER_LEN + UNKNOWN_REMOVAL_HEADER_LEN + 2 * UNKNOWN_REMOVAL_ENTRY_LEN;
        let mut state = state();
        for device_address in [[0x55; 8], [0x66; 8]] {
            assert_eq!(
                state.stage_unknown_removal(PendingUnknownRemoval { device_address, parent_address: PARENT }),
                Ok(())
            );
        }
        let encoded = encode_state(&state);
        let count_offset = encoded.len.saturating_sub(REMOVALS_TAIL);
        let first = count_offset.saturating_add(UNKNOWN_REMOVAL_HEADER_LEN);
        assert_eq!(
            PersistentTrustCenterState::decode(without_last(encoded.bytes(), 1)),
            Err(TrustCenterStoreError::Corrupt)
        );
        let longer = assert_some!(encoded.buffer.get(..encoded.len.saturating_add(1)));
        assert_eq!(PersistentTrustCenterState::decode(longer), Err(TrustCenterStoreError::Corrupt));
        let mut too_many = encoded.clone();
        *assert_some!(too_many.bytes_mut().get_mut(count_offset)) =
            assert_ok!(u8::try_from(MAX_PENDING_UNKNOWN_REMOVALS.saturating_add(1)));
        assert_eq!(PersistentTrustCenterState::decode(too_many.bytes()), Err(TrustCenterStoreError::Corrupt));
        for bad_address in [[0; 8], [0xFF; 8], DEVICE, [0x66; 8]] {
            let mut bad_device = encoded.clone();
            assert_some!(bad_device.bytes_mut().get_mut(first..).and_then(|entry| entry.get_mut(8..16)))
                .copy_from_slice(&bad_address);
            assert_eq!(PersistentTrustCenterState::decode(bad_device.bytes()), Err(TrustCenterStoreError::Corrupt));
        }
        let mut null_parent = encoded;
        assert_some!(null_parent.bytes_mut().get_mut(first..).and_then(|entry| entry.get_mut(..8))).fill(0);
        assert_eq!(PersistentTrustCenterState::decode(null_parent.bytes()), Err(TrustCenterStoreError::Corrupt));
    }

    #[test]
    fn unknown_removal_power_cuts_preserve_admission_and_completion_boundaries() {
        let empty = state();
        let mut pending = empty.clone();
        assert_eq!(
            pending.stage_unknown_removal(PendingUnknownRemoval { device_address: [0x99; 8], parent_address: PARENT }),
            Ok(())
        );
        for (before, after) in [(&empty, &pending), (&pending, &empty)] {
            let mut initial = open_journal(MockFlash::new());
            assert_eq!(initial.store(before), Ok(()));
            let flash = initial.into_storage();
            for programs in 0..=2 {
                let mut faulty = flash.clone();
                faulty.programs_before_failure = Some(programs);
                let mut journal = open_journal(faulty);
                let result = journal.store(after);
                let expected = if programs < 2 {
                    assert_eq!(result, Err(TrustCenterStoreError::Hardware));
                    before
                } else {
                    assert_eq!(result, Ok(()));
                    after
                };
                let mut rebooted = open_journal(journal.into_storage());
                assert_eq!(rebooted.load(), Ok(Some(expected.clone())));
            }
        }
    }

    #[test]
    fn unknown_removal_round_trip_is_bounded_and_never_creates_device_keys() {
        let mut state = state();
        for index in 0..MAX_PENDING_UNKNOWN_REMOVALS {
            let mut address = [0x99; 8];
            address[0] = assert_ok!(u8::try_from(index));
            assert_eq!(
                state.stage_unknown_removal(PendingUnknownRemoval { device_address: address, parent_address: PARENT }),
                Ok(())
            );
        }
        assert_eq!(PersistentTrustCenterState::decode(encode_state(&state).bytes()), Ok(state.clone()));
        assert_eq!(state.devices().len(), 1);
        assert_eq!(state.pending_unknown_removals().len(), MAX_PENDING_UNKNOWN_REMOVALS);
        let before = state.clone();
        assert_eq!(
            state.stage_unknown_removal(PendingUnknownRemoval { device_address: [0x88; 8], parent_address: PARENT }),
            Err(TrustCenterStoreError::Full)
        );
        assert_eq!(state, before, "capacity failure must not silently drop or replace an intent");
        let pending = *assert_some!(state.pending_unknown_removals().first());
        assert_eq!(state.stage_unknown_removal(PendingUnknownRemoval { parent_address: [0x77; 8], ..pending }), Ok(()));
        assert_eq!(state.pending_unknown_removals().len(), MAX_PENDING_UNKNOWN_REMOVALS);
        assert!(state.device(&pending.device_address).is_none());
    }

    #[cfg(feature = "global-aps-counter")]
    #[test]
    fn version_5_carries_the_global_aps_limit_and_version_4_reads_as_unmigrated() {
        let mut state = state();
        assert_eq!(state.global_aps_limit(), 0);
        assert!(state.set_global_aps_limit(0x0012_3400));
        assert!(!state.set_global_aps_limit(0x0012_3000), "the limit never moves back");
        let encoded = encode_state(&state);
        // Version 7 (`ncp-capacity`) appends the hashed-root trailer.
        #[cfg(feature = "ncp-capacity")]
        let limit_end = encoded.len.saturating_sub(HASHED_ROOT_TRAILER_LEN);
        #[cfg(not(feature = "ncp-capacity"))]
        let limit_end = encoded.len;
        assert_eq!(
            assert_some!(encoded.bytes().get(..limit_end).and_then(<[u8]>::last_chunk::<GLOBAL_APS_LIMIT_LEN>)),
            &0x0012_3400_u32.to_le_bytes()
        );
        assert_eq!(PersistentTrustCenterState::decode(encoded.bytes()), Ok(state.clone()));
        let version_4 =
            assert_ok!(PersistentTrustCenterState::decode_v4(without_last(encoded.bytes(), GLOBAL_APS_TRAILER_LEN)));
        assert_eq!(version_4.global_aps_limit(), 0);

        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.store(&state), Ok(()));
        let flash = journal.into_storage();
        assert_eq!(flash.bytes[4], state.record_version());
        let mut reopened = open_journal(flash);
        assert_eq!(assert_some!(assert_ok!(reopened.load())).global_aps_limit(), 0x0012_3400);
    }

    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn version_7_keeps_the_ezsp_hashed_root_and_version_6_reads_without_it() {
        let mut state = state();
        assert_eq!(state.ezsp_hashed_link_key_root(), None);
        let without_root = encode_state(&state);
        assert_eq!(
            assert_some!(without_root.bytes().last_chunk::<HASHED_ROOT_TRAILER_LEN>()),
            &[0_u8; HASHED_ROOT_TRAILER_LEN]
        );
        state.set_ezsp_hashed_link_key_root(Some([0x3C; 16]));
        let with_root = encode_state(&state);
        assert_eq!(assert_some!(with_root.bytes().last_chunk::<HASHED_ROOT_TRAILER_LEN>())[0], 1);
        let decoded = assert_ok!(PersistentTrustCenterState::decode(with_root.bytes()));
        assert_eq!(decoded.ezsp_hashed_link_key_root(), Some([0x3C; 16]));
        assert_eq!(decoded, state);
        // The same snapshot as version 6 (no trailer) reads without a root.
        let mut version_6 = PersistentTrustCenterState::new([0; 8]);
        assert_eq!(
            version_6.decode_record_version_into(
                NCP_COUNT_HIGH_RECORD_VERSION,
                without_last(with_root.bytes(), HASHED_ROOT_TRAILER_LEN)
            ),
            Some(Ok(()))
        );
        assert_eq!(version_6.ezsp_hashed_link_key_root(), None);
        assert_eq!(version_6.devices(), state.devices());
        // A malformed trailer is corrupt, not an absent root.
        let mut bad_flag = with_root.clone();
        assert_some!(bad_flag.bytes_mut().last_chunk_mut::<HASHED_ROOT_TRAILER_LEN>())[0] = 2;
        assert_eq!(PersistentTrustCenterState::decode(bad_flag.bytes()), Err(TrustCenterStoreError::Corrupt));
        let mut absent_flag = with_root;
        assert_some!(absent_flag.bytes_mut().last_chunk_mut::<HASHED_ROOT_TRAILER_LEN>())[0] = 0;
        assert_eq!(PersistentTrustCenterState::decode(absent_flag.bytes()), Err(TrustCenterStoreError::Corrupt));
    }
}
