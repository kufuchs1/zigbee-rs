//! Durable ZCL attribute-reporting configuration.
//!
//! [`ReportingEngine`] state is RAM-only: without this module a sleepy sensor
//! forgets every coordinator `Configure Reporting` (0x06) on reset and falls
//! back to its product defaults until the coordinator happens to re-run its
//! interview. This module is the opt-in persistence for that state:
//!
//! - [`PersistentReporting`] is a bounded snapshot of every engine
//!   configuration, encoded as `endpoint`, `cluster` and the standard ZCL
//!   Configure Reporting attribute record, bound to the network's extended PAN
//!   ID so a snapshot is never applied to a different network;
//! - [`ReportingJournal`] is an atomic two-sector flash journal of those
//!   snapshots (CRC, commit marker, read-back verification, generation
//!   ordering; an interrupted write or erase leaves the previous snapshot);
//! - [`ReportingPersistence`] restores a matching snapshot once after the
//!   product applied its defaults, and afterwards writes only when the engine's
//!   configuration actually changed while joined.
//!
//! A snapshot may also carry the client-changeable Poll Control (0x0020)
//! values ([`PollControlState`]) a coordinator wrote, bound to the same
//! extended PAN ID; see [`ReportingPersistence::restore_with`].
//!
//! Reporting timers and last reported values are not persisted: a restored
//! configuration starts a fresh minimum/maximum interval.

use crate::{ZigbeeDevice, role::DeviceRole, security_journal::crc32};
use core::fmt::{self, Debug, Formatter};
use embedded_storage::nor_flash::NorFlash;
use zigbee_mac::MacDriver;
use zigbee_types::IeeeAddress;
use zigbee_zcl::{
    clusters::poll_control::{PollControlCluster, PollControlState},
    foundation::reporting::{MAX_REPORT_CONFIGS, ReportingConfig, ReportingEngine},
};

/// Largest encoded record: endpoint (1), cluster (2), direction (1),
/// attribute (2), type (1), min (2), max (2) and an at most 8-byte analog
/// reportable change.
pub const MAX_ENCODED_REPORTING_RECORD_LEN: usize = 3 + 8 + 8;
/// Tag of the optional trailing Poll Control section.
const POLL_CONTROL_TAG: u8 = 0x20;
/// Encoded Poll Control section: tag and [`PollControlState`].
const POLL_CONTROL_SECTION_LEN: usize = 1 + PollControlState::ENCODED_LEN;
/// Largest encoded snapshot payload: a record count, every record and the
/// optional Poll Control section.
pub const MAX_ENCODED_REPORTING_LEN: usize =
    1 + MAX_REPORT_CONFIGS * MAX_ENCODED_REPORTING_RECORD_LEN + POLL_CONTROL_SECTION_LEN;

/// Erase-unit size assumed for each journal sector.
pub const REPORTING_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Size of one reporting journal slot.
pub const REPORTING_JOURNAL_SLOT_SIZE: usize = 512;

/// Marks the start of a record.
const RECORD_MAGIC: [u8; 4] = *b"ZBRP";
/// Version of the record layout.
const RECORD_VERSION: u8 = 1;
/// Offset of the record's little-endian generation.
const RECORD_GENERATION_OFFSET: usize = 8;
/// Offset of the extended PAN ID the snapshot belongs to.
const RECORD_EPID_OFFSET: usize = 12;
/// Offset of the snapshot payload.
const RECORD_PAYLOAD_OFFSET: usize = 20;
/// Offset of the CRC-32 over every byte before it.
const RECORD_CRC_OFFSET: usize = REPORTING_JOURNAL_SLOT_SIZE - 12;
/// Offset of the commit marker, written last.
const RECORD_COMMIT_OFFSET: usize = REPORTING_JOURNAL_SLOT_SIZE - 8;
/// The commit marker.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";

const _: () = assert!(
    RECORD_PAYLOAD_OFFSET + MAX_ENCODED_REPORTING_LEN <= RECORD_CRC_OFFSET,
    "the largest snapshot fits a journal slot"
);

/// Reporting persistence failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "public error of the `ReportingStore` trait; a rename belongs to the integration step"
)]
pub enum ReportingStoreError {
    /// A configuration cannot be represented or a stored payload is invalid.
    Corrupt,
    /// The 32-bit journal generation is exhausted.
    GenerationExhausted,
    /// Flash access failed or the configured geometry is unusable.
    Hardware,
}

/// Bounded, network-bound snapshot of a [`ReportingEngine`].
#[derive(Clone, PartialEq, Eq)]
pub struct PersistentReporting {
    /// The encoded payload, zero-padded past `len`.
    bytes:           [u8; MAX_ENCODED_REPORTING_LEN],
    /// Extended PAN ID of the network the snapshot belongs to.
    extended_pan_id: IeeeAddress,
    /// Length of the encoded payload.
    len:             usize,
}

impl Debug for PersistentReporting {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersistentReporting")
            .field("extended_pan_id", &self.extended_pan_id)
            .field("payload", &self.payload())
            .finish_non_exhaustive()
    }
}

impl PersistentReporting {
    /// Apply every stored configuration to `engine`, replacing configurations
    /// for the same attribute. The whole snapshot is validated before the
    /// engine is touched.
    ///
    /// # Errors
    ///
    /// [`ReportingStoreError::Corrupt`] if the snapshot is malformed or the
    /// engine refuses a configuration.
    #[inline]
    pub fn apply(&self, engine: &mut ReportingEngine) -> Result<usize, ReportingStoreError> {
        self.for_each_record(|_, _, _| {})?;
        let mut applied = 0_usize;
        let mut result = Ok(());
        self.for_each_record(|endpoint, cluster_id, config| {
            if result.is_ok() {
                result = engine
                    .configure_for_cluster(endpoint, cluster_id, config)
                    .map(|()| applied = applied.saturating_add(1))
                    .or(Err(ReportingStoreError::Corrupt));
            }
        })?;
        result.map(|()| applied)
    }

    /// Snapshot every engine configuration for `extended_pan_id`.
    ///
    /// # Errors
    ///
    /// [`ReportingStoreError::Corrupt`] if a configuration cannot be encoded
    /// (an analog configuration without a reportable change).
    #[inline]
    pub fn capture(engine: &ReportingEngine, extended_pan_id: IeeeAddress) -> Result<Self, ReportingStoreError> {
        let mut bytes = [0_u8; MAX_ENCODED_REPORTING_LEN];
        let mut count = 0_u8;
        let mut pos = 1_usize;
        for (endpoint, cluster_id, config) in engine.configs() {
            let window_end = pos.checked_add(MAX_ENCODED_REPORTING_RECORD_LEN).ok_or(ReportingStoreError::Corrupt)?;
            let window = bytes.get_mut(pos..window_end).ok_or(ReportingStoreError::Corrupt)?;
            let (head, record) = window.split_first_chunk_mut::<3>().ok_or(ReportingStoreError::Corrupt)?;
            let [cluster_low, cluster_high] = cluster_id.to_le_bytes();
            *head = [endpoint, cluster_low, cluster_high];
            let record_len = config.encode_record(record).ok_or(ReportingStoreError::Corrupt)?;
            pos = pos
                .checked_add(3)
                .and_then(|after_head| after_head.checked_add(record_len))
                .ok_or(ReportingStoreError::Corrupt)?;
            count = count.checked_add(1).ok_or(ReportingStoreError::Corrupt)?;
        }
        bytes[0] = count;
        Ok(Self { bytes, extended_pan_id, len: pos })
    }

    /// Extended PAN ID of the network this snapshot belongs to.
    #[must_use = "the network is only read"]
    #[inline]
    pub const fn extended_pan_id(&self) -> IeeeAddress { self.extended_pan_id }

    /// Change-detection fingerprint over network and payload.
    #[must_use = "the fingerprint is only computed"]
    #[inline]
    pub fn fingerprint(&self) -> u32 {
        let mut prefixed = [0_u8; 8 + MAX_ENCODED_REPORTING_LEN];
        let (network, rest) = prefixed.split_at_mut(8);
        network.copy_from_slice(&self.extended_pan_id);
        let payload = self.payload();
        if let Some(target) = rest.get_mut(..payload.len()) {
            target.copy_from_slice(payload);
        }
        crc32(prefixed.get(..payload.len().saturating_add(8)).unwrap_or_default())
    }

    /// Decode every record, failing on any malformed or trailing byte other
    /// than a complete Poll Control section. Returns where the records end.
    fn for_each_record<V>(&self, mut visit: V) -> Result<usize, ReportingStoreError>
    where
        V: FnMut(u8, u16, ReportingConfig),
    {
        let count = self.len();
        if count > MAX_REPORT_CONFIGS || self.extended_pan_id == [0; 8] {
            return Err(ReportingStoreError::Corrupt);
        }
        let payload = self.payload();
        let mut rest = payload.get(1..).ok_or(ReportingStoreError::Corrupt)?;
        for _ in 0..count {
            let (&[endpoint, cluster_low, cluster_high], record) =
                rest.split_first_chunk::<3>().ok_or(ReportingStoreError::Corrupt)?;
            let (config, consumed) = ReportingConfig::parse_record(record).ok_or(ReportingStoreError::Corrupt)?;
            rest = record.get(consumed..).ok_or(ReportingStoreError::Corrupt)?;
            visit(endpoint, u16::from_le_bytes([cluster_low, cluster_high]), config);
        }
        // Nothing but an optional, complete Poll Control section may follow.
        if !rest.is_empty() && (rest.len() != POLL_CONTROL_SECTION_LEN || rest.first() != Some(&POLL_CONTROL_TAG)) {
            return Err(ReportingStoreError::Corrupt);
        }
        Ok(payload.len().saturating_sub(rest.len()))
    }

    /// The snapshot of `payload` for `extended_pan_id`, validated.
    fn from_parts(extended_pan_id: IeeeAddress, payload: &[u8]) -> Result<Self, ReportingStoreError> {
        if payload.is_empty() {
            return Err(ReportingStoreError::Corrupt);
        }
        let mut bytes = [0_u8; MAX_ENCODED_REPORTING_LEN];
        bytes.get_mut(..payload.len()).ok_or(ReportingStoreError::Corrupt)?.copy_from_slice(payload);
        let snapshot = Self { bytes, extended_pan_id, len: payload.len() };
        snapshot.for_each_record(|_, _, _| {})?;
        Ok(snapshot)
    }

    /// Whether the snapshot stores no configuration.
    #[must_use = "the answer is only read"]
    #[inline]
    pub const fn is_empty(&self) -> bool { self.len() == 0 }

    /// Number of stored configurations.
    #[must_use = "the count is only read"]
    #[inline]
    pub const fn len(&self) -> usize { usize::from(self.bytes[0]) }

    /// Encoded payload: record count followed by every record.
    #[must_use = "the payload is only borrowed"]
    #[inline]
    pub fn payload(&self) -> &[u8] { self.bytes.get(..self.len).unwrap_or_default() }

    /// Stored Poll Control values, if the snapshot carries them.
    #[must_use = "the values are only decoded"]
    #[inline]
    pub fn poll_control(&self) -> Option<PollControlState> {
        let offset = self.poll_control_offset()?;
        PollControlState::decode(self.payload().get(offset.checked_add(1)?..)?)
    }

    /// Offset of a well-formed trailing Poll Control section.
    fn poll_control_offset(&self) -> Option<usize> {
        let records_end = self.for_each_record(|_, _, _| {}).ok()?;
        (records_end != self.len).then_some(records_end)
    }

    /// Append the client-changeable Poll Control values.
    ///
    /// # Errors
    ///
    /// [`ReportingStoreError::Corrupt`] if the snapshot already carries them
    /// or is malformed.
    #[inline]
    pub fn with_poll_control(mut self, state: PollControlState) -> Result<Self, ReportingStoreError> {
        if self.poll_control_offset().is_some() {
            return Err(ReportingStoreError::Corrupt);
        }
        let end = self.len.checked_add(POLL_CONTROL_SECTION_LEN).ok_or(ReportingStoreError::Corrupt)?;
        let section = self.bytes.get_mut(self.len..end).ok_or(ReportingStoreError::Corrupt)?;
        let (tag, encoded) = section.split_first_mut().ok_or(ReportingStoreError::Corrupt)?;
        *tag = POLL_CONTROL_TAG;
        encoded.copy_from_slice(&state.encode());
        self.len = end;
        Ok(self)
    }
}

/// Durable storage for one [`PersistentReporting`] snapshot.
pub trait ReportingStore {
    /// The stored snapshot, if any.
    ///
    /// # Errors
    ///
    /// [`ReportingStoreError::Hardware`] if the storage cannot be read.
    fn load(&mut self) -> Result<Option<PersistentReporting>, ReportingStoreError>;
    /// Replace the stored snapshot.
    ///
    /// # Errors
    ///
    /// [`ReportingStoreError::Hardware`] if the snapshot cannot be written and
    /// verified, [`ReportingStoreError::GenerationExhausted`] if the journal
    /// is full for good.
    fn store(&mut self, snapshot: &PersistentReporting) -> Result<(), ReportingStoreError>;
}

/// Volatile store for tests and products without reporting persistence.
#[derive(Default)]
#[expect(
    clippy::module_name_repetitions,
    reason = "public name of the RAM `ReportingStore`; a rename belongs to the integration step"
)]
pub struct RamReportingStore {
    /// The stored snapshot.
    snapshot: Option<PersistentReporting>,
    /// Successful stores so far.
    writes:   usize,
}

impl RamReportingStore {
    /// An empty store.
    #[must_use = "the store is only created"]
    #[inline]
    pub const fn new() -> Self { Self { snapshot: None, writes: 0 } }

    /// Successful [`ReportingStore::store`] calls so far.
    #[must_use = "the count is only read"]
    #[inline]
    pub const fn writes(&self) -> usize { self.writes }
}

impl ReportingStore for RamReportingStore {
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentReporting>, ReportingStoreError> { Ok(self.snapshot.clone()) }

    #[inline]
    fn store(&mut self, snapshot: &PersistentReporting) -> Result<(), ReportingStoreError> {
        self.snapshot = Some(snapshot.clone());
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }
}

/// Atomic two-sector journal of reporting snapshots.
///
/// Each commit appends a CRC-protected record to the next erased slot of the
/// current sector, writing its commit marker last and verifying the whole
/// slot by read-back. A full sector rolls over by erasing the other sector,
/// so an interrupted erase or write always leaves the previous snapshot.
pub struct ReportingJournal<S, const SECTOR_SIZE: usize = REPORTING_JOURNAL_SECTOR_SIZE> {
    /// `(generation, sector)` of the newest committed record, once scanned.
    current: Option<(u32, usize)>,
    /// `current` reflects the flash.
    scanned: bool,
    /// Start offsets of the two erase sectors.
    sectors: [u32; 2],
    /// The flash.
    storage: S,
}

impl<S, const SECTOR_SIZE: usize> ReportingJournal<S, SECTOR_SIZE>
where
    S: NorFlash,
{
    /// Slots in one sector.
    const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(REPORTING_JOURNAL_SLOT_SIZE);

    /// Append `snapshot` with the next generation, rolling over to the other
    /// sector when the current one is full.
    fn commit(&mut self, snapshot: &PersistentReporting) -> Result<(), ReportingStoreError> {
        if !self.scanned {
            self.scan()?;
        }
        let (generation, sector, slot) = if let Some((newest, sector)) = self.current {
            let generation = newest.checked_add(1).ok_or(ReportingStoreError::GenerationExhausted)?;
            if let Some(slot) = self.first_erased_slot(sector)? {
                (generation, sector, slot)
            } else {
                let target = other_sector(sector);
                self.erase_sector(target)?;
                (generation, target, 0)
            }
        } else {
            self.erase_sector(0)?;
            (0, 0, 0)
        };
        self.write_record(sector, slot, generation, snapshot)?;
        self.current = Some((generation, sector));
        Ok(())
    }

    /// The snapshot of a committed record whose payload is `len` bytes.
    fn decode(
        record: &[u8; REPORTING_JOURNAL_SLOT_SIZE],
        len: usize,
    ) -> Result<PersistentReporting, ReportingStoreError> {
        let mut extended_pan_id = [0_u8; 8];
        extended_pan_id.copy_from_slice(&record[RECORD_EPID_OFFSET..RECORD_PAYLOAD_OFFSET]);
        let payload =
            record[RECORD_PAYLOAD_OFFSET..RECORD_CRC_OFFSET].get(..len).ok_or(ReportingStoreError::Corrupt)?;
        PersistentReporting::from_parts(extended_pan_id, payload)
    }

    /// Erase the logical `sector`.
    fn erase_sector(&mut self, sector: usize) -> Result<(), ReportingStoreError> {
        let start = self.sector_start(sector)?;
        let end = offset_address(start, SECTOR_SIZE)?;
        self.storage.erase(start, end).or(Err(ReportingStoreError::Hardware))
    }

    /// The first slot of the logical `sector` that is still erased.
    fn first_erased_slot(&mut self, sector: usize) -> Result<Option<usize>, ReportingStoreError> {
        let mut record = [0_u8; REPORTING_JOURNAL_SLOT_SIZE];
        for slot in 0..Self::SLOTS_PER_SECTOR {
            self.read_slot(sector, slot, &mut record)?;
            if record.iter().all(|byte| *byte == 0xFF) {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Whether the two sectors are distinct, aligned, inside the storage and
    /// the flash's program and erase granularity fits the record layout.
    fn geometry_ok(&self) -> bool {
        let [first, second] = self.sectors;
        u32::try_from(SECTOR_SIZE).is_ok_and(|sector_size| first.abs_diff(second) >= sector_size)
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && REPORTING_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
            && RECORD_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && SECTOR_SIZE.is_multiple_of(S::ERASE_SIZE)
            && self.sectors.iter().all(|sector| {
                usize::try_from(*sector).is_ok_and(|start| {
                    start.is_multiple_of(S::ERASE_SIZE)
                        && start.checked_add(SECTOR_SIZE).is_some_and(|end| end <= self.storage.capacity())
                })
            })
    }

    /// Generation and payload length of a committed, CRC-valid record.
    fn header(record: &[u8; REPORTING_JOURNAL_SLOT_SIZE]) -> Option<(u32, usize)> {
        if record[0..4] != RECORD_MAGIC
            || record[4] != RECORD_VERSION
            || record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4] != RECORD_COMMIT
        {
            return None;
        }
        let len = usize::from(u16::from_le_bytes([record[5], record[6]]));
        if len == 0 || len > MAX_ENCODED_REPORTING_LEN {
            return None;
        }
        let mut crc = [0_u8; 4];
        crc.copy_from_slice(&record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4]);
        if crc32(&record[..RECORD_CRC_OFFSET]) != u32::from_le_bytes(crc) {
            return None;
        }
        let mut generation = [0_u8; 4];
        generation.copy_from_slice(&record[RECORD_GENERATION_OFFSET..RECORD_EPID_OFFSET]);
        Some((u32::from_le_bytes(generation), len))
    }

    /// Recover the backing storage, consuming the journal.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// Journal over the two erase sectors at `first_sector` and
    /// `second_sector` (offsets into `storage`).
    ///
    /// # Panics
    ///
    /// At compile time in a const context, otherwise when called, if
    /// `SECTOR_SIZE` is not a whole number (at least one) of slots.
    #[must_use = "the journal is only created"]
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        assert!(SECTOR_SIZE >= REPORTING_JOURNAL_SLOT_SIZE, "a sector holds at least one slot");
        assert!(SECTOR_SIZE.is_multiple_of(REPORTING_JOURNAL_SLOT_SIZE), "a sector holds whole slots");
        Self { current: None, scanned: false, sectors: [first_sector, second_sector], storage }
    }

    /// Read `slot` of the logical `sector` into `record`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        record: &mut [u8; REPORTING_JOURNAL_SLOT_SIZE],
    ) -> Result<(), ReportingStoreError> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, record).or(Err(ReportingStoreError::Hardware))
    }

    /// Newest decodable record; equal generations prefer scan order.
    fn scan(&mut self) -> Result<Option<PersistentReporting>, ReportingStoreError> {
        if !self.geometry_ok() {
            return Err(ReportingStoreError::Hardware);
        }
        let mut record = [0_u8; REPORTING_JOURNAL_SLOT_SIZE];
        let mut best: Option<(u32, usize, PersistentReporting)> = None;
        for sector in 0..2 {
            for slot in 0..Self::SLOTS_PER_SECTOR {
                self.read_slot(sector, slot, &mut record)?;
                let Some((generation, len)) = Self::header(&record) else {
                    continue;
                };
                if best.as_ref().is_some_and(|&(newest, _, _)| generation <= newest) {
                    continue;
                }
                if let Ok(snapshot) = Self::decode(&record, len) {
                    best = Some((generation, sector, snapshot));
                }
            }
        }
        self.current = best.as_ref().map(|&(generation, sector, _)| (generation, sector));
        self.scanned = true;
        Ok(best.map(|(_, _, snapshot)| snapshot))
    }

    /// Start address of the logical `sector`.
    fn sector_start(&self, sector: usize) -> Result<u32, ReportingStoreError> {
        self.sectors.get(sector).copied().ok_or(ReportingStoreError::Hardware)
    }

    /// Address of `slot` in the logical `sector`.
    fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, ReportingStoreError> {
        let offset = slot.checked_mul(REPORTING_JOURNAL_SLOT_SIZE).ok_or(ReportingStoreError::Hardware)?;
        offset_address(self.sector_start(sector)?, offset)
    }

    /// Commit `snapshot` as `generation` into `slot` of the logical `sector`
    /// and verify it by read-back.
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        snapshot: &PersistentReporting,
    ) -> Result<(), ReportingStoreError> {
        let payload = snapshot.payload();
        let payload_len = u16::try_from(payload.len()).or(Err(ReportingStoreError::Corrupt))?;
        let mut record = [0xFF_u8; REPORTING_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = RECORD_VERSION;
        record[5..7].copy_from_slice(&payload_len.to_le_bytes());
        record[7] = 0;
        record[RECORD_GENERATION_OFFSET..RECORD_EPID_OFFSET].copy_from_slice(&generation.to_le_bytes());
        record[RECORD_EPID_OFFSET..RECORD_PAYLOAD_OFFSET].copy_from_slice(&snapshot.extended_pan_id);
        record[RECORD_PAYLOAD_OFFSET..RECORD_CRC_OFFSET]
            .get_mut(..payload.len())
            .ok_or(ReportingStoreError::Corrupt)?
            .copy_from_slice(payload);
        let crc = crc32(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let address = self.slot_address(sector, slot)?;
        self.storage.write(address, &record[..RECORD_COMMIT_OFFSET]).or(Err(ReportingStoreError::Hardware))?;
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, RECORD_COMMIT_OFFSET)?,
                &record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4],
            )
            .or(Err(ReportingStoreError::Hardware))?;

        let mut readback = [0_u8; REPORTING_JOURNAL_SLOT_SIZE];
        self.read_slot(sector, slot, &mut readback)?;
        if readback != record {
            return Err(ReportingStoreError::Hardware);
        }
        Ok(())
    }
}

impl<S, const SECTOR_SIZE: usize> ReportingStore for ReportingJournal<S, SECTOR_SIZE>
where
    S: NorFlash,
{
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentReporting>, ReportingStoreError> { self.scan() }

    #[inline]
    fn store(&mut self, snapshot: &PersistentReporting) -> Result<(), ReportingStoreError> {
        let result = self.commit(snapshot);
        if result.is_err() {
            // Rescan before the next attempt instead of trusting the cache.
            self.scanned = false;
            self.current = None;
        }
        result
    }
}

/// Restore-once / write-on-change policy over a [`ReportingStore`].
pub struct ReportingPersistence<S> {
    /// Fingerprint of the configuration last restored or committed.
    saved: Option<u32>,
    /// The durable store.
    store: S,
}

impl<S> ReportingPersistence<S>
where
    S: ReportingStore,
{
    /// The snapshot of `device`'s engine (and of `poll_control`) for `epid`.
    fn capture<M, R>(
        device: &ZigbeeDevice<M, R>,
        epid: IeeeAddress,
        poll_control: Option<PollControlState>,
    ) -> Result<PersistentReporting, ReportingStoreError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        let snapshot = PersistentReporting::capture(device.reporting(), epid)?;
        match poll_control {
            Some(state) => snapshot.with_poll_control(state),
            None => Ok(snapshot),
        }
    }

    /// The policy over `store`, with nothing restored or committed yet.
    #[must_use = "the persistence is only created"]
    #[inline]
    pub const fn new(store: S) -> Self { Self { saved: None, store } }

    /// Apply the stored snapshot when it belongs to the joined network.
    ///
    /// Call once after the product installed its default reporting, so a
    /// stored coordinator configuration replaces the defaults it covers.
    /// Returns the number of restored configurations.
    ///
    /// # Errors
    ///
    /// The store's failure, or [`ReportingStoreError::Corrupt`] if the stored
    /// or the current configuration cannot be decoded or encoded.
    #[inline]
    pub fn restore<M, R>(&mut self, device: &mut ZigbeeDevice<M, R>) -> Result<usize, ReportingStoreError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        self.restore_with(device, None)
    }

    /// [`restore`](Self::restore), also restoring the stored Poll Control
    /// values into `poll_control` (refused if outside its product limits).
    ///
    /// # Errors
    ///
    /// As [`restore`](Self::restore).
    #[inline]
    pub fn restore_with<M, R>(
        &mut self,
        device: &mut ZigbeeDevice<M, R>,
        mut poll_control: Option<&mut PollControlCluster>,
    ) -> Result<usize, ReportingStoreError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        let restored = match (device.joined_extended_pan_id(), self.store.load()?) {
            (Some(epid), Some(snapshot)) if snapshot.extended_pan_id() == epid => {
                let applied = snapshot.apply(device.reporting_mut())?;
                if let (Some(state), Some(cluster)) = (snapshot.poll_control(), poll_control.as_deref_mut()) {
                    cluster.restore_state(state);
                }
                applied
            },
            _ => 0,
        };
        if let Some(epid) = device.joined_extended_pan_id() {
            let state = poll_control.map(|cluster| cluster.state());
            self.saved = Some(Self::capture(device, epid, state)?.fingerprint());
        }
        Ok(restored)
    }

    /// The durable store.
    #[must_use = "the store is only borrowed"]
    #[inline]
    pub const fn store_mut(&mut self) -> &mut S { &mut self.store }

    /// Persist the engine configuration if it changed while joined.
    ///
    /// Returns `true` when a new snapshot was committed. A failed commit is
    /// retried by the next call.
    ///
    /// # Errors
    ///
    /// The store's failure, or [`ReportingStoreError::Corrupt`] if the
    /// configuration cannot be encoded.
    #[inline]
    pub fn sync<M, R>(&mut self, device: &ZigbeeDevice<M, R>) -> Result<bool, ReportingStoreError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        self.sync_with(device, None)
    }

    /// [`sync`](Self::sync), also persisting `poll_control`'s
    /// client-changeable values when they changed.
    ///
    /// # Errors
    ///
    /// As [`sync`](Self::sync).
    #[inline]
    pub fn sync_with<M, R>(
        &mut self,
        device: &ZigbeeDevice<M, R>,
        poll_control: Option<&PollControlCluster>,
    ) -> Result<bool, ReportingStoreError>
    where
        M: MacDriver,
        R: DeviceRole,
    {
        let Some(epid) = device.joined_extended_pan_id() else {
            return Ok(false);
        };
        let snapshot = Self::capture(device, epid, poll_control.map(PollControlCluster::state))?;
        let fingerprint = snapshot.fingerprint();
        if self.saved == Some(fingerprint) {
            return Ok(false);
        }
        self.store.store(&snapshot)?;
        self.saved = Some(fingerprint);
        Ok(true)
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the device query the reporting persistence needs lives with the persistence"
)]
impl<M, R> ZigbeeDevice<M, R>
where
    M: MacDriver,
    R: DeviceRole,
{
    /// Extended PAN ID of the joined network, `None` while not joined.
    #[must_use = "the network is only read"]
    #[inline]
    pub fn joined_extended_pan_id(&self) -> Option<IeeeAddress> {
        self.is_joined().then(|| self.bdb.zdo().nwk().nib().extended_pan_id).filter(|epid| *epid != [0; 8])
    }
}

/// `base` advanced by `offset` bytes.
fn offset_address(base: u32, offset: usize) -> Result<u32, ReportingStoreError> {
    u32::try_from(offset).ok().and_then(|delta| base.checked_add(delta)).ok_or(ReportingStoreError::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};
    use zigbee_zcl::{
        AttributeId,
        data_types::{ZclDataType, ZclValue},
        foundation::reporting::ReportDirection,
    };

    /// Extended PAN ID of the test network.
    const EPID: IeeeAddress = [0x33; 8];
    /// Bytes per erase sector of the mock flash.
    const SECTOR: usize = REPORTING_JOURNAL_SECTOR_SIZE;
    /// Start address of the second sector (`SECTOR`).
    const SECOND_SECTOR: u32 = 4096;
    /// Start address of a second sector outside the mock flash.
    const OUTSIDE_SECTOR: u32 = 2 * 4096;
    /// Slots per sector.
    const SLOTS: usize = SECTOR.div_euclid(REPORTING_JOURNAL_SLOT_SIZE);
    /// Client-written Poll Control values.
    const POLL: PollControlState = PollControlState {
        check_in_interval:   13200,
        fast_poll_timeout:   80,
        long_poll_interval:  120,
        short_poll_interval: 2,
    };

    /// The journal over the mock flash.
    type Journal = ReportingJournal<MockFlash, SECTOR>;

    /// The flash error of the mock.
    #[derive(Debug)]
    struct FlashError;

    impl NorFlashError for FlashError {
        fn kind(&self) -> NorFlashErrorKind { NorFlashErrorKind::Other }
    }

    /// Two sectors of word-programmable flash with fault injection.
    struct MockFlash {
        /// The flash contents.
        data:          [u8; 2 * SECTOR],
        /// Erase operations so far.
        erases:        usize,
        /// Successful program operations left before every write fails.
        programs_left: Option<usize>,
    }

    impl MockFlash {
        /// Erased flash without faults.
        const fn new() -> Self { Self { data: [0xFF; 2 * SECTOR], erases: 0, programs_left: None } }
    }

    impl ErrorType for MockFlash {
        type Error = FlashError;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
            let start = usize::try_from(offset).or(Err(FlashError))?;
            let end = start.checked_add(bytes.len()).ok_or(FlashError)?;
            bytes.copy_from_slice(self.data.get(start..end).ok_or(FlashError)?);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = SECTOR;
        const WRITE_SIZE: usize = 4;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), FlashError> {
            self.erases = self.erases.saturating_add(1);
            let start = usize::try_from(from).or(Err(FlashError))?;
            let end = usize::try_from(to).or(Err(FlashError))?;
            self.data.get_mut(start..end).ok_or(FlashError)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
            if let Some(left) = self.programs_left.as_mut() {
                *left = left.checked_sub(1).ok_or(FlashError)?;
            }
            let start = usize::try_from(offset).or(Err(FlashError))?;
            let end = start.checked_add(bytes.len()).ok_or(FlashError)?;
            let target = self.data.get_mut(start..end).ok_or(FlashError)?;
            for (cell, byte) in target.iter_mut().zip(bytes) {
                // NOR programming only clears bits.
                *cell &= *byte;
            }
            Ok(())
        }
    }

    /// A temperature Send configuration.
    const fn temperature(min: u16, max: u16, change: i16) -> ReportingConfig {
        ReportingConfig {
            attribute_id:      AttributeId(0),
            data_type:         ZclDataType::I16,
            direction:         ReportDirection::Send,
            max_interval:      max,
            min_interval:      min,
            reportable_change: Some(ZclValue::I16(change)),
        }
    }

    /// An engine with a temperature Send configuration of maximum interval
    /// `max` and a battery Receive configuration.
    fn engine(max: u16) -> ReportingEngine {
        let mut engine = ReportingEngine::new();
        assert_eq!(engine.configure_for_cluster(1, 0x0402, temperature(30, max, 50)), Ok(()));
        let receive = ReportingConfig {
            attribute_id:      AttributeId(0x21),
            data_type:         ZclDataType::NoData,
            direction:         ReportDirection::Receive,
            max_interval:      600,
            min_interval:      0,
            reportable_change: None,
        };
        assert_eq!(engine.configure_for_cluster(1, 0x0001, receive), Ok(()));
        engine
    }

    /// The snapshot for [`EPID`] of the engine [`engine`] builds for `max`.
    fn snapshot(max: u16) -> Option<PersistentReporting> { PersistentReporting::capture(&engine(max), EPID).ok() }

    /// Maximum interval of the temperature configuration in `engine`.
    fn max_interval(engine: &ReportingEngine) -> Option<u16> {
        engine.get_config(1, 0x0402, ReportDirection::Send, AttributeId(0)).map(|config| config.max_interval)
    }

    /// Maximum interval of the temperature configuration `store` loads.
    fn loaded_max_interval<S>(store: &mut S) -> Option<u16>
    where
        S: ReportingStore,
    {
        let loaded = store.load().ok()??;
        let mut restored = ReportingEngine::new();
        loaded.apply(&mut restored).ok()?;
        max_interval(&restored)
    }

    /// A journal over `flash` at offsets 0 and [`SECOND_SECTOR`].
    const fn journal(flash: MockFlash) -> Journal { ReportingJournal::new(flash, 0, SECOND_SECTOR) }

    #[test]
    fn snapshot_round_trips_through_the_engine() {
        let captured = assert_some!(snapshot(900));
        assert_eq!(captured.len(), 2);
        let mut restored = ReportingEngine::new();
        assert_eq!(restored.configure_for_cluster(1, 0x0402, temperature(10, 300, 50)), Ok(()));
        assert_eq!(captured.apply(&mut restored), Ok(2));
        assert_eq!(max_interval(&restored), Some(900));
        assert_eq!(PersistentReporting::capture(&restored, EPID), Ok(captured));
    }

    #[test]
    fn malformed_payloads_are_rejected_before_touching_the_engine() {
        let captured = assert_some!(snapshot(900));
        let payload = captured.payload();
        for len in 1..payload.len() {
            assert_eq!(
                PersistentReporting::from_parts(EPID, assert_some!(payload.get(..len))),
                Err(ReportingStoreError::Corrupt)
            );
        }
        let mut trailing = [0_u8; MAX_ENCODED_REPORTING_LEN];
        assert_some!(trailing.get_mut(..payload.len())).copy_from_slice(payload);
        let with_trailing_byte = assert_some!(trailing.get(..=payload.len()));
        assert_eq!(PersistentReporting::from_parts(EPID, with_trailing_byte), Err(ReportingStoreError::Corrupt));
        assert_eq!(PersistentReporting::from_parts([0; 8], payload), Err(ReportingStoreError::Corrupt));
        assert_eq!(PersistentReporting::from_parts(EPID, &[]), Err(ReportingStoreError::Corrupt));
    }

    #[test]
    fn poll_control_section_round_trips_and_old_snapshots_stay_readable() {
        let plain = assert_some!(snapshot(900));
        assert_eq!(plain.poll_control(), None);
        let with_poll = assert_ok!(plain.clone().with_poll_control(POLL));
        assert_eq!(with_poll.payload().len(), plain.payload().len().saturating_add(13));
        assert_eq!(with_poll.poll_control(), Some(POLL));
        assert_ne!(with_poll.fingerprint(), plain.fingerprint());
        // Only one section.
        assert_eq!(with_poll.clone().with_poll_control(POLL), Err(ReportingStoreError::Corrupt));
        // Records still apply with the section present.
        let mut restored = ReportingEngine::new();
        assert_eq!(with_poll.apply(&mut restored), Ok(2));
        assert_eq!(max_interval(&restored), Some(900));

        // Through the journal, and an older record without the section.
        let mut flash_journal = journal(MockFlash::new());
        assert_eq!(flash_journal.store(&plain), Ok(()));
        assert_eq!(flash_journal.load().map(|loaded| loaded.map(|stored| stored.poll_control())), Ok(Some(None)));
        assert_eq!(flash_journal.store(&with_poll), Ok(()));
        let loaded = assert_some!(assert_ok!(flash_journal.load()));
        assert_eq!(loaded.poll_control(), Some(POLL));
        assert_eq!(loaded, with_poll);

        // An empty engine still carries Poll Control.
        let empty_engine = assert_ok!(PersistentReporting::capture(&ReportingEngine::new(), EPID));
        let empty = assert_ok!(empty_engine.with_poll_control(POLL));
        assert_eq!(empty.poll_control(), Some(POLL));
        assert_eq!(
            PersistentReporting::from_parts(EPID, empty.payload()).map(|parsed| parsed.poll_control()),
            Ok(Some(POLL))
        );
    }

    #[test]
    fn malformed_poll_control_sections_are_rejected() {
        let with_poll = assert_ok!(assert_some!(snapshot(900)).with_poll_control(POLL));
        let payload = with_poll.payload();
        let records_end = assert_some!(payload.len().checked_sub(13));
        // Truncated section.
        for len in records_end.saturating_add(1)..payload.len() {
            assert_eq!(
                PersistentReporting::from_parts(EPID, assert_some!(payload.get(..len))),
                Err(ReportingStoreError::Corrupt)
            );
        }
        // Wrong tag.
        let mut bytes = [0_u8; MAX_ENCODED_REPORTING_LEN];
        assert_some!(bytes.get_mut(..payload.len())).copy_from_slice(payload);
        *assert_some!(bytes.get_mut(records_end)) = 0x21;
        assert_eq!(
            PersistentReporting::from_parts(EPID, assert_some!(bytes.get(..payload.len()))),
            Err(ReportingStoreError::Corrupt)
        );
        // Extra byte after the section.
        *assert_some!(bytes.get_mut(records_end)) = POLL_CONTROL_TAG;
        assert_eq!(
            PersistentReporting::from_parts(EPID, assert_some!(bytes.get(..=payload.len()))),
            Err(ReportingStoreError::Corrupt)
        );
    }

    #[test]
    fn analog_configuration_without_change_cannot_be_captured() {
        let mut changeless = ReportingEngine::new();
        let mut config = temperature(1, 2, 3);
        config.reportable_change = None;
        assert_eq!(changeless.configure_for_cluster(1, 0x0402, config), Ok(()));
        assert_eq!(PersistentReporting::capture(&changeless, EPID), Err(ReportingStoreError::Corrupt));
    }

    #[test]
    fn journal_on_erased_flash_is_empty_and_keeps_the_newest_record() {
        let mut flash_journal = journal(MockFlash::new());
        assert_eq!(flash_journal.load(), Ok(None));
        for max in [300, 600, 900] {
            assert_eq!(flash_journal.store(&assert_some!(snapshot(max))), Ok(()));
        }
        let mut reopened = journal(flash_journal.into_storage());
        assert_eq!(loaded_max_interval(&mut reopened), Some(900));
    }

    #[test]
    fn journal_rolls_over_and_survives_every_reopen() {
        let mut flash_journal = journal(MockFlash::new());
        let rounds = assert_ok!(u16::try_from(3_usize.saturating_mul(SLOTS)));
        for round in 0..=rounds {
            let max = round.saturating_add(100);
            assert_eq!(flash_journal.store(&assert_some!(snapshot(max))), Ok(()));
            let mut reopened = journal(flash_journal.into_storage());
            assert_eq!(loaded_max_interval(&mut reopened), Some(max), "round {round}");
            flash_journal = reopened;
        }
        assert!(flash_journal.into_storage().erases >= 3, "every rollover erases");
    }

    #[test]
    fn interrupted_writes_keep_the_previous_snapshot() {
        // Interrupt before the prefix, before the commit marker, and on the
        // first record after a rollover erase.
        for prefill in [1_u16, 2, assert_ok!(u16::try_from(SLOTS))] {
            for programs_left in [0_usize, 1] {
                let mut flash_journal = journal(MockFlash::new());
                for max in 0..prefill {
                    assert_eq!(flash_journal.store(&assert_some!(snapshot(max.saturating_add(200)))), Ok(()));
                }
                let mut failing_flash = flash_journal.into_storage();
                failing_flash.programs_left = Some(programs_left);
                let mut failing = journal(failing_flash);
                assert_eq!(failing.store(&assert_some!(snapshot(999))), Err(ReportingStoreError::Hardware));
                let mut flash = failing.into_storage();
                flash.programs_left = None;
                let mut reopened = journal(flash);
                assert_eq!(loaded_max_interval(&mut reopened), Some(prefill.saturating_add(199)));
                // The torn slot is skipped and the next commit still lands.
                assert_eq!(reopened.store(&assert_some!(snapshot(777))), Ok(()));
                assert_eq!(loaded_max_interval(&mut reopened), Some(777));
            }
        }
    }

    #[test]
    fn corrupted_record_falls_back_to_the_previous_generation() {
        let mut flash_journal = journal(MockFlash::new());
        for max in [300, 600] {
            assert_eq!(flash_journal.store(&assert_some!(snapshot(max))), Ok(()));
        }
        let mut flash = flash_journal.into_storage();
        flash.data[REPORTING_JOURNAL_SLOT_SIZE + RECORD_PAYLOAD_OFFSET] ^= 0x01;
        let mut reopened = journal(flash);
        assert_eq!(loaded_max_interval(&mut reopened), Some(300));
    }

    #[test]
    fn exhausted_generation_is_an_explicit_error() {
        let mut flash_journal = journal(MockFlash::new());
        let stored = assert_some!(snapshot(300));
        assert_eq!(flash_journal.store(&stored), Ok(()));
        flash_journal.current = Some((u32::MAX, 0));
        assert_eq!(flash_journal.store(&stored), Err(ReportingStoreError::GenerationExhausted));
    }

    #[test]
    fn invalid_geometry_is_a_hardware_error() {
        let mut overlapping: Journal = ReportingJournal::new(MockFlash::new(), 0, 0);
        assert_eq!(overlapping.load(), Err(ReportingStoreError::Hardware));
        let mut outside: Journal = ReportingJournal::new(MockFlash::new(), 0, OUTSIDE_SECTOR);
        assert_eq!(outside.load(), Err(ReportingStoreError::Hardware));
    }
}
