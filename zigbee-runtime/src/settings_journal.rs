//! Small durable application settings.
//!
//! Products keep a few client-writable values, for example a ZCL delay
//! attribute, across resets. [`SettingsJournal`] stores one opaque record of
//! at most [`MAX_SETTINGS_PAYLOAD`] bytes in an atomic two-sector flash
//! journal. The product owns the payload encoding and the restore policy;
//! this module only guarantees that a load returns the newest completely
//! written record or nothing:
//!
//! - every record carries a magic, a version, its length, a generation and a
//!   CRC-32, and its commit marker is written last;
//! - the whole slot is verified by read-back after the commit;
//! - records are appended to the current sector; when it is full the other
//!   sector is erased and written, so an interrupted erase or write always
//!   leaves the previous record;
//! - the newest valid generation wins; generation exhaustion is an error, never
//!   a silent wraparound.
//!
//! # Kinds
//!
//! Besides its own record (kind 0, [`SettingsKind::PRIMARY`]) a journal keeps
//! the newest record of up to [`SETTINGS_KINDS`]` - 1` further kinds, each
//! loaded and stored apart ([`SettingsStore::load_kind`],
//! [`SettingsStore::store_kind`]). A record of kind 0 has the layout version
//! 1 that every image before the kinds wrote and reads; a record of another
//! kind has the version [`KINDED_RECORD_VERSION`] and its kind in byte 6.
//! Such an older image therefore skips it as a record of another layout
//! (never decodes it, never takes it as its own record, never writes over its
//! slot) and keeps its kind-0 record; at its next change of sector it copies
//! only that one, and the other kinds are gone once both sectors have been
//! written by it. This image copies the newest record of every kind when it
//! changes sector: it reads them first, then erases the other sector and
//! writes them there before the new record, so a power loss in between
//! leaves each of them in one sector or the other.
//!
//! [`SettingsStore`] abstracts the journal for host tests
//! ([`RamSettingsStore`]).

use crate::nv_crc::{crc32_checked, crc32_matches};
use core::fmt::{self, Debug, Formatter};
use embedded_storage::nor_flash::NorFlash;

/// Size of one journal slot.
pub const SETTINGS_SLOT_SIZE: usize = 64;

/// Marks the start of a record.
const RECORD_MAGIC: [u8; 4] = *b"ZBST";
/// Version of the record layout of a kind-0 record.
const RECORD_VERSION: u8 = 1;
/// Version of the record layout of a record of another kind, whose kind is
/// byte [`RECORD_KIND_OFFSET`]; images before the kinds skip it.
pub const KINDED_RECORD_VERSION: u8 = 2;
/// Offset of the kind of a [`KINDED_RECORD_VERSION`] record.
const RECORD_KIND_OFFSET: usize = 6;
/// The kinds of record a journal keeps: 0 and the others up to it.
pub const SETTINGS_KINDS: usize = 4;
/// Offset of the record's little-endian generation.
const RECORD_GENERATION_OFFSET: usize = 8;
/// Offset of the payload, zero-padded to [`MAX_SETTINGS_PAYLOAD`].
const RECORD_PAYLOAD_OFFSET: usize = 12;
/// Offset of the CRC-32 over every byte before it.
const RECORD_CRC_OFFSET: usize = SETTINGS_SLOT_SIZE - 12;
/// Offset of the commit marker, written last.
const RECORD_COMMIT_OFFSET: usize = SETTINGS_SLOT_SIZE - 8;
/// The commit marker.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";

/// Largest payload of one record.
pub const MAX_SETTINGS_PAYLOAD: usize = RECORD_CRC_OFFSET - RECORD_PAYLOAD_OFFSET;

/// One kind of record of a journal, kept apart from the others (the
/// module's documentation, "Kinds").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SettingsKind(u8);

impl SettingsKind {
    /// The journal's own record (layout version 1).
    pub const PRIMARY: Self = Self(0);

    /// The kind's number, the index of its records.
    #[inline]
    #[must_use = "the number is only read"]
    pub const fn index(self) -> usize { usize::from(self.0) }

    /// The kind `kind`; `None` from [`SETTINGS_KINDS`] on.
    #[inline]
    #[must_use = "the kind is only built"]
    pub const fn new(kind: u8) -> Option<Self> {
        if usize::from(kind) < SETTINGS_KINDS { Some(Self(kind)) } else { None }
    }
}

/// Settings persistence failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsError {
    /// The generation counter cannot advance; the journal must be erased.
    GenerationExhausted,
    /// Flash failed, read-back differed, or the journal geometry is invalid.
    Hardware,
    /// The payload is empty or longer than [`MAX_SETTINGS_PAYLOAD`].
    InvalidLength,
}

/// One stored settings payload.
#[derive(Clone, PartialEq, Eq)]
pub struct SettingsRecord {
    /// The payload, zero-padded past `len`.
    bytes: [u8; MAX_SETTINGS_PAYLOAD],
    /// Payload length (1..=[`MAX_SETTINGS_PAYLOAD`]).
    len:   u8,
}

impl Debug for SettingsRecord {
    #[inline]
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple("SettingsRecord").field(&self.as_slice()).finish()
    }
}

impl SettingsRecord {
    /// The payload.
    #[must_use = "the payload is only borrowed"]
    #[inline]
    pub const fn as_slice(&self) -> &[u8] { self.bytes.get(..usize::from(self.len)).unwrap_or_default() }

    /// A record holding `payload` (1..=[`MAX_SETTINGS_PAYLOAD`] bytes).
    ///
    /// # Errors
    ///
    /// [`SettingsError::InvalidLength`] for an empty or overlong payload.
    #[inline]
    pub const fn new(payload: &[u8]) -> Result<Self, SettingsError> {
        let mut bytes = [0_u8; MAX_SETTINGS_PAYLOAD];
        let stored = bytes.get_mut(..payload.len()).ok_or(SettingsError::InvalidLength)?;
        stored.copy_from_slice(payload);
        let len = u8::try_from(payload.len()).ok().filter(const |len| *len != 0).ok_or(SettingsError::InvalidLength)?;
        Ok(Self { bytes, len })
    }
}

/// Durable storage of one settings record per [`SettingsKind`].
pub trait SettingsStore {
    /// The newest stored record of the journal's own kind, if any.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Hardware`] if the storage cannot be read.
    fn load(&mut self) -> Result<Option<SettingsRecord>, SettingsError>;

    /// The newest stored record of `kind`, if any.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Hardware`] if the storage cannot be read.
    fn load_kind(&mut self, kind: SettingsKind) -> Result<Option<SettingsRecord>, SettingsError>;

    /// Replace the stored record of the journal's own kind.
    ///
    /// # Errors
    ///
    /// [`SettingsError::Hardware`] if the record cannot be written and
    /// verified, [`SettingsError::GenerationExhausted`] if the journal is
    /// full for good.
    fn store(&mut self, record: &SettingsRecord) -> Result<(), SettingsError>;

    /// Replace the stored record of `kind`; the other kinds keep theirs.
    ///
    /// # Errors
    ///
    /// As [`Self::store`].
    fn store_kind(&mut self, kind: SettingsKind, record: &SettingsRecord) -> Result<(), SettingsError>;
}

/// RAM-only [`SettingsStore`] for tests and products without flash.
#[derive(Debug, Default)]
pub struct RamSettingsStore {
    /// The stored record of each kind.
    records: [Option<SettingsRecord>; SETTINGS_KINDS],
    /// Successful stores so far.
    writes:  usize,
}

impl RamSettingsStore {
    /// An empty store.
    #[must_use = "the store is only created"]
    #[inline]
    pub const fn new() -> Self { Self { records: [const { None }; SETTINGS_KINDS], writes: 0 } }

    /// Successful [`SettingsStore::store`] calls so far.
    #[must_use = "the count is only queried"]
    #[inline]
    pub const fn writes(&self) -> usize { self.writes }
}

impl SettingsStore for RamSettingsStore {
    #[inline]
    fn load(&mut self) -> Result<Option<SettingsRecord>, SettingsError> { self.load_kind(SettingsKind::PRIMARY) }

    #[inline]
    fn load_kind(&mut self, kind: SettingsKind) -> Result<Option<SettingsRecord>, SettingsError> {
        Ok(self.records.get(kind.index()).cloned().flatten())
    }

    #[inline]
    fn store(&mut self, record: &SettingsRecord) -> Result<(), SettingsError> {
        self.store_kind(SettingsKind::PRIMARY, record)
    }

    #[inline]
    fn store_kind(&mut self, kind: SettingsKind, record: &SettingsRecord) -> Result<(), SettingsError> {
        *self.records.get_mut(kind.index()).ok_or(SettingsError::Hardware)? = Some(record.clone());
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }
}

/// Where the newest record of one kind is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Newest {
    /// Its generation.
    generation: u32,
    /// Its slot in the sector.
    index:      usize,
    /// Its logical sector.
    sector:     usize,
}

/// Atomic two-sector journal of [`SettingsRecord`]s; see the module
/// documentation for the guarantees.
pub struct SettingsJournal<S, const SECTOR_SIZE: usize> {
    /// `(generation, sector)` of the newest committed record of any kind,
    /// once scanned: records are appended to that sector.
    current: Option<(u32, usize)>,
    /// The newest record of each kind, once scanned.
    newest:  [Option<Newest>; SETTINGS_KINDS],
    /// `current` and `newest` reflect the flash.
    scanned: bool,
    /// Start offsets of the two erase sectors.
    sectors: [u32; 2],
    /// The flash.
    storage: S,
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SettingsJournal<S, SECTOR_SIZE> {
    /// Slots in one sector.
    const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(SETTINGS_SLOT_SIZE);

    /// Writes `record` of `kind` as `generation` into slot `index` of
    /// `sector` and makes it the newest of its kind.
    fn append(
        &mut self,
        kind: SettingsKind,
        record: &SettingsRecord,
        generation: u32,
        sector: usize,
        index: usize,
    ) -> Result<(), SettingsError> {
        self.write_slot(sector, index, generation, kind, record)?;
        self.current = Some((generation, sector));
        *self.newest.get_mut(kind.index()).ok_or(SettingsError::Hardware)? = Some(Newest { generation, index, sector });
        Ok(())
    }

    /// Append `record` of `kind` with the next generation, moving to the
    /// other sector when the current one is full (with the newest record of
    /// every other kind, the module's documentation, "Kinds").
    fn commit(&mut self, kind: SettingsKind, record: &SettingsRecord) -> Result<(), SettingsError> {
        if !self.scanned {
            let _primary: Option<SettingsRecord> = self.scan()?;
        }
        let Some((newest, sector)) = self.current else {
            let index = if let Some(index) = self.first_erased_slot(0)? {
                index
            } else {
                self.erase_sector(0)?;
                0
            };
            return self.append(kind, record, 0, 0, index);
        };
        let generation = newest.checked_add(1).ok_or(SettingsError::GenerationExhausted)?;
        if let Some(index) = self.first_erased_slot(sector)? {
            return self.append(kind, record, generation, sector, index);
        }
        // The other kinds' newest records, read before the erase (either
        // sector may hold them).
        let mut carried: [Option<(SettingsKind, SettingsRecord)>; SETTINGS_KINDS] = [const { None }; SETTINGS_KINDS];
        for (other, (slot, known)) in (0_u8..).zip(carried.iter_mut().zip(self.newest)) {
            let Some(other_kind) = SettingsKind::new(other) else { break };
            if other_kind == kind {
                continue;
            }
            if let Some(Newest { generation: _, index, sector: from }) = known {
                let mut bytes = [0_u8; SETTINGS_SLOT_SIZE];
                self.read_slot(from, index, &mut bytes)?;
                // The scan decoded it; a record that no longer does stays
                // behind, as it would on a scan.
                *slot = Self::decode(&bytes).map(|(_, _, carried_record)| (other_kind, carried_record));
            }
        }
        let target = other_sector(sector);
        self.erase_sector(target)?;
        self.newest = [None; SETTINGS_KINDS];
        let mut next = generation;
        let mut index = 0;
        for carried_entry in carried.iter().flatten() {
            let (carried_kind, carried_record) = (carried_entry.0, &carried_entry.1);
            self.append(carried_kind, carried_record, next, target, index)?;
            next = next.checked_add(1).ok_or(SettingsError::GenerationExhausted)?;
            index = index.strict_add(1);
        }
        self.append(kind, record, next, target, index)
    }

    /// Generation, kind and payload of a committed, CRC-valid slot.
    fn decode(slot: &[u8; SETTINGS_SLOT_SIZE]) -> Option<(u32, SettingsKind, SettingsRecord)> {
        if slot[0..4] != RECORD_MAGIC || slot[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4] != RECORD_COMMIT {
            return None;
        }
        let kind = match slot[4] {
            RECORD_VERSION => SettingsKind::PRIMARY,
            // Kind 0 is only ever written with version 1.
            KINDED_RECORD_VERSION => SettingsKind::new(slot[RECORD_KIND_OFFSET]).filter(|kind| kind.0 != 0)?,
            _ => return None,
        };
        let mut crc = [0_u8; 4];
        crc.copy_from_slice(&slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4]);
        if !crc32_matches(&slot[..RECORD_CRC_OFFSET], u32::from_le_bytes(crc)) {
            return None;
        }
        // A length beyond the payload area is rejected.
        let payload = slot[RECORD_PAYLOAD_OFFSET..RECORD_CRC_OFFSET].get(..usize::from(slot[5]))?;
        let record = SettingsRecord::new(payload).ok()?;
        let mut generation = [0_u8; 4];
        generation.copy_from_slice(&slot[RECORD_GENERATION_OFFSET..RECORD_GENERATION_OFFSET + 4]);
        Some((u32::from_le_bytes(generation), kind, record))
    }

    /// Erase the logical `sector`.
    fn erase_sector(&mut self, sector: usize) -> Result<(), SettingsError> {
        let start = self.sector_start(sector)?;
        let end = offset_address(start, SECTOR_SIZE)?;
        self.storage.erase(start, end).or(Err(SettingsError::Hardware))
    }

    /// The first slot of the logical `sector` that is still erased.
    fn first_erased_slot(&mut self, sector: usize) -> Result<Option<usize>, SettingsError> {
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        for index in 0..Self::SLOTS_PER_SECTOR {
            self.read_slot(sector, index, &mut slot)?;
            if slot.iter().all(|byte| *byte == 0xFF) {
                return Ok(Some(index));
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
            && SETTINGS_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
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

    /// Recover the backing storage, consuming the journal.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// Journal over the two erase sectors at `first_sector` and
    /// `second_sector` (offsets into `storage`).
    ///
    /// `SECTOR_SIZE` must be a whole number (at least one) of slots. The check
    /// runs at compile time, when the journal is instantiated: a journal of
    /// another sector size does not build.
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        const {
            assert!(SECTOR_SIZE >= SETTINGS_SLOT_SIZE, "a sector holds at least one slot");
            assert!(SECTOR_SIZE.is_multiple_of(SETTINGS_SLOT_SIZE), "a sector holds whole slots");
            assert!(
                SECTOR_SIZE >= SETTINGS_KINDS.strict_mul(SETTINGS_SLOT_SIZE),
                "a sector holds the newest record of every kind"
            );
        }
        Self {
            current: None,
            newest: [None; SETTINGS_KINDS],
            scanned: false,
            sectors: [first_sector, second_sector],
            storage,
        }
    }

    /// Read `slot` of the logical `sector` into `record`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        record: &mut [u8; SETTINGS_SLOT_SIZE],
    ) -> Result<(), SettingsError> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, record).or(Err(SettingsError::Hardware))
    }

    /// Newest valid record of kind 0, after finding the newest of every
    /// kind; equal generations prefer scan order.
    fn scan(&mut self) -> Result<Option<SettingsRecord>, SettingsError> {
        if !self.geometry_ok() {
            return Err(SettingsError::Hardware);
        }
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        let mut primary: Option<SettingsRecord> = None;
        let mut newest = [None; SETTINGS_KINDS];
        let mut current: Option<(u32, usize)> = None;
        for sector in 0..2 {
            for index in 0..Self::SLOTS_PER_SECTOR {
                self.read_slot(sector, index, &mut slot)?;
                let Some((generation, kind, record)) = Self::decode(&slot) else {
                    continue;
                };
                if current.is_none_or(|(overall, _)| generation > overall) {
                    current = Some((generation, sector));
                }
                let Some(entry) = newest.get_mut(kind.index()) else { continue };
                if entry.is_none_or(|known: Newest| generation > known.generation) {
                    *entry = Some(Newest { generation, index, sector });
                    if kind == SettingsKind::PRIMARY {
                        primary = Some(record);
                    }
                }
            }
        }
        self.current = current;
        self.newest = newest;
        self.scanned = true;
        Ok(primary)
    }

    /// The newest record of `kind` (kind 0 by [`Self::scan`]).
    fn scan_kind(&mut self, kind: SettingsKind) -> Result<Option<SettingsRecord>, SettingsError> {
        let primary = self.scan()?;
        if kind == SettingsKind::PRIMARY {
            return Ok(primary);
        }
        let Some(Newest { generation: _, index, sector }) = self.newest.get(kind.index()).copied().flatten() else {
            return Ok(None);
        };
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        self.read_slot(sector, index, &mut slot)?;
        Ok(Self::decode(&slot).map(|(_, _, record)| record))
    }

    /// Start address of the logical `sector`.
    const fn sector_start(&self, sector: usize) -> Result<u32, SettingsError> {
        self.sectors.get(sector).copied().ok_or(SettingsError::Hardware)
    }

    /// Address of `slot` in the logical `sector`.
    fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, SettingsError> {
        let offset = slot.checked_mul(SETTINGS_SLOT_SIZE).ok_or(SettingsError::Hardware)?;
        offset_address(self.sector_start(sector)?, offset)
    }

    /// Commit `record` of `kind` as `generation` into slot `index` of the
    /// logical `sector` and verify it by read-back.
    fn write_slot(
        &mut self,
        sector: usize,
        index: usize,
        generation: u32,
        kind: SettingsKind,
        record: &SettingsRecord,
    ) -> Result<(), SettingsError> {
        let mut slot = [0xFF_u8; SETTINGS_SLOT_SIZE];
        slot[0..4].copy_from_slice(&RECORD_MAGIC);
        slot[4] = if kind == SettingsKind::PRIMARY { RECORD_VERSION } else { KINDED_RECORD_VERSION };
        slot[5] = record.len;
        slot[6..8].fill(0);
        slot[RECORD_KIND_OFFSET] = kind.0;
        slot[RECORD_GENERATION_OFFSET..RECORD_GENERATION_OFFSET + 4].copy_from_slice(&generation.to_le_bytes());
        // The record's bytes past its length are zero.
        slot[RECORD_PAYLOAD_OFFSET..RECORD_CRC_OFFSET].copy_from_slice(&record.bytes);
        let crc = crc32_checked(&slot[..RECORD_CRC_OFFSET]);
        slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let address = self.slot_address(sector, index)?;
        self.storage.write(address, &slot[..RECORD_COMMIT_OFFSET]).or(Err(SettingsError::Hardware))?;
        slot[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, RECORD_COMMIT_OFFSET)?,
                &slot[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4],
            )
            .or(Err(SettingsError::Hardware))?;

        let mut readback = [0_u8; SETTINGS_SLOT_SIZE];
        self.read_slot(sector, index, &mut readback)?;
        if readback != slot {
            return Err(SettingsError::Hardware);
        }
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SettingsStore for SettingsJournal<S, SECTOR_SIZE> {
    #[inline]
    fn load(&mut self) -> Result<Option<SettingsRecord>, SettingsError> { self.load_kind(SettingsKind::PRIMARY) }

    #[inline]
    fn load_kind(&mut self, kind: SettingsKind) -> Result<Option<SettingsRecord>, SettingsError> {
        self.scan_kind(kind)
    }

    #[inline]
    fn store(&mut self, record: &SettingsRecord) -> Result<(), SettingsError> {
        self.store_kind(SettingsKind::PRIMARY, record)
    }

    #[inline]
    fn store_kind(&mut self, kind: SettingsKind, record: &SettingsRecord) -> Result<(), SettingsError> {
        let result = self.commit(kind, record);
        if result.is_err() {
            // Rescan before the next attempt instead of trusting the cache.
            self.scanned = false;
            self.current = None;
        }
        result
    }
}

/// `base` advanced by `offset` bytes.
fn offset_address(base: u32, offset: usize) -> Result<u32, SettingsError> {
    u32::try_from(offset).ok().and_then(|delta| base.checked_add(delta)).ok_or(SettingsError::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};
    use heapless::Vec;

    /// Bytes per erase sector of the mock flash.
    const SECTOR: usize = 512;
    /// Start address of the second sector (`SECTOR`).
    const SECOND_SECTOR: u32 = 512;
    /// A second sector that overlaps the first.
    const OVERLAPPING_SECTOR: u32 = 256;
    /// Slots per sector.
    const SLOTS: usize = SECTOR.div_euclid(SETTINGS_SLOT_SIZE);

    /// The journal over the mock flash.
    type Journal = SettingsJournal<MockFlash, SECTOR>;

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

    /// A journal over `flash` at offsets 0 and [`SECOND_SECTOR`].
    const fn journal(flash: MockFlash) -> Journal { SettingsJournal::new(flash, 0, SECOND_SECTOR) }

    /// A three-byte record derived from `byte`.
    fn record(byte: u8) -> SettingsRecord {
        let mut bytes = [0; MAX_SETTINGS_PAYLOAD];
        bytes[..3].copy_from_slice(&[byte, byte ^ 0x5A, 3]);
        SettingsRecord { bytes, len: 3 }
    }

    #[test]
    fn erased_flash_loads_nothing_and_a_record_round_trips() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.load(), Ok(None));
        assert_eq!(j.store(&record(1)), Ok(()));
        assert_eq!(j.load(), Ok(Some(record(1))));
        // A fresh journal over the same flash finds it too.
        let mut reopened = journal(j.into_storage());
        assert_eq!(reopened.load(), Ok(Some(record(1))));
    }

    #[test]
    fn payload_length_is_bounded() {
        assert_eq!(SettingsRecord::new(&[]), Err(SettingsError::InvalidLength));
        assert_eq!(SettingsRecord::new(&[0; MAX_SETTINGS_PAYLOAD + 1]), Err(SettingsError::InvalidLength));
        let full = assert_ok!(SettingsRecord::new(&[0xA5; MAX_SETTINGS_PAYLOAD]));
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store(&full), Ok(()));
        assert_eq!(j.load(), Ok(Some(full)));
    }

    #[test]
    fn newest_record_survives_sector_rollover() {
        let count = assert_ok!(u8::try_from(3 * SLOTS));
        let mut j = journal(MockFlash::new());
        for n in 0..count {
            assert_eq!(j.store(&record(n)), Ok(()));
            assert_eq!(j.load(), Ok(Some(record(n))));
        }
        let flash = j.into_storage();
        // Erased flash needs no erase; then one erase per rollover.
        assert_eq!(flash.erases, 2);
        let mut reopened = journal(flash);
        assert_eq!(reopened.load(), Ok(Some(record(assert_some!(count.checked_sub(1))))));
    }

    #[test]
    fn torn_writes_keep_the_previous_record() {
        // Every program step of a commit: payload half, then the marker.
        for programs in 0..2 {
            let mut j = journal(MockFlash::new());
            assert_eq!(j.store(&record(1)), Ok(()));
            let mut failing_flash = j.into_storage();
            failing_flash.programs_left = Some(programs);
            let mut failing = journal(failing_flash);
            assert_eq!(failing.store(&record(2)), Err(SettingsError::Hardware));
            let mut flash = failing.into_storage();
            flash.programs_left = None;
            let mut reopened = journal(flash);
            assert_eq!(reopened.load(), Ok(Some(record(1))), "programs {programs}");
            // The half-written slot is skipped, not reused.
            assert_eq!(reopened.store(&record(3)), Ok(()));
            assert_eq!(reopened.load(), Ok(Some(record(3))));
        }
    }

    #[test]
    fn interrupted_rollover_keeps_the_previous_record() {
        let count = assert_ok!(u8::try_from(SLOTS));
        let mut j = journal(MockFlash::new());
        for n in 0..count {
            assert_eq!(j.store(&record(n)), Ok(()));
        }
        let mut failing_flash = j.into_storage();
        // The rollover erases sector 1, then the write fails.
        failing_flash.programs_left = Some(0);
        let mut failing = journal(failing_flash);
        assert_eq!(failing.store(&record(0xEE)), Err(SettingsError::Hardware));
        let mut flash = failing.into_storage();
        flash.programs_left = None;
        let mut reopened = journal(flash);
        assert_eq!(reopened.load(), Ok(Some(record(assert_some!(count.checked_sub(1))))));
    }

    #[test]
    fn corrupt_and_garbage_slots_are_ignored() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store(&record(1)), Ok(()));
        assert_eq!(j.store(&record(2)), Ok(()));
        let mut flash = j.into_storage();
        // Flip a payload bit of the newest record: its CRC fails.
        flash.data[SETTINGS_SLOT_SIZE + RECORD_PAYLOAD_OFFSET] ^= 0x01;
        // Random non-erased bytes in sector 1.
        for (byte, n) in flash.data[SECTOR..SECTOR + 100].iter_mut().zip(0_u8..) {
            *byte = n.wrapping_mul(37);
        }
        let mut garbled = journal(flash);
        assert_eq!(garbled.load(), Ok(Some(record(1))));
        // A length beyond the payload area is rejected even with a valid CRC.
        let mut overlong_flash = garbled.into_storage();
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        slot.copy_from_slice(&overlong_flash.data[..SETTINGS_SLOT_SIZE]);
        slot[5] = assert_some!(assert_ok!(u8::try_from(MAX_SETTINGS_PAYLOAD)).checked_add(1));
        slot[RECORD_GENERATION_OFFSET] = 9;
        let crc = crc32_checked(&slot[..RECORD_CRC_OFFSET]);
        slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        overlong_flash.data[..SETTINGS_SLOT_SIZE].copy_from_slice(&slot);
        let mut overlong = journal(overlong_flash);
        assert_eq!(overlong.load(), Ok(None));
    }

    #[test]
    fn generation_exhaustion_is_an_error() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store(&record(1)), Ok(()));
        let mut flash = j.into_storage();
        // Rewrite the record with the last generation and a valid CRC.
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        slot.copy_from_slice(&flash.data[..SETTINGS_SLOT_SIZE]);
        slot[RECORD_GENERATION_OFFSET..RECORD_GENERATION_OFFSET + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = crc32_checked(&slot[..RECORD_CRC_OFFSET]);
        slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        flash.data[..SETTINGS_SLOT_SIZE].copy_from_slice(&slot);
        let mut exhausted = journal(flash);
        assert_eq!(exhausted.load(), Ok(Some(record(1))));
        assert_eq!(exhausted.store(&record(2)), Err(SettingsError::GenerationExhausted));
        assert_eq!(exhausted.load(), Ok(Some(record(1))));
    }

    /// A CRC unit that miscomputes the newest record does not make the
    /// journal pass over it to the older one (the identity record: the
    /// factory address would then replace the restored one and the
    /// network's keys be wiped); its disagreement with the table ends the
    /// run instead.
    #[test]
    fn a_record_the_crc_unit_miscomputes_ends_the_run() {
        use crate::nv_crc::testing::{Disagreed, MARKER, WRONG_ON_MARKED, with_engine, without_engine};
        let marked = assert_ok!(SettingsRecord::new(&MARKER));
        let flash = without_engine(|| {
            let mut j = journal(MockFlash::new());
            assert_eq!(j.store(&record(1)), Ok(()));
            assert_eq!(j.store(&marked), Ok(()));
            let mut table = journal(j.into_storage());
            assert_eq!(table.load(), Ok(Some(marked.clone())), "intact on the table");
            table.into_storage()
        });
        let mut wrong = journal(flash);
        assert_eq!(with_engine(&WRONG_ON_MARKED, || wrong.load()), Err(Disagreed));
        // A unit that is right on every record reads the newest.
        let mut unmarked = journal(MockFlash::new());
        assert_eq!(unmarked.store(&record(1)), Ok(()));
        assert_eq!(unmarked.store(&record(2)), Ok(()));
        assert_eq!(with_engine(&WRONG_ON_MARKED, || unmarked.load()), Ok(Ok(Some(record(2)))));
    }

    /// Kind `n`.
    const fn kind(n: u8) -> SettingsKind { SettingsKind(n) }

    #[test]
    fn each_kind_keeps_its_own_newest_record() {
        assert_eq!(SettingsKind::new(assert_ok!(u8::try_from(SETTINGS_KINDS))), None);
        let mut j = journal(MockFlash::new());
        assert_eq!(j.load_kind(kind(1)), Ok(None));
        assert_eq!(j.store(&record(1)), Ok(()));
        assert_eq!(j.store_kind(kind(1), &record(0x41)), Ok(()));
        assert_eq!(j.store_kind(kind(3), &record(0x43)), Ok(()));
        assert_eq!(j.store_kind(kind(1), &record(0x51)), Ok(()));
        assert_eq!(j.load(), Ok(Some(record(1))), "the other kinds are not the journal's own record");
        assert_eq!(j.load_kind(kind(1)), Ok(Some(record(0x51))));
        assert_eq!(j.load_kind(kind(2)), Ok(None));
        let mut reopened = journal(j.into_storage());
        assert_eq!(reopened.load_kind(kind(3)), Ok(Some(record(0x43))));
        assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x51))));
        assert_eq!(reopened.load(), Ok(Some(record(1))));
    }

    /// A record of kind 0 keeps the layout of the images before the kinds
    /// (version 1, bytes 6 and 7 zero); another kind has version 2, which
    /// those images skip, and its kind in byte 6.
    #[test]
    fn only_records_of_other_kinds_carry_the_new_version() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store(&record(1)), Ok(()));
        assert_eq!(j.store_kind(kind(2), &record(2)), Ok(()));
        let flash = j.into_storage();
        assert_eq!((flash.data[4], flash.data[6], flash.data[7]), (RECORD_VERSION, 0, 0));
        let mut second = [0_u8; SETTINGS_SLOT_SIZE];
        second.copy_from_slice(&flash.data[SETTINGS_SLOT_SIZE..2 * SETTINGS_SLOT_SIZE]);
        assert_eq!((second[4], second[6], second[7]), (KINDED_RECORD_VERSION, 2, 0));
        // A version-2 slot naming kind 0, or a kind past the last, is no
        // record of this journal either.
        for (kind_byte, readable) in [(0, false), (1, true), (assert_ok!(u8::try_from(SETTINGS_KINDS)), false)] {
            let mut slot = second;
            slot[RECORD_KIND_OFFSET] = kind_byte;
            let crc = crc32_checked(&slot[..RECORD_CRC_OFFSET]);
            slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
            assert_eq!(Journal::decode(&slot).is_some(), readable, "kind byte {kind_byte}");
        }
    }

    /// An image before the kinds reads the slots as they lie: it skips every
    /// slot whose version is not 1 and appends after the last written slot.
    /// Its kind-0 records and this journal's other kinds then live side by
    /// side, each read by its own reader.
    #[test]
    fn records_an_older_image_appends_after_other_kinds_are_read() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store(&record(1)), Ok(()));
        assert_eq!(j.store_kind(kind(1), &record(0x41)), Ok(()));
        let mut flash = j.into_storage();
        // The older image's commit: its newest record is generation 0, so it
        // writes generation 1 into the first erased slot (2), the same
        // generation as the kind-1 record.
        let mut slot = [0_u8; SETTINGS_SLOT_SIZE];
        slot.copy_from_slice(&flash.data[..SETTINGS_SLOT_SIZE]);
        slot[RECORD_PAYLOAD_OFFSET] = 7;
        slot[RECORD_GENERATION_OFFSET] = 1;
        let crc = crc32_checked(&slot[..RECORD_CRC_OFFSET]);
        slot[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        flash.data[2 * SETTINGS_SLOT_SIZE..3 * SETTINGS_SLOT_SIZE].copy_from_slice(&slot);
        let mut reopened = journal(flash);
        assert_eq!(
            reopened.load().map(|loaded| loaded.map(|found| found.as_slice().first().copied())),
            Ok(Some(Some(7)))
        );
        assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x41))));
        // This journal goes on above both generations.
        assert_eq!(reopened.store(&record(9)), Ok(()));
        assert_eq!(reopened.load(), Ok(Some(record(9))));
        assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x41))));
    }

    #[test]
    fn a_change_of_sector_keeps_the_newest_record_of_every_kind() {
        let mut j = journal(MockFlash::new());
        assert_eq!(j.store_kind(kind(1), &record(0x41)), Ok(()));
        assert_eq!(j.store_kind(kind(3), &record(0x43)), Ok(()));
        // Three changes of sector by kind-0 records, then by kind-3 records.
        let count = assert_ok!(u8::try_from(3 * SLOTS));
        for n in 0..count {
            assert_eq!(j.store(&record(n)), Ok(()));
        }
        for n in 0..count {
            assert_eq!(j.store_kind(kind(3), &record(n ^ 0x80)), Ok(()));
        }
        let last = assert_some!(count.checked_sub(1));
        assert_eq!(j.load(), Ok(Some(record(last))));
        assert_eq!(j.load_kind(kind(1)), Ok(Some(record(0x41))));
        assert_eq!(j.load_kind(kind(3)), Ok(Some(record(last ^ 0x80))));
        let mut reopened = journal(j.into_storage());
        assert_eq!(reopened.load(), Ok(Some(record(last))));
        assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x41))));
        assert_eq!(reopened.load_kind(kind(3)), Ok(Some(record(last ^ 0x80))));
    }

    /// A power loss at every program step of a change of sector leaves each
    /// kind's newest record (or the new one) readable, and the next change
    /// of sector still carries all of them.
    #[test]
    fn a_change_of_sector_cut_at_any_step_loses_no_kind() {
        // Fill sector 0: kind 1, kind 2, then kind-0 records.
        let filled = || {
            let mut j = journal(MockFlash::new());
            let stored = [j.store_kind(kind(1), &record(0x41)), j.store_kind(kind(2), &record(0x42))];
            let records: Vec<_, SLOTS> = (2_u8..).take(SLOTS - 2).map(|n| j.store(&record(n))).collect();
            assert!(stored.iter().chain(&records).all(Result::is_ok));
            j.into_storage()
        };
        let last = assert_ok!(u8::try_from(SLOTS - 1));
        // Two carried records and the new one, two program steps each.
        for programs in 0..6 {
            let mut cut_flash = filled();
            cut_flash.programs_left = Some(programs);
            let mut failing = journal(cut_flash);
            assert_eq!(failing.store(&record(0xEE)), Err(SettingsError::Hardware), "cut after {programs}");
            let mut flash = failing.into_storage();
            flash.programs_left = None;
            let mut reopened = journal(flash);
            assert_eq!(reopened.load(), Ok(Some(record(last))), "cut after {programs}");
            assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x41))), "cut after {programs}");
            assert_eq!(reopened.load_kind(kind(2)), Ok(Some(record(0x42))), "cut after {programs}");
            // Two more changes of sector keep everything.
            for n in (0_u8..).take(2 * SLOTS) {
                assert_eq!(reopened.store(&record(n)), Ok(()));
            }
            assert_eq!(reopened.load_kind(kind(1)), Ok(Some(record(0x41))), "cut after {programs}");
            assert_eq!(reopened.load_kind(kind(2)), Ok(Some(record(0x42))), "cut after {programs}");
        }
    }

    #[test]
    fn the_ram_store_keeps_each_kind() {
        let mut store = RamSettingsStore::new();
        assert_eq!(store.store(&record(1)), Ok(()));
        assert_eq!(store.store_kind(kind(2), &record(2)), Ok(()));
        assert_eq!(store.load(), Ok(Some(record(1))));
        assert_eq!(store.load_kind(kind(2)), Ok(Some(record(2))));
        assert_eq!(store.load_kind(kind(1)), Ok(None));
        assert_eq!(store.writes(), 2);
    }

    #[test]
    fn invalid_geometry_is_refused() {
        let mut j: SettingsJournal<MockFlash, SECTOR> = SettingsJournal::new(MockFlash::new(), 0, OVERLAPPING_SECTOR);
        assert_eq!(j.load(), Err(SettingsError::Hardware));
        assert_eq!(j.store(&record(1)), Err(SettingsError::Hardware));
    }
}
