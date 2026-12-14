//! Streamed multi-slot Trust Center device journal (`ncp-capacity`).
//!
//! The coordinator NCP keeps up to 320 Trust Center devices (ZRHP spec 8.9).
//! A full snapshot is 24 710 bytes (24.1 KiB), so it cannot use the
//! single-slot [`TrustCenterDeviceJournal`] (one 4 KiB record). This journal
//! streams one snapshot across consecutive 4 KiB chunk slots of a logical
//! sector (2 × 32 KiB on the ESP32-H2 NCP) without a full-size RAM buffer.
//!
//! # Chunk slot layout (4 096 bytes)
//!
//! | offset      | size | field                                              |
//! |-------------|------|----------------------------------------------------|
//! | 0           | 4    | magic `ZBTS`                                       |
//! | 4           | 1    | encoding version (Trust Center record version 7; 6 is still read) |
//! | 5           | 1    | chunk index `k`                                    |
//! | 6           | 1    | chunk count `n`                                    |
//! | 7           | 1    | reserved, 0                                        |
//! | 8           | 4    | generation                                         |
//! | 12          | 4    | total encoded length of the snapshot               |
//! | 16          | 2    | payload bytes in this chunk                        |
//! | 18          | 2    | reserved, 0                                        |
//! | 20          | ≤ 4 060 | payload (erased after the payload)              |
//! | 4 080       | 4    | CRC-32 of the whole encoded snapshot               |
//! | 4 084       | 4    | CRC-32 of bytes 0..4 084 of this chunk             |
//! | 4 088       | 4    | commit marker `CMIT`, **last chunk only**          |
//! | 4 092       | 4    | erased                                             |
//!
//! # Commit discipline
//!
//! A store writes the prefix (bytes 0..4 088) of every chunk first and the
//! single commit marker of the last chunk only after all of them. A snapshot
//! is authoritative only when chunks `0..n` sit in consecutive slots of one
//! sector, agree on generation, count and length, each chunk CRC holds, the
//! payload CRC matches the whole-snapshot CRC, the last chunk carries the
//! commit marker **and** the payload decodes to a valid state. Anything else
//! (a torn store, a bit error, an unknown version) is ignored and the newest
//! older complete snapshot stays current.
//!
//! New snapshots are appended after the last programmed slot of the active
//! sector. When they no longer fit, the other sector is erased and the
//! snapshot is written there from slot 0; the previous sector stays intact
//! until the new snapshot is committed, so a power cut during the erase or
//! the write keeps the previous complete state. Generations never wrap
//! (`GenerationExhausted`).
//!
//! Every successful store is verified by reading back each chunk and
//! comparing it byte for byte with a re-encoding of the state.
//!
//! # Compatibility
//!
//! A committed single-slot `ZBTC` record (versions 1..=6) written by
//! [`TrustCenterDeviceJournal`] at a 4 KiB-aligned slot is read as a
//! complete snapshot of its generation, so a product that previously placed
//! that journal at the start of each logical sector migrates on its next
//! store (the following generation is written in this format).
//! Firmware without `ncp-capacity` does not read `ZBTS` chunks and starts
//! with an empty Trust Center table; it never reuses an APS counter (the
//! global limit lives in this journal and in the security journal's
//! reservation, spec 8.4).
//!
//! # Endurance
//!
//! A snapshot of `d` devices uses `ceil((d · 75 + ~700) / 4 060)` slots, so
//! a 32 KiB sector holds 8 one-slot snapshots (≤ 44 devices), and a full
//! 320-device snapshot (7 slots) causes one 32 KiB erase per store. Products
//! with sustained Trust Center churn must budget erase cycles accordingly
//! (what stores a snapshot, and a stores-per-day budget:
//! [`crate::trust_center_runtime`]); delta records (spec 8.9 "appends") are
//! not implemented.

#[cfg(feature = "journal-pre-erase")]
use crate::spare_erase::SpareErase;
use crate::{
    nv_crc::{
        CRC_INIT,
        confirm_mismatch,
        crc32_checked,
        crc32_matches,
        crc32_update,
        crc32_update_checked,
        engine_installed,
        table_crc32_update,
    },
    trust_center_store::{
        self,
        MAX_ENCODED_TRUST_CENTER_STATE_LEN,
        NCP_COUNT_HIGH_RECORD_VERSION,
        PersistentTrustCenterState,
        RECORD_MAGIC,
        RECORD_VERSION,
        SnapshotSink,
        SnapshotSource,
        TRUST_CENTER_JOURNAL_SLOT_SIZE,
        TrustCenterDeviceJournal,
        TrustCenterDeviceStore,
    },
};
use embedded_storage::nor_flash::NorFlash;

/// Size of one chunk slot (also the single-slot journal's record size).
pub const TRUST_CENTER_STREAM_SLOT_SIZE: usize = TRUST_CENTER_JOURNAL_SLOT_SIZE;
/// Short name of [`TRUST_CENTER_STREAM_SLOT_SIZE`] for the slot layout.
const SLOT: usize = TRUST_CENTER_STREAM_SLOT_SIZE;
/// Magic of every chunk slot.
const CHUNK_MAGIC: [u8; 4] = *b"ZBTS";
/// Bytes of the chunk header in front of the payload.
const HEADER_LEN: usize = 20;
/// Offset of the CRC-32 of the whole encoded snapshot.
const STREAM_CRC_OFFSET: usize = SLOT - 16;
/// Offset of the CRC-32 of the chunk's bytes in front of it.
const CHUNK_CRC_OFFSET: usize = SLOT - 12;
/// Bytes a store programs before the commit marker: everything in front of
/// it.
const PREFIX_LEN: usize = SLOT - 8;
/// Offset of the commit marker (last chunk only).
const COMMIT_OFFSET: usize = SLOT - 8;
/// The commit marker.
const COMMIT: [u8; 4] = *b"CMIT";
/// Payload bytes one chunk carries.
pub const TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK: usize = STREAM_CRC_OFFSET - HEADER_LEN;
/// Chunks of the largest snapshot.
pub const TRUST_CENTER_STREAM_MAX_CHUNKS: usize =
    MAX_ENCODED_TRUST_CENTER_STATE_LEN.div_ceil(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK);
/// Smallest logical sector that holds the largest snapshot.
pub const TRUST_CENTER_STREAM_MIN_SECTOR_SIZE: usize = TRUST_CENTER_STREAM_MAX_CHUNKS * SLOT;
/// Read-back granularity for erased-slot checks and verification.
const READBACK: usize = 128;

const _: () = assert!(TRUST_CENTER_STREAM_MAX_CHUNKS <= 0xFF, "a chunk index and count fit a byte");
const _: () = assert!(SLOT.is_multiple_of(READBACK), "a slot is read back in whole units");

/// Crash-safe Trust Center journal whose snapshots span several slots.
///
/// `SECTOR_SIZE` is each of the two logical sectors (a multiple of 4 KiB and
/// at least [`TRUST_CENTER_STREAM_MIN_SECTOR_SIZE`]). The journal caches only
/// the location of the current snapshot, not the state itself.
pub struct Journal<S, const SECTOR_SIZE: usize> {
    /// Location of the current snapshot, once scanned.
    current:  Option<Located>,
    /// `current` reflects the flash (a scan, a load or a store happened).
    scanned:  bool,
    /// Start addresses of the two logical sectors.
    sectors:  [u32; 2],
    /// Pre-erase of the sector not holding `current`.
    #[cfg(feature = "journal-pre-erase")]
    spare:    SpareErase,
    /// The flash.
    storage:  S,
    /// `current` was decoded (load) or written and verified (store), not
    /// only framed: the other sector then holds only older generations.
    #[cfg(feature = "journal-pre-erase")]
    verified: bool,
}

/// Where a complete snapshot sits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Located {
    /// Generation of the snapshot.
    generation: u32,
    /// Logical sector (0 or 1).
    sector:     usize,
    /// First slot in the sector.
    slot:       usize,
    /// Slots the snapshot occupies (1 for a single-slot `ZBTC` record).
    slots:      usize,
}

/// Snapshot geometry shared by the writer, the verifier and the reader.
#[derive(Debug, Clone, Copy)]
struct Stream {
    /// Chunks of the snapshot.
    chunks:     usize,
    /// CRC-32 of the whole encoded snapshot.
    crc:        u32,
    /// Generation of the snapshot.
    generation: u32,
    /// Encoded length of the whole snapshot.
    total_len:  usize,
    /// Trust Center record version of the payload encoding.
    version:    u8,
}

/// [`SnapshotSink`] that only runs the CRC over the encoding.
struct CrcSink(u32);

/// Builds each chunk image from the encoder's output, then programs its
/// prefix or compares the whole slot with flash.
struct ChunkWriter<'journal, S, const SECTOR_SIZE: usize> {
    /// Image of the chunk being built.
    buffer:  [u8; SLOT],
    /// Index of the chunk being built.
    chunk:   usize,
    /// Payload bytes in `buffer`.
    fill:    usize,
    /// The journal written to.
    journal: &'journal mut Journal<S, SECTOR_SIZE>,
    /// Logical sector of the snapshot.
    sector:  usize,
    /// First slot of the snapshot.
    slot:    usize,
    /// The snapshot's geometry.
    stream:  Stream,
    /// Compare with flash instead of programming.
    verify:  bool,
}

/// Reads a validated snapshot's payload chunk by chunk (one slot buffer).
struct ChunkSource<'journal, S, const SECTOR_SIZE: usize> {
    /// Image of the chunk `loaded`.
    buffer:   &'journal mut [u8; SLOT],
    /// A storage error is reported as `Hardware`, never as corruption.
    error:    Option<trust_center_store::Error>,
    /// The journal read from.
    journal:  &'journal mut Journal<S, SECTOR_SIZE>,
    /// The chunk in `buffer`, once read and re-validated.
    loaded:   Option<usize>,
    /// Payload bytes consumed.
    position: usize,
    /// Logical sector of the snapshot.
    sector:   usize,
    /// First slot of the snapshot.
    slot:     usize,
    /// The snapshot's geometry.
    stream:   Stream,
}

impl Stream {
    /// Payload bytes of chunk `chunk`.
    const fn payload_len(&self, chunk: usize) -> usize {
        let remaining = self.total_len.saturating_sub(chunk.saturating_mul(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK));
        if remaining < TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK {
            remaining
        } else {
            TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK
        }
    }
}

impl<S, const SECTOR_SIZE: usize> Journal<S, SECTOR_SIZE> {
    /// Bytes in one logical sector.
    pub const SECTOR_SIZE: usize = SECTOR_SIZE;
    /// Chunk slots in one logical sector.
    pub const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(SLOT);

    /// The flash, back from the journal.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// Create a journal over two distinct logical sectors of `storage`.
    ///
    /// `SECTOR_SIZE` must be at least [`TRUST_CENTER_STREAM_MIN_SECTOR_SIZE`]
    /// and a whole number of slots. The check runs at compile time, when the
    /// journal is instantiated: a journal of another sector size does not
    /// build.
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        const {
            assert!(SECTOR_SIZE >= TRUST_CENTER_STREAM_MIN_SECTOR_SIZE, "a sector holds the largest snapshot");
            assert!(SECTOR_SIZE.is_multiple_of(SLOT), "a sector holds whole slots");
        }
        Self {
            current: None,
            scanned: false,
            sectors: [first_sector, second_sector],
            #[cfg(feature = "journal-pre-erase")]
            spare: SpareErase::new(),
            storage,
            #[cfg(feature = "journal-pre-erase")]
            verified: false,
        }
    }

    /// Record whether `current` is validated; an unvalidated one also
    /// voids every pre-erase.
    #[cfg(feature = "journal-pre-erase")]
    const fn set_verified(&mut self, verified: bool) {
        self.verified = verified;
        if !verified {
            self.spare.forget();
        }
    }

    /// Borrow the flash.
    #[inline]
    #[must_use = "the storage is only borrowed"]
    pub const fn storage(&self) -> &S { &self.storage }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> Journal<S, SECTOR_SIZE> {
    /// First slot after the last programmed slot of `sector`. Slots past it
    /// are erased; a torn snapshot below it is never written over.
    fn append_slot(&mut self, sector: usize) -> Result<usize, trust_center_store::Error> {
        for slot in (0..Self::SLOTS_PER_SECTOR).rev() {
            if !self.slot_erased(sector, slot)? {
                return Ok(slot.saturating_add(1));
            }
        }
        Ok(0)
    }

    /// The current snapshot for a store. Without a prior
    /// [`TrustCenterDeviceStore::load_into`] scan, the newest complete
    /// snapshot by framing and CRCs: its generation is at least that of the
    /// newest decodable one, so the next snapshot is still ordered after
    /// every survivor.
    fn current(&mut self) -> Result<Option<Located>, trust_center_store::Error> {
        if !self.geometry_ok() {
            return Err(trust_center_store::Error::Hardware);
        }
        if !self.scanned {
            self.current = self.newest_framed(None)?;
            self.scanned = true;
            #[cfg(feature = "journal-pre-erase")]
            self.set_verified(false);
        }
        Ok(self.current)
    }

    /// Decode the framed snapshot at `located` into `state` in place,
    /// straight from flash. `Ok(false)` (with `state` unspecified) when it
    /// does not decode to a valid state or no longer matches `located`.
    fn decode_snapshot(
        &mut self,
        located: Located,
        state: &mut PersistentTrustCenterState,
    ) -> Result<bool, trust_center_store::Error> {
        let mut buffer = [0_u8; SLOT];
        self.read_slot(located.sector, located.slot, &mut buffer)?;
        if buffer[0..4] == RECORD_MAGIC {
            return Ok(located.slots == 1
                && TrustCenterDeviceJournal::<S>::decode_record_into(&buffer, state) == Some(located.generation));
        }
        let Some(stream) = chunk_header(&buffer, 0) else {
            return Ok(false);
        };
        if (stream.generation, stream.chunks) != (located.generation, located.slots) {
            return Ok(false);
        }
        let mut source = ChunkSource {
            buffer: &mut buffer,
            error: None,
            journal: self,
            loaded: None,
            position: 0,
            sector: located.sector,
            slot: located.slot,
            stream,
        };
        let decoded = state.decode_source_version_into(stream.version, &mut source);
        if let Some(error) = source.error {
            return Err(error);
        }
        Ok(decoded.is_some_and(|result| result.is_ok()))
    }

    /// Erase the logical sector `sector` starting at `start`, through its
    /// pre-erase progress.
    #[cfg(feature = "journal-pre-erase")]
    fn erase_sector(&mut self, sector: usize, start: u32) -> Result<(), trust_center_store::Error> {
        let len = sector_len::<SECTOR_SIZE>()?;
        self.spare
            .erase_for_rollover(&mut self.storage, sector, start, len)
            .map_err(|_flash| trust_center_store::Error::Hardware)
    }

    /// Erase the logical sector starting at `start`.
    #[cfg(not(feature = "journal-pre-erase"))]
    fn erase_sector(&mut self, _sector: usize, start: u32) -> Result<(), trust_center_store::Error> {
        let end = start.checked_add(sector_len::<SECTOR_SIZE>()?).ok_or(trust_center_store::Error::Hardware)?;
        self.storage.erase(start, end).map_err(|_flash| trust_center_store::Error::Hardware)
    }

    /// Validate the framing and CRCs of the snapshot starting at
    /// `(sector, slot)` without decoding it.
    ///
    /// Checks every chunk's framing and CRC, the commit marker and the
    /// whole-snapshot CRC (a single-slot record: its framing and CRC).
    /// `Ok(None)` for anything that is not a complete, committed snapshot;
    /// `Err` only for a storage failure.
    fn frame_snapshot(&mut self, sector: usize, slot: usize) -> Result<Option<Located>, trust_center_store::Error> {
        let mut buffer = [0_u8; SLOT];
        self.read_slot(sector, slot, &mut buffer)?;
        if buffer[0..4] == RECORD_MAGIC {
            return Ok(TrustCenterDeviceJournal::<S>::frame_record(&buffer).map(|generation| Located {
                generation,
                sector,
                slot,
                slots: 1,
            }));
        }
        let Some(stream) = chunk_header(&buffer, 0) else {
            return Ok(None);
        };
        if slot.saturating_add(stream.chunks) > Self::SLOTS_PER_SECTOR {
            return Ok(None);
        }
        let Some(crc) = self.stream_crc(sector, slot, &stream, &mut buffer, crc32_update)? else {
            return Ok(None);
        };
        if !crc != stream.crc {
            // The table decides whether the snapshot is corrupt or the CRC
            // engine wrong (`nv_crc::confirm_mismatch` ends the run then):
            // the chunks again, through the table.
            if engine_installed() {
                self.read_slot(sector, slot, &mut buffer)?;
                if let Some(table) = self.stream_crc(sector, slot, &stream, &mut buffer, table_crc32_update)? {
                    confirm_mismatch(crc, table);
                }
            }
            return Ok(None);
        }
        Ok(Some(Located { generation: stream.generation, sector, slot, slots: stream.chunks }))
    }

    /// Whether the flash and the sectors fit the journal's layout.
    fn geometry_ok(&self) -> bool {
        let [first, second] = self.sectors;
        first != second
            && usize::try_from(first.abs_diff(second)).is_ok_and(|distance| distance >= SECTOR_SIZE)
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && READBACK.is_multiple_of(S::READ_SIZE)
            && SLOT.is_multiple_of(S::WRITE_SIZE)
            && PREFIX_LEN.is_multiple_of(S::WRITE_SIZE)
            && COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && SECTOR_SIZE.is_multiple_of(S::ERASE_SIZE)
            && sector_len::<SECTOR_SIZE>().is_ok()
            && self.sectors.iter().all(|sector| {
                usize::try_from(*sector).is_ok_and(|start| {
                    start.is_multiple_of(S::ERASE_SIZE)
                        && start.checked_add(SECTOR_SIZE).is_some_and(|end| end <= self.storage.capacity())
                })
            })
    }

    /// Newest complete snapshot by framing and CRCs (no decode), with a
    /// generation below `below` when given. Only candidates newer than the
    /// best so far are validated; a slot's header alone selects candidates.
    fn newest_framed(&mut self, below: Option<u32>) -> Result<Option<Located>, trust_center_store::Error> {
        let mut best: Option<Located> = None;
        let mut header = [0_u8; READBACK];
        for sector in 0..2 {
            let mut slot = 0;
            while slot < Self::SLOTS_PER_SECTOR {
                let address = self.slot_address(sector, slot)?;
                self.storage.read(address, &mut header).map_err(|_flash| trust_center_store::Error::Hardware)?;
                let candidate = candidate_generation(&header).filter(|generation| {
                    below.is_none_or(|bound| *generation < bound)
                        && best.is_none_or(|newest| *generation > newest.generation)
                });
                if candidate.is_some()
                    && let Some(located) = self.frame_snapshot(sector, slot)?
                {
                    best = Some(located);
                    slot = slot.saturating_add(located.slots);
                    continue;
                }
                slot = slot.saturating_add(1);
            }
        }
        Ok(best)
    }

    /// Read slot `slot` of `sector` into `output`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        output: &mut [u8; SLOT],
    ) -> Result<(), trust_center_store::Error> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, output).map_err(|_flash| trust_center_store::Error::Hardware)
    }

    /// Program (`verify == false`) or byte-compare (`verify == true`) the
    /// chunks of `state` at `(sector, slot..)`.
    fn run_chunks(
        &mut self,
        sector: usize,
        slot: usize,
        stream: Stream,
        state: &PersistentTrustCenterState,
        verify: bool,
    ) -> Result<(), trust_center_store::Error> {
        let mut writer =
            ChunkWriter { buffer: [0xFF; SLOT], chunk: 0, fill: 0, journal: self, sector, slot, stream, verify };
        let written = state.encode_as(&mut writer, stream.version)?;
        if written != stream.total_len || writer.fill != 0 || writer.chunk != stream.chunks {
            return Err(trust_center_store::Error::Hardware);
        }
        Ok(())
    }

    /// Address of `slot` in the logical `sector`.
    fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, trust_center_store::Error> {
        let start = self.sectors.get(sector).copied().ok_or(trust_center_store::Error::Hardware)?;
        offset_address(start, slot.checked_mul(SLOT).ok_or(trust_center_store::Error::Hardware)?)
    }

    /// Whether every byte of slot `slot` of `sector` is erased.
    fn slot_erased(&mut self, sector: usize, slot: usize) -> Result<bool, trust_center_store::Error> {
        let base = self.slot_address(sector, slot)?;
        let mut chunk = [0_u8; READBACK];
        for offset in (0..SLOT).step_by(READBACK) {
            self.storage
                .read(offset_address(base, offset)?, &mut chunk)
                .map_err(|_flash| trust_center_store::Error::Hardware)?;
            if chunk.iter().any(|byte| *byte != 0xFF) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Store `state` after the current snapshot, or in the other sector
    /// when it does not fit or `rollover` asks for the move.
    fn store_snapshot(
        &mut self,
        state: &PersistentTrustCenterState,
        rollover: bool,
    ) -> Result<(), trust_center_store::Error> {
        state.validate()?;
        let current = self.current()?;
        let generation = match current {
            Some(located) => located.generation.checked_add(1).ok_or(trust_center_store::Error::GenerationExhausted)?,
            None => 0,
        };
        let stream = Self::stream_for(state, generation)?;
        // Append after the current snapshot, or roll over: erase the other
        // sector (the current one stays intact until the new commit).
        let append = match current {
            Some(_) if rollover => None,
            Some(located) => Some(self.append_slot(located.sector)?)
                .filter(|slot| slot.checked_add(stream.chunks).is_some_and(|end| end <= Self::SLOTS_PER_SECTOR))
                .map(|slot| (located.sector, slot)),
            None => None,
        };
        let (sector, slot) =
            append.unwrap_or_else(|| current.map_or((0, 0), |located| (other_sector(located.sector), 0)));
        let result = self.write_after_erase(append.is_none(), sector, slot, stream, state);
        if let Err(error) = result {
            self.current = None;
            self.scanned = false;
            #[cfg(feature = "journal-pre-erase")]
            self.set_verified(false);
            return Err(error);
        }
        self.current = Some(Located { generation, sector, slot, slots: stream.chunks });
        // Written and read back (`write_snapshot` verifies).
        #[cfg(feature = "journal-pre-erase")]
        self.set_verified(true);
        Ok(())
    }

    /// The running CRC (`update`, from `CRC_INIT`) over the payloads of the
    /// snapshot's chunks starting at `(sector, slot)`, `buffer` holding the
    /// first chunk: `Ok(None)` if a chunk does not belong to `stream`.
    fn stream_crc(
        &mut self,
        sector: usize,
        slot: usize,
        stream: &Stream,
        buffer: &mut [u8; SLOT],
        update: fn(u32, &[u8]) -> u32,
    ) -> Result<Option<u32>, trust_center_store::Error> {
        let mut crc = CRC_INIT;
        for chunk in 0..stream.chunks {
            if chunk != 0 {
                self.read_slot(sector, slot.saturating_add(chunk), buffer)?;
            }
            if !chunk_matches(buffer, stream, chunk) {
                return Ok(None);
            }
            let Some(payload) = payload(buffer, stream.payload_len(chunk)) else {
                return Ok(None);
            };
            crc = update(crc, payload);
        }
        Ok(Some(crc))
    }

    /// Geometry and CRC of the snapshot of `state` as `generation`.
    fn stream_for(state: &PersistentTrustCenterState, generation: u32) -> Result<Stream, trust_center_store::Error> {
        // Version 6 while the state needs nothing newer: older firmware
        // keeps reading the table.
        let version = state.record_version();
        let total_len = state.encoded_len_as(version);
        let chunks = total_len.div_ceil(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK);
        if total_len == 0 || chunks > TRUST_CENTER_STREAM_MAX_CHUNKS {
            return Err(trust_center_store::Error::Full);
        }
        let mut crc = CrcSink(CRC_INIT);
        if state.encode_as(&mut crc, version)? != total_len {
            return Err(trust_center_store::Error::Corrupt);
        }
        Ok(Stream { chunks, crc: !crc.0, generation, total_len, version })
    }

    /// Erase `sector` first when `erase` asks for it (a rollover), then
    /// write the snapshot.
    fn write_after_erase(
        &mut self,
        erase: bool,
        sector: usize,
        slot: usize,
        stream: Stream,
        state: &PersistentTrustCenterState,
    ) -> Result<(), trust_center_store::Error> {
        if erase {
            let start = self.sectors.get(sector).copied().ok_or(trust_center_store::Error::Hardware)?;
            self.erase_sector(sector, start)?;
        }
        self.write_snapshot(sector, slot, stream, state)
    }

    /// Program the chunks of `state` at `(sector, slot..)`, then the commit
    /// marker, and verify the whole snapshot.
    fn write_snapshot(
        &mut self,
        sector: usize,
        slot: usize,
        stream: Stream,
        state: &PersistentTrustCenterState,
    ) -> Result<(), trust_center_store::Error> {
        self.run_chunks(sector, slot, stream, state, false)?;
        // The single commit marker, after every chunk prefix. TLSR8258-style
        // flash can only program from SRAM; stage it on the stack.
        let marker = COMMIT;
        let last_chunk = slot
            .checked_add(stream.chunks)
            .and_then(|end| end.checked_sub(1))
            .ok_or(trust_center_store::Error::Hardware)?;
        let last = self.slot_address(sector, last_chunk)?;
        self.storage
            .write(offset_address(last, COMMIT_OFFSET)?, &marker)
            .map_err(|_flash| trust_center_store::Error::Hardware)?;
        self.run_chunks(sector, slot, stream, state, true)
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> TrustCenterDeviceStore for Journal<S, SECTOR_SIZE> {
    #[inline]
    fn clear(&mut self) -> Result<(), trust_center_store::Error> {
        if !self.geometry_ok() {
            return Err(trust_center_store::Error::Hardware);
        }
        self.current = None;
        self.scanned = false;
        #[cfg(feature = "journal-pre-erase")]
        self.set_verified(false);
        let len = sector_len::<SECTOR_SIZE>()?;
        for sector in self.sectors {
            let end = sector.checked_add(len).ok_or(trust_center_store::Error::Hardware)?;
            self.storage.erase(sector, end).map_err(|_flash| trust_center_store::Error::Hardware)?;
        }
        self.scanned = true;
        Ok(())
    }

    /// Store `state` into the spare sector even if the current one has
    /// room (`journal-pre-erase`); without it, a plain store.
    #[inline]
    fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.store_snapshot(state, cfg!(feature = "journal-pre-erase"))
    }

    #[inline]
    fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
        let mut state = PersistentTrustCenterState::new([0; 8]);
        Ok(self.load_into(&mut state)?.then_some(state))
    }

    #[inline]
    fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
        if !self.geometry_ok() {
            return Err(trust_center_store::Error::Hardware);
        }
        if self.scanned {
            let Some(located) = self.current else {
                return Ok(false);
            };
            if self.frame_snapshot(located.sector, located.slot)? == Some(located)
                && self.decode_snapshot(located, state)?
            {
                return Ok(true);
            }
            // The flash changed under the cache: rescan on the next call.
            self.current = None;
            self.scanned = false;
            #[cfg(feature = "journal-pre-erase")]
            self.set_verified(false);
            return Err(trust_center_store::Error::Corrupt);
        }
        // Newest decodable snapshot: complete snapshots newest first, with
        // `state` as the decode scratch; one that does not decode falls back
        // to the next older one.
        let mut below = None;
        loop {
            let Some(located) = self.newest_framed(below)? else {
                self.current = None;
                self.scanned = true;
                #[cfg(feature = "journal-pre-erase")]
                self.set_verified(false);
                return Ok(false);
            };
            if self.decode_snapshot(located, state)? {
                self.current = Some(located);
                self.scanned = true;
                #[cfg(feature = "journal-pre-erase")]
                self.set_verified(true);
                return Ok(true);
            }
            below = Some(located.generation);
        }
    }

    /// Pre-erase the sector that does not hold the current, validated
    /// snapshot (it only holds older generations), one erase unit per call
    /// (`journal-pre-erase`; without it, nothing).
    #[inline]
    fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> {
        #[cfg(feature = "journal-pre-erase")]
        {
            if !self.geometry_ok() {
                return Err(trust_center_store::Error::Hardware);
            }
            let Some(current) = self.current.filter(|_| self.scanned && self.verified) else {
                return Ok(false);
            };
            let spare = other_sector(current.sector);
            let start = self.sectors.get(spare).copied().ok_or(trust_center_store::Error::Hardware)?;
            let len = sector_len::<SECTOR_SIZE>()?;
            self.spare.step(&mut self.storage, spare, start, len).map_err(|_flash| trust_center_store::Error::Hardware)
        }
        #[cfg(not(feature = "journal-pre-erase"))]
        Ok(false)
    }

    #[inline]
    fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
        self.store_snapshot(state, false)
    }

    /// Half of the current sector is used, the spare is fully pre-erased
    /// and moving would gain room (the snapshot is not already first in
    /// its sector). A join stores about ten snapshots; a sector holds
    /// eight. Never without `journal-pre-erase`.
    #[inline]
    fn wants_compaction(&self) -> bool {
        #[cfg(feature = "journal-pre-erase")]
        {
            self.current.filter(|_| self.scanned && self.verified).is_some_and(|current| {
                current.slot > 0
                    && current.slot.saturating_add(current.slots).saturating_mul(2) >= Self::SLOTS_PER_SECTOR
                    && sector_len::<SECTOR_SIZE>()
                        .is_ok_and(|len| self.spare.is_complete(other_sector(current.sector), len))
            })
        }
        #[cfg(not(feature = "journal-pre-erase"))]
        false
    }
}

impl SnapshotSink for CrcSink {
    fn put(&mut self, bytes: &[u8]) -> Result<(), trust_center_store::Error> {
        self.0 = crc32_update_checked(self.0, bytes);
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ChunkWriter<'_, S, SECTOR_SIZE> {
    /// Frame the chunk in `buffer` and program its prefix, or compare the
    /// whole slot (with the commit marker on the last chunk) with flash.
    fn finish_chunk(&mut self) -> Result<(), trust_center_store::Error> {
        let index = self.chunk;
        if index >= self.stream.chunks || self.fill != self.stream.payload_len(index) {
            return Err(trust_center_store::Error::Hardware);
        }
        let last = index.checked_add(1) == Some(self.stream.chunks);
        let address = self.journal.slot_address(self.sector, self.slot.saturating_add(index))?;
        let buffer = &mut self.buffer;
        buffer[0..4].copy_from_slice(&CHUNK_MAGIC);
        buffer[4] = self.stream.version;
        buffer[5] = u8::try_from(index).map_err(|_overflow| trust_center_store::Error::Hardware)?;
        buffer[6] = u8::try_from(self.stream.chunks).map_err(|_overflow| trust_center_store::Error::Hardware)?;
        buffer[7] = 0;
        buffer[8..12].copy_from_slice(&self.stream.generation.to_le_bytes());
        let total_len =
            u32::try_from(self.stream.total_len).map_err(|_overflow| trust_center_store::Error::Hardware)?;
        buffer[12..16].copy_from_slice(&total_len.to_le_bytes());
        let fill = u16::try_from(self.fill).map_err(|_overflow| trust_center_store::Error::Hardware)?;
        buffer[16..18].copy_from_slice(&fill.to_le_bytes());
        buffer[18..20].fill(0);
        buffer[STREAM_CRC_OFFSET..STREAM_CRC_OFFSET + 4].copy_from_slice(&self.stream.crc.to_le_bytes());
        let crc = crc32_checked(&buffer[..CHUNK_CRC_OFFSET]);
        buffer[CHUNK_CRC_OFFSET..CHUNK_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        if self.verify {
            if last {
                buffer[COMMIT_OFFSET..COMMIT_OFFSET + 4].copy_from_slice(&COMMIT);
            }
            let mut read = [0_u8; READBACK];
            for (expected, offset) in buffer.as_chunks::<READBACK>().0.iter().zip((0..SLOT).step_by(READBACK)) {
                self.journal
                    .storage
                    .read(offset_address(address, offset)?, &mut read)
                    .map_err(|_flash| trust_center_store::Error::Hardware)?;
                if read != *expected {
                    return Err(trust_center_store::Error::Hardware);
                }
            }
        } else {
            self.journal
                .storage
                .write(address, &buffer[..PREFIX_LEN])
                .map_err(|_flash| trust_center_store::Error::Hardware)?;
        }
        self.buffer = [0xFF; SLOT];
        self.fill = 0;
        self.chunk = self.chunk.saturating_add(1);
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SnapshotSink for ChunkWriter<'_, S, SECTOR_SIZE> {
    fn put(&mut self, mut bytes: &[u8]) -> Result<(), trust_center_store::Error> {
        while !bytes.is_empty() {
            if self.chunk >= self.stream.chunks {
                return Err(trust_center_store::Error::Full);
            }
            let capacity = self.stream.payload_len(self.chunk);
            let window = self
                .buffer
                .get_mut(HEADER_LEN.saturating_add(self.fill)..HEADER_LEN.saturating_add(capacity))
                .ok_or(trust_center_store::Error::Hardware)?;
            let (head, rest) =
                bytes.split_at_checked(bytes.len().min(window.len())).ok_or(trust_center_store::Error::Hardware)?;
            window.get_mut(..head.len()).ok_or(trust_center_store::Error::Hardware)?.copy_from_slice(head);
            self.fill = self.fill.saturating_add(head.len());
            bytes = rest;
            if self.fill == capacity {
                self.finish_chunk()?;
            }
        }
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ChunkSource<'_, S, SECTOR_SIZE> {
    /// Payload byte at absolute stream offset `index`.
    fn at(&mut self, index: usize) -> Result<u8, trust_center_store::Error> {
        if index >= self.stream.total_len {
            return Err(trust_center_store::Error::Corrupt);
        }
        let chunk = index.div_euclid(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK);
        if self.loaded != Some(chunk) {
            self.loaded = None;
            if let Err(error) = self.journal.read_slot(self.sector, self.slot.saturating_add(chunk), self.buffer) {
                self.error = Some(error);
                return Err(error);
            }
            // Re-validate: the flash must not have changed since the scan.
            if !chunk_matches(self.buffer, &self.stream, chunk) {
                return Err(trust_center_store::Error::Corrupt);
            }
            self.loaded = Some(chunk);
        }
        let offset = HEADER_LEN.saturating_add(index.rem_euclid(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK));
        self.buffer.get(offset).copied().ok_or(trust_center_store::Error::Corrupt)
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SnapshotSource for ChunkSource<'_, S, SECTOR_SIZE> {
    fn byte(&mut self) -> Result<u8, trust_center_store::Error> {
        let mut byte = [0_u8];
        self.take(&mut byte)?;
        let [value] = byte;
        Ok(value)
    }

    fn byte_at(&mut self, index: usize) -> Result<u8, trust_center_store::Error> {
        let absolute = self.position.checked_add(index).ok_or(trust_center_store::Error::Corrupt)?;
        self.at(absolute)
    }

    fn remaining(&self) -> usize { self.stream.total_len.saturating_sub(self.position) }

    fn take(&mut self, out: &mut [u8]) -> Result<(), trust_center_store::Error> {
        if out.len() > self.remaining() {
            return Err(trust_center_store::Error::Corrupt);
        }
        for byte in out.iter_mut() {
            *byte = self.at(self.position)?;
            self.position = self.position.saturating_add(1);
        }
        Ok(())
    }
}

/// Generation of a slot that may start a snapshot (a legacy record or chunk
/// 0), from its header only; full validation follows.
fn candidate_generation(header: &[u8; READBACK]) -> Option<u32> {
    (header[0..4] == RECORD_MAGIC || (header[0..4] == CHUNK_MAGIC && readable_version(header[4]) && header[5] == 0))
        .then(|| u32::from_le_bytes([header[8], header[9], header[10], header[11]]))
}

/// Snapshot geometry announced by chunk `index`'s header (no CRC check).
const fn chunk_header(slot: &[u8; SLOT], index: usize) -> Option<Stream> {
    if slot[0..4] != CHUNK_MAGIC || !readable_version(slot[4]) || usize::from(slot[5]) != index {
        return None;
    }
    let chunks = usize::from(slot[6]);
    let total_len = usize::try_from(u32::from_le_bytes([slot[12], slot[13], slot[14], slot[15]])).ok()?;
    if chunks == 0
        || chunks > TRUST_CENTER_STREAM_MAX_CHUNKS
        || total_len == 0
        || total_len > MAX_ENCODED_TRUST_CENTER_STATE_LEN
        || total_len.div_ceil(TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK) != chunks
    {
        return None;
    }
    Some(Stream {
        chunks,
        crc: u32::from_le_bytes([
            slot[STREAM_CRC_OFFSET],
            slot[STREAM_CRC_OFFSET + 1],
            slot[STREAM_CRC_OFFSET + 2],
            slot[STREAM_CRC_OFFSET + 3],
        ]),
        generation: u32::from_le_bytes([slot[8], slot[9], slot[10], slot[11]]),
        total_len,
        version: slot[4],
    })
}

/// Whether `slot` is chunk `index` of `stream`, intact and (for the last
/// chunk) committed.
fn chunk_matches(slot: &[u8; SLOT], stream: &Stream, index: usize) -> bool {
    let Some(header) = chunk_header(slot, index) else {
        return false;
    };
    let payload_len = stream.payload_len(index);
    let last = index.checked_add(1) == Some(stream.chunks);
    let chunk_crc = u32::from_le_bytes([
        slot[CHUNK_CRC_OFFSET],
        slot[CHUNK_CRC_OFFSET + 1],
        slot[CHUNK_CRC_OFFSET + 2],
        slot[CHUNK_CRC_OFFSET + 3],
    ]);
    header.version == stream.version
        && header.generation == stream.generation
        && header.total_len == stream.total_len
        && header.chunks == stream.chunks
        && header.crc == stream.crc
        && slot[7] == 0
        && usize::from(u16::from_le_bytes([slot[16], slot[17]])) == payload_len
        && slot[18..20] == [0, 0]
        && slot
            .get(HEADER_LEN.saturating_add(payload_len)..STREAM_CRC_OFFSET)
            .is_some_and(|erased| erased.iter().all(|byte| *byte == 0xFF))
        && crc32_matches(&slot[..CHUNK_CRC_OFFSET], chunk_crc)
        && (!last || slot[COMMIT_OFFSET..COMMIT_OFFSET + 4] == COMMIT)
}

/// `base + offset`, if it fits the 32-bit flash address space.
fn offset_address(base: u32, offset: usize) -> Result<u32, trust_center_store::Error> {
    u32::try_from(offset).ok().and_then(|delta| base.checked_add(delta)).ok_or(trust_center_store::Error::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

/// The first `len` payload bytes of the chunk image `slot`.
const fn payload(slot: &[u8; SLOT], len: usize) -> Option<&[u8]> { slot.get(HEADER_LEN..)?.get(..len) }

/// Chunk encodings this build reads: the current one, and version 6 (before
/// the EZSP hashed link-key root), so an update keeps the Trust Center
/// table; the next store writes the current version.
const fn readable_version(version: u8) -> bool { version == RECORD_VERSION || version == NCP_COUNT_HIGH_RECORD_VERSION }

/// `SECTOR_SIZE` as a flash length.
const fn sector_len<const SECTOR_SIZE: usize>() -> Result<u32, trust_center_store::Error> {
    u32::try_from(SECTOR_SIZE).map_err(const |_overflow| trust_center_store::Error::Hardware)
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use super::*;
    use crate::trust_center_store::{
        MAX_APPLICATION_KEY_REQUESTS,
        MAX_PENDING_UNKNOWN_REMOVALS,
        NetworkKeyRotation,
        NetworkKeyRotationPhase,
        PendingApplicationLinkKey,
        PendingTrustCenterLinkKey,
        PendingUnknownRemoval,
        PersistentTrustCenterDevice,
        TRUST_CENTER_JOURNAL_SECTOR_SIZE,
    };
    use alloc::{vec, vec::Vec};
    use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};
    use zigbee_bdb::{
        attributes::NetworkKeyUpdateMethod,
        trust_center::{self, MAX_TRUST_CENTER_DEVICES},
    };
    use zigbee_types::ShortAddress;

    /// Each of the two logical sectors of the mock flash.
    const SECTOR: usize = 32 * 1024;
    /// Start address of the second logical sector.
    const SECOND_SECTOR: u32 = 32 * 1024;
    /// Chunk slots in one logical sector.
    const SLOTS: usize = SECTOR.div_euclid(SLOT);

    /// The journal under test.
    type TestJournal = Journal<MockFlash, SECTOR>;

    /// Every failure of the mock flash.
    #[derive(Debug)]
    struct MockError;

    /// Two 32 KiB sectors. A power cut is simulated by `cut_after`: the
    /// operation that exhausts it programs/erases only its first half and
    /// fails, and every later operation fails.
    struct MockFlash {
        bytes:     Vec<u8>,
        cut_after: Option<usize>,
        erases:    usize,
        programs:  usize,
    }

    impl NorFlashError for MockError {
        fn kind(&self) -> NorFlashErrorKind { NorFlashErrorKind::Other }
    }

    impl MockFlash {
        fn new() -> Self { Self { bytes: vec![0xFF; 2 * SECTOR], cut_after: None, erases: 0, programs: 0 } }

        fn power_on(mut self) -> Self {
            self.cut_after = None;
            self
        }

        /// Returns `true` when the operation may run completely.
        fn step(&mut self) -> Result<bool, MockError> {
            match self.cut_after {
                None => Ok(true),
                Some(0) => Err(MockError),
                Some(remaining) => {
                    let left = remaining.saturating_sub(1);
                    self.cut_after = Some(left);
                    Ok(left != 0)
                },
            }
        }
    }

    impl ErrorType for MockFlash {
        type Error = MockError;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.bytes.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let start = usize::try_from(offset).map_err(|_overflow| MockError)?;
            let end = start.checked_add(bytes.len()).ok_or(MockError)?;
            let source = self.bytes.get(start..end).ok_or(MockError)?;
            bytes.copy_from_slice(source);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = 4096;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let complete = self.step()?;
            self.erases = self.erases.saturating_add(1);
            let start = usize::try_from(from).map_err(|_overflow| MockError)?;
            let full_end = usize::try_from(to).map_err(|_overflow| MockError)?;
            let end =
                if complete { full_end } else { start.saturating_add(full_end.saturating_sub(start).div_euclid(2)) };
            self.bytes.get_mut(start..end).ok_or(MockError)?.fill(0xFF);
            if complete { Ok(()) } else { Err(MockError) }
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            let complete = self.step()?;
            self.programs = self.programs.saturating_add(1);
            let start = usize::try_from(offset).map_err(|_overflow| MockError)?;
            let len = if complete { bytes.len() } else { bytes.len().div_euclid(2) };
            let end = start.checked_add(len).ok_or(MockError)?;
            let destination = self.bytes.get_mut(start..end).ok_or(MockError)?;
            for (dst, src) in destination.iter_mut().zip(bytes) {
                if (*dst & *src) != *src {
                    return Err(MockError);
                }
                *dst &= *src;
            }
            if complete { Ok(()) } else { Err(MockError) }
        }
    }

    /// Chunk `index` of the snapshot whose first chunk is at the absolute
    /// slot `slot` of `flash`.
    fn chunk(flash: &mut MockFlash, slot: usize, index: usize) -> Option<&mut [u8]> {
        let start = slot.checked_add(index)?.checked_mul(SLOT)?;
        flash.bytes.get_mut(start..start.checked_add(SLOT)?)
    }

    fn device(index: usize, tag: u8) -> PersistentTrustCenterDevice {
        let [low, ..] = index.to_le_bytes();
        PersistentTrustCenterDevice {
            device: trust_center::Device::new(ieee(index), [tag ^ low; 16], trust_center::KeyOrigin::GeneratedUnique)
                .with_parent_address([0x33; 8])
                .with_short_address(ShortAddress::new(u16::try_from(index).unwrap_or(u16::MAX).wrapping_add(0x1000)))
                .with_key_attributes(trust_center::KeyAttributes::Verified)
                .with_join_timeout_remaining_secs(0)
                .with_active(true),
            outgoing_frame_counter: 0x10,
            outgoing_frame_counter_limit: 0x410,
            incoming_frame_counter: (u32::from(tag) << 8_u32) | u32::try_from(index).unwrap_or(u32::MAX),
            incoming_frame_counter_valid: true,
            network_key_pending: false,
            confirm_key_pending: None,
            removal_pending: false,
            new_network_key_delivered: index.is_multiple_of(7),
            is_router: Some(index.is_multiple_of(3)),
            pending_link_key: index.is_multiple_of(11).then_some(PendingTrustCenterLinkKey {
                key: [0xC0 | tag; 16],
                outgoing_frame_counter: 1,
                outgoing_frame_counter_limit: 0x401,
                transported: index.is_multiple_of(2),
            }),
        }
    }

    /// Absolute slot index of the first chunk of the snapshot at `located`.
    const fn first_slot(located: Located) -> usize { located.sector.saturating_mul(SLOTS).saturating_add(located.slot) }

    fn ieee(index: usize) -> [u8; 8] {
        let [low, high, ..] = index.to_le_bytes();
        [low, high, 0x7E, 0x7E, 0x7E, 0x7E, 0x7E, 0x01]
    }

    fn journal(flash: MockFlash) -> TestJournal { TestJournal::new(flash, 0, SECOND_SECTOR) }

    /// The state a journal over `flash` loads.
    fn journal_load(flash: MockFlash) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
        journal(flash).load()
    }

    fn reopen(journal: TestJournal) -> TestJournal { self::journal(journal.into_storage().power_on()) }

    /// `devices` devices; with `full`, every bounded table is at capacity.
    fn state(devices: usize, tag: u8, full: bool) -> PersistentTrustCenterState {
        let mut state = PersistentTrustCenterState::new([0x11; 8]);
        state.set_rotation(Some(NetworkKeyRotation {
            target_sequence: tag,
            phase:           NetworkKeyRotationPhase::Distributing,
            method:          NetworkKeyUpdateMethod::Broadcast,
        }));
        for index in 0..devices {
            assert_eq!(state.upsert(device(index, tag)), Ok(()));
        }
        assert!(state.set_global_aps_limit(0x0001_0000 | u32::from(tag)), "the global APS limit is accepted");
        if full {
            for index in 0..MAX_APPLICATION_KEY_REQUESTS {
                assert_eq!(state.allow_application_key_request(ieee(index), ieee(index.saturating_add(1))), Ok(()));
            }
            state.set_pending_application_key(Some(PendingApplicationLinkKey {
                initiator_address:      ieee(0),
                responder_address:      ieee(1),
                key:                    [0xAB; 16],
                delivered_to_initiator: true,
                delivered_to_responder: false,
            }));
            for index in 0..MAX_PENDING_UNKNOWN_REMOVALS {
                let [low, ..] = index.to_le_bytes();
                let mut device_address = [0x99; 8];
                device_address[0] = low;
                assert_eq!(
                    state.stage_unknown_removal(PendingUnknownRemoval { parent_address: [0x44; 8], device_address }),
                    Ok(())
                );
            }
        }
        assert_eq!(state.validate(), Ok(()));
        state
    }

    /// `journal-pre-erase`: once the current snapshot is validated, the
    /// other sector is erased ahead of time, one 4 KiB unit per step, and the
    /// rollover no longer erases (the radio-deaf 8 × 4 KiB erase leaves the
    /// store path).
    #[test]
    #[cfg(feature = "journal-pre-erase")]
    fn a_pre_erased_spare_sector_takes_the_erase_out_of_the_rollover() {
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&state(1, 0, false)));
        let mut steps = 0_usize;
        while assert_ok!(journal.pre_erase_step()) {
            steps = steps.saturating_add(1);
        }
        assert_eq!(steps, SECTOR.div_euclid(4096));
        assert!(!assert_ok!(journal.pre_erase_step()), "nothing left");
        let erases = journal.storage().erases;
        // Seven appends fill sector 0; the ninth store rolls over.
        for tag in 1..=8 {
            assert_ok!(journal.store(&state(1, tag, false)));
        }
        assert_eq!(journal.current.map(|located| located.sector), Some(1));
        assert_eq!(journal.storage().erases, erases, "rollover without an erase");

        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(state(1, 8, false))));
    }

    /// Compaction is asked for once half of the current sector is used and
    /// the spare is fully pre-erased; re-storing then rolls over without an
    /// erase and leaves a free sector, and the request stops until the new
    /// spare is pre-erased again.
    #[test]
    #[cfg(feature = "journal-pre-erase")]
    fn a_half_used_sector_compacts_into_the_pre_erased_spare() {
        let slots = assert_ok!(u8::try_from(TestJournal::SLOTS_PER_SECTOR));
        let half = slots.div_euclid(2);
        let mut journal = journal(MockFlash::new());
        for tag in 0..half {
            assert_ok!(journal.store(&state(3, tag, false)));
        }
        assert!(!journal.wants_compaction(), "spare not pre-erased yet");
        while assert_ok!(journal.pre_erase_step()) {}
        assert!(journal.wants_compaction(), "half used, spare erased");
        journal = reopen(journal);
        assert!(!journal.wants_compaction(), "progress is RAM-only");
        let current = state(3, half.saturating_sub(1), false);
        assert_eq!(journal.load(), Ok(Some(current.clone())));
        while assert_ok!(journal.pre_erase_step()) {}
        assert!(journal.wants_compaction(), "half used, spare erased again");
        // A power cut during the move keeps the current snapshot.
        journal.storage.cut_after = Some(1);
        assert!(journal.compact(&current).is_err(), "power cut mid-move");
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(current.clone())));
        while assert_ok!(journal.pre_erase_step()) {}
        assert!(journal.wants_compaction(), "the move is still wanted");

        let erases = journal.storage().erases;
        assert_ok!(journal.compact(&current));
        assert_eq!(journal.storage().erases, erases, "no erase in the move");
        assert_eq!(journal.current.map(|located| located.sector), Some(1));
        assert!(!journal.wants_compaction(), "first slot of a fresh sector");
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(current)));
        // A whole free sector minus one slot, then a pre-erased spare.
        while assert_ok!(journal.pre_erase_step()) {}
        let erases_before = journal.storage().erases;
        for tag in 0x40..0x40_u8.saturating_add(slots) {
            assert_ok!(journal.store(&state(3, tag, false)));
        }
        assert_eq!(journal.storage().erases, erases_before, "{slots} stores, no erase");
    }

    /// A snapshot that is only framed (no load yet) does not authorize a
    /// pre-erase, a reboot forgets the progress (the rollover erases fully
    /// again), and a power cut in the middle of a pre-erase leaves the
    /// current snapshot intact.
    #[test]
    #[cfg(feature = "journal-pre-erase")]
    fn pre_erase_needs_a_validated_snapshot_and_survives_a_power_cut() {
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&state(2, 1, false)));
        journal = reopen(journal);
        assert_eq!(journal.pre_erase_step(), Ok(false), "not validated yet");
        assert_eq!(journal.load(), Ok(Some(state(2, 1, false))));

        assert_ok!(journal.pre_erase_step());
        journal.storage.cut_after = Some(1);
        assert!(journal.pre_erase_step().is_err(), "power cut mid-erase");
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(state(2, 1, false))));
        let erases = journal.storage().erases;
        for tag in 2..=9 {
            assert_ok!(journal.store(&state(2, tag, false)));
        }
        assert_eq!(
            journal.storage().erases.checked_sub(erases),
            Some(1),
            "after a reboot the rollover erases the whole sector"
        );
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(state(2, 9, false))));
    }

    #[test]
    fn a_full_320_device_snapshot_streams_across_seven_chunks_and_round_trips() {
        const { assert!(TRUST_CENTER_STREAM_MIN_SECTOR_SIZE <= SECTOR, "a sector holds the largest snapshot") };
        // 320 devices in seven chunks; `ncp-capacity-compact`: 128 in three.
        let (devices, chunks) = if cfg!(feature = "ncp-capacity-compact") { (128, 3) } else { (320, 7) };
        assert_eq!(MAX_TRUST_CENTER_DEVICES, devices);
        let full = state(MAX_TRUST_CENTER_DEVICES, 1, true);
        assert_eq!(full.encoded_len(), MAX_ENCODED_TRUST_CENTER_STATE_LEN);
        assert_eq!(TRUST_CENTER_STREAM_MAX_CHUNKS, chunks);

        let mut journal = journal(MockFlash::new());
        assert_eq!(journal.load(), Ok(None), "erased flash holds no state");
        assert_ok!(journal.store(&full));
        assert_eq!(journal.current, Some(Located { generation: 0, sector: 0, slot: 0, slots: chunks }));
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(full.clone())));
        assert_eq!(assert_some!(assert_ok!(journal.load())).devices().len(), devices);
        // One more device than the table holds is refused before flash work.
        let mut too_many = full;
        assert_eq!(too_many.upsert(device(MAX_TRUST_CENTER_DEVICES, 1)), Err(trust_center_store::Error::Full));
    }

    #[test]
    fn snapshots_append_then_roll_over_keeping_the_previous_sector_until_commit() {
        let mut journal = journal(MockFlash::new());
        // 2-chunk snapshots: 4 fit one 32 KiB sector.
        for generation in 0..12_u8 {
            let expected = state(60, generation, false);
            assert_ok!(journal.store(&expected));
            let located = assert_some!(journal.current);
            assert_eq!(located.slots, 2);
            assert_eq!(located.generation, u32::from(generation));
            assert_eq!(located.sector, usize::from(generation.div_euclid(4)).rem_euclid(2));
            assert_eq!(located.slot, usize::from(generation.rem_euclid(4)).saturating_mul(2));
            journal = reopen(journal);
            assert_eq!(journal.load(), Ok(Some(expected)));
        }
        // Erase count: initial + one per rollover.
        assert_eq!(journal.storage().erases, 3);
    }

    #[test]
    fn a_power_cut_at_any_program_or_erase_keeps_the_previous_or_the_new_state() {
        // Initial state fills sector 0 so the store under test rolls over
        // (erase + 5 chunk prefixes + commit), then repeat for an append.
        for (base_devices, stores_before) in [(MAX_TRUST_CENTER_DEVICES, 1_u8), (10, 1)] {
            let mut operation = 0_usize;
            loop {
                let mut journal = journal(MockFlash::new());
                let mut previous = None;
                for generation in 0..stores_before {
                    let base = state(base_devices, generation, false);
                    assert_ok!(journal.store(&base));
                    previous = Some(base);
                }
                let next = state(MAX_TRUST_CENTER_DEVICES, 0x80, true);
                let mut flash = journal.into_storage();
                flash.cut_after = Some(operation.saturating_add(1));
                journal = self::journal(flash);
                let result = journal.store(&next);
                journal = reopen(journal);
                let loaded = assert_ok!(journal.load());
                if result.is_ok() {
                    assert_eq!(loaded, Some(next), "operation {operation}");
                    break;
                }
                assert!(
                    loaded == previous || loaded.as_ref() == Some(&next),
                    "operation {operation}: a torn snapshot must not become current"
                );
                // A retry after the cut appends past the torn chunks.
                let retry = state(5, 0x55, false);
                assert_ok!(journal.store(&retry));
                assert_eq!(reopen(journal).load(), Ok(Some(retry)));
                operation = operation.saturating_add(1);
                assert!(operation < 64, "store never completed");
            }
        }
    }

    #[test]
    fn a_missing_commit_marker_or_bad_crc_falls_back_to_the_previous_snapshot() {
        let older = state(MAX_TRUST_CENTER_DEVICES.saturating_mul(200).div_euclid(256), 1, false);
        let newer = state(MAX_TRUST_CENTER_DEVICES, 2, true);
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&older));
        assert_ok!(journal.store(&newer));
        let located = assert_some!(journal.current);
        let chunks = TRUST_CENTER_STREAM_MAX_CHUNKS;
        assert_eq!(located.slots, chunks);
        if chunks == 5 {
            assert_eq!(located.sector, 1, "rolled over");
        }
        let flash = journal.into_storage();
        // Absolute slot index of the newest snapshot's first chunk.
        let slot = first_slot(located);

        // Payload bit error in a middle chunk.
        let mut payload_error = MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() };
        *assert_some!(assert_some!(chunk(&mut payload_error, slot, chunks.div_euclid(2))).get_mut(HEADER_LEN + 100)) ^=
            0x04;
        assert_eq!(journal_load(payload_error), Ok(Some(older.clone())));
        // Chunk CRC damaged.
        let mut crc_error = MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() };
        *assert_some!(assert_some!(chunk(&mut crc_error, slot, 0)).get_mut(CHUNK_CRC_OFFSET)) ^= 0x01;
        assert_eq!(journal_load(crc_error), Ok(Some(older.clone())));
        // No commit marker on the last chunk.
        let mut uncommitted = MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() };
        let last = assert_some!(chunk(&mut uncommitted, slot, chunks.saturating_sub(1)));
        assert_some!(last.get_mut(COMMIT_OFFSET..COMMIT_OFFSET + 4)).fill(0xFF);
        assert_eq!(journal_load(uncommitted), Ok(Some(older.clone())));
        // A missing middle chunk (erased slot).
        let mut missing = MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() };
        assert_some!(chunk(&mut missing, slot, chunks.saturating_sub(2))).fill(0xFF);
        assert_eq!(journal_load(missing), Ok(Some(older.clone())));
        // A chunk from another generation spliced in.
        let mut spliced = MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() };
        let foreign = assert_some!(chunk(&mut spliced, slot, 1));
        *assert_some!(foreign.get_mut(8)) ^= 0x01;
        let crc = crc32_checked(assert_some!(foreign.get(..CHUNK_CRC_OFFSET)));
        assert_some!(foreign.get_mut(CHUNK_CRC_OFFSET..CHUNK_CRC_OFFSET + 4)).copy_from_slice(&crc.to_le_bytes());
        assert_eq!(journal_load(spliced), Ok(Some(older)));
        // Intact flash loads the newest.
        assert_eq!(journal_load(flash), Ok(Some(newer)));
    }

    /// A CRC unit that miscomputes a snapshot's stream CRC (its chunks are
    /// right) does not make the journal pass over it to the older snapshot:
    /// the table finds the stream intact, and the unit's disagreement ends
    /// the run.
    #[test]
    fn a_stream_the_crc_unit_miscomputes_ends_the_run() {
        use crate::nv_crc::testing::{Disagreed, MARKER, WRONG_ON_LEADING_MARKER, with_engine, without_engine};
        let older = state(3, 1, false);
        let newer = state(3, 2, false);
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&older));
        assert_ok!(journal.store(&newer));
        let located = assert_some!(journal.current);
        assert_eq!(located.slots, 1, "one chunk");
        let mut flash = journal.into_storage();
        // The newest snapshot's payload starts with the marker, its stream
        // and chunk CRCs sealed again (on the table): an intact stream the
        // unit computes wrong, on chunks it computes right.
        let slot = assert_some!(chunk(&mut flash, first_slot(located), 0));
        assert_some!(slot.get_mut(HEADER_LEN..HEADER_LEN + MARKER.len())).copy_from_slice(&MARKER);
        let total = usize::from(u16::from_le_bytes(*assert_some!(slot.get(16..).and_then(<[u8]>::first_chunk))));
        let payload = assert_some!(slot.get(HEADER_LEN..HEADER_LEN.saturating_add(total)));
        let stream_crc = without_engine(|| crc32_checked(payload));
        assert_some!(slot.get_mut(STREAM_CRC_OFFSET..STREAM_CRC_OFFSET + 4)).copy_from_slice(&stream_crc.to_le_bytes());
        let covered = assert_some!(slot.get(..CHUNK_CRC_OFFSET));
        let chunk_crc = without_engine(|| crc32_checked(covered));
        assert_some!(slot.get_mut(CHUNK_CRC_OFFSET..CHUNK_CRC_OFFSET + 4)).copy_from_slice(&chunk_crc.to_le_bytes());
        let mut table = self::journal(MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() });
        let framed = assert_ok!(without_engine(|| table.frame_snapshot(located.sector, located.slot)));
        assert_eq!(framed.map(|found| found.generation), Some(located.generation), "intact on the table");
        let mut wrong = self::journal(MockFlash { bytes: flash.bytes.clone(), ..MockFlash::new() });
        assert_eq!(
            with_engine(&WRONG_ON_LEADING_MARKER, || wrong.frame_snapshot(located.sector, located.slot)),
            Err(Disagreed)
        );
        assert_eq!(with_engine(&WRONG_ON_LEADING_MARKER, || journal_load(flash)), Err(Disagreed));
    }

    #[test]
    fn a_committed_snapshot_that_does_not_decode_falls_back_and_is_superseded() {
        let older = state(3, 1, false);
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&older));
        // Generation 1: complete and CRC-valid, but its payload fails
        // validation (no extended PAN ID), so it never decodes.
        let invalid = PersistentTrustCenterState::new([0; 8]);
        let located = assert_some!(journal.current);
        let stream = assert_ok!(TestJournal::stream_for(&invalid, 1));
        assert_ok!(journal.write_snapshot(
            located.sector,
            located.slot.saturating_add(located.slots),
            stream,
            &invalid
        ));
        // The load decodes in place into a non-empty destination and falls
        // back to the older snapshot.
        journal = reopen(journal);
        let mut loaded = state(MAX_TRUST_CENTER_DEVICES, 7, true);
        assert_eq!(journal.load_into(&mut loaded), Ok(true));
        assert_eq!(loaded, older);
        // A store without a prior load (framing-only scan) is still ordered
        // after the undecodable snapshot.
        journal = reopen(journal);
        let newer = state(4, 2, false);
        assert_ok!(journal.store(&newer));
        assert!(assert_some!(journal.current).generation > 1, "ordered after the undecodable snapshot");
        assert_eq!(reopen(journal).load(), Ok(Some(newer)));
    }

    #[test]
    fn an_empty_journal_loads_nothing() {
        let mut journal = journal(MockFlash::new());
        let mut loaded = state(5, 3, false);
        assert_eq!(journal.load_into(&mut loaded), Ok(false));
    }

    #[test]
    fn generation_wraparound_is_refused_without_touching_flash() {
        let mut journal = journal(MockFlash::new());
        let last = state(3, 9, false);
        assert_ok!(journal.storage.erase(0, SECOND_SECTOR));
        let stream = assert_ok!(TestJournal::stream_for(&last, u32::MAX));
        assert_ok!(journal.write_snapshot(0, 0, stream, &last));
        journal = reopen(journal);
        assert_eq!(journal.load(), Ok(Some(last.clone())));
        let before = journal.storage().bytes.clone();
        assert_eq!(journal.store(&state(3, 10, false)), Err(trust_center_store::Error::GenerationExhausted));
        assert_eq!(journal.storage().bytes, before);
        assert_eq!(journal.load(), Ok(Some(last)));
    }

    #[test]
    fn a_single_slot_record_migrates_and_the_single_slot_journal_refuses_large_states() {
        const { assert!(TRUST_CENTER_JOURNAL_SECTOR_SIZE == SLOT, "a single-slot record fills one chunk slot") };
        // The previous NCP layout: the 4 KiB single-slot journal at the
        // start of each 32 KiB half.
        let legacy_state = state(20, 3, false);
        let mut legacy = TrustCenterDeviceJournal::new(MockFlash::new(), 0, SECOND_SECTOR);
        assert_ok!(legacy.store(&legacy_state));
        assert_ok!(legacy.store(&legacy_state));
        assert_eq!(
            legacy.store(&state(MAX_TRUST_CENTER_DEVICES, 3, false)),
            Err(trust_center_store::Error::Full),
            "a state larger than one slot is refused before any erase"
        );
        let mut journal = journal(legacy.into_storage());
        assert_eq!(journal.load(), Ok(Some(legacy_state)));
        assert_eq!(assert_some!(journal.current).generation, 1);
        let next = state(MAX_TRUST_CENTER_DEVICES, 4, true);
        assert_ok!(journal.store(&next));
        let located = assert_some!(journal.current);
        assert_eq!((located.generation, located.slot), (2, 1), "appended after the record");
        assert_eq!(reopen(journal).load(), Ok(Some(next)));
    }

    #[test]
    fn clear_erases_both_sectors() {
        let mut journal = journal(MockFlash::new());
        assert_ok!(journal.store(&state(4, 1, false)));
        assert_ok!(journal.clear());
        assert_eq!(journal.load(), Ok(None));
        assert_eq!(reopen(journal).load(), Ok(None));
    }

    #[test]
    fn incremental_crc_matches_the_journal_crc() {
        let data: Vec<u8> = (0..5000_u32)
            .map(|value| {
                let [low, ..] = value.to_le_bytes();
                low
            })
            .collect();
        let (head, tail) = assert_some!(data.split_at_checked(1234));
        let crc = crc32_update(crc32_update(CRC_INIT, head), tail);
        assert_eq!(!crc, crc32_checked(&data));
    }

    /// Firmware before the hashed link-key root wrote version-6 chunks: an
    /// update must keep reading them (the Trust Center table). It keeps
    /// writing version 6 (readable by that firmware) until the state holds
    /// a root or an EZSP-hashed or unknown key, then version 7, and version
    /// 6 again once it no longer does.
    #[test]
    fn a_version_6_snapshot_is_read_and_superseded_by_version_7() {
        let mut expected = state(3, 1, false);
        let mut encoded = vec![0_u8; MAX_ENCODED_TRUST_CENTER_STATE_LEN];
        let len = expected.encode(assert_ok!(encoded.as_mut_slice().try_into()));
        // Version 6 = version 7 without the 17-byte root trailer.
        let payload = assert_some!(encoded.get(..assert_some!(len.checked_sub(17))));
        assert!(payload.len() <= TRUST_CENTER_STREAM_PAYLOAD_PER_CHUNK, "one chunk holds the payload");
        let payload_end = HEADER_LEN.saturating_add(payload.len());
        let mut slot = [0xFF_u8; SLOT];
        slot[0..4].copy_from_slice(&CHUNK_MAGIC);
        slot[4] = NCP_COUNT_HIGH_RECORD_VERSION;
        slot[5] = 0;
        slot[6] = 1;
        slot[7] = 0;
        slot[8..12].copy_from_slice(&7_u32.to_le_bytes());
        slot[12..16].copy_from_slice(&assert_ok!(u32::try_from(payload.len())).to_le_bytes());
        slot[16..18].copy_from_slice(&assert_ok!(u16::try_from(payload.len())).to_le_bytes());
        slot[18..20].fill(0);
        assert_some!(slot.get_mut(HEADER_LEN..payload_end)).copy_from_slice(payload);
        let stream_crc = crc32_checked(payload);
        slot[STREAM_CRC_OFFSET..STREAM_CRC_OFFSET + 4].copy_from_slice(&stream_crc.to_le_bytes());
        let chunk_crc = crc32_checked(&slot[..CHUNK_CRC_OFFSET]);
        slot[CHUNK_CRC_OFFSET..CHUNK_CRC_OFFSET + 4].copy_from_slice(&chunk_crc.to_le_bytes());
        slot[COMMIT_OFFSET..COMMIT_OFFSET + 4].copy_from_slice(&COMMIT);
        let mut flash = MockFlash::new();
        assert_some!(flash.bytes.get_mut(..SLOT)).copy_from_slice(&slot);
        let mut journal = journal(flash);
        let mut loaded = PersistentTrustCenterState::new([0; 8]);
        assert_eq!(journal.load_into(&mut loaded), Ok(true));
        assert_eq!(loaded, expected);
        let version_at = |reader: &TestJournal| {
            let first = first_slot(reader.current?).checked_mul(SLOT)?;
            reader.storage().bytes.get(first.checked_add(4)?).copied()
        };
        assert_ok!(journal.store(&expected));
        assert_eq!(version_at(&journal), Some(NCP_COUNT_HIGH_RECORD_VERSION));
        // An unknown key needs version 7, and so does a root.
        let mut unknown = expected.clone();
        let mut unknown_device = *assert_some!(unknown.devices().first());
        unknown_device.device.key_origin = trust_center::KeyOrigin::Unknown;
        assert_ok!(unknown.upsert(unknown_device));
        assert_ok!(journal.store(&unknown));
        assert_eq!(version_at(&journal), Some(RECORD_VERSION));
        assert_ok!(journal.store(&expected));
        assert_eq!(version_at(&journal), Some(NCP_COUNT_HIGH_RECORD_VERSION));
        expected.set_ezsp_hashed_link_key_root(Some([0x77; 16]));
        assert_ok!(journal.store(&expected));
        let current = assert_some!(journal.current);
        assert_eq!(current.generation, 11);
        journal = reopen(journal);
        let mut reloaded = PersistentTrustCenterState::new([0; 8]);
        assert_eq!(journal.load_into(&mut reloaded), Ok(true));
        assert_eq!(reloaded.ezsp_hashed_link_key_root(), Some([0x77; 16]));
        let first = assert_some!(first_slot(current).checked_mul(SLOT));
        assert_eq!(journal.into_storage().bytes.get(first.saturating_add(4)).copied(), Some(RECORD_VERSION));
    }
}
