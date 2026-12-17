//! Atomic two-sector journal for persistent Zigbee security state.
//!
//! # Record versions
//!
//! | version | encoded state | CRC offset | added                        |
//! |---------|---------------|------------|------------------------------|
//! | 1       | 80 bytes      | 92         | initial layout               |
//! | 2       | 97 bytes      | 112        | staged network key           |
//! | 3       | 98 bytes      | 112        | R22 End Device Timeout state |
//! | 4       | 98 bytes      | 112        | `nwkUpdateId` validity bit   |
//! | 5       | 99 bytes      | 112        | BDB join-link-key type       |
//!
//! Slot size, record prefix length and commit offset never changed, so a
//! newer firmware reads every older record in place and the two-sector
//! crash-safety scheme is unaffected.
//!
//! Versions 1..=3 predate the validity bit. Their `update_id` byte was
//! authoritative in the firmware that wrote it, so those records decode with
//! `update_id_valid = true`; only version 4 or newer may say "unknown". A
//! version 3 record carrying bit 7 is corrupt, not an early version 4.
//!
//! # Replay-log geometry and endurance
//!
//! Authenticated incoming APS frames append an exact replay floor before
//! protocol or application side effects. One 128-byte slot contains four
//! committed replay entries.
//!
//! Incoming **NWK** replay floors are not journaled. Like `EmberZNet`, ZBOSS
//! and Z-Stack, the stack keeps them in RAM only (the NWK replay table is
//! their authority for the boot); appending one per accepted frame cost a
//! busy router several flash commits per second and a sector erase about
//! every minute. [`SecurityStateStore::commit_replay_counter`] accepts an NWK
//! floor as a no-op. Replay kind 0 (NWK) entries written by older firmware
//! still decode, but the scan skips them, so they are never restored and the
//! next generation (snapshot or rollover) drops them. No format change or
//! factory reset is needed. Outgoing counters stay store-ahead reservations.
//!
//! A rollover writes the active replay-domain snapshot first and the
//! security-state record last, so a power cut cannot activate a partial
//! generation.
//!
//! Every generation number is written once. If a marginal commit nevertheless
//! leaves two committed records with the same generation, the scan resolves
//! them deterministically and never lowers an outgoing-counter reservation
//! (see `resolve_duplicate_generation`).
//!
//! The default 4 KiB logical sector has 32 slots and can represent all 112
//! replay domains `MAX_PERSISTENT_REPLAY_COUNTERS` reserves for a Trust
//! Center build, but a completely populated snapshot uses 28 replay slots
//! plus one state slot. Only three slots (12 frame commits) then remain
//! before the next erase/rollover. Since only APS domains are journaled, a
//! snapshot holds at most the APS key-table and global-replay domains in
//! practice; products with many APS peers (coordinators, application link
//! keys) must still select larger logical sectors and verify flash endurance
//! for their APS traffic rate. A 16 KiB logical sector means a 32 KiB
//! two-sector partition.
//!
//! # Product tag
//!
//! Bytes 6..8 of every state record carry a 16-bit product tag. It is covered
//! by the record CRC and committed atomically with the security state, so a
//! product can bind a small amount of commissioning-scoped data (for example
//! which optional sensors the advertised Simple Descriptor was built from) to
//! exactly the network state it belongs to, without a second flash partition.
//! Every record version always wrote `0xFFFF` there and no decoder reads it,
//! so [`SECURITY_JOURNAL_UNTAGGED`] is the value of every existing record and
//! of every record written by a product that never selects a tag.
//!
//! A selected tag ([`SecurityStateJournal::set_product_tag`]) is written by
//! the next and all later commits. Without a selection, a commit — including
//! a replay rollover — re-writes the tag of the record it supersedes, so the
//! tag survives sector rollover and a power cut keeps the previous record
//! together with its previous tag.
//!
//! # Downgrade is not supported
//!
//! Once this firmware has written a version 5 record, **downgrading to
//! firmware that predates version 5 is unsupported**. Older firmware does not
//! recognise version 5 and skips those records while scanning, so it would
//! select the newest record it *can* decode — an older generation with stale
//! counters, a stale parent and possibly a stale network key. Reusing those
//! reservations would replay NWK/APS frame counters. Recommission the device
//! instead of downgrading.

use crate::{
    nv_crc::{crc32_checked, crc32_matches},
    security_store::{
        self,
        DeniedDevice,
        DenyKind,
        DepartedKey,
        ENCODED_SECURITY_STATE_LEN,
        LEGACY_ENCODED_SECURITY_STATE_LEN,
        MAX_PERSISTENT_DENIED_DEVICES,
        MAX_PERSISTENT_DEPARTED_KEYS,
        MAX_PERSISTENT_REPLAY_COUNTERS,
        PersistentReplayCounter,
        PersistentSecurityState,
        ReplayCounterTombstone,
        SecurityStateStore,
        StateFormat,
        V2_ENCODED_SECURITY_STATE_LEN,
        V4_ENCODED_SECURITY_STATE_LEN,
        V5_ENCODED_SECURITY_STATE_LEN,
        V6_ENCODED_SECURITY_STATE_LEN,
    },
};
use core::cmp::Ordering;
use embedded_storage::nor_flash::NorFlash;
use heapless::Vec;
use zigbee_aps::security::{ApsKeyType, ApsReplayCounter, ApsReplayOrigin, MAX_GLOBAL_KEY_REPORT_FLOORS};
use zigbee_nwk::security::NwkReplayCounter;

/// Default size of one logical journal sector.
pub const SECURITY_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Product tag of a record written without a product selection.
pub const SECURITY_JOURNAL_UNTAGGED: u16 = 0xFFFF;
/// Size of one record slot.
pub const SECURITY_JOURNAL_SLOT_SIZE: usize = 128;
/// Security-record format epoch that production boot policy must not roll
/// behind after this firmware has committed a record.
pub const SECURITY_JOURNAL_FORMAT_VERSION: u8 = 8;
/// Record slots in one default logical sector.
pub const SECURITY_JOURNAL_SLOTS_PER_SECTOR: usize =
    SECURITY_JOURNAL_SECTOR_SIZE.div_euclid(SECURITY_JOURNAL_SLOT_SIZE);

/// Magic of a security-state record.
const RECORD_MAGIC: [u8; 4] = *b"ZBSS";
/// Offset of the product tag in a state record.
const RECORD_TAG_OFFSET: usize = 6;
/// Offset of the generation in a state record and a replay header.
const GENERATION_OFFSET: usize = 8;
/// Offset of the encoded state in a state record.
const STATE_OFFSET: usize = 12;
/// Record version of the initial layout.
const LEGACY_RECORD_VERSION: u8 = 1;
/// Record version that added the staged network key.
const V2_RECORD_VERSION: u8 = 2;
/// Record version that added the R22 End Device Timeout state.
const V3_RECORD_VERSION: u8 = 3;
/// Record version that added the `nwkUpdateId` validity bit.
const V4_RECORD_VERSION: u8 = 4;
/// Record version that added the BDB join-link-key type.
const V5_RECORD_VERSION: u8 = 5;
/// Record version 6.
const V6_RECORD_VERSION: u8 = 6;
/// Record version 7.
const V7_RECORD_VERSION: u8 = 7;
/// Record version this firmware writes.
const RECORD_VERSION: u8 = SECURITY_JOURNAL_FORMAT_VERSION;
/// CRC offset of a version 1 record.
const LEGACY_RECORD_CRC_OFFSET: usize = 92;
/// CRC offset of a version 2 to 6 record.
const V6_RECORD_CRC_OFFSET: usize = 112;
/// CRC offset of a current record.
const RECORD_CRC_OFFSET: usize = 116;
/// Bytes of a state record programmed before its commit marker.
const RECORD_PREFIX_LEN: usize = 120;
/// Offset of the commit marker in a state record.
const RECORD_COMMIT_OFFSET: usize = 124;
/// Commit marker of a state record.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";
/// Magic of a replay record.
const REPLAY_RECORD_MAGIC: [u8; 4] = *b"ZBSR";
/// Version of the replay record layout.
const REPLAY_RECORD_VERSION: u8 = 1;
/// Size of a replay record header.
const REPLAY_HEADER_LEN: usize = 16;
/// Size of one replay entry.
const REPLAY_ENTRY_LEN: usize = 28;
/// Bytes of a replay entry programmed before its commit marker.
const REPLAY_ENTRY_PREFIX_LEN: usize = 24;
/// Offset of the commit marker in a replay entry.
const REPLAY_ENTRY_COMMIT_OFFSET: usize = 24;
/// Commit marker of a replay entry.
const REPLAY_ENTRY_COMMIT: [u8; 4] = *b"RCMT";
/// Replay entries one record slot holds.
pub const SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT: usize =
    (SECURITY_JOURNAL_SLOT_SIZE - REPLAY_HEADER_LEN).div_euclid(REPLAY_ENTRY_LEN);
/// Replay entries one record slot holds.
const REPLAY_ENTRIES_PER_SLOT: usize = SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT;
/// Replay slots of a snapshot of every supported replay domain, every
/// departure marker and every deny-list entry.
pub const SECURITY_JOURNAL_MAX_REPLAY_SNAPSHOT_SLOTS: usize =
    (MAX_PERSISTENT_REPLAY_COUNTERS + MAX_PERSISTENT_DEPARTED_KEYS + MAX_PERSISTENT_DENIED_DEVICES)
        .div_ceil(SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT);
/// Selector byte of a departure marker ([`DepartedKey`]) in the replay log.
///
/// A marker is an entry of kind 0, the kind of the NWK replay floors that
/// earlier firmware journaled: the device's EUI-64 in the source field, the
/// departure sequence in the counter field, the fingerprint of the link key
/// it was kept with in the key-fingerprint field and this selector in the
/// key-sequence byte. Every reader of the replay log since NWK floors became
/// RAM-only decodes a kind-0 entry, skips it (never restores it, never
/// copies it into a later generation) and goes on with the next entry, so an
/// image that predates the markers keeps reading every APS floor of a log
/// that holds them, and drops the markers at its next generation. A legacy
/// NWK floor whose key sequence happens to equal the selector reads as a
/// marker here; the Trust Center drops every marker that does not name a
/// device it keeps with exactly that key.
const DEPARTED_KEY_SELECTOR: u8 = 0xDE;
/// Selector byte of a deny-list entry ([`DeniedDevice`]) in the replay log.
///
/// Stored as a departure marker is (kind 0, see [`DEPARTED_KEY_SELECTOR`]):
/// the device's EUI-64 in the source field, the entry's sequence in the
/// counter field, its [`DenyKind::code`] in the key-fingerprint field and
/// this selector in the key-sequence byte. An image that predates the deny
/// list (the departure markers included) reads it as a legacy NWK floor:
/// skipped, never restored, dropped at its next generation; every APS floor
/// after it is still read. An entry with an unknown kind code is skipped
/// here the same way.
const DENIED_DEVICE_SELECTOR: u8 = 0xDB;
/// Selector byte of a legacy router's report floor
/// ([`ApsReplayOrigin::PreconfiguredGlobalReport`]) in the replay log.
///
/// Stored as a departure marker is (kind 0, see [`DEPARTED_KEY_SELECTOR`]):
/// the sender's EUI-64 in the source field, the floor's frame counter and
/// key fingerprint in theirs and this selector in the key-sequence byte. An
/// image that predates these floors reads it as a legacy NWK floor: skipped,
/// never restored, dropped at its next generation; every APS floor after it
/// is still read. A legacy NWK floor whose key sequence happens to equal the
/// selector reads as such a floor here, under the fingerprint of the network
/// key it was kept with: it never matches the global key, so it is never
/// restored and the next sweep of retired floors drops it.
const GLOBAL_KEY_REPORT_SELECTOR: u8 = 0xD5;
/// Smallest logical sector that holds a full snapshot and its state record.
pub const SECURITY_JOURNAL_MIN_SECTOR_SIZE: usize =
    (SECURITY_JOURNAL_MAX_REPLAY_SNAPSHOT_SLOTS + 1) * SECURITY_JOURNAL_SLOT_SIZE;
/// Replay domains a full snapshot of the default 4 KiB sector can hold.
const DEFAULT_SECTOR_REPLAY_CAPACITY: usize =
    (SECURITY_JOURNAL_SLOTS_PER_SECTOR - 1) * SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT;
/// The coordinator NCP (`ncp-capacity`: 256 APS keys, 192 NWK floors) has
/// more replay domains than a default 4 KiB sector holds, so it must select
/// larger logical sectors; [`SecurityStateJournal::NCP_SECTOR_FITS`] is the
/// product's compile-time check. A snapshot that does not fit a sector is
/// still refused at run time (`security_store::Error::Full`), never truncated.
const NCP_CAPACITY_NEEDS_LARGER_SECTORS: bool = cfg!(feature = "ncp-capacity");

const _: () = assert!(SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT == 4, "a replay slot holds four entries");
const _: () = assert!(
    NCP_CAPACITY_NEEDS_LARGER_SECTORS || MAX_PERSISTENT_REPLAY_COUNTERS <= DEFAULT_SECTOR_REPLAY_CAPACITY,
    "a full replay snapshot fits the default sector"
);

// The encoded state must stay clear of the CRC field.
const _: () = assert!(STATE_OFFSET + ENCODED_SECURITY_STATE_LEN <= RECORD_CRC_OFFSET, "the state ends before the CRC");
const _: () =
    assert!(STATE_OFFSET + V6_ENCODED_SECURITY_STATE_LEN <= V6_RECORD_CRC_OFFSET, "the state ends before the CRC");
const _: () =
    assert!(STATE_OFFSET + V5_ENCODED_SECURITY_STATE_LEN <= V6_RECORD_CRC_OFFSET, "the state ends before the CRC");
const _: () =
    assert!(STATE_OFFSET + V4_ENCODED_SECURITY_STATE_LEN <= V6_RECORD_CRC_OFFSET, "the state ends before the CRC");
const _: () =
    assert!(STATE_OFFSET + V2_ENCODED_SECURITY_STATE_LEN <= V6_RECORD_CRC_OFFSET, "the state ends before the CRC");
const _: () = assert!(
    STATE_OFFSET + LEGACY_ENCODED_SECURITY_STATE_LEN <= LEGACY_RECORD_CRC_OFFSET,
    "the state ends before the CRC"
);

/// Crash-safe security-state journal with two independently erasable sectors.
///
/// `SECTOR_SIZE` is the size of each logical journal sector, not a product
/// partition address. It defaults to 4 KiB for existing products. A product
/// whose flash erase unit is larger selects its actual sector size in the
/// type, for example
/// `SecurityStateJournal<PartitionFlash, { 8 * 1024 }>`. The product-owned
/// `PartitionFlash` remains responsible for translating the relative journal
/// offsets to its protected physical partition.
pub struct SecurityStateJournal<S, const SECTOR_SIZE: usize = SECURITY_JOURNAL_SECTOR_SIZE> {
    /// The newest committed record, once scanned.
    cached:            Option<LocatedState>,
    /// The deny-list entries of `replay_generation` (or of the snapshot being
    /// staged), written after `cached_departed`.
    cached_denied:     Vec<DeniedDevice, MAX_PERSISTENT_DENIED_DEVICES>,
    /// The departure markers of `replay_generation` (or of the snapshot being
    /// staged), written after `cached_replay`.
    cached_departed:   Vec<DepartedKey, MAX_PERSISTENT_DEPARTED_KEYS>,
    /// The replay floors of `replay_generation` (or the snapshot being
    /// staged for a commit).
    cached_replay:     Vec<PersistentReplayCounter, MAX_PERSISTENT_REPLAY_COUNTERS>,
    /// The product tag selected for the next commits.
    product_tag:       Option<u16>,
    /// The generation `cached_replay` describes.
    replay_generation: Option<u32>,
    /// `cached` holds the result of a scan.
    scanned:           bool,
    /// Start offsets of the two logical sectors.
    sectors:           [u32; 2],
    /// The flash.
    storage:           S,
}

/// A committed state record and where it is.
#[derive(Clone, Copy)]
struct LocatedState {
    /// The record's generation.
    generation: u32,
    /// The logical sector (0/1) holding it.
    sector:     usize,
    /// The decoded state.
    state:      PersistentSecurityState,
    /// The record's product tag.
    tag:        u16,
}

impl<S, const SECTOR_SIZE: usize> SecurityStateJournal<S, SECTOR_SIZE> {
    /// Replay entries available after a rollover containing every supported
    /// active replay domain and one security-state record.
    pub const FULL_TABLE_APPEND_CAPACITY: usize = Self::SLOTS_PER_SECTOR
        .saturating_sub(SECURITY_JOURNAL_MAX_REPLAY_SNAPSHOT_SLOTS + 1)
        * SECURITY_JOURNAL_REPLAY_ENTRIES_PER_SLOT;
    /// `true` when a rollover snapshot of every replay domain plus the state
    /// record fits one logical sector with room left for appends.
    #[cfg(feature = "ncp-capacity")]
    pub const NCP_SECTOR_FITS: bool = Self::FULL_TABLE_APPEND_CAPACITY > 0;
    /// Bytes in one configured logical journal sector.
    pub const SECTOR_SIZE: usize = SECTOR_SIZE;
    /// Number of committed-record slots in one configured journal sector.
    pub const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(SECURITY_JOURNAL_SLOT_SIZE);
    /// Fixed record size independent of the selected physical erase size.
    pub const SLOT_SIZE: usize = SECURITY_JOURNAL_SLOT_SIZE;
}

impl<S: NorFlash> SecurityStateJournal<S> {
    /// Construct the default 4 KiB-sector journal.
    ///
    /// Existing products should continue to use this constructor. Products
    /// with a different physical erase sector use
    /// [`Self::new_with_sector_size`] through a type alias that fixes
    /// `SECTOR_SIZE`.
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        Self::new_with_sector_size(storage, first_sector, second_sector)
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SecurityStateJournal<S, SECTOR_SIZE> {
    /// Write the replay snapshot staged in `cached_replay` after
    /// `state_slot`, then `state` into it, as `generation`.
    fn activate_generation(
        &mut self,
        sector: usize,
        state_slot: usize,
        generation: u32,
        state: &PersistentSecurityState,
        tag: u16,
    ) -> Result<(), security_store::Error> {
        let first_replay_slot = state_slot.checked_add(1).ok_or(security_store::Error::Hardware)?;
        self.write_replay_snapshot(sector, first_replay_slot, generation)?;
        self.write_record(sector, state_slot, generation, state, tag)
    }

    /// Append (or roll over with) one deny-list entry.
    fn append_denied_device(&mut self, denied: DeniedDevice) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Err(security_store::Error::NotFound);
        };
        if !located.state.commissioned {
            return Err(security_store::Error::Corrupt);
        }
        self.ensure_replay_cache(&located)?;
        let stored = self.cached_denied.iter().find(|stored| stored.address == denied.address).copied();
        if stored == Some(denied) {
            return Ok(());
        }
        if stored.is_none() && self.cached_denied.is_full() {
            return Err(security_store::Error::Full);
        }
        // A changed entry of a listed device is appended as well: a reader
        // keeps the entry of the newest sequence of each device.
        if let Some((slot, index, initialize)) = self.find_replay_append_position(located.sector, located.generation)? {
            let result = (|| {
                if initialize {
                    self.write_replay_header(located.sector, slot, located.generation)?;
                }
                self.write_replay_entry(located.sector, slot, index, Self::denied_entry(denied))
            })();
            if result.is_ok() {
                let _: bool = Self::merge_denied(&mut self.cached_denied, denied);
            } else {
                self.cached_denied.clear();
                self.cached_departed.clear();
                self.cached_replay.clear();
                self.replay_generation = None;
            }
            return result;
        }
        let generation = located.generation.checked_add(1).ok_or(security_store::Error::GenerationExhausted)?;
        let _: bool = Self::merge_denied(&mut self.cached_denied, denied);
        self.commit_generation(Some(located.sector), true, generation, &located.state)
    }

    /// Append (or roll over with) one departure marker.
    fn append_departed_key(&mut self, departed: DepartedKey) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Err(security_store::Error::NotFound);
        };
        if !located.state.commissioned {
            return Err(security_store::Error::Corrupt);
        }
        self.ensure_replay_cache(&located)?;
        let stored = self
            .cached_departed
            .iter()
            .find(|stored| stored.address == departed.address && stored.key_fingerprint == departed.key_fingerprint);
        if stored.is_some_and(|existing| existing.sequence >= departed.sequence) {
            return Ok(());
        }
        if stored.is_none() && self.cached_departed.is_full() {
            return Err(security_store::Error::Full);
        }
        if let Some((slot, index, initialize)) = self.find_replay_append_position(located.sector, located.generation)? {
            let result = (|| {
                if initialize {
                    self.write_replay_header(located.sector, slot, located.generation)?;
                }
                self.write_replay_entry(located.sector, slot, index, Self::departed_entry(departed))
            })();
            if result.is_ok() {
                let _: bool = Self::merge_departed(&mut self.cached_departed, departed);
            } else {
                self.cached_denied.clear();
                self.cached_departed.clear();
                self.cached_replay.clear();
                self.replay_generation = None;
            }
            return result;
        }
        let generation = located.generation.checked_add(1).ok_or(security_store::Error::GenerationExhausted)?;
        let _: bool = Self::merge_departed(&mut self.cached_departed, departed);
        self.commit_generation(Some(located.sector), true, generation, &located.state)
    }

    /// Append (or roll over with) one durable APS replay floor.
    ///
    /// Kept out of line so the RAM-only NWK early return does not change the
    /// append path's code generation or stack frame.
    #[inline(never)]
    fn append_durable_replay_counter(&mut self, replay: PersistentReplayCounter) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Err(security_store::Error::NotFound);
        };
        if !located.state.commissioned {
            return Err(security_store::Error::Corrupt);
        }
        self.ensure_replay_cache(&located)?;
        if self
            .cached_replay
            .iter()
            .find(|stored| stored.same_domain(&replay))
            .is_some_and(|stored| stored.counter() >= replay.counter())
        {
            return Ok(());
        }

        if let Some((slot, index, initialize)) = self.find_replay_append_position(located.sector, located.generation)? {
            let result = (|| {
                if initialize {
                    self.write_replay_header(located.sector, slot, located.generation)?;
                }
                self.write_replay_entry(located.sector, slot, index, replay)
            })();
            if result.is_ok() {
                Self::merge_replay(&mut self.cached_replay, replay)?;
            } else {
                self.cached_replay.clear();
                self.replay_generation = None;
            }
            return result;
        }

        let generation = located.generation.checked_add(1).ok_or(security_store::Error::GenerationExhausted)?;
        // `merge_replay` leaves the cache untouched when it fails.
        Self::merge_replay(&mut self.cached_replay, replay)?;
        self.commit_generation(Some(located.sector), true, generation, &located.state)
    }

    /// Write `state` and the complete replay snapshot staged in
    /// `cached_replay` as `generation`.
    ///
    /// The new generation goes into an erased run of the current sector when
    /// one is large enough, otherwise (or when `rollover` forces it) into the
    /// freshly erased other sector. Callers stage the snapshot in place in
    /// `cached_replay` (HW-04: no by-value replay copy on the stack). On
    /// success the caches describe the new generation; on any failure every
    /// cache is dropped so the next access rescans the flash and the staged
    /// view can never be mistaken for a durable one.
    #[inline(never)]
    fn commit_generation(
        &mut self,
        current_sector: Option<usize>,
        rollover: bool,
        generation: u32,
        state: &PersistentSecurityState,
    ) -> Result<(), security_store::Error> {
        let tag = self.tag_for_commit();
        match self.write_generation(current_sector, rollover, generation, state, tag) {
            Ok(target) => {
                self.cached = Some(LocatedState { generation, sector: target, state: *state, tag });
                self.replay_generation = Some(generation);
                Ok(())
            },
            Err(error) => {
                self.invalidate();
                Err(error)
            },
        }
    }

    /// The newest committed record, scanned once and cached; an error if
    /// the journal geometry does not fit the flash.
    fn current(&mut self) -> Result<Option<LocatedState>, security_store::Error> {
        if !self.geometry_is_valid() {
            return Err(security_store::Error::Hardware);
        }
        if !self.scanned {
            self.cached = self.newest()?;
            self.scanned = true;
        }
        Ok(self.cached)
    }

    /// The generation and state of a committed, intact state record.
    fn decode_record(record: &[u8; SECURITY_JOURNAL_SLOT_SIZE]) -> Option<(u32, PersistentSecurityState)> {
        if record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4] != RECORD_COMMIT || record[0..4] != RECORD_MAGIC {
            return None;
        }

        let (crc_offset, format) = match (record[4], usize::from(record[5])) {
            (RECORD_VERSION, ENCODED_SECURITY_STATE_LEN) => (RECORD_CRC_OFFSET, StateFormat::V8),
            (V7_RECORD_VERSION, ENCODED_SECURITY_STATE_LEN) => (RECORD_CRC_OFFSET, StateFormat::V7),
            (V6_RECORD_VERSION, V6_ENCODED_SECURITY_STATE_LEN) => (V6_RECORD_CRC_OFFSET, StateFormat::V6),
            (V5_RECORD_VERSION, V5_ENCODED_SECURITY_STATE_LEN) => (V6_RECORD_CRC_OFFSET, StateFormat::V5),
            (V4_RECORD_VERSION, V4_ENCODED_SECURITY_STATE_LEN) => (V6_RECORD_CRC_OFFSET, StateFormat::V4),
            // Same length as the current format, so the version byte is the
            // only thing that distinguishes them: a v3 record must not be
            // allowed to carry the v4 validity bit.
            (V3_RECORD_VERSION, V4_ENCODED_SECURITY_STATE_LEN) => (V6_RECORD_CRC_OFFSET, StateFormat::V3),
            (V2_RECORD_VERSION, V2_ENCODED_SECURITY_STATE_LEN) => (V6_RECORD_CRC_OFFSET, StateFormat::V2),
            (LEGACY_RECORD_VERSION, LEGACY_ENCODED_SECURITY_STATE_LEN) => (LEGACY_RECORD_CRC_OFFSET, StateFormat::V1),
            _ => return None,
        };
        let (covered, crc) = record.split_at_checked(crc_offset)?;
        if !crc32_matches(covered, u32::from_le_bytes(*crc.first_chunk()?)) {
            return None;
        }

        let generation = u32::from_le_bytes([
            record[GENERATION_OFFSET],
            record[GENERATION_OFFSET + 1],
            record[GENERATION_OFFSET + 2],
            record[GENERATION_OFFSET + 3],
        ]);
        // Each version decodes through its own fixed-size view and its own
        // entry point, so an older record can never be read with the newer
        // field offsets or accept a flag bit its layout predates.
        let state = match format {
            StateFormat::V8 => PersistentSecurityState::decode(encoded_state(record)?),
            StateFormat::V7 => PersistentSecurityState::decode_v7(encoded_state(record)?),
            StateFormat::V6 => PersistentSecurityState::decode_v6(encoded_state(record)?),
            StateFormat::V5 => PersistentSecurityState::decode_v5(encoded_state(record)?),
            StateFormat::V4 => PersistentSecurityState::decode_v4(encoded_state(record)?),
            StateFormat::V3 => PersistentSecurityState::decode_v3(encoded_state(record)?),
            StateFormat::V2 => PersistentSecurityState::decode_v2(encoded_state(record)?),
            StateFormat::V1 => PersistentSecurityState::decode_legacy(encoded_state(record)?),
        }
        .ok()?;
        Some((generation, state))
    }

    /// The replay floor of a committed, intact replay entry.
    fn decode_replay_entry(entry: &[u8; REPLAY_ENTRY_LEN]) -> Option<PersistentReplayCounter> {
        if entry[REPLAY_ENTRY_COMMIT_OFFSET..] != REPLAY_ENTRY_COMMIT {
            return None;
        }
        let expected_crc = u32::from_le_bytes([entry[20], entry[21], entry[22], entry[23]]);
        if !crc32_matches(&entry[..20], expected_crc) || entry[18..20] != [0, 0] {
            return None;
        }
        let mut source = [0_u8; 8];
        source.copy_from_slice(&entry[..8]);
        if source == [0; 8] || source == [0xFF; 8] {
            return None;
        }
        let counter = u32::from_le_bytes([entry[8], entry[9], entry[10], entry[11]]);
        let key_fingerprint = u32::from_le_bytes([entry[12], entry[13], entry[14], entry[15]]);
        let replay = match entry[16] {
            0 if entry[17] == GLOBAL_KEY_REPORT_SELECTOR => PersistentReplayCounter::Aps(ApsReplayCounter::new(
                counter,
                key_fingerprint,
                ApsReplayOrigin::PreconfiguredGlobalReport { source },
            )),
            0 => PersistentReplayCounter::Nwk(NwkReplayCounter::new(counter, key_fingerprint, entry[17], source)),
            1 => {
                let key_type = ApsKeyType::from_u8(entry[17])?;
                if !matches!(key_type, ApsKeyType::TrustCenterLinkKey | ApsKeyType::ApplicationLinkKey) {
                    return None;
                }
                PersistentReplayCounter::Aps(ApsReplayCounter::new(
                    counter,
                    key_fingerprint,
                    ApsReplayOrigin::KeyPair { key_type, partner: source },
                ))
            },
            2 if entry[17] == 0 => PersistentReplayCounter::Aps(ApsReplayCounter::new(
                counter,
                key_fingerprint,
                ApsReplayOrigin::PreconfiguredGlobal { source },
            )),
            3 if entry[17] == 0 => PersistentReplayCounter::Aps(ApsReplayCounter::new(
                counter,
                key_fingerprint,
                ApsReplayOrigin::DistributedGlobal { source },
            )),
            _ => return None,
        };
        Some(replay)
    }

    /// The replay-log entry of the deny-list entry `denied`
    /// ([`DENIED_DEVICE_SELECTOR`]).
    const fn denied_entry(denied: DeniedDevice) -> PersistentReplayCounter {
        PersistentReplayCounter::Nwk(NwkReplayCounter::new(
            denied.sequence,
            u32::from(denied.kind.code()),
            DENIED_DEVICE_SELECTOR,
            denied.address,
        ))
    }

    /// The replay-log entry of the departure marker `departed`
    /// ([`DEPARTED_KEY_SELECTOR`]).
    const fn departed_entry(departed: DepartedKey) -> PersistentReplayCounter {
        PersistentReplayCounter::Nwk(NwkReplayCounter::new(
            departed.sequence,
            departed.key_fingerprint,
            DEPARTED_KEY_SELECTOR,
            departed.address,
        ))
    }

    /// The flash image of the replay entry `replay`, without its commit
    /// marker (erased).
    fn encode_replay_entry(replay: PersistentReplayCounter) -> [u8; REPLAY_ENTRY_LEN] {
        let mut entry = [0xFF_u8; REPLAY_ENTRY_LEN];
        let (source, counter, key_fingerprint, kind, selector) = match replay {
            PersistentReplayCounter::Nwk(nwk) => (nwk.source, nwk.counter, nwk.key_fingerprint, 0, nwk.key_sequence),
            PersistentReplayCounter::Aps(aps) => match aps.origin {
                ApsReplayOrigin::KeyPair { partner, key_type } => {
                    (partner, aps.counter, aps.key_fingerprint, 1, key_type_code(key_type))
                },
                ApsReplayOrigin::PreconfiguredGlobal { source } => (source, aps.counter, aps.key_fingerprint, 2, 0),
                ApsReplayOrigin::PreconfiguredGlobalReport { source } => {
                    (source, aps.counter, aps.key_fingerprint, 0, GLOBAL_KEY_REPORT_SELECTOR)
                },
                ApsReplayOrigin::DistributedGlobal { source } => (source, aps.counter, aps.key_fingerprint, 3, 0),
            },
        };
        entry[..8].copy_from_slice(&source);
        entry[8..12].copy_from_slice(&counter.to_le_bytes());
        entry[12..16].copy_from_slice(&key_fingerprint.to_le_bytes());
        entry[16] = kind;
        entry[17] = selector;
        entry[18..20].fill(0);
        let crc = crc32_checked(&entry[..20]);
        entry[20..24].copy_from_slice(&crc.to_le_bytes());
        entry
    }

    /// Rebuild `cached_replay` for `located` unless it already describes it.
    fn ensure_replay_cache(&mut self, located: &LocatedState) -> Result<(), security_store::Error> {
        if self.replay_generation != Some(located.generation) {
            // The cache is rebuilt in place; a failed scan leaves no
            // generation claiming the partially rebuilt view.
            self.replay_generation = None;
            if let Err(error) = self.scan_replay_into_cache(located.sector, located.generation) {
                self.cached_denied.clear();
                self.cached_departed.clear();
                self.cached_replay.clear();
                return Err(error);
            }
            self.replay_generation = Some(located.generation);
        }
        Ok(())
    }

    /// The first slot of a run of `needed` erased slots in `sector`.
    fn find_erased_run(&mut self, sector: usize, needed: usize) -> Result<Option<usize>, security_store::Error> {
        if needed == 0 || needed > Self::SLOTS_PER_SECTOR {
            return Ok(None);
        }
        for start in 0..=Self::SLOTS_PER_SECTOR.saturating_sub(needed) {
            let mut erased = true;
            for slot in start..start.saturating_add(needed) {
                if !self.slot_is_erased(sector, slot)? {
                    erased = false;
                    break;
                }
            }
            if erased {
                return Ok(Some(start));
            }
        }
        Ok(None)
    }

    /// Where the next replay entry of `generation` goes in `sector`: the
    /// slot, the entry index, and whether the slot needs its header first.
    fn find_replay_append_position(
        &mut self,
        sector: usize,
        generation: u32,
    ) -> Result<Option<(usize, usize, bool)>, security_store::Error> {
        let mut record = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        for slot in 0..Self::SLOTS_PER_SECTOR {
            self.read_slot(sector, slot, &mut record)?;
            if record.iter().all(|byte| *byte == 0xFF) {
                return Ok(Some((slot, 0, true)));
            }
            if Self::replay_header_generation(&record) != Some(generation) {
                continue;
            }
            for (index, entry) in replay_entries(&record).iter().enumerate() {
                if replay_entry_is_erased(entry) {
                    return Ok(Some((slot, index, false)));
                }
                if Self::decode_replay_entry(entry).is_none() {
                    break;
                }
            }
        }
        Ok(None)
    }

    /// Whether the two logical sectors fit the flash and its program, read
    /// and erase units.
    fn geometry_is_valid(&self) -> bool {
        let [first, second] = self.sectors;
        let Ok(sector_len) = u32::try_from(SECTOR_SIZE) else {
            return false;
        };
        first != second
            && SECTOR_SIZE >= SECURITY_JOURNAL_SLOT_SIZE
            && SECTOR_SIZE.is_multiple_of(SECURITY_JOURNAL_SLOT_SIZE)
            && first.abs_diff(second) >= sector_len
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && SECURITY_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
            && SECURITY_JOURNAL_SLOT_SIZE.is_multiple_of(S::WRITE_SIZE)
            && SECTOR_SIZE.is_multiple_of(S::ERASE_SIZE)
            && RECORD_PREFIX_LEN.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
            && RECORD_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && REPLAY_HEADER_LEN.is_multiple_of(S::WRITE_SIZE)
            && REPLAY_ENTRY_PREFIX_LEN.is_multiple_of(S::WRITE_SIZE)
            && REPLAY_ENTRY_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
            && REPLAY_ENTRY_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
            && self.sectors.iter().all(|sector| {
                usize::try_from(*sector).is_ok_and(|start| {
                    start.is_multiple_of(S::ERASE_SIZE)
                        && start.checked_add(SECTOR_SIZE).is_some_and(|end| end <= self.storage.capacity())
                })
            })
    }

    /// The journal's flash.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// Forget every cached view so the next access rescans the flash.
    fn invalidate(&mut self) {
        self.cached = None;
        self.cached_denied.clear();
        self.cached_departed.clear();
        self.cached_replay.clear();
        self.replay_generation = None;
        self.scanned = false;
    }

    /// Merge `update` into `denied`: a newer entry of the same device
    /// replaces the older one. Without room the entry is not kept (it can
    /// only be a legacy NWK floor that looks like one: this journal never
    /// writes more than [`MAX_PERSISTENT_DENIED_DEVICES`]).
    fn merge_denied(denied: &mut Vec<DeniedDevice, MAX_PERSISTENT_DENIED_DEVICES>, update: DeniedDevice) -> bool {
        if let Some(stored) = denied.iter_mut().find(|stored| stored.address == update.address) {
            if update.sequence >= stored.sequence {
                *stored = update;
            }
            return true;
        }
        denied.push(update).is_ok()
    }

    /// Merge `update` into `departed`: a newer marker of the same device and
    /// key replaces the older one. Without room the marker is not kept (it
    /// can only be a legacy NWK floor that looks like one: this journal never
    /// writes more than [`MAX_PERSISTENT_DEPARTED_KEYS`]).
    fn merge_departed(departed: &mut Vec<DepartedKey, MAX_PERSISTENT_DEPARTED_KEYS>, update: DepartedKey) -> bool {
        if let Some(stored) = departed
            .iter_mut()
            .find(|stored| stored.address == update.address && stored.key_fingerprint == update.key_fingerprint)
        {
            stored.sequence = stored.sequence.max(update.sequence);
            return true;
        }
        departed.push(update).is_ok()
    }

    /// [`Self::merge_replay`] of a legacy router's report floor.
    fn merge_global_key_report(
        replay: &mut Vec<PersistentReplayCounter, MAX_PERSISTENT_REPLAY_COUNTERS>,
        update: PersistentReplayCounter,
    ) -> Result<(), security_store::Error> {
        if let Some(index) = replay.iter().position(|stored| stored.same_domain(&update)) {
            if replay.get(index).is_some_and(|stored| update.counter() > stored.counter()) {
                let _: PersistentReplayCounter = replay.remove(index);
                return replay.push(update).map_err(|_full| security_store::Error::Full);
            }
            return Ok(());
        }
        if replay.iter().filter(|stored| stored.is_global_key_report()).count() >= MAX_GLOBAL_KEY_REPORT_FLOORS
            && let Some(oldest) = replay.iter().position(|stored| stored.is_global_key_report())
        {
            let _: PersistentReplayCounter = replay.remove(oldest);
        }
        replay.push(update).map_err(|_full| security_store::Error::Full)
    }

    /// Merge `update` into `replay`: raise the floor of its domain, or add
    /// the domain.
    ///
    /// A legacy router's report floor
    /// ([`ApsReplayOrigin::PreconfiguredGlobalReport`]) is kept in the order
    /// and bound of the APS security context's table: a raised floor moves
    /// to the end, and a new sender beyond [`MAX_GLOBAL_KEY_REPORT_FLOORS`]
    /// replaces the first (least recently raised) one. The log holds them
    /// in commit order, so every rescan and snapshot rebuilds the same set.
    fn merge_replay(
        replay: &mut Vec<PersistentReplayCounter, MAX_PERSISTENT_REPLAY_COUNTERS>,
        update: PersistentReplayCounter,
    ) -> Result<(), security_store::Error> {
        if update.is_global_key_report() {
            return Self::merge_global_key_report(replay, update);
        }
        if let Some(stored) = replay.iter_mut().find(|stored| stored.same_domain(&update)) {
            if update.counter() > stored.counter() {
                *stored = update;
            }
            return Ok(());
        }
        replay.push(update).map_err(|_full| security_store::Error::Full)
    }

    /// Construct a journal whose two logical sectors are `SECTOR_SIZE` bytes.
    ///
    /// Sector offsets are relative to `storage`; the product owns any
    /// translation from those offsets to physical flash partitions.
    ///
    /// `SECTOR_SIZE` must be a whole number of record slots (at least one). The
    /// check runs at compile time, when the journal is instantiated: a journal
    /// of another sector size does not build.
    #[inline]
    pub const fn new_with_sector_size(storage: S, first_sector: u32, second_sector: u32) -> Self {
        const {
            assert!(SECTOR_SIZE >= SECURITY_JOURNAL_SLOT_SIZE, "a sector holds at least one slot");
            assert!(SECTOR_SIZE.is_multiple_of(SECURITY_JOURNAL_SLOT_SIZE), "a sector is a whole number of slots");
        }
        Self {
            cached: None,
            cached_denied: Vec::new(),
            cached_departed: Vec::new(),
            cached_replay: Vec::new(),
            product_tag: None,
            replay_generation: None,
            scanned: false,
            sectors: [first_sector, second_sector],
            storage,
        }
    }

    /// The newest committed state record of both sectors.
    fn newest(&mut self) -> Result<Option<LocatedState>, security_store::Error> {
        let mut newest: Option<LocatedState> = None;
        let mut record = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        for sector in 0..2 {
            for slot in 0..Self::SLOTS_PER_SECTOR {
                self.read_slot(sector, slot, &mut record)?;
                let Some((generation, state)) = Self::decode_record(&record) else {
                    continue;
                };
                let candidate = LocatedState { generation, sector, state, tag: Self::record_tag(&record) };
                // The first record found is compared with itself, which
                // leaves it as it is.
                let current = newest.get_or_insert(candidate);
                match generation.cmp(&current.generation) {
                    Ordering::Greater => *current = candidate,
                    Ordering::Equal => Self::resolve_duplicate_generation(current, &candidate),
                    Ordering::Less => {},
                }
            }
        }
        Ok(newest)
    }

    /// Product tag of the newest committed record, or `None` without one.
    ///
    /// # Errors
    ///
    /// [`security_store::Error::Hardware`] if the journal does not fit the
    /// flash or the flash cannot be read.
    #[inline]
    pub fn product_tag(&mut self) -> Result<Option<u16>, security_store::Error> {
        Ok(self.current()?.map(|located| located.tag))
    }

    /// Read slot `slot` of `sector` into `output`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        output: &mut [u8; SECURITY_JOURNAL_SLOT_SIZE],
    ) -> Result<(), security_store::Error> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, output).map_err(|_flash| security_store::Error::Hardware)
    }

    /// The product tag of a state record.
    const fn record_tag(record: &[u8; SECURITY_JOURNAL_SLOT_SIZE]) -> u16 {
        u16::from_le_bytes([record[RECORD_TAG_OFFSET], record[RECORD_TAG_OFFSET + 1]])
    }

    /// The generation of an intact replay record header.
    fn replay_header_generation(record: &[u8; SECURITY_JOURNAL_SLOT_SIZE]) -> Option<u32> {
        if record[0..4] != REPLAY_RECORD_MAGIC
            || record[4] != REPLAY_RECORD_VERSION
            || usize::from(record[5]) != REPLAY_ENTRY_LEN
            || usize::from(record[6]) != REPLAY_ENTRIES_PER_SLOT
            || record[7] != 0
        {
            return None;
        }
        let expected_crc = u32::from_le_bytes([record[12], record[13], record[14], record[15]]);
        if !crc32_matches(&record[..12], expected_crc) {
            return None;
        }
        Some(u32::from_le_bytes([
            record[GENERATION_OFFSET],
            record[GENERATION_OFFSET + 1],
            record[GENERATION_OFFSET + 2],
            record[GENERATION_OFFSET + 3],
        ]))
    }

    /// Replay slots a snapshot of `replay_count` domains needs.
    const fn replay_snapshot_slots(replay_count: usize) -> usize { replay_count.div_ceil(REPLAY_ENTRIES_PER_SLOT) }

    /// Choose between two committed records that carry the same generation.
    ///
    /// The writer assigns every generation exactly once, so a duplicate only
    /// appears after a marginal commit write that failed verification, was
    /// retried under the same generation and later read back as committed.
    /// The journal cannot tell which copy the runtime acted on, so:
    ///
    /// * the result is independent of scan order: the copy with the larger
    ///   `(global_counter_limit, tclk_counter_limit)` reservation wins, then
    ///   the later physical position (sector, then slot), and
    /// * the outgoing-counter reservations never move backwards: the chosen
    ///   copy's global (and, for the same TCLK, TCLK) limits are raised to the
    ///   larger of the two, because either reservation may have been used for
    ///   transmission.
    ///
    /// Reporting `Corrupt` instead would also block `store()`, so a factory
    /// reset could no longer write a fresh record and the device would need
    /// an external flash erase to recover.
    ///
    /// `first` (the earlier physical position) is updated in place to the
    /// chosen copy; `second` is the later one.
    fn resolve_duplicate_generation(first: &mut LocatedState, second: &LocatedState) {
        if first.state == second.state {
            return;
        }
        let rank = |located: &LocatedState| (located.state.global_counter_limit, located.state.tclk_counter_limit);
        // Both merges are symmetric, so compute them before choosing.
        let global_counter_limit = first.state.global_counter_limit.max(second.state.global_counter_limit);
        let same_tclk = first.state.tclk_present
            && second.state.tclk_present
            && first.state.trust_center_address == second.state.trust_center_address
            && first.state.trust_center_link_key == second.state.trust_center_link_key;
        let tclk_counter_limit = first.state.tclk_counter_limit.max(second.state.tclk_counter_limit);
        // The scan visits sector 0 before sector 1 and lower slots first, so
        // `second` is always the later physical position.
        if rank(first) <= rank(second) {
            *first = *second;
        }
        first.state.global_counter_limit = global_counter_limit;
        if same_tclk {
            first.state.tclk_counter_limit = tclk_counter_limit;
        }
    }

    /// Rebuild `cached_replay` for `generation` directly in place (HW-04: no
    /// by-value replay vector is returned through the stack).
    fn scan_replay_into_cache(&mut self, sector: usize, generation: u32) -> Result<(), security_store::Error> {
        self.cached_denied.clear();
        self.cached_departed.clear();
        self.cached_replay.clear();
        let mut record = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        for slot in 0..Self::SLOTS_PER_SECTOR {
            self.read_slot(sector, slot, &mut record)?;
            if Self::replay_header_generation(&record) != Some(generation) {
                continue;
            }
            for entry in replay_entries(&record) {
                if replay_entry_is_erased(entry) {
                    break;
                }
                let Some(update) = Self::decode_replay_entry(entry) else {
                    break;
                };
                // Incoming NWK floors are RAM-only. Entries written by older
                // firmware are skipped: never restored, never re-snapshotted,
                // so the next generation retires them in place. A departure
                // marker shares their kind ([`DEPARTED_KEY_SELECTOR`]).
                if let PersistentReplayCounter::Nwk(nwk) = update {
                    match nwk.key_sequence {
                        DEPARTED_KEY_SELECTOR => {
                            let _: bool = Self::merge_departed(
                                &mut self.cached_departed,
                                DepartedKey::new(nwk.source, nwk.key_fingerprint, nwk.counter),
                            );
                        },
                        DENIED_DEVICE_SELECTOR => {
                            if let Some(kind) = u8::try_from(nwk.key_fingerprint).ok().and_then(DenyKind::from_code) {
                                let _: bool = Self::merge_denied(
                                    &mut self.cached_denied,
                                    DeniedDevice::new(nwk.source, kind, nwk.counter),
                                );
                            }
                        },
                        _ => {},
                    }
                    continue;
                }
                Self::merge_replay(&mut self.cached_replay, update)?;
            }
        }
        Ok(())
    }

    /// Bind the commissioned state to one firmware role (router, end device,
    /// sleepy end device, ...) sharing this journal.
    ///
    /// Several role images of one board share a single security journal so
    /// that outgoing frame-counter reservations stay monotonic across a
    /// reflash. Network state written by a *different* role must not be
    /// resumed (a router would restore an end-device parent link, and the
    /// coordinator's device type for this IEEE would be wrong), so when the
    /// newest record carries another tag the commissioned state is cleared
    /// while the counter limits are preserved, exactly like a factory reset.
    ///
    /// The selected tag is committed with that reset record and with every
    /// later commit. Returns `true` when foreign state was cleared.
    ///
    /// Firmware that never selects a tag re-writes the tag of the record it
    /// supersedes, so returning to such an image after a role image leaves the
    /// role tag in place; leave the network before switching back to it.
    ///
    /// # Errors
    ///
    /// The journal's error if it cannot be read, or if the reset record
    /// cannot be committed.
    #[inline]
    pub fn select_role_tag(&mut self, tag: u16) -> Result<bool, security_store::Error> {
        let Some(located) = self.current()? else {
            self.product_tag = Some(tag);
            return Ok(false);
        };
        self.product_tag = Some(tag);
        if located.tag == tag {
            return Ok(false);
        }
        let mut cleared = PersistentSecurityState::empty();
        cleared.global_counter_limit = located.state.global_counter_limit;
        cleared.tclk_counter_limit = located.state.tclk_counter_limit;
        self.store(&cleared)?;
        Ok(true)
    }

    /// Select the product tag written by the next and every later commit.
    ///
    /// Nothing is written here; the tag becomes durable together with the
    /// next stored security state (see the module documentation).
    #[inline]
    pub const fn set_product_tag(&mut self, tag: u16) { self.product_tag = Some(tag); }

    /// Flash address of slot `slot` of `sector`.
    const fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, security_store::Error> {
        let start = self.sectors.get(sector).copied().ok_or(security_store::Error::Hardware)?;
        offset_address(start, slot.checked_mul(SECURITY_JOURNAL_SLOT_SIZE).ok_or(security_store::Error::Hardware)?)
    }

    /// Whether every byte of slot `slot` of `sector` is erased.
    fn slot_is_erased(&mut self, sector: usize, slot: usize) -> Result<bool, security_store::Error> {
        let mut record = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        self.read_slot(sector, slot, &mut record)?;
        Ok(record.iter().all(|byte| *byte == 0xFF))
    }

    /// The journal's flash.
    #[inline]
    pub const fn storage(&self) -> &S { &self.storage }

    /// The journal's flash, for changes behind the journal's back: every
    /// cached view is dropped, so the next access rescans the flash.
    #[inline]
    pub fn storage_mut(&mut self) -> &mut S {
        self.invalidate();
        &mut self.storage
    }

    /// Tag for a new record: the selection, else the superseded record's.
    fn tag_for_commit(&self) -> u16 {
        self.product_tag.or_else(|| self.cached.map(|located| located.tag)).unwrap_or(SECURITY_JOURNAL_UNTAGGED)
    }

    /// Write the generation into an erased run of `current_sector`, or into
    /// the other sector, erased first; returns the sector written.
    fn write_generation(
        &mut self,
        current_sector: Option<usize>,
        rollover: bool,
        generation: u32,
        state: &PersistentSecurityState,
        tag: u16,
    ) -> Result<usize, security_store::Error> {
        let needed = Self::replay_snapshot_slots(
            self.cached_replay
                .len()
                .saturating_add(self.cached_departed.len())
                .saturating_add(self.cached_denied.len()),
        )
        .checked_add(1)
        .filter(|needed| *needed <= Self::SLOTS_PER_SECTOR)
        .ok_or(security_store::Error::Full)?;
        let (target, state_slot, erase) = match current_sector {
            Some(sector) => {
                let run = if rollover { None } else { self.find_erased_run(sector, needed)? };
                run.map_or_else(|| (other_sector(sector), 0, true), |slot| (sector, slot, false))
            },
            None => (0, 0, true),
        };
        if erase {
            let start = self.slot_address(target, 0)?;
            let end = offset_address(start, SECTOR_SIZE)?;
            self.storage.erase(start, end).map_err(|_flash| security_store::Error::Hardware)?;
        }
        self.activate_generation(target, state_slot, generation, state, tag)?;
        Ok(target)
    }

    /// Write and verify the state record `state` of `generation` into slot
    /// `slot` of `sector`: its prefix first, then its commit marker.
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        state: &PersistentSecurityState,
        tag: u16,
    ) -> Result<(), security_store::Error> {
        state.validate()?;

        let mut record = [0xFF_u8; SECURITY_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = RECORD_VERSION;
        record[5] = u8::try_from(ENCODED_SECURITY_STATE_LEN).map_err(|_overflow| security_store::Error::Corrupt)?;
        record[RECORD_TAG_OFFSET..RECORD_TAG_OFFSET + 2].copy_from_slice(&tag.to_le_bytes());
        record[GENERATION_OFFSET..GENERATION_OFFSET + 4].copy_from_slice(&generation.to_le_bytes());
        let mut encoded_state = [0_u8; ENCODED_SECURITY_STATE_LEN];
        state.encode(&mut encoded_state);
        record[STATE_OFFSET..STATE_OFFSET + ENCODED_SECURITY_STATE_LEN].copy_from_slice(&encoded_state);
        let crc = crc32_checked(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());

        let address = self.slot_address(sector, slot)?;
        self.storage.write(address, &record[..RECORD_PREFIX_LEN]).map_err(|_flash| security_store::Error::Hardware)?;
        let commit = RECORD_COMMIT;
        self.storage
            .write(offset_address(address, RECORD_COMMIT_OFFSET)?, &commit)
            .map_err(|_flash| security_store::Error::Hardware)?;

        let mut verify = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        self.read_slot(sector, slot, &mut verify)?;
        match Self::decode_record(&verify) {
            Some((stored_generation, stored_state))
                if stored_generation == generation && stored_state == *state && Self::record_tag(&verify) == tag =>
            {
                Ok(())
            },
            _ => Err(security_store::Error::Hardware),
        }
    }

    /// Write and verify replay entry `index` of slot `slot` of `sector`: its
    /// prefix first, then its commit marker.
    fn write_replay_entry(
        &mut self,
        sector: usize,
        slot: usize,
        index: usize,
        replay: PersistentReplayCounter,
    ) -> Result<(), security_store::Error> {
        let mut entry = Self::encode_replay_entry(replay);
        let offset = index
            .checked_mul(REPLAY_ENTRY_LEN)
            .and_then(|start| start.checked_add(REPLAY_HEADER_LEN))
            .ok_or(security_store::Error::Hardware)?;
        let address = offset_address(self.slot_address(sector, slot)?, offset)?;
        self.storage
            .write(address, &entry[..REPLAY_ENTRY_PREFIX_LEN])
            .map_err(|_flash| security_store::Error::Hardware)?;
        // TLSR8258 can only program from SRAM; stage the marker on the stack.
        entry[REPLAY_ENTRY_COMMIT_OFFSET..].copy_from_slice(&REPLAY_ENTRY_COMMIT);
        self.storage
            .write(offset_address(address, REPLAY_ENTRY_COMMIT_OFFSET)?, &entry[REPLAY_ENTRY_COMMIT_OFFSET..])
            .map_err(|_flash| security_store::Error::Hardware)?;
        let mut verify = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        self.read_slot(sector, slot, &mut verify)?;
        if replay_entries(&verify).get(index).and_then(Self::decode_replay_entry) == Some(replay) {
            Ok(())
        } else {
            Err(security_store::Error::Hardware)
        }
    }

    /// Write and verify the replay header of `generation` into slot `slot`
    /// of `sector`.
    fn write_replay_header(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
    ) -> Result<(), security_store::Error> {
        let mut header = [0xFF_u8; REPLAY_HEADER_LEN];
        header[..4].copy_from_slice(&REPLAY_RECORD_MAGIC);
        header[4] = REPLAY_RECORD_VERSION;
        header[5] = u8::try_from(REPLAY_ENTRY_LEN).map_err(|_overflow| security_store::Error::Corrupt)?;
        header[6] = u8::try_from(REPLAY_ENTRIES_PER_SLOT).map_err(|_overflow| security_store::Error::Corrupt)?;
        header[7] = 0;
        header[GENERATION_OFFSET..GENERATION_OFFSET + 4].copy_from_slice(&generation.to_le_bytes());
        let crc = crc32_checked(&header[..12]);
        header[12..16].copy_from_slice(&crc.to_le_bytes());
        let address = self.slot_address(sector, slot)?;
        self.storage.write(address, &header).map_err(|_flash| security_store::Error::Hardware)?;
        let mut verify = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        self.read_slot(sector, slot, &mut verify)?;
        if Self::replay_header_generation(&verify) == Some(generation) {
            Ok(())
        } else {
            Err(security_store::Error::Hardware)
        }
    }

    /// Write the staged `cached_replay` snapshot, in order, from
    /// `first_slot`.
    fn write_replay_snapshot(
        &mut self,
        sector: usize,
        first_slot: usize,
        generation: u32,
    ) -> Result<(), security_store::Error> {
        let replay_len = self.cached_replay.len();
        let markers_len = replay_len.saturating_add(self.cached_departed.len());
        for position in 0..markers_len.saturating_add(self.cached_denied.len()) {
            let entry = match (position.checked_sub(replay_len), position.checked_sub(markers_len)) {
                (None, _) => self.cached_replay.get(position).copied(),
                (Some(departed), None) => self.cached_departed.get(departed).copied().map(Self::departed_entry),
                (Some(_), Some(denied)) => self.cached_denied.get(denied).copied().map(Self::denied_entry),
            };
            let Some(update) = entry else {
                break;
            };
            let slot = first_slot
                .checked_add(position.div_euclid(REPLAY_ENTRIES_PER_SLOT))
                .ok_or(security_store::Error::Hardware)?;
            let index = position.rem_euclid(REPLAY_ENTRIES_PER_SLOT);
            if index == 0 {
                self.write_replay_header(sector, slot, generation)?;
            }
            self.write_replay_entry(sector, slot, index, update)?;
        }
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> SecurityStateStore for SecurityStateJournal<S, SECTOR_SIZE> {
    #[inline]
    fn commit_denied_device(&mut self, denied: DeniedDevice) -> Result<(), security_store::Error> {
        self.append_denied_device(denied)
    }

    #[inline]
    fn commit_departed_key(&mut self, departed: DepartedKey) -> Result<(), security_store::Error> {
        self.append_departed_key(departed)
    }

    #[inline]
    fn commit_replay_counter(&mut self, replay: PersistentReplayCounter) -> Result<(), security_store::Error> {
        // Incoming NWK floors are RAM-only (the live NWK replay table is
        // their authority); persisting them wore out the journal.
        if matches!(replay, PersistentReplayCounter::Nwk(_)) {
            return Ok(());
        }
        self.append_durable_replay_counter(replay)
    }

    #[inline]
    fn load(&mut self) -> Result<Option<PersistentSecurityState>, security_store::Error> {
        Ok(self.current()?.map(|located| located.state))
    }

    #[inline]
    fn retain_denied_devices(&mut self, retain: &dyn Fn(DeniedDevice) -> bool) -> Result<usize, security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(0);
        };
        self.ensure_replay_cache(&located)?;
        // Compacted in place, as `retain_replay_counters` does.
        let previous_len = self.cached_denied.len();
        self.cached_denied.retain(|denied| retain(*denied));
        let removed = previous_len.saturating_sub(self.cached_denied.len());
        if removed == 0 {
            return Ok(0);
        }
        let Some(generation) = located.generation.checked_add(1) else {
            self.invalidate();
            return Err(security_store::Error::GenerationExhausted);
        };
        self.commit_generation(Some(located.sector), false, generation, &located.state).map(|()| removed)
    }

    #[inline]
    fn retain_departed_keys(&mut self, retain: &dyn Fn(DepartedKey) -> bool) -> Result<usize, security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(0);
        };
        self.ensure_replay_cache(&located)?;
        // Compacted in place, as `retain_replay_counters` does.
        let previous_len = self.cached_departed.len();
        self.cached_departed.retain(|departed| retain(*departed));
        let removed = previous_len.saturating_sub(self.cached_departed.len());
        if removed == 0 {
            return Ok(0);
        }
        let Some(generation) = located.generation.checked_add(1) else {
            self.invalidate();
            return Err(security_store::Error::GenerationExhausted);
        };
        self.commit_generation(Some(located.sector), false, generation, &located.state).map(|()| removed)
    }

    #[inline]
    fn retain_replay_counters(
        &mut self,
        retain: &dyn Fn(PersistentReplayCounter) -> bool,
    ) -> Result<usize, security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(0);
        };
        self.ensure_replay_cache(&located)?;
        // Compacted in place: the cache is only staged here and is
        // invalidated by every non-committing exit below.
        let previous_len = self.cached_replay.len();
        self.cached_replay.retain(|replay| retain(*replay));
        let removed = previous_len.saturating_sub(self.cached_replay.len());
        if removed == 0 {
            return Ok(0);
        }
        let Some(generation) = located.generation.checked_add(1) else {
            self.invalidate();
            return Err(security_store::Error::GenerationExhausted);
        };
        self.commit_generation(Some(located.sector), false, generation, &located.state).map(|()| removed)
    }

    #[inline]
    fn store(&mut self, state: &PersistentSecurityState) -> Result<(), security_store::Error> {
        let current = self.current()?;
        let generation = match current {
            Some(located) => located.generation.checked_add(1).ok_or(security_store::Error::GenerationExhausted)?,
            None => 0,
        };

        if let Some(located) = current
            && located.state.commissioned
            && state.commissioned
            && located.state.extended_pan_id == state.extended_pan_id
            && located.state.ieee_address == state.ieee_address
        {
            self.ensure_replay_cache(&located)?;
        } else {
            // A new replay domain starts empty; the cleared cache no longer
            // describes any durable generation until the commit succeeds.
            self.cached_denied.clear();
            self.cached_departed.clear();
            self.cached_replay.clear();
            self.replay_generation = None;
        }
        self.commit_generation(current.map(|located| located.sector), false, generation, state)
    }

    #[inline]
    fn tombstone_replay_counters(&mut self, tombstone: ReplayCounterTombstone) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(());
        };
        self.ensure_replay_cache(&located)?;
        // Compacted in place: the cache is only staged here and is
        // invalidated by every non-committing exit below.
        let previous_len = self.cached_replay.len().saturating_add(self.cached_departed.len());
        self.cached_replay.retain(|replay| !replay.matches_tombstone(tombstone));
        self.cached_departed.retain(|departed| !departed.matches_tombstone(tombstone));
        if self.cached_replay.len().saturating_add(self.cached_departed.len()) == previous_len {
            return Ok(());
        }
        let Some(generation) = located.generation.checked_add(1) else {
            self.invalidate();
            return Err(security_store::Error::GenerationExhausted);
        };
        self.commit_generation(Some(located.sector), false, generation, &located.state)
    }

    #[inline]
    fn visit_denied_devices(&mut self, visitor: &mut dyn FnMut(DeniedDevice)) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(());
        };
        self.ensure_replay_cache(&located)?;
        for denied in self.cached_denied.iter().copied() {
            visitor(denied);
        }
        Ok(())
    }

    #[inline]
    fn visit_departed_keys(&mut self, visitor: &mut dyn FnMut(DepartedKey)) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(());
        };
        self.ensure_replay_cache(&located)?;
        for departed in self.cached_departed.iter().copied() {
            visitor(departed);
        }
        Ok(())
    }

    #[inline]
    fn visit_replay_counters(
        &mut self,
        visitor: &mut dyn FnMut(PersistentReplayCounter),
    ) -> Result<(), security_store::Error> {
        let Some(located) = self.current()? else {
            return Ok(());
        };
        self.ensure_replay_cache(&located)?;
        for replay in self.cached_replay.iter().copied() {
            visitor(replay);
        }
        Ok(())
    }
}

/// The encoded state of a state record, in the layout `N` bytes long.
fn encoded_state<const N: usize>(record: &[u8; SECURITY_JOURNAL_SLOT_SIZE]) -> Option<&[u8; N]> {
    record.get(STATE_OFFSET..)?.first_chunk()
}

/// The replay-entry selector of an APS key type.
const fn key_type_code(key_type: ApsKeyType) -> u8 { u8::from(key_type) }

/// `base + offset` as a flash address.
const fn offset_address(base: u32, offset: usize) -> Result<u32, security_store::Error> {
    u32::try_from(offset).ok().and_then(const |delta| base.checked_add(delta)).ok_or(security_store::Error::Hardware)
}

/// The logical sector (0 or 1) that is not `sector`.
const fn other_sector(sector: usize) -> usize { if sector == 0 { 1 } else { 0 } }

/// The replay entries of a replay record, after its header.
const fn replay_entries(record: &[u8; SECURITY_JOURNAL_SLOT_SIZE]) -> &[[u8; REPLAY_ENTRY_LEN]] {
    record[REPLAY_HEADER_LEN..].as_chunks().0
}

/// Whether a replay entry was never programmed.
fn replay_entry_is_erased(entry: &[u8; REPLAY_ENTRY_LEN]) -> bool { entry.iter().all(|byte| *byte == 0xFF) }

#[cfg(test)]
mod tests {
    use super::*;
    use embedded_storage::nor_flash::{ErrorType, NorFlashErrorKind, ReadNorFlash};
    use zigbee_aps::security::{Context, DEFAULT_TC_LINK_KEY};

    /// The journal under test, on the default 4 KiB sectors.
    type TestJournal = SecurityStateJournal<MockFlash, SECURITY_JOURNAL_SECTOR_SIZE>;

    struct MockFlash {
        data:                    [u8; SECURITY_JOURNAL_SECTOR_SIZE * 2],
        /// Successful erase operations (wear instrumentation).
        erases:                  usize,
        /// Successful program operations (wear/latency instrumentation).
        programs:                usize,
        programs_before_failure: Option<usize>,
    }

    impl MockFlash {
        fn new() -> Self {
            Self {
                data:                    [0xFF; SECURITY_JOURNAL_SECTOR_SIZE * 2],
                erases:                  0,
                programs:                0,
                programs_before_failure: None,
            }
        }

        /// The bytes at `address..address + len`.
        fn range(&mut self, address: u32, len: usize) -> Result<&mut [u8], NorFlashErrorKind> {
            let start = usize::try_from(address).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            let end = start.checked_add(len).ok_or(NorFlashErrorKind::OutOfBounds)?;
            self.data.get_mut(start..end).ok_or(NorFlashErrorKind::OutOfBounds)
        }
    }

    impl ErrorType for MockFlash {
        type Error = NorFlashErrorKind;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            bytes.copy_from_slice(self.range(offset, bytes.len())?);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = SECURITY_JOURNAL_SECTOR_SIZE;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let start = usize::try_from(from).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            let end = usize::try_from(to).map_err(|_overflow| NorFlashErrorKind::OutOfBounds)?;
            if !start.is_multiple_of(SECURITY_JOURNAL_SECTOR_SIZE)
                || !end.is_multiple_of(SECURITY_JOURNAL_SECTOR_SIZE)
                || start >= end
            {
                return Err(NorFlashErrorKind::NotAligned);
            }
            self.data.get_mut(start..end).ok_or(NorFlashErrorKind::NotAligned)?.fill(0xFF);
            self.erases = self.erases.saturating_add(1);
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
            self.programs = self.programs.saturating_add(1);
            Ok(())
        }
    }

    /// A journal on `flash`, its second sector right after the first.
    fn test_journal(flash: MockFlash) -> TestJournal { SecurityStateJournal::new(flash, 0, second_sector()) }

    /// Start of the second logical sector.
    fn second_sector() -> u32 { u32::try_from(SECURITY_JOURNAL_SECTOR_SIZE).unwrap_or(u32::MAX) }

    /// Record slots in one logical sector.
    fn slots_per_sector() -> u32 { u32::try_from(SECURITY_JOURNAL_SLOTS_PER_SECTOR).unwrap_or(u32::MAX) }

    /// Replay entries the sector of a one-record generation holds.
    fn replay_capacity() -> u32 { u32::try_from(DEFAULT_SECTOR_REPLAY_CAPACITY).unwrap_or(u32::MAX) }

    /// Recompute the CRC of the state record at the start of `data`, which
    /// ends at `crc_offset`.
    fn reseal_record(data: &mut [u8; SECURITY_JOURNAL_SECTOR_SIZE * 2], crc_offset: usize) {
        let crc = crc32_checked(assert_some!(data.get(..crc_offset)));
        *assert_some!(data.get_mut(crc_offset..).and_then(<[u8]>::first_chunk_mut)) = crc.to_le_bytes();
    }

    fn state(counter: u32) -> PersistentSecurityState {
        let mut state = PersistentSecurityState::empty();
        state.global_counter_limit = counter;
        state
    }

    fn commissioned_state() -> PersistentSecurityState {
        let mut state = PersistentSecurityState::empty();
        state.commissioned = true;
        state.extended_pan_id = [1; 8];
        state.pan_id = 0x1234;
        state.short_address = 0x5678;
        state.ieee_address = [2; 8];
        state.channel = 15;
        state.depth = 1;
        state.parent_address = 0x0000;
        state.network_key = [3; 16];
        state.global_counter_limit = 0x400;
        state.tclk_present = true;
        state.trust_center_address = [4; 8];
        state.trust_center_link_key = [5; 16];
        state.tclk_counter_limit = 0x400;
        state
    }

    fn key_fingerprint(key: &[u8; 16]) -> u32 {
        let mut hash = 0x811C_9DC5_u32;
        for byte in key {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash
    }

    /// A durable (APS Trust Center link-key) replay domain used by the
    /// generic journal mechanics tests.
    fn durable_replay(counter: u32) -> PersistentReplayCounter {
        durable_replay_for([0x33; 8], key_fingerprint(&[3; 16]), counter)
    }

    fn durable_replay_for(partner: [u8; 8], key_fingerprint: u32, counter: u32) -> PersistentReplayCounter {
        PersistentReplayCounter::Aps(ApsReplayCounter::new(counter, key_fingerprint, ApsReplayOrigin::KeyPair {
            partner,
            key_type: ApsKeyType::TrustCenterLinkKey,
        }))
    }

    /// An incoming NWK replay domain. The current firmware never journals
    /// these; older firmware did (entry kind 0).
    fn nwk_replay_for(source: [u8; 8], key_fingerprint: u32, counter: u32) -> PersistentReplayCounter {
        PersistentReplayCounter::Nwk(NwkReplayCounter::new(counter, key_fingerprint, 0, source))
    }

    fn aps_key_pair_replay(partner: [u8; 8], key_fingerprint: u32, counter: u32) -> PersistentReplayCounter {
        PersistentReplayCounter::Aps(ApsReplayCounter::new(counter, key_fingerprint, ApsReplayOrigin::KeyPair {
            partner,
            key_type: ApsKeyType::ApplicationLinkKey,
        }))
    }

    fn aps_global_replay(source: [u8; 8], key_fingerprint: u32, counter: u32) -> PersistentReplayCounter {
        PersistentReplayCounter::Aps(ApsReplayCounter::new(
            counter,
            key_fingerprint,
            ApsReplayOrigin::PreconfiguredGlobal { source },
        ))
    }

    /// Write a pre-v4 record by hand, exactly as the older firmware did.
    ///
    /// Content the target version predates is stripped: flags bit 7
    /// (`update_id_valid`, v4) for every older version, and flags bit 6 plus
    /// encoded byte 11 (the R22 End Device Timeout fields, v3) for the shorter
    /// v1/v2 layouts. The bytes on flash are therefore byte-for-byte what the
    /// older firmware would have written. Everything past `encoded_len` stays
    /// erased (0xFF), which is what makes this a real migration test: a
    /// decoder that wrongly indexed encoded byte 97 would read 0xFF and reject
    /// the record.
    fn write_migrated_record(
        flash: &mut MockFlash,
        version: u8,
        encoded_len: usize,
        crc_offset: usize,
        state: &PersistentSecurityState,
    ) {
        let mut current = [0_u8; ENCODED_SECURITY_STATE_LEN];
        state.encode(&mut current);
        if version < V4_RECORD_VERSION {
            current[0] &= !(1_u8 << 7_u32);
        }
        if encoded_len < V4_ENCODED_SECURITY_STATE_LEN {
            current[0] &= !(1_u8 << 6_u32);
            current[11] = 0;
        }
        let mut record = [0xFF_u8; SECURITY_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = version;
        record[5] = assert_ok!(u8::try_from(encoded_len));
        record[GENERATION_OFFSET..GENERATION_OFFSET + 4].copy_from_slice(&1_u32.to_le_bytes());
        assert_some!(record.get_mut(STATE_OFFSET..).and_then(|state_bytes| state_bytes.get_mut(..encoded_len)))
            .copy_from_slice(assert_some!(current.get(..encoded_len)));
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        flash.data[..SECURITY_JOURNAL_SLOT_SIZE].copy_from_slice(&record);
        reseal_record(&mut flash.data, crc_offset);
    }

    #[test]
    fn committed_records_round_trip() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.load(), Ok(None));
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        assert_eq!(assert_some!(assert_ok!(journal.load())).global_counter_limit, 0x400);
    }

    #[test]
    fn fanout_intent_is_versioned_without_changing_record_geometry() {
        let mut expected = commissioned_state();
        expected.staged_network_key_present = true;
        expected.staged_network_key = [0xC7; 16];
        expected.staged_key_sequence = expected.key_sequence.wrapping_add(1);
        expected.network_key_forwarding_pending = true;
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&expected), Ok(()));
        journal.storage_mut();
        assert_eq!(journal.load(), Ok(Some(expected)));
        assert_eq!(journal.storage().data[4], 8);
        assert_eq!(journal.storage().data[5], 103);
        assert_eq!(SECURITY_JOURNAL_SLOT_SIZE, 128);

        // Old staged-key records lack descriptor provenance. They must not
        // acquire fanout intent merely by being decoded by newer firmware.
        expected.network_key_forwarding_pending = false;
        let mut flash = MockFlash::new();
        write_migrated_record(&mut flash, V7_RECORD_VERSION, ENCODED_SECURITY_STATE_LEN, RECORD_CRC_OFFSET, &expected);
        let mut migrated = test_journal(flash);
        assert_eq!(migrated.load(), Ok(Some(expected)));
        expected.network_key_forwarding_pending = true;
        assert_eq!(migrated.store(&expected), Ok(()));
        migrated.storage_mut();
        assert_eq!(migrated.load(), Ok(Some(expected)));

        let mut encoded = [0; ENCODED_SECURITY_STATE_LEN];
        expected.encode(&mut encoded);
        assert_eq!(PersistentSecurityState::decode_v7(&encoded), Err(security_store::Error::Corrupt));
        encoded[100] |= 0x80;
        assert_eq!(PersistentSecurityState::decode(&encoded), Err(security_store::Error::Corrupt));
        expected.staged_network_key_present = false;
        expected.staged_network_key = [0; 16];
        expected.staged_key_sequence = 0;
        assert_eq!(expected.validate(), Err(security_store::Error::Corrupt));
    }

    #[test]
    fn fanout_key_and_intent_commit_together_across_interrupted_rollover() {
        for programs in 0..=2 {
            let mut journal = test_journal(MockFlash::new());
            let mut old = commissioned_state();
            for _ in 0..SECURITY_JOURNAL_SLOTS_PER_SECTOR {
                old.global_counter_limit = old.global_counter_limit.saturating_add(0x400);
                assert_eq!(journal.store(&old), Ok(()));
            }
            let mut next = old;
            next.staged_network_key_present = true;
            next.staged_network_key = [0xC7; 16];
            next.staged_key_sequence = old.key_sequence.wrapping_add(1);
            next.network_key_forwarding_pending = true;
            journal.storage_mut().programs_before_failure = Some(programs);
            let result = journal.store(&next);
            assert_eq!(result.is_ok(), programs == 2);
            journal.storage_mut().programs_before_failure = None;
            assert_eq!(journal.load(), Ok(Some(if programs == 2 { next } else { old })));
        }
    }

    #[test]
    fn current_records_round_trip_the_end_device_timeout() {
        let mut expected = state(0x400);
        expected.parent_information = 0x02;
        expected.parent_information_valid = true;
        expected.end_device_timeout = 14;
        expected.node_join_link_key_type = zigbee_bdb::NodeJoinLinkKeyType::InstallCodeDerivedPreconfiguredLinkKey;

        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&expected), Ok(()));
        // Force a rescan so the value comes back off the flash, not the cache.
        journal.storage_mut();
        assert_eq!(journal.load(), Ok(Some(expected)));
        assert_eq!(journal.storage().data[4], RECORD_VERSION);
        assert_eq!(usize::from(journal.storage().data[5]), ENCODED_SECURITY_STATE_LEN);
        assert_eq!(journal.storage().data[12 + 98], 0x02);
    }

    /// Version 4 must be able to persist "this device holds no authoritative
    /// `nwkUpdateId`" and read it back as exactly that — the whole reason the
    /// revision exists.
    #[test]
    fn current_records_round_trip_update_id_validity() {
        for (update_id, valid) in [(0x2A, true), (0x00, true), (0x00, false)] {
            let mut expected = state(0x400);
            expected.update_id = update_id;
            expected.update_id_valid = valid;

            let mut journal = test_journal(MockFlash::new());
            assert_eq!(journal.store(&expected), Ok(()));
            // Force a rescan so the value comes back off the flash.
            journal.storage_mut();
            assert_eq!(journal.load(), Ok(Some(expected)), "{update_id}/{valid}");
            assert_eq!(journal.storage().data[4], RECORD_VERSION);
            // No byte was added: the validity lives in flags bit 7 of the
            // unchanged 98-byte state.
            assert_eq!(usize::from(journal.storage().data[5]), ENCODED_SECURITY_STATE_LEN);
            assert_eq!(journal.storage().data[12] & (1_u8 << 7_u32) != 0, valid);
            assert_eq!(journal.storage().data[12 + 3], update_id);
        }
    }

    /// A version 3 record is the same length as a version 4 one, so only the
    /// version byte separates them. Its `update_id` was authoritative when it
    /// was written and must stay so.
    #[test]
    fn version_three_records_load_with_an_authoritative_update_id() {
        for update_id in [0x00_u8, 0x2A] {
            let mut stored = state(0x400);
            stored.update_id = update_id;
            stored.update_id_valid = true;
            stored.parent_information = 0x02;
            stored.parent_information_valid = true;
            stored.end_device_timeout = 14;

            let mut flash = MockFlash::new();
            write_migrated_record(
                &mut flash,
                V3_RECORD_VERSION,
                V4_ENCODED_SECURITY_STATE_LEN,
                V6_RECORD_CRC_OFFSET,
                &stored,
            );
            assert_eq!(flash.data[12] & (1_u8 << 7_u32), 0, "v3 never wrote bit 7");

            let mut journal = test_journal(flash);
            let migrated = assert_some!(assert_ok!(journal.load()));
            assert_eq!(migrated, stored, "update_id {update_id}");
            assert!(migrated.update_id_valid);
            // The version 3 fields it owns are still decoded in place.
            assert_eq!(migrated.parent_information, 0x02);
            assert_eq!(migrated.end_device_timeout, 14);
        }
    }

    #[test]
    fn version_three_records_reject_the_version_four_flag_bit() {
        // Byte 0 bit 7 only exists from v4 onwards; a v3 record carrying it is
        // corrupt rather than a valid "update ID is valid" record. The same
        // bytes under the v4 version byte are accepted, so the version byte —
        // not the length — is what makes the difference.
        for (version, expected) in [(V3_RECORD_VERSION, None), (V4_RECORD_VERSION, Some(0x2A_u8))] {
            let mut stored = state(0x400);
            stored.update_id = 0x2A;
            stored.update_id_valid = true;

            let mut flash = MockFlash::new();
            write_migrated_record(&mut flash, version, V4_ENCODED_SECURITY_STATE_LEN, V6_RECORD_CRC_OFFSET, &stored);
            // Set bit 7 regardless of the version the record claims.
            flash.data[12] |= 1_u8 << 7_u32;
            reseal_record(&mut flash.data, V6_RECORD_CRC_OFFSET);

            let mut journal = test_journal(flash);
            assert_eq!(assert_ok!(journal.load()).map(|state| state.update_id), expected, "version {version}");
        }
    }

    /// The migrating decoders must not invent an update state that the older
    /// record could not have held.
    #[test]
    fn version_one_and_two_records_keep_their_stored_update_id() {
        let mut stored = state(0x400);
        stored.update_id = 0x2A;
        stored.update_id_valid = true;

        for (version, encoded_len, crc_offset) in [
            (LEGACY_RECORD_VERSION, LEGACY_ENCODED_SECURITY_STATE_LEN, LEGACY_RECORD_CRC_OFFSET),
            (V2_RECORD_VERSION, V2_ENCODED_SECURITY_STATE_LEN, V6_RECORD_CRC_OFFSET),
        ] {
            let mut flash = MockFlash::new();
            write_migrated_record(&mut flash, version, encoded_len, crc_offset, &stored);
            assert_eq!(flash.data[12] & (1_u8 << 7_u32), 0, "v{version} never wrote bit 7");

            let mut journal = test_journal(flash);
            let migrated = assert_some!(assert_ok!(journal.load()));
            assert_eq!(migrated.update_id, 0x2A, "v{version}");
            assert!(migrated.update_id_valid, "v{version}");
        }
    }

    #[test]
    fn legacy_version_one_record_is_still_loaded() {
        // A v1 record predates the validity bit; its stored update ID was
        // authoritative in the firmware that wrote it, so it migrates as
        // known-good.
        let mut expected = state(0x400);
        expected.update_id_valid = true;
        let mut flash = MockFlash::new();
        write_migrated_record(
            &mut flash,
            LEGACY_RECORD_VERSION,
            LEGACY_ENCODED_SECURITY_STATE_LEN,
            LEGACY_RECORD_CRC_OFFSET,
            &expected,
        );
        let mut journal = test_journal(flash);
        assert_eq!(journal.load(), Ok(Some(expected)));
    }

    #[test]
    fn version_one_and_two_records_migrate_to_the_default_timeout() {
        // A v1/v2 record has no End Device Timeout fields; the migrated state
        // must fall back to "not negotiated, default enumeration 8".
        let mut stored = state(0x400);
        stored.parent_information = 0x03;
        stored.parent_information_valid = true;
        stored.end_device_timeout = 14;

        for (version, encoded_len, crc_offset) in [
            (LEGACY_RECORD_VERSION, LEGACY_ENCODED_SECURITY_STATE_LEN, LEGACY_RECORD_CRC_OFFSET),
            (V2_RECORD_VERSION, V2_ENCODED_SECURITY_STATE_LEN, V6_RECORD_CRC_OFFSET),
        ] {
            let mut flash = MockFlash::new();
            write_migrated_record(&mut flash, version, encoded_len, crc_offset, &stored);
            let mut journal = test_journal(flash);
            let migrated = assert_some!(assert_ok!(journal.load()));
            assert_eq!(migrated.global_counter_limit, 0x400, "v{version}");
            assert_eq!(migrated.parent_information, 0, "v{version}");
            assert!(!migrated.parent_information_valid, "v{version}");
            assert_eq!(migrated.end_device_timeout, 8, "v{version}");
        }
    }

    #[test]
    fn version_two_records_keep_the_staged_network_key() {
        let mut stored = state(0x400);
        stored.commissioned = true;
        stored.channel = 15;
        stored.pan_id = 0x1234;
        stored.short_address = 0x5678;
        stored.ieee_address = [2; 8];
        stored.network_key = [3; 16];
        stored.key_sequence = 4;
        stored.staged_network_key_present = true;
        stored.staged_network_key = [8; 16];
        stored.staged_key_sequence = 5;
        stored.tclk_present = true;
        stored.trust_center_address = [6; 8];
        stored.tclk_counter_limit = 0x800;

        let mut flash = MockFlash::new();
        write_migrated_record(
            &mut flash,
            V2_RECORD_VERSION,
            V2_ENCODED_SECURITY_STATE_LEN,
            V6_RECORD_CRC_OFFSET,
            &stored,
        );
        let mut journal = test_journal(flash);
        let migrated = assert_some!(assert_ok!(journal.load()));
        assert!(migrated.staged_network_key_present);
        assert_eq!(migrated.staged_network_key, [8; 16]);
        assert_eq!(migrated.staged_key_sequence, 5);
        assert_eq!(migrated.end_device_timeout, 8);
    }

    #[test]
    fn version_five_records_migrate_a_secondary_key_as_staged() {
        let mut stored = commissioned_state();
        stored.key_sequence = 4;
        stored.staged_network_key_present = true;
        stored.staged_network_key = [8; 16];
        stored.staged_key_sequence = 5;

        let mut flash = MockFlash::new();
        write_migrated_record(
            &mut flash,
            V5_RECORD_VERSION,
            V5_ENCODED_SECURITY_STATE_LEN,
            V6_RECORD_CRC_OFFSET,
            &stored,
        );
        let mut journal = test_journal(flash);
        let migrated = assert_some!(assert_ok!(journal.load()));
        assert!(migrated.staged_network_key_present);
        assert_eq!(migrated.staged_key_sequence, 5);
        assert!(!migrated.secondary_network_key_is_previous);
    }

    #[test]
    fn version_two_records_reject_the_version_three_flag_bit() {
        // Byte 0 bit 6 only exists from v3 onwards; a v2 record carrying it is
        // corrupt rather than a valid "parent information is valid" record.
        let mut flash = MockFlash::new();
        write_migrated_record(
            &mut flash,
            V2_RECORD_VERSION,
            V2_ENCODED_SECURITY_STATE_LEN,
            V6_RECORD_CRC_OFFSET,
            &state(0x400),
        );
        flash.data[12] |= 1_u8 << 6_u32;
        reseal_record(&mut flash.data, V6_RECORD_CRC_OFFSET);

        let mut journal = test_journal(flash);
        assert_eq!(journal.load(), Ok(None));
    }

    #[test]
    fn corrupt_end_device_timeout_fields_are_rejected() {
        for (offset, value) in [
            // byte 97 of the encoded state: undefined timeout enumeration.
            (12 + 97, 15_u8),
            // byte 11 of the encoded state: reserved parent-information bit.
            (12 + 11, 0x04),
        ] {
            let mut journal = test_journal(MockFlash::new());
            let mut stored = state(0x400);
            stored.parent_information = 0x01;
            stored.parent_information_valid = true;
            assert_eq!(journal.store(&stored), Ok(()));

            let flash = journal.storage_mut();
            *assert_some!(flash.data.get_mut(offset)) = value;
            reseal_record(&mut flash.data, RECORD_CRC_OFFSET);

            assert_eq!(journal.load(), Ok(None), "offset {offset} value {value}");
        }
    }

    #[test]
    fn parent_information_without_validity_is_rejected() {
        let mut journal = test_journal(MockFlash::new());
        let mut stored = state(0x400);
        stored.parent_information = 0x01;
        stored.parent_information_valid = true;
        assert_eq!(journal.store(&stored), Ok(()));

        let flash = journal.storage_mut();
        // Clear the validity flag while leaving the advertised bits behind.
        flash.data[12] &= !(1_u8 << 6_u32);
        reseal_record(&mut flash.data, RECORD_CRC_OFFSET);

        assert_eq!(journal.load(), Ok(None));
    }

    #[test]
    fn newest_committed_record_wins() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        assert_eq!(journal.store(&state(0x800)), Ok(()));
        assert_eq!(assert_some!(assert_ok!(journal.load())).global_counter_limit, 0x800);
    }

    /// Two committed copies of one generation, one per sector, as left by a
    /// marginal commit that was retried under the same generation.
    fn duplicate_generation_journal(
        sector0: &PersistentSecurityState,
        sector1: &PersistentSecurityState,
    ) -> SecurityStateJournal<MockFlash> {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(sector0), Ok(()));
        assert_eq!(journal.write_record(1, 0, 0, sector1, SECURITY_JOURNAL_UNTAGGED), Ok(()));
        journal.storage_mut();
        journal
    }

    #[test]
    fn duplicate_generations_resolve_deterministically_without_lowering_counters() {
        let mut high_global = commissioned_state();
        high_global.global_counter_limit = 0x800;
        high_global.tclk_counter_limit = 0x100;
        high_global.parent_address = 0x1111;
        let mut high_tclk = commissioned_state();
        high_tclk.global_counter_limit = 0x400;
        high_tclk.tclk_counter_limit = 0x900;
        high_tclk.parent_address = 0x2222;

        let mut expected = high_global;
        expected.tclk_counter_limit = 0x900;
        for (sector0, sector1) in [(&high_global, &high_tclk), (&high_tclk, &high_global)] {
            let mut journal = duplicate_generation_journal(sector0, sector1);
            assert_eq!(
                journal.load(),
                Ok(Some(expected)),
                "the larger global reservation must win in either physical order, \
                 keeping the larger TCLK reservation for the same link key"
            );
        }

        // A different TCLK keeps its own reservation.
        let mut other_tclk = high_tclk;
        other_tclk.trust_center_link_key = [9; 16];
        let mut other_key = duplicate_generation_journal(&other_tclk, &high_global);
        let mut own_reservation = high_global;
        own_reservation.tclk_counter_limit = 0x100;
        assert_eq!(other_key.load(), Ok(Some(own_reservation)));

        // Equal reservations: the later physical copy wins, independent of
        // content.
        let mut later = high_global;
        later.parent_address = 0x3333;
        let mut equal = duplicate_generation_journal(&high_global, &later);
        assert_eq!(equal.load(), Ok(Some(later)));
    }

    #[test]
    fn duplicate_generation_is_superseded_by_the_next_store() {
        let mut first = commissioned_state();
        first.global_counter_limit = 0x800;
        let mut second = commissioned_state();
        second.global_counter_limit = 0x400;
        second.parent_address = 0x2222;
        let mut journal = duplicate_generation_journal(&first, &second);
        let resolved = assert_some!(assert_ok!(journal.load()));
        assert_eq!(resolved, first);

        let mut next = resolved;
        next.global_counter_limit = 0xC00;
        assert_eq!(journal.store(&next), Ok(()));
        journal.storage_mut();
        assert_eq!(journal.load(), Ok(Some(next)));
    }

    #[test]
    fn compact_replay_entries_round_trip_and_merge_by_domain() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(7)), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(9)), Ok(()));
        let aps = PersistentReplayCounter::Aps(ApsReplayCounter::new(
            3,
            key_fingerprint(&DEFAULT_TC_LINK_KEY),
            ApsReplayOrigin::PreconfiguredGlobal { source: [0x44; 8] },
        ));
        assert_eq!(journal.commit_replay_counter(aps), Ok(()));

        journal.storage_mut();
        let mut restored = Vec::<PersistentReplayCounter, 4>::new();
        assert_eq!(journal.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&durable_replay(9)));
        assert!(restored.contains(&aps));
    }

    #[test]
    fn device_replay_tombstone_survives_reboot() {
        let removed = [0x31; 8];
        let retained = [0x32; 8];
        let network_fingerprint = key_fingerprint(&[3; 16]);
        let application_fingerprint = key_fingerprint(&[6; 16]);
        let global_fingerprint = key_fingerprint(&DEFAULT_TC_LINK_KEY);
        let removed_tclk = durable_replay_for(removed, network_fingerprint, 7);
        let retained_tclk = durable_replay_for(retained, network_fingerprint, 8);
        let removed_aps = aps_key_pair_replay(removed, application_fingerprint, 3);
        let retained_global = aps_global_replay(removed, global_fingerprint, 4);

        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        for replay in [removed_tclk, retained_tclk, removed_aps, retained_global] {
            assert_eq!(journal.commit_replay_counter(replay), Ok(()));
        }
        assert_eq!(journal.tombstone_replay_counters(ReplayCounterTombstone::Device(removed)), Ok(()));

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 4>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&retained_tclk));
        assert!(restored.contains(&retained_global));
        assert!(!restored.contains(&removed_tclk));
        assert!(!restored.contains(&removed_aps));
    }

    #[test]
    fn key_replay_tombstone_removes_only_matching_domains() {
        let retired_fingerprint = key_fingerprint(&[6; 16]);
        let retained_fingerprint = key_fingerprint(&[7; 16]);
        let removed_tclk = durable_replay_for([0x41; 8], retired_fingerprint, 7);
        let removed_aps = aps_key_pair_replay([0x42; 8], retired_fingerprint, 3);
        let retained_tclk = durable_replay_for([0x43; 8], retained_fingerprint, 8);
        let retained_aps = aps_key_pair_replay([0x44; 8], retained_fingerprint, 4);

        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        for replay in [removed_tclk, removed_aps, retained_tclk, retained_aps] {
            assert_eq!(journal.commit_replay_counter(replay), Ok(()));
        }
        assert_eq!(
            journal.tombstone_replay_counters(ReplayCounterTombstone::KeyFingerprint(retired_fingerprint)),
            Ok(())
        );

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 4>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&retained_tclk));
        assert!(restored.contains(&retained_aps));
        assert!(!restored.contains(&removed_tclk));
        assert!(!restored.contains(&removed_aps));
    }

    #[test]
    fn exact_replay_tombstone_preserves_live_domains_with_the_same_key() {
        let shared_fingerprint = key_fingerprint(&[6; 16]);
        let removed = aps_key_pair_replay([0x45; 8], shared_fingerprint, 3);
        let retained_pair = aps_key_pair_replay([0x46; 8], shared_fingerprint, 4);
        let retained_global = aps_global_replay([0x45; 8], shared_fingerprint, 5);

        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        for replay in [removed, retained_pair, retained_global] {
            assert_eq!(journal.commit_replay_counter(replay), Ok(()));
        }
        assert_eq!(journal.tombstone_replay_counters(ReplayCounterTombstone::ReplayDomain(removed)), Ok(()));

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 4>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(!restored.contains(&removed));
        assert!(restored.contains(&retained_pair));
        assert!(restored.contains(&retained_global));
    }

    #[test]
    fn replay_retention_compacts_all_rejected_domains_atomically() {
        let shared_fingerprint = key_fingerprint(&[6; 16]);
        let removed_pair = aps_key_pair_replay([0x45; 8], shared_fingerprint, 3);
        let retained_pair = aps_key_pair_replay([0x46; 8], shared_fingerprint, 4);
        let removed_tclk = durable_replay_for([0x47; 8], key_fingerprint(&[3; 16]), 7);

        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        for replay in [removed_pair, retained_pair, removed_tclk] {
            assert_eq!(journal.commit_replay_counter(replay), Ok(()));
        }
        assert_eq!(journal.retain_replay_counters(&|replay| replay == retained_pair), Ok(2));

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 3>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.as_slice(), &[retained_pair]);
    }

    #[test]
    fn torn_replay_retention_keeps_the_previous_generation() {
        let removed = durable_replay_for([0x51; 8], key_fingerprint(&[3; 16]), 7);
        let retained = aps_key_pair_replay([0x52; 8], key_fingerprint(&[6; 16]), 3);
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(removed), Ok(()));
        assert_eq!(journal.commit_replay_counter(retained), Ok(()));

        journal.storage_mut().programs_before_failure = Some(4);
        assert_eq!(journal.retain_replay_counters(&|replay| replay == retained), Err(security_store::Error::Hardware));
        journal.storage_mut().programs_before_failure = None;

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 2>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&removed));
        assert!(restored.contains(&retained));
    }

    #[test]
    fn torn_replay_tombstone_keeps_the_previous_generation() {
        let removed = [0x51; 8];
        let removed_replay = durable_replay_for(removed, key_fingerprint(&[3; 16]), 7);
        let retained_replay = aps_key_pair_replay([0x52; 8], key_fingerprint(&[6; 16]), 3);
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(removed_replay), Ok(()));
        assert_eq!(journal.commit_replay_counter(retained_replay), Ok(()));

        journal.storage_mut().programs_before_failure = Some(4);
        assert_eq!(
            journal.tombstone_replay_counters(ReplayCounterTombstone::Device(removed)),
            Err(security_store::Error::Hardware)
        );
        journal.storage_mut().programs_before_failure = None;

        let mut rebooted = test_journal(journal.into_storage());
        let mut restored = Vec::<PersistentReplayCounter, 4>::new();
        assert_eq!(rebooted.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&removed_replay));
        assert!(restored.contains(&retained_replay));
    }

    #[test]
    fn torn_replay_entry_is_never_activated() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(7)), Ok(()));

        journal.storage_mut().programs_before_failure = Some(1);
        assert_eq!(journal.commit_replay_counter(durable_replay(8)), Err(security_store::Error::Hardware));
        journal.storage_mut().programs_before_failure = None;
        let mut restored = Vec::<PersistentReplayCounter, 2>::new();
        assert_eq!(journal.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.as_slice(), &[durable_replay(7)]);
    }

    #[test]
    fn replay_rollover_keeps_the_old_generation_until_state_commit() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let capacity = replay_capacity();
        for counter in 1..=capacity {
            assert_eq!(journal.commit_replay_counter(durable_replay(counter)), Ok(()));
        }

        journal.storage_mut().programs_before_failure = Some(3);
        assert_eq!(
            journal.commit_replay_counter(durable_replay(capacity.saturating_add(1))),
            Err(security_store::Error::Hardware)
        );
        journal.storage_mut().programs_before_failure = None;
        let mut restored = Vec::<PersistentReplayCounter, 2>::new();
        assert_eq!(journal.visit_replay_counters(&mut |entry| assert_eq!(restored.push(entry), Ok(()))), Ok(()));
        assert_eq!(restored.as_slice(), &[durable_replay(capacity)]);
    }

    #[test]
    fn factory_new_state_discards_replay_entries() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(7)), Ok(()));
        assert_eq!(journal.store(&PersistentSecurityState::empty()), Ok(()));

        journal.storage_mut();
        let mut count = 0_usize;
        assert_eq!(journal.visit_replay_counters(&mut |_| count = count.saturating_add(1)), Ok(()));
        assert_eq!(count, 0);
    }

    #[test]
    fn rollover_keeps_previous_sector_until_new_commit() {
        let mut journal = test_journal(MockFlash::new());
        for counter in 1..=slots_per_sector() {
            assert_eq!(journal.store(&state(counter.saturating_mul(0x400))), Ok(()));
        }
        let previous = assert_some!(assert_ok!(journal.load()));

        journal.storage_mut().programs_before_failure = Some(1);
        assert_eq!(journal.store(&state(previous.global_counter_limit + 0x400)), Err(security_store::Error::Hardware));
        assert_eq!(journal.load(), Ok(Some(previous)));
    }

    #[test]
    fn rollover_selects_new_sector_after_commit() {
        let mut journal = test_journal(MockFlash::new());
        for counter in 1..=slots_per_sector().saturating_add(1) {
            assert_eq!(journal.store(&state(counter.saturating_mul(0x400))), Ok(()));
        }
        assert_eq!(
            assert_some!(assert_ok!(journal.load())).global_counter_limit,
            slots_per_sector().saturating_add(1).saturating_mul(0x400)
        );
    }

    #[test]
    fn selecting_a_different_role_clears_state_but_keeps_counter_limits() {
        let mut journal = test_journal(MockFlash::new());
        // Empty journal: nothing to clear, tag is applied to the next commit.
        assert_eq!(journal.select_role_tag(0x0001), Ok(false));
        let mut joined = commissioned_state();
        joined.global_counter_limit = 0x1400;
        joined.tclk_counter_limit = 0x800;
        assert_eq!(journal.store(&joined), Ok(()));
        assert_eq!(journal.product_tag(), Ok(Some(0x0001)));

        // Same role after a reboot: state is resumed untouched.
        let mut same_role = test_journal(journal.into_storage());
        assert_eq!(same_role.select_role_tag(0x0001), Ok(false));
        assert_eq!(same_role.load(), Ok(Some(joined)));

        // A different role image: commissioned state is cleared, counters kept.
        let mut other_role = test_journal(same_role.into_storage());
        assert_eq!(other_role.select_role_tag(0x0002), Ok(true));
        let cleared = assert_some!(assert_ok!(other_role.load()));
        assert!(!cleared.commissioned);
        assert_eq!(cleared.network_key, [0; 16]);
        assert_eq!(cleared.global_counter_limit, 0x1400);
        assert_eq!(cleared.tclk_counter_limit, 0x800);
        assert_eq!(other_role.product_tag(), Ok(Some(0x0002)));

        // Legacy untagged records count as a foreign role.
        let mut legacy = test_journal(MockFlash::new());
        assert_eq!(legacy.store(&commissioned_state()), Ok(()));
        assert_eq!(legacy.select_role_tag(0x0003), Ok(true));
        assert!(!assert_some!(assert_ok!(legacy.load())).commissioned);
    }

    #[test]
    fn untagged_records_keep_the_historical_ff_bytes() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        assert_eq!(journal.storage().data[6..8], [0xFF, 0xFF]);
        assert_eq!(journal.product_tag(), Ok(Some(SECURITY_JOURNAL_UNTAGGED)));
    }

    #[test]
    fn product_tag_round_trips_and_is_carried_by_later_commits() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.product_tag(), Ok(None));
        journal.set_product_tag(0x0005);
        // Selecting a tag writes nothing by itself.
        assert_eq!(journal.product_tag(), Ok(None));
        assert_eq!(journal.store(&commissioned_state()), Ok(()));

        // A fresh journal instance (reboot) that never selects a tag reads
        // it back and re-writes it with every later commit.
        let mut rebooted = test_journal(journal.into_storage());
        assert_eq!(rebooted.product_tag(), Ok(Some(0x0005)));
        let mut next = commissioned_state();
        next.global_counter_limit = 0x800;
        assert_eq!(rebooted.store(&next), Ok(()));
        rebooted.storage_mut();
        assert_eq!(rebooted.product_tag(), Ok(Some(0x0005)));
    }

    #[test]
    fn product_tag_survives_state_and_replay_rollover() {
        let mut journal = test_journal(MockFlash::new());
        journal.set_product_tag(0x0102);
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let mut rebooted = test_journal(journal.into_storage());
        // Enough replay entries to force at least two rollovers.
        let capacity = replay_capacity();
        for counter in 1..=capacity.saturating_mul(3) {
            assert_eq!(rebooted.commit_replay_counter(durable_replay(counter)), Ok(()));
        }
        for counter in 2..=slots_per_sector().saturating_add(2) {
            let mut next = commissioned_state();
            next.global_counter_limit = counter.saturating_mul(0x400);
            assert_eq!(rebooted.store(&next), Ok(()));
        }
        rebooted.storage_mut();
        assert_eq!(rebooted.product_tag(), Ok(Some(0x0102)));
    }

    #[test]
    fn interrupted_commit_keeps_the_previous_tag() {
        let mut journal = test_journal(MockFlash::new());
        journal.set_product_tag(0x0001);
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        // A state record is two programs: prefix, then commit marker.
        for attempt in 0..2 {
            journal.set_product_tag(0x0002);
            journal.storage_mut().programs_before_failure = Some(attempt);
            assert_eq!(journal.store(&state(0x800)), Err(security_store::Error::Hardware));
            journal.storage_mut().programs_before_failure = None;
            journal.storage_mut();
            assert_eq!(journal.product_tag(), Ok(Some(0x0001)));
            assert_eq!(assert_some!(assert_ok!(journal.load())).global_counter_limit, 0x400);
        }
        assert_eq!(journal.store(&state(0x800)), Ok(()));
        journal.storage_mut();
        assert_eq!(journal.product_tag(), Ok(Some(0x0002)));
    }

    #[test]
    fn corrupt_tag_bytes_invalidate_the_record() {
        let mut journal = test_journal(MockFlash::new());
        journal.set_product_tag(0x0001);
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        journal.set_product_tag(0x0003);
        assert_eq!(journal.store(&state(0x800)), Ok(()));
        // Flip a tag bit of the newest record: the CRC rejects it.
        journal.storage_mut().data[SECURITY_JOURNAL_SLOT_SIZE + 6] ^= 0x02;
        assert_eq!(journal.product_tag(), Ok(Some(0x0001)));
    }

    #[test]
    fn corrupt_newest_record_falls_back_to_previous_commit() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&state(0x400)), Ok(()));
        assert_eq!(journal.store(&state(0x800)), Ok(()));
        journal.storage_mut().data[SECURITY_JOURNAL_SLOT_SIZE + 12] ^= 1;
        assert_eq!(assert_some!(assert_ok!(journal.load())).global_counter_limit, 0x400);
    }

    #[test]
    fn hw03_commit_markers_are_not_programmed_from_static_constants() {
        use crate::flash_source_guard::StaticSourceGuard;
        static FORBIDDEN: [&[u8]; 2] = [&REPLAY_ENTRY_COMMIT, &RECORD_COMMIT];
        let mut journal =
            SecurityStateJournal::new(StaticSourceGuard::new(MockFlash::new(), &FORBIDDEN), 0, second_sector());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(7)), Ok(()));
        assert_eq!(journal.commit_replay_counter(durable_replay(9)), Ok(()));
        assert_eq!(journal.storage_mut().rejected, 0);
    }

    fn restored_replay(journal: &mut TestJournal) -> Vec<PersistentReplayCounter, 4> {
        let mut entries = Vec::new();
        assert_eq!(journal.visit_replay_counters(&mut |entry| assert_eq!(entries.push(entry), Ok(()))), Ok(()));
        entries
    }

    /// HW-04: replay compaction and new-epoch stores stage the snapshot in
    /// the live cache. A failed commit must never let that staged view
    /// survive in the same journal instance: the next visit rescans flash.
    #[test]
    fn hw04_failed_in_place_replay_commits_never_expose_the_staged_cache() {
        let removed = [0x51; 8];
        let removed_replay = durable_replay_for(removed, key_fingerprint(&[3; 16]), 7);
        let retained_replay = aps_key_pair_replay([0x52; 8], key_fingerprint(&[6; 16]), 3);
        let seeded = || {
            let mut journal = test_journal(MockFlash::new());
            assert_eq!(journal.store(&commissioned_state()), Ok(()));
            assert_eq!(journal.commit_replay_counter(removed_replay), Ok(()));
            assert_eq!(journal.commit_replay_counter(retained_replay), Ok(()));
            journal
        };
        let assert_both = |journal: &mut SecurityStateJournal<_, SECURITY_JOURNAL_SECTOR_SIZE>| {
            let entries = restored_replay(journal);
            assert_eq!(entries.len(), 2);
            assert!(entries.contains(&removed_replay));
            assert!(entries.contains(&retained_replay));
        };

        for failure_after in 0..8 {
            let mut journal = seeded();
            journal.storage_mut().programs_before_failure = Some(failure_after);
            let tombstone = journal.tombstone_replay_counters(ReplayCounterTombstone::Device(removed));
            journal.storage_mut().programs_before_failure = None;
            if tombstone.is_err() {
                assert_both(&mut journal);
            } else {
                assert_eq!(restored_replay(&mut journal).as_slice(), &[retained_replay]);
            }

            let mut retaining = seeded();
            retaining.storage_mut().programs_before_failure = Some(failure_after);
            let retention = retaining.retain_replay_counters(&|replay| replay == retained_replay);
            retaining.storage_mut().programs_before_failure = None;
            if retention.is_err() {
                assert_both(&mut retaining);
            } else {
                assert_eq!(retention, Ok(1));
                assert_eq!(restored_replay(&mut retaining).as_slice(), &[retained_replay]);
            }

            let mut next_epoch = commissioned_state();
            next_epoch.extended_pan_id = [8; 8];
            let mut storing = seeded();
            storing.storage_mut().programs_before_failure = Some(failure_after);
            let store = storing.store(&next_epoch);
            storing.storage_mut().programs_before_failure = None;
            if store.is_err() {
                assert_eq!(storing.load(), Ok(Some(commissioned_state())));
                assert_both(&mut storing);
            } else {
                assert_eq!(storing.load(), Ok(Some(next_epoch)));
                assert!(restored_replay(&mut storing).is_empty());
            }
        }
    }

    /// HW-04: an in-place rollover that fails after the staged merge drops
    /// the merged entry from the live cache as well as from flash.
    #[test]
    fn hw04_failed_rollover_merge_is_not_visible_in_the_same_instance() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let capacity = replay_capacity();
        for counter in 1..=capacity {
            assert_eq!(journal.commit_replay_counter(durable_replay(counter)), Ok(()));
        }
        let other = aps_key_pair_replay([0x52; 8], key_fingerprint(&[6; 16]), 3);
        for failure_after in 0..6 {
            journal.storage_mut().programs_before_failure = Some(failure_after);
            assert_eq!(journal.commit_replay_counter(other), Err(security_store::Error::Hardware));
            journal.storage_mut().programs_before_failure = None;
            assert_eq!(restored_replay(&mut journal).as_slice(), &[durable_replay(capacity)]);
        }
        assert_eq!(journal.commit_replay_counter(other), Ok(()));
        let entries = restored_replay(&mut journal);
        assert_eq!(entries.len(), 2);
        assert!(entries.contains(&other));
    }

    /// Append one incoming NWK replay entry exactly as firmware before the
    /// RAM-only NWK change did (`commit_replay_counter` wrote entry kind 0).
    /// Returns `false` once the active sector has no free entry left.
    fn legacy_commit_nwk(journal: &mut TestJournal, replay: PersistentReplayCounter) -> bool {
        assert!(matches!(replay, PersistentReplayCounter::Nwk(_)));
        let current = journal.current();
        assert!(matches!(current, Ok(Some(_))), "the journal holds a committed state");
        let Ok(Some(located)) = current else {
            return false;
        };
        let position = journal.find_replay_append_position(located.sector, located.generation);
        assert!(position.is_ok(), "the active sector is readable");
        let Ok(Some((slot, index, initialize))) = position else {
            return false;
        };
        if initialize {
            assert_eq!(journal.write_replay_header(located.sector, slot, located.generation), Ok(()));
        }
        assert_eq!(journal.write_replay_entry(located.sector, slot, index, replay), Ok(()));
        true
    }

    /// Every decodable replay entry of the active generation, read straight
    /// from flash (including entries the scan ignores).
    fn raw_replay_entries(
        journal: &mut TestJournal,
    ) -> Vec<PersistentReplayCounter, { SECURITY_JOURNAL_SLOTS_PER_SECTOR * 4 }> {
        let mut entries = Vec::new();
        let current = journal.current();
        assert!(matches!(current, Ok(Some(_))), "the journal holds a committed state");
        let Ok(Some(located)) = current else {
            return entries;
        };
        let mut record = [0_u8; SECURITY_JOURNAL_SLOT_SIZE];
        for slot in 0..TestJournal::SLOTS_PER_SECTOR {
            assert_eq!(journal.read_slot(located.sector, slot, &mut record), Ok(()));
            if TestJournal::replay_header_generation(&record) != Some(located.generation) {
                continue;
            }
            for entry in replay_entries(&record) {
                match TestJournal::decode_replay_entry(entry) {
                    Some(replay) => assert_eq!(entries.push(replay), Ok(())),
                    None => break,
                }
            }
        }
        entries
    }

    /// The generation of the newest committed record.
    fn generation(journal: &mut TestJournal) -> Option<u32> {
        journal.current().ok().flatten().map(|located| located.generation)
    }

    /// The hardware wear bug: every accepted NWK frame used to append a
    /// journal entry. NWK floors are RAM-only now; committing one must not
    /// program or erase flash, however many sources or counters arrive.
    #[test]
    fn nwk_replay_commit_never_programs_or_erases_flash() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let generation_before = assert_some!(generation(&mut journal));
        let programs = journal.storage_mut().programs;
        let erases = journal.storage_mut().erases;
        let image = journal.storage_mut().data;

        let fingerprint = key_fingerprint(&[3; 16]);
        for counter in 1..=slots_per_sector().saturating_mul(4) {
            let [low, ..] = counter.rem_euclid(40).to_le_bytes();
            let source = [low.wrapping_add(0x10); 8];
            assert_eq!(journal.commit_replay_counter(nwk_replay_for(source, fingerprint, counter)), Ok(()));
        }

        assert_eq!(journal.storage_mut().programs, programs);
        assert_eq!(journal.storage_mut().erases, erases);
        assert_eq!(journal.storage_mut().data, image);
        assert_eq!(generation(&mut journal), Some(generation_before));
        assert!(restored_replay(&mut journal).is_empty());
    }

    /// APS incoming floors stay durable: they are programmed immediately and
    /// survive a reboot.
    #[test]
    fn aps_replay_commit_still_appends_and_survives_reboot() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let programs = journal.storage_mut().programs;
        let tclk = durable_replay(5);
        let global = aps_global_replay([0x44; 8], key_fingerprint(&[9; 16]), 6);
        assert_eq!(journal.commit_replay_counter(tclk), Ok(()));
        assert_eq!(journal.commit_replay_counter(global), Ok(()));
        assert!(journal.storage_mut().programs > programs);

        let mut rebooted = test_journal(journal.into_storage());
        let restored = restored_replay(&mut rebooted);
        assert_eq!(restored.len(), 2);
        assert!(restored.contains(&tclk));
        assert!(restored.contains(&global));
    }

    /// A journal written by the previous image (kind-0 NWK entries mixed with
    /// APS entries, sector nearly full) boots on the new image without a
    /// factory reset: the commissioned state loads unchanged, APS floors are
    /// restored, NWK entries are never reported, new APS appends land after
    /// the legacy entries, and the next rollover drops the legacy NWK entries.
    #[test]
    fn legacy_nwk_replay_entries_are_ignored_and_retired_on_rollover() {
        let state = commissioned_state();
        let fingerprint = key_fingerprint(&[3; 16]);
        let tclk = durable_replay(5);

        // Old image: commissioned state, one APS floor, many NWK appends.
        let mut old = test_journal(MockFlash::new());
        assert_eq!(old.store(&state), Ok(()));
        assert!(legacy_commit_nwk(&mut old, nwk_replay_for([0x21; 8], fingerprint, 100)));
        assert_eq!(old.commit_replay_counter(tclk), Ok(()));
        assert!(legacy_commit_nwk(&mut old, nwk_replay_for([0x22; 8], fingerprint, 200)));
        let old_generation = assert_some!(generation(&mut old));

        // New image boots on the same flash.
        let mut new = test_journal(old.into_storage());
        assert_eq!(new.load(), Ok(Some(state)));
        assert_eq!(generation(&mut new), Some(old_generation));
        assert_eq!(restored_replay(&mut new).as_slice(), &[tclk]);
        let raw = raw_replay_entries(&mut new);
        assert_eq!(raw.iter().filter(|entry| matches!(entry, PersistentReplayCounter::Nwk(_))).count(), 2);

        // An APS append in the legacy generation lands after the old entries.
        let appended = durable_replay(6);
        assert_eq!(new.commit_replay_counter(appended), Ok(()));
        assert_eq!(generation(&mut new), Some(old_generation));
        assert_eq!(restored_replay(&mut new).as_slice(), &[appended]);

        // Fill the remaining space the way the old image did, then force
        // the next APS commit to roll over.
        let mut counter = 300;
        let mut old_again = test_journal(new.into_storage());
        while legacy_commit_nwk(&mut old_again, nwk_replay_for([0x23; 8], fingerprint, counter)) {
            counter = counter.saturating_add(1);
        }
        let mut full = test_journal(old_again.into_storage());
        assert_eq!(restored_replay(&mut full).as_slice(), &[appended]);
        let rolled_over = durable_replay(7);
        assert_eq!(full.commit_replay_counter(rolled_over), Ok(()));
        assert_eq!(generation(&mut full), old_generation.checked_add(1));

        let mut rebooted = test_journal(full.into_storage());
        assert_eq!(rebooted.load(), Ok(Some(state)));
        assert_eq!(restored_replay(&mut rebooted).as_slice(), &[rolled_over]);
        assert_eq!(raw_replay_entries(&mut rebooted).as_slice(), &[rolled_over]);
    }

    /// A journal whose only replay entries are legacy NWK entries resumes with
    /// no replay floors; NWK commits on it still never touch flash, and
    /// retention/tombstones see nothing to compact.
    #[test]
    fn nwk_only_legacy_journal_resumes_without_rewriting() {
        let state = commissioned_state();
        let fingerprint = key_fingerprint(&[3; 16]);
        let mut old = test_journal(MockFlash::new());
        assert_eq!(old.store(&state), Ok(()));
        for (counter, source) in (1..=6).zip(0x31_u8..) {
            assert!(legacy_commit_nwk(&mut old, nwk_replay_for([source; 8], fingerprint, counter)));
        }

        let mut new = test_journal(old.into_storage());
        assert_eq!(new.load(), Ok(Some(state)));
        assert!(restored_replay(&mut new).is_empty());
        let programs = new.storage_mut().programs;
        let erases = new.storage_mut().erases;
        assert_eq!(new.commit_replay_counter(nwk_replay_for([0x31; 8], fingerprint, 99)), Ok(()));
        assert_eq!(new.tombstone_replay_counters(ReplayCounterTombstone::KeyFingerprint(fingerprint)), Ok(()));
        assert_eq!(new.retain_replay_counters(&|_| false), Ok(0));
        assert_eq!(new.storage_mut().programs, programs);
        assert_eq!(new.storage_mut().erases, erases);
    }

    /// The departure markers the journal holds.
    #[cfg(feature = "ncp-capacity")]
    fn restored_departed(journal: &mut TestJournal) -> Vec<DepartedKey, MAX_PERSISTENT_DEPARTED_KEYS> {
        let mut markers = Vec::new();
        assert_eq!(journal.visit_departed_keys(&mut |marker| assert_eq!(markers.push(marker), Ok(()))), Ok(()));
        markers
    }

    /// A departure marker is a kind-0 replay entry (the kind of the NWK
    /// floors older firmware journaled): every image since NWK floors became
    /// RAM-only decodes it, skips it and reads on, so an APS floor appended
    /// after it in the same slot is restored as before, by this image and by
    /// one that predates the markers alike. Only this image reports the
    /// marker; it survives a reboot.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_departure_marker_is_an_entry_earlier_images_skip() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let before = durable_replay(5);
        let after = durable_replay_for([0x34; 8], key_fingerprint(&[6; 16]), 9);
        let marker = DepartedKey::new([0x6D; 8], key_fingerprint(&[0x6D; 16]), 3);
        assert_eq!(journal.commit_replay_counter(before), Ok(()));
        assert_eq!(journal.commit_departed_key(marker), Ok(()));
        assert_eq!(journal.commit_replay_counter(after), Ok(()));

        // On flash: [floor, marker, floor] in one slot; the marker decodes as
        // a kind-0 entry with the selector, source, counter and fingerprint.
        let raw = raw_replay_entries(&mut journal);
        assert_eq!(raw.len(), 3);
        assert_eq!(
            raw.get(1).copied(),
            Some(PersistentReplayCounter::Nwk(NwkReplayCounter::new(
                3,
                key_fingerprint(&[0x6D; 16]),
                DEPARTED_KEY_SELECTOR,
                [0x6D; 8]
            )))
        );
        let entry = TestJournal::encode_replay_entry(TestJournal::departed_entry(marker));
        assert_eq!((entry[16], entry[17], &entry[18..20]), (0, DEPARTED_KEY_SELECTOR, &[0_u8, 0][..]));

        let mut rebooted = test_journal(journal.into_storage());
        let floors = restored_replay(&mut rebooted);
        assert_eq!(floors.len(), 2);
        assert!(floors.contains(&before) && floors.contains(&after));
        assert_eq!(restored_departed(&mut rebooted).as_slice(), &[marker]);
    }

    /// Markers survive a rollover (they are part of the snapshot), a newer
    /// marker of the same device and key replaces the older one, a device
    /// tombstone drops its marker, `retain_departed_keys` drops the rejected
    /// ones, and a full marker set refuses another device.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn departure_markers_survive_rollovers_and_go_with_their_device() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let markers: Vec<DepartedKey, MAX_PERSISTENT_DEPARTED_KEYS> = (0_u8..)
            .take(MAX_PERSISTENT_DEPARTED_KEYS)
            .map(|index| DepartedKey::new([0x60 | index; 8], key_fingerprint(&[index; 16]), u32::from(index)))
            .collect();
        for marker in &markers {
            assert_eq!(journal.commit_departed_key(*marker), Ok(()));
        }
        let extra = DepartedKey::new([0x7F; 8], key_fingerprint(&[0x7F; 16]), 99);
        assert_eq!(journal.commit_departed_key(extra), Err(security_store::Error::Full));
        let first = *assert_some!(markers.first());
        let renewed = DepartedKey::new(first.address, first.key_fingerprint, 50);
        assert_eq!(journal.commit_departed_key(renewed), Ok(()));
        assert_eq!(journal.commit_departed_key(first), Ok(()), "an older marker changes nothing");

        // Fill the sector with floors until it rolls over.
        let generation_before = assert_some!(generation(&mut journal));
        let mut counter = 1;
        while generation(&mut journal) == Some(generation_before) {
            assert_eq!(journal.commit_replay_counter(durable_replay(counter)), Ok(()));
            counter = counter.saturating_add(1);
        }
        let mut rebooted = test_journal(journal.into_storage());
        let restored = restored_departed(&mut rebooted);
        assert_eq!(restored.len(), MAX_PERSISTENT_DEPARTED_KEYS);
        assert!(restored.contains(&renewed));
        assert!(markers.iter().skip(1).all(|marker| restored.contains(marker)));

        let second = *assert_some!(markers.get(1));
        assert_eq!(rebooted.tombstone_replay_counters(ReplayCounterTombstone::Device(second.address)), Ok(()));
        assert_eq!(rebooted.retain_departed_keys(&|marker| marker.address != renewed.address), Ok(1));
        assert_eq!(rebooted.retain_departed_keys(&|_| true), Ok(0));
        let mut again = test_journal(rebooted.into_storage());
        let left = restored_departed(&mut again);
        assert_eq!(left.len(), MAX_PERSISTENT_DEPARTED_KEYS - 2);
        assert!(!left.iter().any(|marker| marker.address == second.address || marker.address == renewed.address));
        assert_eq!(restored_replay(&mut again).as_slice(), &[durable_replay(counter.saturating_sub(1))]);
    }

    /// A new network starts without markers, as without replay floors.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_new_network_starts_without_departure_markers() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        assert_eq!(journal.commit_departed_key(DepartedKey::new([0x6D; 8], 1, 0)), Ok(()));
        let mut other = commissioned_state();
        other.extended_pan_id = [9; 8];
        assert_eq!(journal.store(&other), Ok(()));
        assert!(restored_departed(&mut journal).is_empty());
        assert!(restored_departed(&mut test_journal(journal.into_storage())).is_empty());
    }

    /// The deny-list entries the journal holds.
    #[cfg(feature = "ncp-capacity")]
    fn restored_denied(journal: &mut TestJournal) -> Vec<DeniedDevice, MAX_PERSISTENT_DENIED_DEVICES> {
        let mut entries = Vec::new();
        assert_eq!(journal.visit_denied_devices(&mut |entry| assert_eq!(entries.push(entry), Ok(()))), Ok(()));
        entries
    }

    /// A deny-list entry is a kind-0 replay entry with its own selector, as a
    /// departure marker is: an image that predates it reads it as a legacy
    /// NWK floor and reads on, so the APS floor after it in the same slot is
    /// restored; this image restores the entry (and no departure marker
    /// from it) after a reboot.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_deny_list_entry_is_an_entry_earlier_images_skip() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let before = durable_replay(5);
        let after = durable_replay_for([0x34; 8], key_fingerprint(&[6; 16]), 9);
        let blocked = DeniedDevice::new([0x6B; 8], DenyKind::Blocked, 4);
        assert_eq!(journal.commit_replay_counter(before), Ok(()));
        assert_eq!(journal.commit_denied_device(blocked), Ok(()));
        assert_eq!(journal.commit_replay_counter(after), Ok(()));

        let raw = raw_replay_entries(&mut journal);
        assert_eq!(raw.len(), 3);
        assert_eq!(
            raw.get(1).copied(),
            Some(PersistentReplayCounter::Nwk(NwkReplayCounter::new(4, 1, DENIED_DEVICE_SELECTOR, [0x6B; 8])))
        );
        let entry = TestJournal::encode_replay_entry(TestJournal::denied_entry(blocked));
        assert_eq!((entry[16], entry[17], &entry[18..20]), (0, DENIED_DEVICE_SELECTOR, &[0_u8, 0][..]));

        let mut rebooted = test_journal(journal.into_storage());
        let floors = restored_replay(&mut rebooted);
        assert_eq!(floors.len(), 2);
        assert!(floors.contains(&before) && floors.contains(&after));
        assert_eq!(restored_denied(&mut rebooted).as_slice(), &[blocked]);
        assert!(restored_departed(&mut rebooted).is_empty());
    }

    /// Entries survive a rollover, the newest entry of a device wins (also
    /// appended), a device tombstone (its floors and markers revoked) leaves
    /// the entry alone, `retain_denied_devices` drops the rejected ones, a
    /// full list refuses another device and a new network starts without.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn deny_list_entries_survive_rollovers_until_cleared() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let entries: Vec<DeniedDevice, MAX_PERSISTENT_DENIED_DEVICES> = (0_u8..)
            .take(MAX_PERSISTENT_DENIED_DEVICES)
            .map(|index| DeniedDevice::new([0x40 | index; 8], DenyKind::Removed, u32::from(index)))
            .collect();
        for entry in &entries {
            assert_eq!(journal.commit_denied_device(*entry), Ok(()));
        }
        let extra = DeniedDevice::new([0x7F; 8], DenyKind::Blocked, 99);
        assert_eq!(journal.commit_denied_device(extra), Err(security_store::Error::Full));
        let first = *assert_some!(entries.first());
        let blocked = DeniedDevice::new(first.address, DenyKind::Blocked, 50);
        assert_eq!(journal.commit_denied_device(blocked), Ok(()));
        assert_eq!(journal.commit_denied_device(blocked), Ok(()), "the same entry again changes nothing");
        let mut reread = test_journal(journal.into_storage());
        assert!(restored_denied(&mut reread).contains(&blocked), "the appended newer entry wins on a rescan");
        journal = reread;

        let generation_before = assert_some!(generation(&mut journal));
        let mut counter = 1;
        while generation(&mut journal) == Some(generation_before) {
            assert_eq!(journal.commit_replay_counter(durable_replay(counter)), Ok(()));
            counter = counter.saturating_add(1);
        }
        let mut rebooted = test_journal(journal.into_storage());
        let restored = restored_denied(&mut rebooted);
        assert_eq!(restored.len(), MAX_PERSISTENT_DENIED_DEVICES);
        assert!(restored.contains(&blocked) && !restored.contains(&first));

        let second = *assert_some!(entries.get(1));
        assert_eq!(rebooted.tombstone_replay_counters(ReplayCounterTombstone::Device(second.address)), Ok(()));
        assert!(restored_denied(&mut rebooted).contains(&second), "a device tombstone keeps its deny entry");
        assert_eq!(rebooted.retain_denied_devices(&|entry| entry.address != second.address), Ok(1));
        assert_eq!(rebooted.retain_denied_devices(&|_| true), Ok(0));
        let mut again = test_journal(rebooted.into_storage());
        let left = restored_denied(&mut again);
        assert_eq!(left.len(), MAX_PERSISTENT_DENIED_DEVICES - 1);
        assert!(!left.iter().any(|entry| entry.address == second.address));

        let mut other = commissioned_state();
        other.extended_pan_id = [9; 8];
        assert_eq!(again.store(&other), Ok(()));
        assert!(restored_denied(&mut again).is_empty());
    }

    /// A legacy router's report floor
    /// ([`ApsReplayOrigin::PreconfiguredGlobalReport`]) under the default
    /// global key.
    fn report_floor(source: [u8; 8], counter: u32) -> PersistentReplayCounter {
        PersistentReplayCounter::Aps(ApsReplayCounter::new(
            counter,
            key_fingerprint(&DEFAULT_TC_LINK_KEY),
            ApsReplayOrigin::PreconfiguredGlobalReport { source },
        ))
    }

    /// Every replay floor the journal holds, in its order.
    fn restored_floors(journal: &mut TestJournal) -> Vec<PersistentReplayCounter, 32> {
        let mut entries = Vec::new();
        assert_eq!(journal.visit_replay_counters(&mut |entry| assert_eq!(entries.push(entry), Ok(()))), Ok(()));
        entries
    }

    /// A legacy router's report floor is a kind-0 replay entry with its own
    /// selector, as a departure marker is: an image that predates it reads
    /// it as a legacy NWK floor and reads on, so the APS floor after it in
    /// the same slot is restored; this image restores it as the report floor
    /// it is, so a captured report stays a replay after a reboot.
    #[test]
    fn a_report_floor_is_an_entry_earlier_images_skip() {
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let before = durable_replay(5);
        let after = durable_replay_for([0x34; 8], key_fingerprint(&[6; 16]), 9);
        let report = report_floor([0x52; 8], 7);
        assert_eq!(journal.commit_replay_counter(before), Ok(()));
        assert_eq!(journal.commit_replay_counter(report), Ok(()));
        assert_eq!(journal.commit_replay_counter(after), Ok(()));
        assert_eq!(journal.commit_replay_counter(report_floor([0x52; 8], 7)), Ok(()), "not again");

        let raw = raw_replay_entries(&mut journal);
        assert_eq!(raw.as_slice(), &[before, report, after]);
        let entry = TestJournal::encode_replay_entry(report);
        assert_eq!((entry[16], entry[17], &entry[18..20]), (0, GLOBAL_KEY_REPORT_SELECTOR, &[0_u8, 0][..]));
        assert_eq!(&entry[..8], &[0x52; 8]);
        assert_eq!(&entry[8..12], &7_u32.to_le_bytes());

        let mut rebooted = test_journal(journal.into_storage());
        assert_eq!(restored_floors(&mut rebooted).as_slice(), &[before, report, after]);
    }

    /// The journal keeps the report floors of the
    /// [`MAX_GLOBAL_KEY_REPORT_FLOORS`] most recently heard senders, in the
    /// order the APS security context keeps them: a raised floor moves to
    /// the end, a new sender replaces the least recently raised one. A
    /// rescan and a rollover rebuild the same set in the same order, and
    /// the context restored from it drops exactly the captured reports.
    #[test]
    fn report_floors_keep_the_most_recent_senders_across_rescans_and_rollovers() {
        let source = |index: u8| [0x80 | index; 8];
        let mut journal = test_journal(MockFlash::new());
        assert_eq!(journal.store(&commissioned_state()), Ok(()));
        let senders = u8::try_from(MAX_GLOBAL_KEY_REPORT_FLOORS).unwrap_or(u8::MAX);
        for index in 0..senders {
            assert_eq!(journal.commit_replay_counter(report_floor(source(index), 10)), Ok(()));
        }
        // The first sender reports again, then one more sender is heard: the
        // second sender's floor is the least recently raised and goes.
        assert_eq!(journal.commit_replay_counter(report_floor(source(0), 11)), Ok(()));
        assert_eq!(journal.commit_replay_counter(report_floor(source(senders), 10)), Ok(()));

        let mut expected: Vec<PersistentReplayCounter, 32> = Vec::new();
        for index in 2..senders {
            assert_eq!(expected.push(report_floor(source(index), 10)), Ok(()));
        }
        assert_eq!(expected.push(report_floor(source(0), 11)), Ok(()));
        assert_eq!(expected.push(report_floor(source(senders), 10)), Ok(()));
        assert_eq!(restored_floors(&mut journal), expected, "the live cache");
        let mut rescanned = test_journal(journal.into_storage());
        assert_eq!(restored_floors(&mut rescanned), expected, "a rescan");

        // Fill the sector with other floors until it rolls over.
        let generation_before = assert_some!(generation(&mut rescanned));
        let mut counter = 1;
        while generation(&mut rescanned) == Some(generation_before) {
            assert_eq!(rescanned.commit_replay_counter(durable_replay(counter)), Ok(()));
            counter = counter.saturating_add(1);
        }
        let mut rebooted = test_journal(rescanned.into_storage());
        let floors = restored_floors(&mut rebooted);
        let reports: Vec<PersistentReplayCounter, 32> =
            floors.iter().copied().filter(|floor| floor.is_global_key_report()).collect();
        assert_eq!(reports, expected, "a rollover");

        let mut context = Context::new();
        for floor in reports {
            if let PersistentReplayCounter::Aps(aps) = floor {
                assert!(context.restore_replay_counter(aps), "{aps:?} restored");
            }
        }
        let probe = |index: u8, floor: u32| {
            ApsReplayCounter::new(
                floor,
                key_fingerprint(&DEFAULT_TC_LINK_KEY),
                ApsReplayOrigin::PreconfiguredGlobalReport { source: source(index) },
            )
        };
        assert!(!context.check_replay_counter(&probe(0, 11)), "the raised floor holds");
        assert!(context.check_replay_counter(&probe(0, 12)), "a newer report is heard");
        assert!(!context.check_replay_counter(&probe(senders, 10)), "the newest sender's floor holds");
        assert!(!context.check_replay_counter(&probe(2, 10)), "an older sender's floor holds");
        assert!(context.check_replay_counter(&probe(1, 10)), "the evicted sender has no floor");
    }
}
