//! Durable Green Power Proxy Table.
//!
//! GP 1.1 requires the Proxy Table, including each GPD's security frame
//! counter, to survive a reboot. This module is the opt-in persistence for
//! the runtime's [`zigbee_gp::proxy::Proxy`]:
//!
//! - [`PersistentGpProxyTable`] is a bounded snapshot of every Proxy Table
//!   entry in the GP 1.1 Proxy Table attribute encoding (Table 39), bound to
//!   the network's extended PAN ID so a snapshot is never applied to another
//!   network;
//! - [`GpProxyJournal`] is an atomic two-sector flash journal of those
//!   snapshots (CRC, commit marker, read-back verification, generation
//!   ordering; an interrupted write or erase leaves the previous snapshot). A
//!   change confined to frame counters is appended as 32-byte counter records
//!   after the last full 1 KiB record instead of a new full record;
//! - [`ZigbeeDevice::restore_gp_proxy_table`],
//!   [`ZigbeeDevice::save_gp_proxy_table_if_dirty`] and
//!   [`ZigbeeDevice::clear_persisted_gp_proxy_table`] are the lifecycle.
//!
//! With `green-power-sink` the same snapshot and journal also carry the
//! combo's Sink Table (see [`GpProxyJournal`]); journals written without it
//! load unchanged.
//!
//! The proxy marks its table dirty when an entry changes and, for incoming
//! GPD frame counters, only every
//! [`ProxyConfig::counter_persist_stride`](zigbee_gp::proxy::ProxyConfig)
//! frames, which bounds flash wear. On restore it skips each protected
//! entry's counter ahead by `stride - 1`, the most it can have accepted
//! since the last write, so no frame seen before a power loss is accepted
//! again; the price is up to `stride - 1` new frames per GPD rejected as
//! stale after a reboot. The only remaining window is a frame accepted
//! after its write was triggered but before the journal write in the same
//! router loop pass completed.

/// The Sink Table's translation section (`green-power-translation-table`).
#[cfg(feature = "green-power-translation-table")]
mod translations;

#[cfg(feature = "green-power-sink")]
use crate::green_power::GP_SINK_TABLE_ENTRIES;
use crate::{ZigbeeDevice, green_power::GP_PROXY_TABLE_ENTRIES, role::DeviceRole, security_journal::crc32};
use core::{fmt, iter, ops::Range};
use embedded_storage::nor_flash::NorFlash;
use zigbee_gp::proxy::{MAX_ENTRY_ENCODED_LEN, ProxyEntry};
#[cfg(feature = "green-power-sink")]
use zigbee_gp::sink::{MAX_SINK_ENTRY_ENCODED_LEN, SinkEntry};
use zigbee_mac::MacDriver;
use zigbee_types::IeeeAddress;

/// Largest encoded snapshot payload: an entry count, then every entry as a
/// length byte followed by its Proxy Table attribute encoding.
pub const MAX_ENCODED_GP_PROXY_TABLE_LEN: usize = 1 + GP_PROXY_TABLE_ENTRIES * (1 + MAX_ENTRY_ENCODED_LEN);

/// Largest encoded Sink Table payload: an entry count, then every entry as a
/// length byte followed by its Sink Table attribute encoding.
#[cfg(feature = "green-power-sink")]
pub const MAX_ENCODED_GP_SINK_TABLE_LEN: usize = 1 + GP_SINK_TABLE_ENTRIES * (1 + MAX_SINK_ENTRY_ENCODED_LEN);

/// Erase-unit size assumed for each journal sector.
pub const GP_PROXY_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Size of one GP Proxy Table journal slot.
pub const GP_PROXY_JOURNAL_SLOT_SIZE: usize = 1024;
/// Size of one compact frame-counter record.
pub const GP_COUNTER_RECORD_SIZE: usize = 32;

/// Magic of a full Proxy Table record (bytes 0..4).
const RECORD_MAGIC: [u8; 4] = *b"ZBGP";
/// Format version of a full record (byte 4).
const RECORD_VERSION: u8 = 1;
/// Offset of a full record's extended PAN ID (8 bytes).
const RECORD_EPID_OFFSET: usize = 12;
/// Offset of a full record's payload.
const RECORD_PAYLOAD_OFFSET: usize = 20;
/// Offset of a full record's CRC32 over every byte before it.
const RECORD_CRC_OFFSET: usize = GP_PROXY_JOURNAL_SLOT_SIZE - 12;
/// Offset of a full record's commit marker, written last.
const RECORD_COMMIT_OFFSET: usize = GP_PROXY_JOURNAL_SLOT_SIZE - 8;
/// Commit marker of full and counter records.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";

// Compact counter record: magic, version, entry index, 2 reserved bytes,
// base generation, GPD ID tag, frame counter, CRC32 of bytes 0..20, then
// the commit marker at 24..28; 28..32 stay erased.
/// Magic of a compact counter record (bytes 0..4).
const COUNTER_MAGIC: [u8; 4] = *b"ZBGC";
/// Sink Table record magic (`green-power-sink`). A sink record has the
/// full-record layout and immediately precedes, in the same sector, the
/// Proxy Table record of the same generation.
#[cfg(feature = "green-power-sink")]
const SINK_RECORD_MAGIC: [u8; 4] = *b"ZBGS";
/// Byte 7 of a Proxy Table record (zero, and not checked, in the original
/// format): set when a sink record of the same generation precedes it. A
/// lone sink record left by an interrupted pair write is never paired with a
/// later Proxy Table record that reuses its generation.
#[cfg(feature = "green-power-sink")]
const RECORD_PAIRED_WITH_SINK: u8 = 0x01;
/// Counter records of Sink Table entries carry this bit in the entry index;
/// firmware without the sink ignores them (index beyond its table).
#[cfg(feature = "green-power-sink")]
const SINK_COUNTER_INDEX: u8 = 0x80;
/// Format version of a counter record (byte 4).
const COUNTER_VERSION: u8 = 1;
/// Counter record byte 6 (written zero, and never read, before adaptive
/// persistence): flags of the stored counter.
const COUNTER_FLAGS_OFFSET: usize = 6;
/// The counter was written exactly: restore it as is, not skipped ahead.
/// Firmware that ignores the byte restores it batched, which is safe.
const COUNTER_FLAG_EXACT: u8 = 0x01;
/// Offset of a counter record's CRC32 over every byte before it.
const COUNTER_CRC_OFFSET: usize = 20;
/// Offset of a counter record's commit marker, written last.
const COUNTER_COMMIT_OFFSET: usize = 24;
/// Entries an exact-counter mask (`u32`) has a bit for.
#[expect(
    clippy::as_conversions,
    reason = "a const item: `usize::try_from` is not const, and `u32::BITS` (32) always fits a `usize`"
)]
const EXACT_MASK_BITS: usize = u32::BITS as usize;
/// Bytes compared per flash read when a record is verified.
const VERIFY_CHUNK: usize = 64;

/// Entries an [`EntryLayout`] locates: the larger of both tables.
#[cfg(feature = "green-power-sink")]
const LAYOUT_ENTRIES: usize =
    if GP_PROXY_TABLE_ENTRIES > GP_SINK_TABLE_ENTRIES { GP_PROXY_TABLE_ENTRIES } else { GP_SINK_TABLE_ENTRIES };
/// Entries an [`EntryLayout`] locates: the Proxy Table's.
#[cfg(not(feature = "green-power-sink"))]
const LAYOUT_ENTRIES: usize = GP_PROXY_TABLE_ENTRIES;

/// Sink record byte 7: the record carries the translation section after
/// the Sink Table payload (`green-power-translation-table`). Zero, and not
/// checked, in journals written before it.
#[cfg(feature = "green-power-translation-table")]
const SINK_RECORD_HAS_TRANSLATIONS: u8 = 0x02;
/// Capacity of [`PersistentGpProxyTable`]'s Sink Table buffer: the payload
/// and, with `green-power-translation-table`, the translation section
/// behind it.
#[cfg(feature = "green-power-sink")]
const SINK_PAYLOAD_CAPACITY: usize = MAX_ENCODED_GP_SINK_TABLE_LEN + SINK_TAIL_CAPACITY;
/// Capacity of the translation section behind the Sink Table payload: none
/// without `green-power-translation-table`.
#[cfg(all(feature = "green-power-sink", not(feature = "green-power-translation-table")))]
const SINK_TAIL_CAPACITY: usize = 0;
/// Capacity of the translation section behind the Sink Table payload.
#[cfg(feature = "green-power-translation-table")]
const SINK_TAIL_CAPACITY: usize = translations::MAX_TAIL_LEN;

const _: () = assert!(
    RECORD_PAYLOAD_OFFSET + MAX_ENCODED_GP_PROXY_TABLE_LEN <= RECORD_CRC_OFFSET,
    "the largest Proxy Table payload fits a full record"
);
const _: () =
    assert!(GP_PROXY_JOURNAL_SLOT_SIZE.is_multiple_of(GP_COUNTER_RECORD_SIZE), "a slot holds whole counter records");
const _: () = assert!(GP_PROXY_TABLE_ENTRIES < 1 << u8::BITS, "an entry count fits its byte");
const _: () = assert!(GP_PROXY_TABLE_ENTRIES <= EXACT_MASK_BITS, "every Proxy Table entry has an exact-counter bit");
#[cfg(feature = "green-power-sink")]
const _: () = assert!(
    RECORD_PAYLOAD_OFFSET + MAX_ENCODED_GP_SINK_TABLE_LEN <= RECORD_CRC_OFFSET,
    "the largest Sink Table payload fits a full record"
);
#[cfg(feature = "green-power-sink")]
const _: () = assert!(
    GP_SINK_TABLE_ENTRIES < 1 << SINK_COUNTER_INDEX.trailing_zeros(),
    "Sink Table entry indexes leave the sink counter bit clear"
);
#[cfg(feature = "green-power-sink")]
const _: () = assert!(GP_SINK_TABLE_ENTRIES <= EXACT_MASK_BITS, "every Sink Table entry has an exact-counter bit");
#[cfg(feature = "green-power-sink")]
const _: () = assert!(
    GP_PROXY_TABLE_ENTRIES < 1 << SINK_COUNTER_INDEX.trailing_zeros(),
    "Proxy Table entry indexes leave the sink counter bit clear"
);
#[cfg(feature = "green-power-translation-table")]
const _: () = assert!(
    RECORD_PAYLOAD_OFFSET + MAX_ENCODED_GP_SINK_TABLE_LEN + SINK_TAIL_CAPACITY <= RECORD_CRC_OFFSET,
    "the largest Sink Table payload and translation section fit a sink record"
);

/// Writes the attribute encoding of one entry into a buffer; returns its
/// length.
type Encode<T> = fn(&T, &mut [u8]) -> zigbee_gp::Result<usize>;

/// Decodes one entry from its attribute encoding; returns it and the bytes
/// it used.
type Decode<T> = fn(&[u8]) -> zigbee_gp::Result<(T, usize)>;

/// Locates the GPD ID and frame counter of one encoded entry.
type LocateEntry = fn(&[u8]) -> zigbee_gp::Result<(Range<usize>, Option<usize>)>;

/// Why a GP Proxy Table snapshot could not be stored or restored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "router-app (apps/router) and kufuchs1/pmg24_rust name `gp_store::GpStoreError`"
)]
pub enum GpStoreError {
    /// A stored snapshot is malformed or the live table cannot be encoded.
    Corrupt,
    /// A non-empty snapshot belongs to another network.
    ForeignNetwork,
    /// The stored table does not fit the live Proxy Table.
    Full,
    /// The 32-bit journal generation is exhausted.
    GenerationExhausted,
    /// Flash access failed or the configured geometry is unusable.
    Hardware,
}

/// Bounded, network-bound snapshot of a Proxy Table.
// `multiple_inherent_impl` is checked at the type, and each `impl` block
// after the first expects it: the lint has to run here under the default
// lint set as well, or those expectations go unfulfilled.
#[warn(clippy::multiple_inherent_impl)]
#[derive(Clone, PartialEq, Eq)]
pub struct PersistentGpProxyTable {
    /// Bit `i`: entry `i`'s frame counter was written exactly
    /// ([`zigbee_gp::counter`]); clear restores it batched.
    exact:           u32,
    /// The network the snapshot belongs to.
    extended_pan_id: IeeeAddress,
    /// Encoded length of the Proxy Table in [`payload`](Self::payload).
    len:             usize,
    /// The Proxy Table: an entry count, then every entry as a length byte
    /// and its Proxy Table attribute encoding.
    payload:         [u8; MAX_ENCODED_GP_PROXY_TABLE_LEN],
    /// Exact-counter bits of the Sink Table entries.
    #[cfg(feature = "green-power-sink")]
    sink_exact:      u32,
    /// Encoded length of the Sink Table in
    /// [`sink_payload`](Self::sink_payload).
    #[cfg(feature = "green-power-sink")]
    sink_len:        usize,
    /// The combo's Sink Table, same layout (count, then length-prefixed
    /// Sink Table attribute entries), and the translation section behind it.
    #[cfg(feature = "green-power-sink")]
    sink_payload:    [u8; SINK_PAYLOAD_CAPACITY],
}

/// Durable storage for one [`PersistentGpProxyTable`].
pub trait GpProxyStore {
    /// Load the newest snapshot into `snapshot`; `Ok(false)` leaves it
    /// untouched when nothing is stored.
    ///
    /// # Errors
    ///
    /// A [`GpStoreError`] if the storage could not be read.
    fn load_into(&mut self, snapshot: &mut PersistentGpProxyTable) -> Result<bool, GpStoreError>;

    /// Store `snapshot` in place of the stored one.
    ///
    /// # Errors
    ///
    /// A [`GpStoreError`] if the snapshot could not be stored; the stored
    /// one is then kept.
    fn store(&mut self, snapshot: &PersistentGpProxyTable) -> Result<(), GpStoreError>;
}

/// Volatile store for tests and products without a GP partition.
#[derive(Default)]
#[expect(
    clippy::partial_pub_fields,
    reason = "the tests of kufuchs1/pmg24_rust (crates/ncp-core) read `writes`; the snapshot stays private"
)]
pub struct RamGpProxyStore {
    /// The stored snapshot, if any.
    snapshot:   Option<PersistentGpProxyTable>,
    /// Snapshots stored so far.
    pub writes: usize,
}

/// Where each entry's GPD ID tag and frame counter sit in a Proxy Table or
/// (with `green-power-sink`) Sink Table payload (zero counter offset: no
/// counter).
struct EntryLayout {
    /// Payload offset of each entry's frame counter; zero: none.
    counter_at: [u16; LAYOUT_ENTRIES],
    /// Number of entries in the payload.
    entries:    usize,
    /// CRC32 of each entry's GPD ID.
    tags:       [u32; LAYOUT_ENTRIES],
}

/// A committed, CRC-valid counter record.
#[derive(Clone, Copy)]
struct CounterRecord {
    /// The frame counter.
    counter: u32,
    /// Whether the counter was written exactly.
    exact:   bool,
    /// The entry index (with `green-power-sink`, the sink bit included).
    index:   u8,
    /// The GPD ID tag of the entry.
    tag:     u32,
}

/// The Sink Table record of the newest full record.
#[cfg(feature = "green-power-sink")]
#[derive(Clone, Copy)]
struct SinkBase {
    /// Effective frame counter of each Sink Table entry.
    counters: [u32; GP_SINK_TABLE_ENTRIES],
    /// Effective exact-counter bit of each Sink Table entry.
    exact:    u32,
    /// Encoded Sink Table payload length.
    len:      u16,
    /// Slot of the sink record (the Proxy Table record's slot - 1).
    slot:     u8,
}

/// The newest full record and the counter records appended after it.
#[derive(Clone, Copy)]
struct Base {
    /// Sector offset of the next erased counter record unit.
    append:     u16,
    /// Effective frame counter of each entry: the full record's value
    /// overlaid by the newest counter record for that entry.
    counters:   [u32; GP_PROXY_TABLE_ENTRIES],
    /// Effective exact-counter bit of each entry (a full record: none).
    exact:      u32,
    /// The full record's generation.
    generation: u32,
    /// Encoded payload length of the full record.
    len:        u16,
    /// Sector of the full record.
    sector:     u8,
    /// The Sink Table record paired with this full record, if any.
    #[cfg(feature = "green-power-sink")]
    sink:       Option<SinkBase>,
    /// Slot of the full record.
    slot:       u8,
}

/// Atomic two-sector journal of GP Proxy Table snapshots.
///
/// A structural change appends a full CRC-protected record (1 KiB slot) to
/// the next erased slot of the current sector, writing its commit marker
/// last and verifying the whole slot by read-back. A full sector rolls over
/// by erasing the other sector, so an interrupted erase or write always
/// leaves the previous snapshot.
///
/// A snapshot that differs from the stored one only in frame counters is
/// written as compact 32-byte counter records appended after the full
/// record, one per changed entry, each bound to the full record's
/// generation and to its GPD by a tag; the newest one wins on load. Only
/// when the sector has no room for them is a full record written. An
/// unchanged snapshot is not written at all. Journals holding only full
/// records (the original format) load unchanged; firmware without counter
/// record support ignores them and restores the full record's counters.
///
/// `green-power-sink`: a snapshot with Sink Table entries is written as two
/// consecutive slots of one sector, a `ZBGS` sink record (same layout as the
/// full record) and then the `ZBGP` Proxy Table record of the same
/// generation, flagged as paired in its (formerly zero, unchecked) byte 7;
/// its commit marker commits both. Load pairs a flagged newest `ZBGP` record
/// with the `ZBGS` record of the same generation in the slot before it;
/// anything else (no flag, a torn pair, a journal written without the sink)
/// means an empty Sink Table. Sink entry frame counters use counter
/// records with bit 7 set in the entry index. A snapshot without sink
/// entries is written exactly as without the feature. Firmware without the
/// sink ignores `ZBGS` slots and sink counter records, so its Proxy Table
/// still loads.
// `multiple_inherent_impl` is checked at the type, and each `impl` block
// after the first expects it: the lint has to run here under the default
// lint set as well, or those expectations go unfulfilled.
#[warn(clippy::multiple_inherent_impl)]
pub struct GpProxyJournal<S, const SECTOR_SIZE: usize = GP_PROXY_JOURNAL_SECTOR_SIZE> {
    /// Newest committed full record, once scanned.
    current: Option<Base>,
    /// Whether [`current`](Self::current) reflects the flash.
    scanned: bool,
    /// Start address of each of the two sectors.
    sectors: [u32; 2],
    /// The flash holding both sectors.
    storage: S,
}

impl fmt::Debug for PersistentGpProxyTable {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The payload carries GPD keys: never print it.
        let mut out = f.debug_struct("PersistentGpProxyTable");
        out.field("extended_pan_id", &self.extended_pan_id).field("entries", &self.payload[0]);
        #[cfg(feature = "green-power-sink")]
        out.field("sink_entries", &self.sink_payload[0]);
        out.finish_non_exhaustive()
    }
}

impl Default for PersistentGpProxyTable {
    #[inline]
    fn default() -> Self { Self::empty([0; 8]) }
}

#[cfg_attr(
    feature = "green-power-translation-table",
    expect(
        clippy::multiple_inherent_impl,
        reason = "the Sink Table's translation section lives in its own module (gp_store/translations.rs)"
    )
)]
impl PersistentGpProxyTable {
    /// Encode `entries` for the network `extended_pan_id`.
    ///
    /// # Errors
    ///
    /// [`GpStoreError::Full`] if there are more entries than the Proxy Table
    /// holds, or [`GpStoreError::Corrupt`] if an entry cannot be encoded.
    #[inline]
    pub fn capture(extended_pan_id: IeeeAddress, entries: &[ProxyEntry]) -> Result<Self, GpStoreError> {
        let mut snapshot = Self::empty(extended_pan_id);
        if entries.len() > GP_PROXY_TABLE_ENTRIES {
            return Err(GpStoreError::Full);
        }
        (snapshot.len, snapshot.exact) = encode_entries(
            &mut snapshot.payload,
            entries,
            (ProxyEntry::encode, MAX_ENTRY_ENCODED_LEN),
            ProxyEntry::counter_exact,
        )?;
        Ok(snapshot)
    }

    /// A snapshot holding no entries.
    #[inline]
    #[must_use = "the snapshot is only built"]
    pub const fn empty(extended_pan_id: IeeeAddress) -> Self {
        Self {
            exact: 0,
            extended_pan_id,
            len: 1,
            payload: [0; MAX_ENCODED_GP_PROXY_TABLE_LEN],
            #[cfg(feature = "green-power-sink")]
            sink_exact: 0,
            #[cfg(feature = "green-power-sink")]
            sink_len: 1,
            #[cfg(feature = "green-power-sink")]
            sink_payload: [0; SINK_PAYLOAD_CAPACITY],
        }
    }

    /// Decode the stored entries. Trailing bytes or a malformed entry yield
    /// [`GpStoreError::Corrupt`].
    #[inline]
    pub fn entries(&self) -> impl Iterator<Item = Result<ProxyEntry, GpStoreError>> + '_ {
        decode_entries(self.payload(), ProxyEntry::decode)
            .enumerate()
            .map(|(index, entry)| entry.map(|decoded| decoded.with_counter_exact(bit_set(self.exact, index))))
    }

    /// Exact-counter bits of the Proxy Table entries (bit `i`: entry `i`).
    #[inline]
    #[must_use = "the exact-counter bits are only read"]
    pub const fn exact_counters(&self) -> u32 { self.exact }

    /// The network the snapshot belongs to.
    #[inline]
    #[must_use = "the extended PAN ID is only read"]
    pub const fn extended_pan_id(&self) -> IeeeAddress { self.extended_pan_id }

    /// Rebuild a snapshot from its stored parts, validating every entry.
    ///
    /// # Errors
    ///
    /// [`GpStoreError::Corrupt`] if `payload` is not a valid Proxy Table
    /// encoding.
    #[inline]
    pub fn from_parts(extended_pan_id: IeeeAddress, payload: &[u8]) -> Result<Self, GpStoreError> {
        Self::validate_payload(payload)?;
        let mut snapshot = Self::empty(extended_pan_id);
        snapshot.set_validated(extended_pan_id, payload);
        Ok(snapshot)
    }

    /// Whether any Proxy Table (or Sink Table) entry has an exact counter.
    #[inline]
    #[must_use = "the answer is only computed"]
    pub const fn has_exact_counters(&self) -> bool {
        #[cfg(feature = "green-power-sink")]
        if self.sink_exact != 0 {
            return true;
        }
        self.exact != 0
    }

    /// Whether the snapshot holds no Proxy Table (and, with
    /// `green-power-sink`, no Sink Table) entry.
    #[inline]
    #[must_use = "the answer is only computed"]
    pub fn is_empty(&self) -> bool {
        #[cfg(feature = "green-power-sink")]
        if self.sink_len() != 0 {
            return false;
        }
        self.len() == 0
    }

    /// Number of stored entries.
    #[inline]
    #[must_use = "the entry count is only read"]
    pub fn len(&self) -> usize { usize::from(self.payload[0]) }

    /// The encoded Proxy Table.
    #[inline]
    #[must_use = "the payload is only read"]
    pub fn payload(&self) -> &[u8] { self.payload.get(..self.len).unwrap_or_default() }

    /// Overwrite the Sink Table with a payload
    /// [`validate_sink_payload`](Self::validate_sink_payload) accepted.
    #[cfg(feature = "green-power-sink")]
    fn set_sink_validated(&mut self, payload: &[u8]) {
        if let Some(target) = self.sink_payload.get_mut(..payload.len()) {
            target.copy_from_slice(payload);
            self.sink_len = payload.len();
        }
        self.sink_exact = 0;
    }

    /// Overwrite with a payload [`validate_payload`](Self::validate_payload)
    /// accepted.
    fn set_validated(&mut self, extended_pan_id: IeeeAddress, payload: &[u8]) {
        self.extended_pan_id = extended_pan_id;
        if let Some(target) = self.payload.get_mut(..payload.len()) {
            target.copy_from_slice(payload);
            self.len = payload.len();
        }
        self.exact = 0;
    }

    /// Decode the stored Sink Table entries.
    #[cfg(feature = "green-power-sink")]
    #[inline]
    pub fn sink_entries(&self) -> impl Iterator<Item = Result<SinkEntry, GpStoreError>> + '_ {
        decode_entries(self.sink_payload(), SinkEntry::decode)
            .enumerate()
            .map(|(index, entry)| entry.map(|decoded| decoded.with_counter_exact(bit_set(self.sink_exact, index))))
    }

    /// Exact-counter bits of the Sink Table entries.
    #[cfg(feature = "green-power-sink")]
    #[inline]
    #[must_use = "the exact-counter bits are only read"]
    pub const fn sink_exact_counters(&self) -> u32 { self.sink_exact }

    /// Number of stored Sink Table entries.
    #[cfg(feature = "green-power-sink")]
    #[inline]
    #[must_use = "the entry count is only read"]
    pub fn sink_len(&self) -> usize { usize::from(self.sink_payload[0]) }

    /// The encoded Sink Table.
    #[cfg(feature = "green-power-sink")]
    #[inline]
    #[must_use = "the payload is only read"]
    pub fn sink_payload(&self) -> &[u8] { self.sink_payload.get(..self.sink_len).unwrap_or_default() }

    /// Validate a stored payload in place, without a snapshot-sized copy.
    fn validate_payload(payload: &[u8]) -> Result<(), GpStoreError> {
        validate_entries(payload, (MAX_ENCODED_GP_PROXY_TABLE_LEN, GP_PROXY_TABLE_ENTRIES), ProxyEntry::decode)
    }

    /// Validate a stored Sink Table payload in place.
    #[cfg(feature = "green-power-sink")]
    fn validate_sink_payload(payload: &[u8]) -> Result<(), GpStoreError> {
        validate_entries(payload, (MAX_ENCODED_GP_SINK_TABLE_LEN, GP_SINK_TABLE_ENTRIES), SinkEntry::decode)
    }

    /// Add the Sink Table `entries` to a snapshot.
    ///
    /// # Errors
    ///
    /// [`GpStoreError::Full`] if there are more entries than the Sink Table
    /// holds, or [`GpStoreError::Corrupt`] if an entry cannot be encoded.
    #[cfg(feature = "green-power-sink")]
    #[inline]
    pub fn with_sink(mut self, entries: &[SinkEntry]) -> Result<Self, GpStoreError> {
        if entries.len() > GP_SINK_TABLE_ENTRIES {
            return Err(GpStoreError::Full);
        }
        (self.sink_len, self.sink_exact) = encode_entries(
            &mut self.sink_payload,
            entries,
            (SinkEntry::encode, MAX_SINK_ENTRY_ENCODED_LEN),
            SinkEntry::counter_exact,
        )?;
        Ok(self)
    }
}

impl RamGpProxyStore {
    /// An empty store.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn new() -> Self { Self { snapshot: None, writes: 0 } }
}

impl GpProxyStore for RamGpProxyStore {
    #[inline]
    fn load_into(&mut self, snapshot: &mut PersistentGpProxyTable) -> Result<bool, GpStoreError> {
        let Some(stored) = self.snapshot.as_ref() else {
            return Ok(false);
        };
        snapshot.clone_from(stored);
        Ok(true)
    }

    #[inline]
    fn store(&mut self, snapshot: &PersistentGpProxyTable) -> Result<(), GpStoreError> {
        self.snapshot = Some(snapshot.clone());
        self.writes = self.writes.saturating_add(1);
        Ok(())
    }
}

impl EntryLayout {
    /// The frame counter and exact flag of entry `index` of `payload` (exact
    /// bits `exact`), when they differ from the `stored` counters and exact
    /// bits.
    fn changed(&self, payload: &[u8], exact: u32, index: usize, stored: (&[u32], u32)) -> Option<(u32, bool)> {
        let (counters, stored_exact) = stored;
        let counter = self.counter(payload, index)?;
        let flag = bit_set(exact, index);
        (counters.get(index) != Some(&counter) || flag != bit_set(stored_exact, index)).then_some((counter, flag))
    }

    /// The frame counter of entry `index` of `payload`, if it has one.
    fn counter(&self, payload: &[u8], index: usize) -> Option<u32> {
        let at = usize::from(*self.counter_at.get(index)?);
        if at == 0 { None } else { le_u32(payload, at) }
    }

    /// The frame counter of every entry of `payload` (zero without one).
    fn counters<const N: usize>(&self, payload: &[u8]) -> [u32; N] {
        let mut counters = [0; N];
        for (index, counter) in counters.iter_mut().enumerate().take(self.entries) {
            *counter = self.counter(payload, index).unwrap_or(0);
        }
        counters
    }

    /// The layout of an absent table.
    #[cfg(feature = "green-power-sink")]
    const fn empty() -> Self { Self { counter_at: [0; LAYOUT_ENTRIES], entries: 0, tags: [0; LAYOUT_ENTRIES] } }

    /// Whether payload byte `at` belongs to a frame counter.
    fn in_counter(&self, at: usize) -> bool {
        self.counter_at.iter().take(self.entries).any(|counter_at| {
            *counter_at != 0 && at.checked_sub(usize::from(*counter_at)).is_some_and(|within| within < 4)
        })
    }

    /// Whether a counter record for entry `index` with GPD ID tag `tag`
    /// belongs to an entry with a frame counter.
    fn matches(&self, index: usize, tag: u32) -> bool {
        index < self.entries
            && self.counter_at.get(index).is_some_and(|counter_at| *counter_at != 0)
            && self.tags.get(index) == Some(&tag)
    }

    /// Lay out a Proxy Table payload.
    fn of(payload: &[u8]) -> Result<Self, GpStoreError> {
        Self::walk(payload, GP_PROXY_TABLE_ENTRIES, ProxyEntry::encoded_layout)
    }

    /// Lay out a Sink Table payload.
    #[cfg(feature = "green-power-sink")]
    fn of_sink(payload: &[u8]) -> Result<Self, GpStoreError> {
        Self::walk(payload, GP_SINK_TABLE_ENTRIES, SinkEntry::encoded_layout)
    }

    /// Lay out a payload of at most `max` entries, each located by `locate`.
    #[inline(never)]
    fn walk(payload: &[u8], max: usize, locate: LocateEntry) -> Result<Self, GpStoreError> {
        let entries = usize::from(*payload.first().ok_or(GpStoreError::Corrupt)?);
        if entries > max {
            return Err(GpStoreError::Corrupt);
        }
        let mut layout = Self { counter_at: [0; LAYOUT_ENTRIES], entries, tags: [0; LAYOUT_ENTRIES] };
        let mut at = 1_usize;
        for (tag, counter_at) in layout.tags.iter_mut().zip(layout.counter_at.iter_mut()).take(entries) {
            let (length, rest) = payload.get(at..).and_then(<[u8]>::split_first).ok_or(GpStoreError::Corrupt)?;
            let len = usize::from(*length);
            let entry = rest.get(..len).ok_or(GpStoreError::Corrupt)?;
            let (id, counter) = locate(entry).map_err(|_locate| GpStoreError::Corrupt)?;
            *tag = crc32(entry.get(id).ok_or(GpStoreError::Corrupt)?);
            if let Some(offset) = counter {
                let field = at.checked_add(1).and_then(|body| body.checked_add(offset)).ok_or(GpStoreError::Corrupt)?;
                *counter_at = u16::try_from(field).map_err(|_overflow| GpStoreError::Corrupt)?;
            }
            at = skip(at, len).ok_or(GpStoreError::Corrupt)?;
        }
        Ok(layout)
    }
}

#[cfg(feature = "green-power-sink")]
impl SinkBase {
    /// Apply a counter record to the Sink Table entry it names (sink bit
    /// set).
    fn apply(&mut self, layout: &EntryLayout, record: CounterRecord) {
        if record.index & SINK_COUNTER_INDEX == 0 {
            return;
        }
        let index = usize::from(record.index & !SINK_COUNTER_INDEX);
        if layout.matches(index, record.tag) {
            self.set(index, (record.counter, record.exact));
        }
    }

    /// Set entry `index`'s effective frame counter and exact bit.
    fn set(&mut self, index: usize, (counter, exact): (u32, bool)) {
        if let Some(stored) = self.counters.get_mut(index) {
            *stored = counter;
        }
        self.exact = set_bit(self.exact, index, exact);
    }
}

impl Base {
    /// Advance [`append`](Self::append) past one counter record.
    fn advance(&mut self) -> Result<(), GpStoreError> {
        self.append = narrow(usize::from(self.append).saturating_add(GP_COUNTER_RECORD_SIZE))?;
        Ok(())
    }

    /// Apply a counter record to the Proxy Table entry it names.
    fn apply(&mut self, layout: &EntryLayout, record: CounterRecord) {
        let index = usize::from(record.index);
        if layout.matches(index, record.tag) {
            self.set(index, (record.counter, record.exact));
        }
    }

    /// The full record of `generation` in (`sector`, `slot`) holding
    /// `payload`, laid out as `layout`, with its counter records from
    /// sector offset `append` on and no sink record.
    fn full_record(
        generation: u32,
        (sector, slot): (usize, usize),
        payload: &[u8],
        layout: &EntryLayout,
        append: usize,
    ) -> Result<Self, GpStoreError> {
        Ok(Self {
            append: narrow(append)?,
            counters: layout.counters(payload),
            exact: 0,
            generation,
            len: narrow(payload.len())?,
            sector: narrow(sector)?,
            #[cfg(feature = "green-power-sink")]
            sink: None,
            slot: narrow(slot)?,
        })
    }

    /// Set entry `index`'s effective frame counter and exact bit.
    fn set(&mut self, index: usize, (counter, exact): (u32, bool)) {
        if let Some(stored) = self.counters.get_mut(index) {
            *stored = counter;
        }
        self.exact = set_bit(self.exact, index, exact);
    }
}

#[cfg_attr(
    feature = "green-power-translation-table",
    expect(
        clippy::multiple_inherent_impl,
        reason = "the Sink Table's translation section lives in its own module (gp_store/translations.rs)"
    )
)]
impl<S: NorFlash, const SECTOR_SIZE: usize> GpProxyJournal<S, SECTOR_SIZE> {
    /// Whether the flash can program counter records (body, then commit).
    const COUNTER_RECORDS: bool = COUNTER_COMMIT_OFFSET.is_multiple_of(S::WRITE_SIZE)
        && RECORD_COMMIT.len().is_multiple_of(S::WRITE_SIZE)
        && GP_COUNTER_RECORD_SIZE.is_multiple_of(S::READ_SIZE);
    /// Slots of one sector.
    const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(GP_PROXY_JOURNAL_SLOT_SIZE);

    /// Write the snapshot: as counter records when only frame counters
    /// changed, else as a full record.
    fn commit(&mut self, snapshot: &PersistentGpProxyTable) -> Result<(), GpStoreError> {
        if !self.scanned {
            self.scan(None)?;
        }
        if self.commit_counters(snapshot)? {
            return Ok(());
        }
        // A full record restores every counter batched; exact ones are
        // re-asserted by counter records right after it, so leave room for
        // them in the same sector.
        let reassert = snapshot.has_exact_counters() && Self::SLOTS_PER_SECTOR > 1;
        self.commit_full(snapshot, reassert)?;
        if reassert {
            // No room (or a failure) leaves them batched, which is safe.
            self.commit_counters(snapshot)?;
        }
        Ok(())
    }

    /// Persist a counter-only change (a counter or its exact flag) as
    /// counter records. `Ok(false)` when a full record is needed
    /// (structural change or no room).
    fn commit_counters(&mut self, snapshot: &PersistentGpProxyTable) -> Result<bool, GpStoreError> {
        let Some(mut base) = self.current else {
            return Ok(false);
        };
        if !Self::COUNTER_RECORDS {
            return Ok(false);
        }
        let payload = snapshot.payload();
        let layout = EntryLayout::of(payload)?;
        if !self.same_structure(&base, snapshot, &layout)? {
            return Ok(false);
        }
        #[cfg(feature = "green-power-sink")]
        let sink_layout = EntryLayout::of_sink(snapshot.sink_payload())?;
        #[cfg(feature = "green-power-sink")]
        if !self.same_sink_structure(&base, snapshot, &sink_layout)? {
            return Ok(false);
        }
        let proxy_changed = (0..layout.entries)
            .filter(|&index| layout.changed(payload, snapshot.exact, index, (&base.counters, base.exact)).is_some())
            .count();
        #[cfg(feature = "green-power-sink")]
        let sink_changed = base.sink.map_or(0, |sink| {
            (0..sink_layout.entries)
                .filter(|&index| {
                    sink_layout
                        .changed(snapshot.sink_payload(), snapshot.sink_exact, index, (&sink.counters, sink.exact))
                        .is_some()
                })
                .count()
        });
        #[cfg(not(feature = "green-power-sink"))]
        let sink_changed = 0_usize;
        let changed = proxy_changed.saturating_add(sink_changed);
        if usize::from(base.append).saturating_add(changed.saturating_mul(GP_COUNTER_RECORD_SIZE)) > SECTOR_SIZE {
            return Ok(false);
        }
        for (index, tag) in layout.tags.iter().enumerate().take(layout.entries) {
            let Some(value) = layout.changed(payload, snapshot.exact, index, (&base.counters, base.exact)) else {
                continue;
            };
            let unit_index = u8::try_from(index).map_err(|_overflow| GpStoreError::Corrupt)?;
            if !self.write_counter_record(&base, unit_index, *tag, value)? {
                return Ok(false);
            }
            base.set(index, value);
            base.advance()?;
            self.current = Some(base);
        }
        #[cfg(feature = "green-power-sink")]
        if let Some(mut sink) = base.sink {
            let sink_payload = snapshot.sink_payload();
            for (index, tag) in sink_layout.tags.iter().enumerate().take(sink_layout.entries) {
                let Some(value) =
                    sink_layout.changed(sink_payload, snapshot.sink_exact, index, (&sink.counters, sink.exact))
                else {
                    continue;
                };
                let unit_index = SINK_COUNTER_INDEX | u8::try_from(index).map_err(|_overflow| GpStoreError::Corrupt)?;
                if !self.write_counter_record(&base, unit_index, *tag, value)? {
                    return Ok(false);
                }
                sink.set(index, value);
                base.advance()?;
                base.sink = Some(sink);
                self.current = Some(base);
            }
        }
        Ok(true)
    }

    /// Write a full record (with `green-power-sink` and Sink Table entries,
    /// a record pair), leaving room for counter records behind it when
    /// `reassert`.
    fn commit_full(&mut self, snapshot: &PersistentGpProxyTable, reassert: bool) -> Result<(), GpStoreError> {
        #[cfg(feature = "green-power-sink")]
        if snapshot.sink_len() != 0 {
            return self.commit_with_sink(snapshot, reassert);
        }
        let (generation, sector, slot) = if let Some(base) = self.current {
            let next = base.generation.checked_add(1).ok_or(GpStoreError::GenerationExhausted)?;
            let current_sector = usize::from(base.sector);
            match self.first_erased_slot(current_sector, usize::from(base.slot).saturating_add(1))? {
                Some(free) if !reassert || free.saturating_add(1) < Self::SLOTS_PER_SECTOR => {
                    (next, current_sector, free)
                },
                _ => {
                    let target = usize::from(current_sector == 0);
                    self.erase_sector(target)?;
                    (next, target, 0)
                },
            }
        } else {
            self.erase_sector(0)?;
            (0, 0, 0)
        };
        self.write_record(sector, slot, generation, snapshot)?;
        let payload = snapshot.payload();
        let layout = EntryLayout::of(payload)?;
        let append = slot.saturating_add(1).saturating_mul(GP_PROXY_JOURNAL_SLOT_SIZE);
        self.current = Some(Base::full_record(generation, (sector, slot), payload, &layout, append)?);
        Ok(())
    }

    /// Full commit of a snapshot with Sink Table entries: sink record, then
    /// the Proxy Table record of the same generation in the next slot.
    #[cfg(feature = "green-power-sink")]
    fn commit_with_sink(&mut self, snapshot: &PersistentGpProxyTable, reassert: bool) -> Result<(), GpStoreError> {
        if Self::SLOTS_PER_SECTOR < 2 {
            return Err(GpStoreError::Hardware);
        }
        let (generation, sector, slot) = if let Some(base) = self.current {
            let next = base.generation.checked_add(1).ok_or(GpStoreError::GenerationExhausted)?;
            let current_sector = usize::from(base.sector);
            match self.erased_slot_pair(current_sector, usize::from(base.slot).saturating_add(1))? {
                Some(free) if !reassert || free.saturating_add(2) < Self::SLOTS_PER_SECTOR => {
                    (next, current_sector, free)
                },
                _ => {
                    let target = usize::from(current_sector == 0);
                    self.erase_sector(target)?;
                    (next, target, 0)
                },
            }
        } else {
            self.erase_sector(0)?;
            (0, 0, 0)
        };
        let proxy_slot = slot.saturating_add(1);
        let epid = snapshot.extended_pan_id;
        self.write_pair_record(
            sector,
            slot,
            (SINK_RECORD_MAGIC, sink_record_flags(snapshot)),
            generation,
            epid,
            (snapshot.sink_payload(), sink_record_tail(snapshot)),
        )?;
        self.write_pair_record(
            sector,
            proxy_slot,
            (RECORD_MAGIC, RECORD_PAIRED_WITH_SINK),
            generation,
            epid,
            (snapshot.payload(), &[]),
        )?;
        let payload = snapshot.payload();
        let layout = EntryLayout::of(payload)?;
        let sink_payload = snapshot.sink_payload();
        let sink_layout = EntryLayout::of_sink(sink_payload)?;
        let append = proxy_slot.saturating_add(1).saturating_mul(GP_PROXY_JOURNAL_SLOT_SIZE);
        let mut base = Base::full_record(generation, (sector, proxy_slot), payload, &layout, append)?;
        base.sink = Some(SinkBase {
            counters: sink_layout.counters(sink_payload),
            exact:    0,
            len:      narrow(sink_payload.len())?,
            slot:     narrow(slot)?,
        });
        self.current = Some(base);
        Ok(())
    }

    /// Entry index, GPD ID tag, frame counter and exact flag of a committed,
    /// CRC-valid counter record bound to the full record `generation`.
    fn counter_record(unit: &[u8; GP_COUNTER_RECORD_SIZE], generation: u32) -> Option<CounterRecord> {
        let valid = unit[0..4] == COUNTER_MAGIC
            && unit[4] == COUNTER_VERSION
            && unit[COUNTER_COMMIT_OFFSET..COUNTER_COMMIT_OFFSET + 4] == RECORD_COMMIT
            && le_u32(unit, COUNTER_CRC_OFFSET) == Some(crc32(&unit[..COUNTER_CRC_OFFSET]))
            && le_u32(unit, 8) == Some(generation);
        if !valid {
            return None;
        }
        Some(CounterRecord {
            counter: le_u32(unit, 16)?,
            exact:   unit[COUNTER_FLAGS_OFFSET] & COUNTER_FLAG_EXACT != 0,
            index:   unit[5],
            tag:     le_u32(unit, 12)?,
        })
    }

    /// Erase sector `sector` (0 or 1).
    fn erase_sector(&mut self, sector: usize) -> Result<(), GpStoreError> {
        let start = *self.sectors.get(sector).ok_or(GpStoreError::Hardware)?;
        let end = offset_address(start, SECTOR_SIZE)?;
        self.storage.erase(start, end).map_err(|_flash| GpStoreError::Hardware)
    }

    /// First slot `s >= from` of `sector` with slots `s` and `s + 1` erased.
    #[cfg(feature = "green-power-sink")]
    fn erased_slot_pair(&mut self, sector: usize, from: usize) -> Result<Option<usize>, GpStoreError> {
        let mut slot = from;
        while slot.saturating_add(1) < Self::SLOTS_PER_SECTOR {
            let Some(first) = self.first_erased_slot(sector, slot)? else {
                return Ok(None);
            };
            let second = first.saturating_add(1);
            if second >= Self::SLOTS_PER_SECTOR {
                return Ok(None);
            }
            if self.first_erased_slot(sector, second)? == Some(second) {
                return Ok(Some(first));
            }
            slot = second;
        }
        Ok(None)
    }

    /// First fully erased slot of `sector` from slot `from`.
    fn first_erased_slot(&mut self, sector: usize, from: usize) -> Result<Option<usize>, GpStoreError> {
        let mut record = [0_u8; GP_PROXY_JOURNAL_SLOT_SIZE];
        for slot in from..Self::SLOTS_PER_SECTOR {
            self.read_slot(sector, slot, &mut record)?;
            if record.iter().all(|byte| *byte == 0xFF) {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// Whether the sectors and the flash suit the journal.
    fn geometry_ok(&self) -> bool {
        let [first, second] = self.sectors;
        u32::try_from(SECTOR_SIZE).is_ok_and(|size| first.abs_diff(second) >= size)
            && S::READ_SIZE != 0
            && S::WRITE_SIZE != 0
            && S::ERASE_SIZE != 0
            && GP_PROXY_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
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

    /// Generation and payload length of a committed, CRC-valid Proxy Table
    /// record.
    fn header(record: &[u8; GP_PROXY_JOURNAL_SLOT_SIZE]) -> Option<(u32, usize)> {
        Self::record_header(record, RECORD_MAGIC, MAX_ENCODED_GP_PROXY_TABLE_LEN)
    }

    /// The flash, back from the journal.
    #[inline]
    pub fn into_storage(self) -> S { self.storage }

    /// A journal over the two sectors of `storage` starting at
    /// `first_sector` and `second_sector`.
    ///
    /// # Panics
    ///
    /// If `SECTOR_SIZE` is not a whole number of slots, or too large for
    /// the 16-bit sector offsets of the journal.
    #[inline]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        assert!(SECTOR_SIZE >= GP_PROXY_JOURNAL_SLOT_SIZE, "a sector holds at least one slot");
        assert!(SECTOR_SIZE.is_multiple_of(GP_PROXY_JOURNAL_SLOT_SIZE), "a sector holds whole slots");
        assert!(SECTOR_SIZE < 1 << u16::BITS, "a sector offset fits 16 bits");
        Self { current: None, scanned: false, sectors: [first_sector, second_sector], storage }
    }

    /// Read slot `slot` of `sector` into `record`.
    fn read_slot(
        &mut self,
        sector: usize,
        slot: usize,
        record: &mut [u8; GP_PROXY_JOURNAL_SLOT_SIZE],
    ) -> Result<(), GpStoreError> {
        let address = self.slot_address(sector, slot)?;
        self.storage.read(address, record).map_err(|_flash| GpStoreError::Hardware)
    }

    /// Generation and payload length of a committed, CRC-valid record with
    /// `magic` and a payload of at most `max_len` bytes.
    #[inline(never)]
    fn record_header(
        record: &[u8; GP_PROXY_JOURNAL_SLOT_SIZE],
        magic: [u8; 4],
        max_len: usize,
    ) -> Option<(u32, usize)> {
        if record[0..4] != magic
            || record[4] != RECORD_VERSION
            || record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4] != RECORD_COMMIT
        {
            return None;
        }
        let len = usize::from(u16::from_le_bytes([record[5], record[6]]));
        if len == 0 || len > max_len {
            return None;
        }
        let crc = u32::from_le_bytes([
            record[RECORD_CRC_OFFSET],
            record[RECORD_CRC_OFFSET + 1],
            record[RECORD_CRC_OFFSET + 2],
            record[RECORD_CRC_OFFSET + 3],
        ]);
        if crc32(&record[..RECORD_CRC_OFFSET]) != crc {
            return None;
        }
        Some((u32::from_le_bytes([record[8], record[9], record[10], record[11]]), len))
    }

    /// Whether the record at `address` holds `payload` (stored length
    /// `stored_len`) up to the frame counter bytes of `layout`.
    #[inline(never)]
    fn same_payload(
        &mut self,
        address: u32,
        stored_len: u16,
        payload: &[u8],
        layout: &EntryLayout,
    ) -> Result<bool, GpStoreError> {
        if usize::from(stored_len) != payload.len() {
            return Ok(false);
        }
        let mut chunk = [0_u8; VERIFY_CHUNK];
        for (index, expected) in payload.chunks(VERIFY_CHUNK).enumerate() {
            let start = index.saturating_mul(VERIFY_CHUNK);
            let window = chunk.get_mut(..expected.len()).ok_or(GpStoreError::Hardware)?;
            self.storage
                .read(offset_address(address, RECORD_PAYLOAD_OFFSET.saturating_add(start))?, window)
                .map_err(|_flash| GpStoreError::Hardware)?;
            let differs = window
                .iter()
                .zip(expected)
                .zip(start..)
                .any(|((stored, new), at)| stored != new && !layout.in_counter(at));
            if differs {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether the stored sink record equals the snapshot's Sink Table in
    /// everything but the frame counters (no sink record: an empty table).
    #[cfg(feature = "green-power-sink")]
    fn same_sink_structure(
        &mut self,
        base: &Base,
        snapshot: &PersistentGpProxyTable,
        layout: &EntryLayout,
    ) -> Result<bool, GpStoreError> {
        let Some(sink) = base.sink else {
            return Ok(snapshot.sink_len() == 0);
        };
        let address = self.slot_address(usize::from(base.sector), usize::from(sink.slot))?;
        #[cfg(feature = "green-power-translation-table")]
        if !self.same_translation_tail(address, sink.len, snapshot)? {
            return Ok(false);
        }
        self.same_payload(address, sink.len, snapshot.sink_payload(), layout)
    }

    /// Whether the stored Proxy Table record equals `snapshot` in everything
    /// but the frame counters (network, length and every other byte).
    fn same_structure(
        &mut self,
        base: &Base,
        snapshot: &PersistentGpProxyTable,
        layout: &EntryLayout,
    ) -> Result<bool, GpStoreError> {
        let address = self.slot_address(usize::from(base.sector), usize::from(base.slot))?;
        let mut epid = [0_u8; 8];
        self.storage
            .read(offset_address(address, RECORD_EPID_OFFSET)?, &mut epid)
            .map_err(|_flash| GpStoreError::Hardware)?;
        if epid != snapshot.extended_pan_id {
            return Ok(false);
        }
        self.same_payload(address, base.len, snapshot.payload(), layout)
    }

    /// Scan both sectors, copying the newest valid snapshot, with the
    /// newest counter record of each entry applied, into `snapshot` (when
    /// given). Equal generations prefer scan order.
    fn scan(&mut self, mut snapshot: Option<&mut PersistentGpProxyTable>) -> Result<bool, GpStoreError> {
        if !self.geometry_ok() {
            return Err(GpStoreError::Hardware);
        }
        let mut record = [0_u8; GP_PROXY_JOURNAL_SLOT_SIZE];
        let mut best: Option<(u32, usize, usize, usize)> = None;
        for sector in 0..2 {
            for slot in 0..Self::SLOTS_PER_SECTOR {
                self.read_slot(sector, slot, &mut record)?;
                let Some((generation, len)) = Self::header(&record) else {
                    continue;
                };
                if best.is_some_and(|(best_generation, ..)| generation <= best_generation) {
                    continue;
                }
                if record_payload(&record, len)
                    .is_none_or(|payload| PersistentGpProxyTable::validate_payload(payload).is_err())
                {
                    continue;
                }
                best = Some((generation, sector, slot, len));
            }
        }
        self.current = None;
        self.scanned = false;
        let Some((generation, sector, slot, len)) = best else {
            self.scanned = true;
            return Ok(false);
        };

        // The sink record of this generation sits in the slot before it.
        #[cfg(feature = "green-power-sink")]
        let (mut sink, sink_layout) = self.scan_sink(sector, slot, generation, &mut record, &mut snapshot)?;
        self.read_slot(sector, slot, &mut record)?;
        let payload = record_payload(&record, len).ok_or(GpStoreError::Corrupt)?;
        let layout = EntryLayout::of(payload)?;
        let mut base = Base::full_record(generation, (sector, slot), payload, &layout, SECTOR_SIZE)?;
        if let Some(target) = snapshot.as_deref_mut() {
            let mut extended_pan_id = [0_u8; 8];
            extended_pan_id.copy_from_slice(&record[RECORD_EPID_OFFSET..RECORD_EPID_OFFSET + 8]);
            target.set_validated(extended_pan_id, payload);
        }

        if Self::COUNTER_RECORDS {
            'walk: for unit_slot in slot.saturating_add(1)..Self::SLOTS_PER_SECTOR {
                self.read_slot(sector, unit_slot, &mut record)?;
                for (unit_index, unit) in record.as_chunks::<GP_COUNTER_RECORD_SIZE>().0.iter().enumerate() {
                    if unit.iter().all(|byte| *byte == 0xFF) {
                        let slot_start = unit_slot.saturating_mul(GP_PROXY_JOURNAL_SLOT_SIZE);
                        base.append =
                            narrow(slot_start.saturating_add(unit_index.saturating_mul(GP_COUNTER_RECORD_SIZE)))?;
                        break 'walk;
                    }
                    // Torn or foreign units are skipped.
                    let Some(counter_record) = Self::counter_record(unit, generation) else {
                        continue;
                    };
                    base.apply(&layout, counter_record);
                    #[cfg(feature = "green-power-sink")]
                    if let Some(sink_base) = sink.as_mut() {
                        sink_base.apply(&sink_layout, counter_record);
                    }
                }
            }
            if let Some(target) = snapshot {
                target.exact = base.exact;
                overlay_counters(&mut target.payload, &layout, &base.counters);
                #[cfg(feature = "green-power-sink")]
                if let Some(sink_base) = sink.as_ref() {
                    target.sink_exact = sink_base.exact;
                    overlay_counters(&mut target.sink_payload, &sink_layout, &sink_base.counters);
                }
            }
        }
        #[cfg(feature = "green-power-sink")]
        {
            base.sink = sink;
        };
        self.current = Some(base);
        self.scanned = true;
        Ok(true)
    }

    /// Load the sink record paired with the Proxy Table record at
    /// (`sector`, `slot`) of `generation`, into `snapshot` when given.
    #[cfg(feature = "green-power-sink")]
    fn scan_sink(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        record: &mut [u8; GP_PROXY_JOURNAL_SLOT_SIZE],
        snapshot: &mut Option<&mut PersistentGpProxyTable>,
    ) -> Result<(Option<SinkBase>, EntryLayout), GpStoreError> {
        if let Some(target) = snapshot.as_deref_mut() {
            target.set_sink_validated(&[0]);
            #[cfg(feature = "green-power-translation-table")]
            target.set_translation_tail(&[]);
        }
        let Some(sink_slot) = slot.checked_sub(1) else {
            return Ok((None, EntryLayout::empty()));
        };
        self.read_slot(sector, slot, record)?;
        if record[7] != RECORD_PAIRED_WITH_SINK {
            return Ok((None, EntryLayout::empty()));
        }
        self.read_slot(sector, sink_slot, record)?;
        let Some((sink_generation, len)) = Self::sink_header(record) else {
            return Ok((None, EntryLayout::empty()));
        };
        let Some(payload) = record_payload(record, len) else {
            return Ok((None, EntryLayout::empty()));
        };
        if sink_generation != generation || PersistentGpProxyTable::validate_sink_payload(payload).is_err() {
            return Ok((None, EntryLayout::empty()));
        }
        let layout = EntryLayout::of_sink(payload)?;
        let sink = SinkBase {
            counters: layout.counters(payload),
            exact:    0,
            len:      narrow(len)?,
            slot:     narrow(sink_slot)?,
        };
        if let Some(target) = snapshot.as_deref_mut() {
            target.set_sink_validated(payload);
            #[cfg(feature = "green-power-translation-table")]
            target.set_translation_tail(translations::stored_tail(record, len));
        }
        Ok((Some(sink), layout))
    }

    /// Generation and payload length of a committed, CRC-valid sink record.
    #[cfg(feature = "green-power-sink")]
    fn sink_header(record: &[u8; GP_PROXY_JOURNAL_SLOT_SIZE]) -> Option<(u32, usize)> {
        Self::record_header(record, SINK_RECORD_MAGIC, MAX_ENCODED_GP_SINK_TABLE_LEN)
    }

    /// Flash address of slot `slot` of `sector`.
    fn slot_address(&self, sector: usize, slot: usize) -> Result<u32, GpStoreError> {
        let start = *self.sectors.get(sector).ok_or(GpStoreError::Hardware)?;
        offset_address(start, slot.checked_mul(GP_PROXY_JOURNAL_SLOT_SIZE).ok_or(GpStoreError::Hardware)?)
    }

    /// Whether the flash at `address` reads back as `expected`.
    fn verify(&mut self, address: u32, expected: &[u8]) -> Result<(), GpStoreError> {
        let mut chunk = [0_u8; VERIFY_CHUNK];
        for (index, part) in expected.chunks(VERIFY_CHUNK).enumerate() {
            let at = offset_address(address, index.saturating_mul(VERIFY_CHUNK))?;
            let window = chunk.get_mut(..part.len()).ok_or(GpStoreError::Hardware)?;
            self.storage.read(at, window).map_err(|_flash| GpStoreError::Hardware)?;
            if window != part {
                return Err(GpStoreError::Hardware);
            }
        }
        Ok(())
    }

    /// Append one counter record for the entry index `index` at
    /// `base.append`, verified by read-back. `Ok(false)`: the unit is not
    /// erased, write a full record instead.
    fn write_counter_record(
        &mut self,
        base: &Base,
        index: u8,
        tag: u32,
        (counter, exact): (u32, bool),
    ) -> Result<bool, GpStoreError> {
        let start = *self.sectors.get(usize::from(base.sector)).ok_or(GpStoreError::Hardware)?;
        let address = offset_address(start, usize::from(base.append))?;
        let mut unit = [0_u8; GP_COUNTER_RECORD_SIZE];
        self.storage.read(address, &mut unit).map_err(|_flash| GpStoreError::Hardware)?;
        if unit.iter().any(|byte| *byte != 0xFF) {
            return Ok(false);
        }
        unit[0..4].copy_from_slice(&COUNTER_MAGIC);
        unit[4] = COUNTER_VERSION;
        unit[5] = index;
        unit[COUNTER_FLAGS_OFFSET] = if exact { COUNTER_FLAG_EXACT } else { 0 };
        unit[7] = 0;
        unit[8..12].copy_from_slice(&base.generation.to_le_bytes());
        unit[12..16].copy_from_slice(&tag.to_le_bytes());
        unit[16..20].copy_from_slice(&counter.to_le_bytes());
        let crc = crc32(&unit[..COUNTER_CRC_OFFSET]);
        unit[COUNTER_CRC_OFFSET..COUNTER_COMMIT_OFFSET].copy_from_slice(&crc.to_le_bytes());
        self.storage.write(address, &unit[..COUNTER_COMMIT_OFFSET]).map_err(|_flash| GpStoreError::Hardware)?;
        unit[COUNTER_COMMIT_OFFSET..COUNTER_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, COUNTER_COMMIT_OFFSET)?,
                &unit[COUNTER_COMMIT_OFFSET..COUNTER_COMMIT_OFFSET + 4],
            )
            .map_err(|_flash| GpStoreError::Hardware)?;
        let mut check = [0_u8; GP_COUNTER_RECORD_SIZE];
        self.storage.read(address, &mut check).map_err(|_flash| GpStoreError::Hardware)?;
        if check != unit {
            return Err(GpStoreError::Hardware);
        }
        Ok(true)
    }

    /// Write one record of a pair (full-record layout; `kind` is the magic
    /// and byte 7), commit marker last, verified by read-back. `tail`
    /// follows the payload inside the CRC-covered record (a sink record's
    /// translation section); the header length counts the payload only.
    fn write_pair_record(
        &mut self,
        sector: usize,
        slot: usize,
        (magic, flags): ([u8; 4], u8),
        generation: u32,
        extended_pan_id: IeeeAddress,
        (payload, tail): (&[u8], &[u8]),
    ) -> Result<(), GpStoreError> {
        let mut record = [0xFF_u8; GP_PROXY_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&magic);
        record[4] = RECORD_VERSION;
        record[5..7].copy_from_slice(&narrow::<u16>(payload.len())?.to_le_bytes());
        record[7] = flags;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        record[RECORD_EPID_OFFSET..RECORD_EPID_OFFSET + 8].copy_from_slice(&extended_pan_id);
        let (payload_area, tail_area) = record[RECORD_PAYLOAD_OFFSET..RECORD_CRC_OFFSET]
            .split_at_mut_checked(payload.len())
            .ok_or(GpStoreError::Corrupt)?;
        payload_area.copy_from_slice(payload);
        tail_area.get_mut(..tail.len()).ok_or(GpStoreError::Corrupt)?.copy_from_slice(tail);
        let crc = crc32(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        let address = self.slot_address(sector, slot)?;
        self.storage.write(address, &record[..RECORD_COMMIT_OFFSET]).map_err(|_flash| GpStoreError::Hardware)?;
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        self.storage
            .write(
                offset_address(address, RECORD_COMMIT_OFFSET)?,
                &record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4],
            )
            .map_err(|_flash| GpStoreError::Hardware)?;
        self.verify(address, &record)
    }

    /// A full Proxy Table record on its own (no sink record before it).
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        snapshot: &PersistentGpProxyTable,
    ) -> Result<(), GpStoreError> {
        let epid = snapshot.extended_pan_id;
        self.write_pair_record(sector, slot, (RECORD_MAGIC, 0), generation, epid, (snapshot.payload(), &[]))
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> GpProxyStore for GpProxyJournal<S, SECTOR_SIZE> {
    #[inline]
    fn load_into(&mut self, snapshot: &mut PersistentGpProxyTable) -> Result<bool, GpStoreError> {
        self.scan(Some(snapshot))
    }

    #[inline]
    fn store(&mut self, snapshot: &PersistentGpProxyTable) -> Result<(), GpStoreError> {
        let result = self.commit(snapshot);
        if result.is_err() {
            // Rescan before the next attempt instead of trusting the cache.
            self.scanned = false;
            self.current = None;
        }
        result
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the device's services live in one module each (event loop, persistence, Green Power, host passthrough)"
)]
impl<M: MacDriver, R: DeviceRole> ZigbeeDevice<M, R> {
    /// Clear both the live and the durable Proxy Table.
    ///
    /// # Errors
    ///
    /// A [`GpStoreError`] if the empty snapshot could not be stored.
    #[inline]
    pub fn clear_persisted_gp_proxy_table<S>(&mut self, store: &mut S) -> Result<(), GpStoreError>
    where
        S: GpProxyStore + ?Sized,
    {
        self.green_power.clear();
        store.store(&PersistentGpProxyTable::empty([0; 8]))?;
        self.gp_take_dirty();
        Ok(())
    }

    /// Restore the Proxy Table (and, with `green-power-sink`, the Sink Table)
    /// for the joined network and re-establish the GPEP group membership they
    /// require. Returns the number of restored entries of both tables.
    ///
    /// Call once after the device restored its network state. An empty or
    /// missing snapshot leaves an empty table. A non-empty snapshot from
    /// another extended PAN ID is rejected with
    /// [`GpStoreError::ForeignNetwork`]; the caller then clears it with
    /// [`clear_persisted_gp_proxy_table`](Self::clear_persisted_gp_proxy_table).
    ///
    /// # Errors
    ///
    /// [`GpStoreError::ForeignNetwork`] as above, [`GpStoreError::Corrupt`]
    /// for an undecodable snapshot, [`GpStoreError::Full`] if it does not fit
    /// the live tables, or the store's error.
    #[inline]
    pub fn restore_gp_proxy_table<S>(&mut self, store: &mut S) -> Result<usize, GpStoreError>
    where
        S: GpProxyStore + ?Sized,
    {
        let mut snapshot = PersistentGpProxyTable::default();
        self.green_power.clear();
        if !store.load_into(&mut snapshot)? || snapshot.is_empty() {
            self.gp_take_dirty();
            return Ok(0);
        }
        let extended_pan_id = self.bdb.zdo().nwk().nib().extended_pan_id;
        if snapshot.extended_pan_id() != extended_pan_id {
            self.gp_take_dirty();
            return Err(GpStoreError::ForeignNetwork);
        }
        let mut restored = 0_usize;
        for entry in snapshot.entries() {
            self.gp_proxy_mut().restore(entry?).map_err(|_full| GpStoreError::Full)?;
            restored = restored.saturating_add(1);
        }
        #[cfg(feature = "green-power-sink")]
        for entry in snapshot.sink_entries() {
            self.gp_sink_mut().restore(entry?).map_err(|_full| GpStoreError::Full)?;
            restored = restored.saturating_add(1);
        }
        #[cfg(feature = "green-power-translation-table")]
        snapshot.restore_translations(self.gp_sink_mut())?;
        self.gp_restore_groups();
        self.gp_take_dirty();
        Ok(restored)
    }

    /// Persist the Proxy Table when the proxy reported a change.
    ///
    /// Returns `Ok(true)` when a snapshot was written. A failed write keeps
    /// the table dirty so the next call retries it.
    ///
    /// # Errors
    ///
    /// A [`GpStoreError`] if the live tables could not be encoded or the
    /// snapshot could not be stored.
    #[inline]
    pub fn save_gp_proxy_table_if_dirty<S>(&mut self, store: &mut S) -> Result<bool, GpStoreError>
    where
        S: GpProxyStore + ?Sized,
    {
        if !self.gp_take_dirty() {
            return Ok(false);
        }
        let extended_pan_id = self.bdb.zdo().nwk().nib().extended_pan_id;
        #[cfg(not(feature = "green-power-sink"))]
        let result = PersistentGpProxyTable::capture(extended_pan_id, self.gp_proxy().entries())
            .and_then(|snapshot| store.store(&snapshot));
        #[cfg(all(feature = "green-power-sink", not(feature = "green-power-translation-table")))]
        let result = PersistentGpProxyTable::capture(extended_pan_id, self.gp_proxy().entries())
            .and_then(|snapshot| snapshot.with_sink(self.gp_sink().entries()))
            .and_then(|snapshot| store.store(&snapshot));
        #[cfg(feature = "green-power-translation-table")]
        let result = PersistentGpProxyTable::capture(extended_pan_id, self.gp_proxy().entries())
            .and_then(|snapshot| snapshot.with_sink(self.gp_sink().entries()))
            .and_then(|mut snapshot| {
                snapshot.set_translations(self.gp_sink())?;
                store.store(&snapshot)
            });
        if result.is_err() {
            self.gp_mark_dirty();
        }
        result.map(|()| true)
    }
}

/// Bit `index` of an exact-counter mask (none past its width).
fn bit(index: usize) -> u32 { u32::try_from(index).ok().and_then(|shift| 1_u32.checked_shl(shift)).unwrap_or(0) }

/// Whether bit `index` of `bits` is set.
fn bit_set(bits: u32, index: usize) -> bool { bits & bit(index) != 0 }

/// Decode the entry at `at` of a payload: a length byte and an encoding
/// `decode` reads whole. Returns it and the offset of the next entry.
fn decode_at<T>(payload: &[u8], at: usize, decode: Decode<T>) -> Result<(T, usize), GpStoreError> {
    let (length, rest) = payload.get(at..).and_then(<[u8]>::split_first).ok_or(GpStoreError::Corrupt)?;
    let len = usize::from(*length);
    let bytes = rest.get(..len).ok_or(GpStoreError::Corrupt)?;
    let (entry, used) = decode(bytes).map_err(|_decode| GpStoreError::Corrupt)?;
    if used != len {
        return Err(GpStoreError::Corrupt);
    }
    Ok((entry, skip(at, len).ok_or(GpStoreError::Corrupt)?))
}

/// Decode the entries of a non-empty encoded payload with `decode`; after
/// the declared count, trailing bytes yield [`GpStoreError::Corrupt`]. The
/// iterator ends after the first error.
fn decode_entries<T>(payload: &[u8], decode: Decode<T>) -> impl Iterator<Item = Result<T, GpStoreError>> {
    let mut at = 1_usize;
    let mut left = payload.first().map_or(0, |count| usize::from(*count));
    let mut failed = false;
    iter::from_fn(move || {
        if failed {
            return None;
        }
        let Some(remaining) = left.checked_sub(1) else {
            failed = at != payload.len();
            return failed.then_some(Err(GpStoreError::Corrupt));
        };
        left = remaining;
        match decode_at(payload, at, decode) {
            Ok((entry, next)) => {
                at = next;
                Some(Ok(entry))
            },
            Err(error) => {
                failed = true;
                Some(Err(error))
            },
        }
    })
}

/// Encode `entries` into `payload`: their count, then every entry as a
/// length byte and the encoding `encode` writes into at most `max_len`
/// bytes. Returns the payload length and the entries' exact-counter bits
/// (`exact`).
fn encode_entries<T>(
    payload: &mut [u8],
    entries: &[T],
    (encode, max_len): (Encode<T>, usize),
    exact: fn(&T) -> bool,
) -> Result<(usize, u32), GpStoreError> {
    let count = payload.first_mut().ok_or(GpStoreError::Corrupt)?;
    *count = u8::try_from(entries.len()).map_err(|_overflow| GpStoreError::Full)?;
    let mut at = 1_usize;
    let mut bits = 0_u32;
    for (index, entry) in entries.iter().enumerate() {
        let (length, rest) = payload.get_mut(at..).and_then(<[u8]>::split_first_mut).ok_or(GpStoreError::Corrupt)?;
        let used = encode(entry, rest.get_mut(..max_len).ok_or(GpStoreError::Corrupt)?)
            .map_err(|_encode| GpStoreError::Corrupt)?;
        *length = u8::try_from(used).map_err(|_overflow| GpStoreError::Corrupt)?;
        bits = set_bit(bits, index, exact(entry));
        at = skip(at, used).ok_or(GpStoreError::Corrupt)?;
    }
    Ok((at, bits))
}

/// The little-endian `u32` at `at` of `bytes`.
fn le_u32(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..)?.first_chunk::<4>().map(|word| u32::from_le_bytes(*word))
}

/// `value` in a narrower record field.
fn narrow<T>(value: usize) -> Result<T, GpStoreError>
where
    T: TryFrom<usize>,
{
    T::try_from(value).map_err(|_overflow| GpStoreError::Hardware)
}

/// Flash address `offset` bytes after `start`.
fn offset_address(start: u32, offset: usize) -> Result<u32, GpStoreError> {
    u32::try_from(offset).ok().and_then(|delta| start.checked_add(delta)).ok_or(GpStoreError::Hardware)
}

/// Write each entry's effective frame counter into its field of `payload`.
fn overlay_counters(payload: &mut [u8], layout: &EntryLayout, counters: &[u32]) {
    for (counter_at, counter) in layout.counter_at.iter().take(layout.entries).zip(counters) {
        if *counter_at != 0
            && let Some(field) = payload.get_mut(usize::from(*counter_at)..).and_then(<[u8]>::first_chunk_mut::<4>)
        {
            *field = counter.to_le_bytes();
        }
    }
}

/// The `len`-byte payload of a full record.
fn record_payload(record: &[u8; GP_PROXY_JOURNAL_SLOT_SIZE], len: usize) -> Option<&[u8]> {
    record.get(RECORD_PAYLOAD_OFFSET..)?.get(..len)
}

/// `bits` with bit `index` set to `value`.
fn set_bit(bits: u32, index: usize, value: bool) -> u32 { if value { bits | bit(index) } else { bits & !bit(index) } }

/// Byte 7 of a snapshot's sink record: without the translation table, no
/// translation section follows the Sink Table payload.
#[cfg(all(feature = "green-power-sink", not(feature = "green-power-translation-table")))]
const fn sink_record_flags(_: &PersistentGpProxyTable) -> u8 { 0 }

/// Byte 7 of a snapshot's sink record.
#[cfg(feature = "green-power-translation-table")]
fn sink_record_flags(snapshot: &PersistentGpProxyTable) -> u8 {
    if sink_record_tail(snapshot).is_empty() { 0 } else { SINK_RECORD_HAS_TRANSLATIONS }
}

/// The translation section written after a snapshot's Sink Table payload.
#[cfg(all(feature = "green-power-sink", not(feature = "green-power-translation-table")))]
const fn sink_record_tail(_: &PersistentGpProxyTable) -> &[u8] { &[] }

/// The translation section written after a snapshot's Sink Table payload.
#[cfg(feature = "green-power-translation-table")]
fn sink_record_tail(snapshot: &PersistentGpProxyTable) -> &[u8] { snapshot.translation_tail() }

/// Offset of the entry after the one at `at` with a `len`-byte encoding.
fn skip(at: usize, len: usize) -> Option<usize> { at.checked_add(1)?.checked_add(len) }

/// Validate an encoded payload of at most `max_len` bytes and `max_entries`
/// entries, each decoded by `decode`, in place.
fn validate_entries<T>(
    payload: &[u8],
    (max_len, max_entries): (usize, usize),
    decode: Decode<T>,
) -> Result<(), GpStoreError> {
    if payload.is_empty() || payload.len() > max_len {
        return Err(GpStoreError::Corrupt);
    }
    let count = decode_entries(payload, decode)
        .try_fold(0_usize, |decoded, entry| entry.map(|_ok| decoded.saturating_add(1)))?;
    if payload.first().map(|declared| usize::from(*declared)) != Some(count) || count > max_entries {
        return Err(GpStoreError::Corrupt);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    #[cfg(feature = "green-power-sink")]
    mod sink {
        use super::*;

        fn sink_entry(src_id: u32, counter: u32) -> SinkEntry {
            let mut entry = SinkEntry::new(GpdId::SrcId(src_id));
            entry.security_level = SecurityLevel::Encrypted;
            entry.key_type = KeyType::IndividualKey;
            entry.key = Some([0x5A; 16]);
            entry.frame_counter = counter;
            entry.device_id = 0x02;
            entry
        }

        fn combo(proxy: &[ProxyEntry], sink: &[SinkEntry]) -> Result<PersistentGpProxyTable, GpStoreError> {
            capture(proxy)?.with_sink(sink)
        }

        fn sink_counters(snapshot: &PersistentGpProxyTable) -> heapless::Vec<Result<u32, GpStoreError>, 8> {
            snapshot.sink_entries().map(|stored| stored.map(|decoded| decoded.frame_counter)).collect()
        }

        /// Sink entries carry their own exact flags (bit 7 index records).
        #[test]
        fn sink_exact_counter_flags_round_trip() {
            let mut journal = assert_some!(open(MockFlash::new()));
            let switch = sink_entry(2, 20).with_counter_exact(true);
            assert_ok!(journal.store(&assert_ok!(combo(&[entry(1, 10)], &[switch.clone(), sink_entry(3, 30)]))));
            journal = assert_some!(reopen(journal));
            let loaded = assert_some!(load(&mut journal));
            let flags: heapless::Vec<Result<bool, GpStoreError>, 8> =
                loaded.sink_entries().map(|stored| stored.map(|decoded| decoded.counter_exact())).collect();
            assert_eq!(flags, [Ok(true), Ok(false)]);
            assert_eq!(exact_bits(&loaded), [Ok(false)]);
            // A press: one sink counter record, still exact.
            let mut pressed = switch;
            pressed.frame_counter = 21;
            assert_ok!(journal.store(&assert_ok!(combo(&[entry(1, 10)], &[pressed, sink_entry(3, 30)]))));
            journal = assert_some!(reopen(journal));
            let reloaded = assert_some!(load(&mut journal));
            assert_eq!(sink_counters(&reloaded), [Ok(21), Ok(30)]);
            assert!(assert_ok!(assert_some!(reloaded.sink_entries().next())).counter_exact());
        }

        #[test]
        fn sink_snapshot_round_trips_and_counts_as_content() {
            let snapshot = assert_ok!(combo(&[], &[sink_entry(1, 7), sink_entry(2, 9)]));
            assert!(!snapshot.is_empty());
            assert_eq!(snapshot.len(), 0);
            assert_eq!(snapshot.sink_len(), 2);
            assert_eq!(sink_counters(&snapshot), [Ok(7), Ok(9)]);
            assert!(PersistentGpProxyTable::default().is_empty());
            let full: heapless::Vec<SinkEntry, GP_SINK_TABLE_ENTRIES> = (1_u32..)
                .take(GP_SINK_TABLE_ENTRIES)
                .map(|src_id| sink_entry(src_id, src_id.saturating_sub(1)))
                .collect();
            let over: heapless::Vec<SinkEntry, { GP_SINK_TABLE_ENTRIES + 1 }> =
                full.iter().cloned().chain([sink_entry(0x99, 9)]).collect();
            assert_eq!(combo(&[], &over).err(), Some(GpStoreError::Full));
            assert_ok!(combo(&[], &full));
        }

        /// Pair layout: sink record then the Proxy Table record of the same
        /// generation; load restores both; a legacy journal loads with an
        /// empty Sink Table and the next sink commit writes the pair.
        #[test]
        fn journal_keeps_proxy_and_sink_tables() {
            let legacy = assert_ok!(capture(&[entry(1, 10)]));
            let mut flash = MockFlash::new();
            flash.data[..SLOT].copy_from_slice(&assert_some!(legacy_record(4, &legacy)));
            let mut journal = assert_some!(open(flash));
            let loaded = assert_some!(load(&mut journal));
            assert_eq!(loaded.payload(), legacy.payload());
            assert_eq!(loaded.sink_len(), 0);

            let both = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20)]));
            assert_ok!(journal.store(&both));
            let data = &journal.storage.data;
            assert_eq!(data[1024..1028], *b"ZBGS");
            assert_eq!(data[2048..2052], *b"ZBGP");
            assert_eq!(data[1024 + 8..1024 + 12], 5_u32.to_le_bytes());
            assert_eq!(data[2048 + 8..2048 + 12], 5_u32.to_le_bytes());
            journal = assert_some!(reopen(journal));
            assert_eq!(load(&mut journal), Some(both));

            // A sink counter change is a compact record with the sink bit.
            let moved = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 84)]));
            assert_ok!(journal.store(&moved));
            assert_eq!(magic(&journal.storage.data, 3 * SLOT), Some(*b"ZBGC"));
            assert_eq!(journal.storage.data[3 * SLOT + 5], 0x80);
            assert_eq!(journal.storage.erases, 0);
            journal = assert_some!(reopen(journal));
            let reloaded = assert_some!(load(&mut journal));
            assert_eq!(sink_counters(&reloaded), [Ok(84)]);
            assert_eq!(counters(&reloaded), [Ok(10)]);
            // Unchanged: nothing written.
            let before = journal.storage.data;
            assert_ok!(journal.store(&moved));
            assert_eq!(journal.storage.data, before);
        }

        #[test]
        fn torn_pair_keeps_the_previous_tables() {
            let first = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20)]));
            let mut journal = assert_some!(open(MockFlash::new()));
            assert_ok!(journal.store(&first));
            // Power fails after the sink record, before the proxy record.
            let next = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20), sink_entry(3, 1)]));
            journal.storage.programs_left = Some(2);
            assert_eq!(journal.store(&next), Err(GpStoreError::Hardware));
            journal.storage.programs_left = None;
            journal = assert_some!(reopen(journal));
            assert_eq!(load(&mut journal), Some(first));
            // The retry pairs records of the same (reused) generation.
            assert_ok!(journal.store(&next));
            journal = assert_some!(reopen(journal));
            assert_eq!(load(&mut journal), Some(next));
        }

        #[test]
        fn pairs_roll_over_and_an_emptied_sink_table_drops_its_record() {
            let mut journal = assert_some!(open(MockFlash::new()));
            let mut last = PersistentGpProxyTable::default();
            for radius in 0..6_u8 {
                last = assert_ok!(combo(&[entry_radius(1, 10, radius)], &[sink_entry(2, 20)]));
                assert_ok!(journal.store(&last));
            }
            assert!(journal.storage.erases >= 2);
            journal = assert_some!(reopen(journal));
            assert_eq!(load(&mut journal), Some(last));
            // Removing every sink entry writes a lone Proxy Table record;
            // the older sink record before it is not paired.
            let proxy_only = assert_ok!(capture(&[entry_radius(1, 10, 9)]));
            assert_ok!(journal.store(&proxy_only));
            journal = assert_some!(reopen(journal));
            let loaded = assert_some!(load(&mut journal));
            assert_eq!(loaded.payload(), proxy_only.payload());
            assert_eq!(loaded.sink_len(), 0);
        }

        /// A sink record left by an interrupted pair is not paired with the
        /// next (proxy-only) record, which reuses its generation.
        #[test]
        fn orphan_sink_record_is_not_resurrected() {
            let first = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20)]));
            let mut journal = assert_some!(open(MockFlash::new()));
            assert_ok!(journal.store(&first));
            journal.storage.programs_left = Some(2);
            let attempted = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20), sink_entry(3, 1)]));
            assert_eq!(journal.store(&attempted), Err(GpStoreError::Hardware));
            journal.storage.programs_left = None;
            let proxy_only = assert_ok!(capture(&[entry(1, 10)]));
            assert_ok!(journal.store(&proxy_only));
            // The orphan (generation 1) sits right before the new record
            // (generation 1).
            assert_eq!(journal.storage.data[2048..2052], *b"ZBGS");
            assert_eq!(journal.storage.data[3072..3076], *b"ZBGP");
            journal = assert_some!(reopen(journal));
            let loaded = assert_some!(load(&mut journal));
            assert_eq!(loaded.payload(), proxy_only.payload());
            assert_eq!(loaded.sink_len(), 0);
        }

        #[test]
        fn sink_record_of_another_generation_is_not_paired() {
            let both = assert_ok!(combo(&[entry(1, 10)], &[sink_entry(2, 20)]));
            let mut journal = assert_some!(open(MockFlash::new()));
            assert_ok!(journal.store(&both));
            // Corrupt the sink record's CRC: the proxy record still loads.
            journal.storage.data[100] ^= 1;
            journal = assert_some!(reopen(journal));
            let loaded = assert_some!(load(&mut journal));
            assert_eq!(loaded.payload(), both.payload());
            assert_eq!(loaded.sink_len(), 0);
        }
    }

    use super::*;
    use embedded_storage::nor_flash::{ErrorType, NorFlashError, NorFlashErrorKind, ReadNorFlash};
    use zigbee_gp::types::{GpdId, KeyType, SecurityLevel};

    const EPID: IeeeAddress = [0x33; 8];
    const SECTOR: usize = GP_PROXY_JOURNAL_SECTOR_SIZE;
    const SLOT: usize = GP_PROXY_JOURNAL_SLOT_SIZE;
    const SLOTS: usize = SECTOR.div_euclid(SLOT);

    #[derive(Debug)]
    pub struct FlashError;

    pub struct MockFlash {
        data:          [u8; 2 * SECTOR],
        erases:        usize,
        /// Successful program operations left before every write fails.
        programs_left: Option<usize>,
    }

    impl NorFlashError for FlashError {
        fn kind(&self) -> NorFlashErrorKind { NorFlashErrorKind::Other }
    }

    impl MockFlash {
        pub(crate) const fn new() -> Self { Self { data: [0xFF; 2 * SECTOR], erases: 0, programs_left: None } }
    }

    impl ErrorType for MockFlash {
        type Error = FlashError;
    }

    impl ReadNorFlash for MockFlash {
        const READ_SIZE: usize = 1;

        fn capacity(&self) -> usize { self.data.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), FlashError> {
            let start = usize::try_from(offset).map_err(|_overflow| FlashError)?;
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
            let start = usize::try_from(from).map_err(|_overflow| FlashError)?;
            let end = usize::try_from(to).map_err(|_overflow| FlashError)?;
            self.data.get_mut(start..end).ok_or(FlashError)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), FlashError> {
            if let Some(left) = self.programs_left.as_mut() {
                *left = left.checked_sub(1).ok_or(FlashError)?;
            }
            let start = usize::try_from(offset).map_err(|_overflow| FlashError)?;
            let end = start.checked_add(bytes.len()).ok_or(FlashError)?;
            let target = self.data.get_mut(start..end).ok_or(FlashError)?;
            for (cell, byte) in target.iter_mut().zip(bytes) {
                // NOR programming only clears bits.
                *cell &= *byte;
            }
            Ok(())
        }
    }

    fn entry(src_id: u32, counter: u32) -> ProxyEntry {
        let mut entry = ProxyEntry::new(GpdId::SrcId(src_id));
        entry.derived_group = true;
        entry.security_level = SecurityLevel::Encrypted;
        entry.key_type = KeyType::IndividualKey;
        entry.key = Some([0xA5; 16]);
        entry.frame_counter = counter;
        entry.groupcast_radius = 0xFF;
        entry
    }

    /// `entry` with a structural (non-counter) difference.
    fn entry_radius(src_id: u32, counter: u32, radius: u8) -> ProxyEntry {
        let mut entry = entry(src_id, counter);
        entry.groupcast_radius = radius;
        entry
    }

    fn exact_entry(src_id: u32, counter: u32) -> ProxyEntry { entry(src_id, counter).with_counter_exact(true) }

    fn capture(entries: &[ProxyEntry]) -> Result<PersistentGpProxyTable, GpStoreError> {
        PersistentGpProxyTable::capture(EPID, entries)
    }

    /// Store a snapshot of `entries`.
    fn store(journal: &mut GpProxyJournal<MockFlash>, entries: &[ProxyEntry]) -> Result<(), GpStoreError> {
        journal.store(&capture(entries)?)
    }

    /// A journal over both sectors of `flash`.
    fn open(flash: MockFlash) -> Option<GpProxyJournal<MockFlash>> {
        Some(GpProxyJournal::new(flash, 0, u32::try_from(SECTOR).ok()?))
    }

    /// A fresh journal over the flash of `journal`, as after a reboot.
    fn reopen(journal: GpProxyJournal<MockFlash>) -> Option<GpProxyJournal<MockFlash>> { open(journal.into_storage()) }

    /// The stored snapshot; `None` when nothing is stored or it could not be
    /// read.
    fn load(journal: &mut GpProxyJournal<MockFlash>) -> Option<PersistentGpProxyTable> {
        let mut snapshot = PersistentGpProxyTable::default();
        journal.load_into(&mut snapshot).ok()?.then_some(snapshot)
    }

    fn counters(snapshot: &PersistentGpProxyTable) -> heapless::Vec<Result<u32, GpStoreError>, 8> {
        snapshot.entries().map(|stored| stored.map(|decoded| decoded.frame_counter)).collect()
    }

    fn exact_bits(snapshot: &PersistentGpProxyTable) -> heapless::Vec<Result<bool, GpStoreError>, 8> {
        snapshot.entries().map(|stored| stored.map(|decoded| decoded.counter_exact())).collect()
    }

    /// The four bytes at `at` of `data`.
    fn magic(data: &[u8], at: usize) -> Option<[u8; 4]> { data.get(at..)?.first_chunk().copied() }

    /// Whether `range` of `data` is erased.
    fn erased(data: &[u8], range: Range<usize>) -> bool {
        data.get(range).is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0xFF))
    }

    /// Byte offset of counter record `n` after a full record in slot 0.
    fn unit(n: usize) -> usize { n.saturating_mul(GP_COUNTER_RECORD_SIZE).saturating_add(SLOT) }

    /// A full record exactly as the original (counter-record-less) journal
    /// wrote it, built from the format description rather than the code.
    fn legacy_record(generation: u32, snapshot: &PersistentGpProxyTable) -> Option<[u8; 1024]> {
        let payload = snapshot.payload();
        let mut record = [0xFF_u8; 1024];
        record[0..4].copy_from_slice(b"ZBGP");
        record[4] = 1;
        record[5..7].copy_from_slice(&u16::try_from(payload.len()).ok()?.to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        record[12..20].copy_from_slice(&snapshot.extended_pan_id());
        record.get_mut(20..)?.get_mut(..payload.len())?.copy_from_slice(payload);
        let crc = crc32(&record[..1012]);
        record[1012..1016].copy_from_slice(&crc.to_le_bytes());
        record[1016..1020].copy_from_slice(b"CMIT");
        Some(record)
    }

    /// The exact-counter flag survives a full record (re-asserted by a
    /// counter record right after it), counter records and a reboot; a
    /// flag-only change is a counter record, not a full record.
    #[test]
    fn exact_counter_flags_round_trip_through_the_journal() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let first = assert_ok!(capture(&[exact_entry(1, 10), entry(2, 20)]));
        assert_eq!(first.exact_counters(), 0b01);
        assert_ok!(journal.store(&first));
        // Full record in slot 0, then one re-assert counter record.
        assert_eq!(magic(&journal.storage.data, SLOT), Some(*b"ZBGC"));
        assert_eq!(journal.storage.data[SLOT + COUNTER_FLAGS_OFFSET], COUNTER_FLAG_EXACT);
        assert!(erased(&journal.storage.data, SLOT + GP_COUNTER_RECORD_SIZE..2 * SLOT));
        journal = assert_some!(reopen(journal));
        let loaded = assert_some!(load(&mut journal));
        assert_eq!(exact_bits(&loaded), [Ok(true), Ok(false)]);
        assert_eq!(counters(&loaded), [Ok(10), Ok(20)]);

        // The switch is pressed (exact, counter record); the sensor leaves
        // nothing to write; then the switch falls back to batched: a
        // flag-only change is one more counter record.
        assert_ok!(store(&mut journal, &[exact_entry(1, 11), entry(2, 20)]));
        assert_ok!(store(&mut journal, &[entry(1, 11), entry(2, 20)]));
        assert_eq!(magic(&journal.storage.data, SLOT + 2 * GP_COUNTER_RECORD_SIZE), Some(*b"ZBGC"));
        assert_eq!(journal.storage.data[SLOT + 2 * GP_COUNTER_RECORD_SIZE + COUNTER_FLAGS_OFFSET], 0);
        assert_eq!(journal.storage.erases, 1);
        journal = assert_some!(reopen(journal));
        let reloaded = assert_some!(load(&mut journal));
        assert_eq!(exact_bits(&reloaded), [Ok(false), Ok(false)]);
        assert_eq!(counters(&reloaded), [Ok(11), Ok(20)]);
        // Unchanged: nothing written.
        let before = journal.storage.data;
        assert_ok!(store(&mut journal, &[entry(1, 11), entry(2, 20)]));
        assert_eq!(journal.storage.data, before);
    }

    /// A journal without exact flags (the original format), and a torn
    /// re-assert record after a full record, both restore batched, which
    /// is always safe.
    #[test]
    fn missing_or_torn_exact_flags_restore_batched() {
        let legacy = assert_ok!(capture(&[entry(1, 10)]));
        let mut flash = MockFlash::new();
        flash.data[..SLOT].copy_from_slice(&assert_some!(legacy_record(4, &legacy)));
        let mut journal = assert_some!(open(flash));
        assert_eq!(exact_bits(&assert_some!(load(&mut journal))), [Ok(false)]);

        // Power fails after the full record's commit, before the re-assert
        // record's commit marker.
        journal = assert_some!(open(MockFlash::new()));
        // Erase, then: full record body + commit, re-assert body only.
        journal.storage.programs_left = Some(3);
        assert_eq!(store(&mut journal, &[exact_entry(1, 10)]), Err(GpStoreError::Hardware));
        journal.storage.programs_left = None;
        journal = assert_some!(reopen(journal));
        let loaded = assert_some!(load(&mut journal));
        assert_eq!(counters(&loaded), [Ok(10)]);
        assert_eq!(exact_bits(&loaded), [Ok(false)]);
    }

    /// A full record never lands in a sector's last slot while an exact
    /// flag must follow it: the journal rolls over instead.
    #[test]
    fn full_record_leaves_room_for_the_exact_flags() {
        let mut journal = assert_some!(open(MockFlash::new()));
        // Fill slots 0..=2 with structural changes of a batched table.
        for radius in 0..3 {
            assert_ok!(store(&mut journal, &[entry_radius(1, 10, radius)]));
        }
        assert_eq!(assert_some!(journal.current).slot, 2);
        // Slot 3 is the last one: an exact entry rolls over to sector 1.
        assert_ok!(store(&mut journal, &[exact_entry(1, 10)]));
        let mut changed = exact_entry(1, 10);
        changed.groupcast_radius = 9;
        assert_ok!(store(&mut journal, &[changed]));
        let base = assert_some!(journal.current);
        assert_eq!(base.sector, 1);
        assert_eq!(base.exact, 0b1);
        journal = assert_some!(reopen(journal));
        assert_eq!(exact_bits(&assert_some!(load(&mut journal))), [Ok(true)]);
    }

    #[test]
    fn snapshot_round_trips_every_entry() {
        let entries = [entry(0x1111_1111, 7), entry(0x2222_2222, 9)];
        let snapshot = assert_ok!(PersistentGpProxyTable::capture(EPID, &entries));
        let parsed = assert_ok!(PersistentGpProxyTable::from_parts(EPID, snapshot.payload()));
        assert_eq!(parsed.len(), 2);
        let decoded: heapless::Vec<ProxyEntry, 2> = assert_ok!(parsed.entries().collect::<Result<_, _>>());
        assert_eq!(assert_some!(decoded.first()).gpd_id, GpdId::SrcId(0x1111_1111));
        let second = assert_some!(decoded.get(1));
        assert_eq!(second.key, Some([0xA5; 16]));
        assert_eq!(second.frame_counter, 9);
    }

    #[test]
    fn maximal_table_fits_one_slot() {
        let entries: heapless::Vec<ProxyEntry, GP_PROXY_TABLE_ENTRIES> =
            (0_u32..).take(GP_PROXY_TABLE_ENTRIES).map(|index| entry(index.saturating_add(0x1000), index)).collect();
        let snapshot = assert_ok!(PersistentGpProxyTable::capture(EPID, &entries));
        assert_eq!(snapshot.len(), GP_PROXY_TABLE_ENTRIES);
        let mut journal = assert_some!(open(MockFlash::new()));
        assert_ok!(journal.store(&snapshot));
        assert_eq!(load(&mut journal), Some(snapshot));
    }

    #[test]
    fn malformed_payload_is_rejected() {
        let snapshot = assert_ok!(PersistentGpProxyTable::capture(EPID, &[entry(1, 1)]));
        let mut bytes = [0_u8; MAX_ENCODED_GP_PROXY_TABLE_LEN];
        let len = snapshot.payload().len();
        assert_some!(bytes.get_mut(..len)).copy_from_slice(snapshot.payload());
        // Count claims a second entry that is not there.
        bytes[0] = 2;
        assert_eq!(
            PersistentGpProxyTable::from_parts(EPID, assert_some!(bytes.get(..len))),
            Err(GpStoreError::Corrupt)
        );
        // Trailing garbage after the declared entries.
        bytes[0] = 1;
        assert_eq!(
            PersistentGpProxyTable::from_parts(EPID, assert_some!(bytes.get(..=len))),
            Err(GpStoreError::Corrupt)
        );
        // Entry length byte disagreeing with the entry encoding.
        bytes[1] = bytes[1].wrapping_sub(1);
        assert_eq!(
            PersistentGpProxyTable::from_parts(EPID, assert_some!(bytes.get(..len))),
            Err(GpStoreError::Corrupt)
        );
    }

    #[test]
    fn erased_flash_loads_nothing() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let mut snapshot = PersistentGpProxyTable::default();
        assert_eq!(journal.load_into(&mut snapshot), Ok(false));
    }

    #[test]
    fn newest_generation_wins_across_rollover() {
        const STORES: usize = 2 * SLOTS + 3;
        let mut journal = assert_some!(open(MockFlash::new()));
        let mut last = 0_u32;
        for radius in (0_u8..).take(STORES) {
            // A structural change each time: one full record per store.
            last = u32::from(radius);
            assert_ok!(store(&mut journal, &[entry_radius(1, last, radius)]));
        }
        // A fresh journal over the same flash finds the newest record.
        assert!(journal.storage.erases >= 2);
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(last)]);
    }

    #[test]
    fn interrupted_write_keeps_previous_snapshot() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let first = assert_ok!(capture(&[entry(1, 5)]));
        assert_ok!(journal.store(&first));
        journal = assert_some!(reopen(journal));
        // The body is programmed, the commit marker is not.
        journal.storage.programs_left = Some(1);
        let second = assert_ok!(capture(&[entry_radius(1, 6, 7)]));
        assert_eq!(journal.store(&second), Err(GpStoreError::Hardware));
        journal.storage.programs_left = None;
        journal = assert_some!(reopen(journal));
        assert_eq!(load(&mut journal), Some(first));
        // The torn slot is skipped by the next commit.
        assert_ok!(journal.store(&second));
        assert_eq!(load(&mut journal), Some(second));
    }

    #[test]
    fn corrupted_crc_falls_back_to_older_record() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let first = assert_ok!(capture(&[entry(1, 5)]));
        let second = assert_ok!(capture(&[entry_radius(1, 6, 7)]));
        assert_ok!(journal.store(&first));
        assert_ok!(journal.store(&second));
        // Flip a payload bit of the second slot.
        journal.storage.data[SLOT + RECORD_PAYLOAD_OFFSET + 4] ^= 0x01;
        journal = assert_some!(reopen(journal));
        assert_eq!(load(&mut journal), Some(first));
    }

    #[test]
    fn exhausted_generation_is_reported() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let snapshot = assert_ok!(capture(&[entry(1, 5)]));
        assert_ok!(journal.store(&snapshot));
        // Rewrite the record with the last generation and a valid CRC.
        let mut record = [0_u8; SLOT];
        record.copy_from_slice(&journal.storage.data[..SLOT]);
        record[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let crc = crc32(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        journal.storage.data[..SLOT].copy_from_slice(&record);
        journal = assert_some!(reopen(journal));
        assert_eq!(store(&mut journal, &[entry_radius(1, 5, 7)]), Err(GpStoreError::GenerationExhausted));
        // The stored record is still readable.
        assert_eq!(load(&mut journal), Some(snapshot));
        // Counter records do not consume generations.
        assert_ok!(store(&mut journal, &[entry(1, 70)]));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(70)]);
    }

    #[test]
    fn counter_updates_append_compact_records_until_the_sector_is_full() {
        const PER_SECTOR: usize = (SECTOR - SLOT).div_euclid(GP_COUNTER_RECORD_SIZE);
        let mut journal = assert_some!(open(MockFlash::new()));
        assert_ok!(store(&mut journal, &[entry(1, 100), entry(2, 200)]));
        let mut full = [0_u8; SLOT];
        full.copy_from_slice(&journal.storage.data[..SLOT]);
        assert_eq!(PER_SECTOR, 96);
        let mut last = 100_u32;
        for _ in 0..PER_SECTOR {
            last = last.saturating_add(64);
            assert_ok!(store(&mut journal, &[entry(1, last), entry(2, 200)]));
        }
        // No erase beyond the first, the full record is untouched and only
        // the changed entry got records.
        assert_eq!(journal.storage.erases, 1);
        assert_eq!(journal.storage.data[..SLOT], full);
        assert_eq!(magic(&journal.storage.data, unit(0)), Some(*b"ZBGC"));
        assert_eq!(journal.storage.data.get(unit(0).saturating_add(5)), Some(&0), "entry index");
        assert!(erased(&journal.storage.data, SECTOR..2 * SECTOR));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(last), Ok(200)]);
        // The next update has no room: a full record in the other sector.
        let next = last.saturating_add(64);
        assert_ok!(store(&mut journal, &[entry(1, next), entry(2, 200)]));
        assert_eq!(journal.storage.erases, 2);
        assert_eq!(magic(&journal.storage.data, SECTOR), Some(*b"ZBGP"));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(next), Ok(200)]);
    }

    #[test]
    fn unchanged_snapshot_is_not_written_again() {
        let mut journal = assert_some!(open(MockFlash::new()));
        let snapshot = assert_ok!(capture(&[entry(1, 100)]));
        assert_ok!(journal.store(&snapshot));
        let before = journal.storage.data;
        assert_ok!(journal.store(&snapshot));
        // Also after a reboot, and with counter records applied.
        journal = assert_some!(reopen(journal));
        assert_ok!(journal.store(&snapshot));
        assert_eq!(journal.storage.data, before);
        let moved = assert_ok!(capture(&[entry(1, 164)]));
        assert_ok!(journal.store(&moved));
        let after_move = journal.storage.data;
        journal = assert_some!(reopen(journal));
        assert_ok!(journal.store(&moved));
        assert_eq!(journal.storage.data, after_move);
    }

    #[test]
    fn structural_change_writes_a_full_record_and_drops_older_counter_records() {
        let mut journal = assert_some!(open(MockFlash::new()));
        assert_ok!(store(&mut journal, &[entry(1, 100)]));
        for counter in [164, 228, 292] {
            assert_ok!(store(&mut journal, &[entry(1, counter)]));
        }
        // A sink re-pairs the GPD with a lower counter and a new radius.
        assert_ok!(store(&mut journal, &[entry_radius(1, 150, 9)]));
        // Counter records filled part of slot 1: the full record is in slot 2.
        assert_eq!(magic(&journal.storage.data, 2 * SLOT), Some(*b"ZBGP"));
        journal = assert_some!(reopen(journal));
        let loaded = assert_some!(load(&mut journal));
        assert_eq!(counters(&loaded), [Ok(150)]);
        assert_eq!(assert_ok!(assert_some!(loaded.entries().next())).groupcast_radius, 9);
        // New counter records bind to the new full record.
        assert_ok!(store(&mut journal, &[entry_radius(1, 214, 9)]));
        assert_eq!(magic(&journal.storage.data, 3 * SLOT), Some(*b"ZBGC"));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(214)]);
    }

    #[test]
    fn torn_or_corrupt_counter_records_are_skipped() {
        let mut journal = assert_some!(open(MockFlash::new()));
        assert_ok!(store(&mut journal, &[entry(1, 100)]));
        assert_ok!(store(&mut journal, &[entry(1, 164)]));
        // Power loss after the body, before the commit marker.
        journal.storage.programs_left = Some(1);
        assert_eq!(store(&mut journal, &[entry(1, 228)]), Err(GpStoreError::Hardware));
        journal.storage.programs_left = None;
        assert_ne!(assert_some!(journal.storage.data.get(unit(1))), &0xFF, "torn record body programmed");
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(164)]);
        // The retry appends after the torn unit.
        assert_ok!(store(&mut journal, &[entry(1, 228)]));
        assert_eq!(magic(&journal.storage.data, unit(2)), Some(*b"ZBGC"));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(228)]);
        // A bit flip in the newest record falls back to the previous one.
        *assert_some!(journal.storage.data.get_mut(unit(2).saturating_add(16))) ^= 0x01;
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(164)]);
    }

    #[test]
    fn counter_records_for_another_generation_index_or_gpd_are_ignored() {
        let mut journal = assert_some!(open(MockFlash::new()));
        assert_ok!(store(&mut journal, &[entry(1, 100), entry(2, 200)]));
        let mut base = assert_some!(journal.current);
        // Wrong GPD tag for entry 0.
        let tag = crc32(&1_u32.to_le_bytes());
        assert_eq!(journal.write_counter_record(&base, 0, tag ^ 1, (999, false)), Ok(true));
        assert_ok!(base.advance());
        // Entry index past the table.
        assert_eq!(journal.write_counter_record(&base, 2, tag, (999, false)), Ok(true));
        assert_ok!(base.advance());
        // Older generation.
        base.generation = base.generation.wrapping_sub(1);
        assert_eq!(journal.write_counter_record(&base, 0, tag, (999, false)), Ok(true));
        assert_ok!(base.advance());
        // The matching record still applies.
        base.generation = base.generation.wrapping_add(1);
        assert_eq!(journal.write_counter_record(&base, 0, tag, (333, false)), Ok(true));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(333), Ok(200)]);
    }

    #[test]
    fn legacy_full_record_journal_loads_and_takes_counter_records() {
        const AT: usize = SECTOR + 2 * SLOT;
        // A journal as written before counter records existed (both the
        // ZBT-1 and the H2-Zero GP partitions hold this format): an older
        // generation in sector 0, the two newest in sector 1.
        let old = assert_ok!(capture(&[entry(1, 10)]));
        let current = assert_ok!(capture(&[entry(1, 74), entry_radius(2, 5, 3)]));
        let current_record = assert_some!(legacy_record(5, &current));
        let mut flash = MockFlash::new();
        flash.data[..SLOT].copy_from_slice(&assert_some!(legacy_record(3, &old)));
        flash.data[SECTOR..SECTOR + SLOT].copy_from_slice(&assert_some!(legacy_record(4, &old)));
        flash.data[SECTOR + SLOT..SECTOR + 2 * SLOT].copy_from_slice(&current_record);
        let mut journal = assert_some!(open(flash));
        assert_eq!(load(&mut journal), Some(current));
        // A counter-only update appends a compact record after it.
        assert_ok!(store(&mut journal, &[entry(1, 138), entry_radius(2, 5, 3)]));
        assert_eq!(magic(&journal.storage.data, AT), Some(*b"ZBGC"));
        assert_eq!(journal.storage.erases, 0);
        // The full record is untouched, so older firmware still restores
        // it (with its counter), and its slot search skips the used slot.
        assert_eq!(journal.storage.data[SECTOR + SLOT..SECTOR + 2 * SLOT], current_record);
        assert_eq!(journal.first_erased_slot(1, 0), Ok(Some(3)));
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(138), Ok(5)]);
        // Without the compact record (older firmware's view) the full
        // record's counter remains.
        journal.storage.data[AT..AT + GP_COUNTER_RECORD_SIZE].fill(0);
        journal = assert_some!(reopen(journal));
        assert_eq!(counters(&assert_some!(load(&mut journal))), [Ok(74), Ok(5)]);
    }

    /// End to end: a paired proxy persists through counter records, reboots
    /// from them with the counter skipped ahead, and rejects every frame it
    /// accepted before the reboot.
    #[test]
    fn reboot_from_counter_records_skips_ahead_and_rejects_replays() {
        use zigbee_gp::{
            cluster::{GppGpdLink, Pairing, PairingSink, client_cmd},
            frame::{FrameType, GpdfParams, parse, parse_mac},
            proxy::{DEFAULT_COUNTER_PERSIST_STRIDE, DropReason, GpdfOutcome, Proxy, ProxyConfig},
            security::build_gpdf,
            types::{CommunicationMode, cmd},
        };
        use zigbee_mac::mock::MockMac;

        type TestProxy = Proxy<GP_PROXY_TABLE_ENTRIES, 4>;
        const SRC: u32 = 0x6A2B_3E41;
        const KEY: [u8; 16] = [0x5C; 16];
        const STRIDE: u32 = DEFAULT_COUNTER_PERSIST_STRIDE;
        // Batched persistence only (exact writes are covered separately).
        const BATCHED: ProxyConfig = ProxyConfig { exact_counter_burst: 0, ..ProxyConfig::DEFAULT };
        const LAST: u32 = 1000 + 3 * STRIDE + 5;
        const FLOOR: u32 = 1000 + 3 * STRIDE + STRIDE - 1;
        const REPLAYED: [u32; 5] = [1000, 1001, 1000 + 3 * STRIDE, LAST, FLOOR];
        let mut aes = MockMac::new([0; 8]);

        let mut gpdf = |proxy: &mut TestProxy, fc: u32, now_ms: u32| -> Option<GpdfOutcome> {
            let params = GpdfParams {
                frame_type:         FrameType::Data,
                auto_commissioning: false,
                src_id:             Some(SRC),
                security_level:     SecurityLevel::Encrypted,
                individual_key:     false,
                rx_after_tx:        false,
                to_gpd:             false,
                frame_counter:      fc,
            };
            let [sequence, ..] = fc.to_le_bytes();
            let mut out = [0_u8; 64];
            let len = build_gpdf(&mut aes, Some(&KEY), &params, sequence, cmd::OFF, &[], &mut out).ok()?;
            let mac = parse_mac(out.get(..len)?).ok()?;
            let frame = parse(out.get(mac.payload_offset..len)?, sequence, None).ok()?;
            let outcome = proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), now_ms);
            // Drain the tunnelled notification.
            while proxy.poll(now_ms.saturating_add(200)).is_some() {}
            Some(outcome)
        };
        let mut journal = assert_some!(open(MockFlash::new()));
        let persist = |proxy: &mut TestProxy, target: &mut GpProxyJournal<MockFlash>| -> Result<(), GpStoreError> {
            if proxy.take_dirty() {
                store(target, proxy.entries())?;
            }
            Ok(())
        };

        let mut proxy = TestProxy::new(BATCHED);
        proxy.set_own_nwk(0x4E3D);
        let pairing = Pairing {
            gpd_id:             GpdId::SrcId(SRC),
            add_sink:           true,
            remove_gpd:         false,
            communication_mode: CommunicationMode::CommissionedGroupcast,
            gpd_fixed:          false,
            mac_seq_cap:        true,
            security_level:     SecurityLevel::Encrypted,
            key_type:           KeyType::GpdGroupKey,
            sink:               PairingSink::Group(0x0B84),
            device_id:          Some(0x02),
            frame_counter:      Some(1000),
            key:                Some(KEY),
            assigned_alias:     None,
            groupcast_radius:   None,
        };
        let mut buf = [0_u8; 64];
        let len = assert_ok!(pairing.encode(&mut buf));
        assert_ok!(proxy.on_client_command(0, client_cmd::PAIRING, assert_some!(buf.get(..len)), 0, &mut None));
        assert_ok!(persist(&mut proxy, &mut journal));

        let mut now = 0_u32;
        for fc in 1001..=LAST {
            now = now.saturating_add(1_000);
            assert_eq!(gpdf(&mut proxy, fc, now), Some(GpdfOutcome::Notification), "fc {fc}");
            assert_ok!(persist(&mut proxy, &mut journal));
        }
        // The pairing's full record; a second one at the first stride,
        // because the first forwards also set InRange and FirstToForward;
        // then counter records only, no rollover.
        assert_eq!(journal.storage.erases, 1);
        assert_eq!(magic(&journal.storage.data, SLOT), Some(*b"ZBGP"));
        let records = 2 * SLOT..2 * SLOT + 2 * GP_COUNTER_RECORD_SIZE;
        assert!(
            records
                .clone()
                .step_by(GP_COUNTER_RECORD_SIZE)
                .all(|at| magic(&journal.storage.data, at) == Some(*b"ZBGC"))
        );
        assert!(erased(&journal.storage.data, records.end..2 * SECTOR));
        journal.storage.programs_left = Some(0);

        // Power loss and reboot.
        journal = assert_some!(reopen(journal));
        let snapshot = assert_some!(load(&mut journal));
        proxy = TestProxy::new(BATCHED);
        proxy.set_own_nwk(0x4E3D);
        for stored in snapshot.entries() {
            assert_ok!(proxy.restore(assert_ok!(stored)));
        }
        assert_eq!(assert_some!(proxy.entries().first()).frame_counter, FLOOR);
        for fc in REPLAYED {
            now = now.saturating_add(10_000);
            assert_eq!(gpdf(&mut proxy, fc, now), Some(GpdfOutcome::Dropped(DropReason::Stale)), "replayed fc {fc}");
        }
        assert!(!proxy.take_dirty());
        now = now.saturating_add(10_000);
        assert_eq!(gpdf(&mut proxy, FLOOR + 1, now), Some(GpdfOutcome::Notification));
    }

    #[test]
    fn unusable_geometry_is_a_hardware_error() {
        let mut journal = GpProxyJournal::<_, SECTOR>::new(MockFlash::new(), 0, 0);
        let mut snapshot = PersistentGpProxyTable::default();
        assert_eq!(journal.load_into(&mut snapshot), Err(GpStoreError::Hardware));
    }

    /// A sink-less build ignores sink (`ZBGS`) records: the Proxy Table
    /// record after one loads, takes counter records and new records.
    #[test]
    fn records_of_another_kind_are_skipped() {
        let proxy = assert_ok!(capture(&[entry(1, 10)]));
        let proxy_record = assert_some!(legacy_record(7, &proxy));
        let mut sink_like = proxy_record;
        sink_like[0..4].copy_from_slice(b"ZBGS");
        let crc = crc32(&sink_like[..1012]);
        sink_like[1012..1016].copy_from_slice(&crc.to_le_bytes());
        let mut flash = MockFlash::new();
        flash.data[..SLOT].copy_from_slice(&sink_like);
        flash.data[SLOT..2 * SLOT].copy_from_slice(&proxy_record);
        let mut journal = assert_some!(open(flash));
        assert_eq!(assert_some!(load(&mut journal)).payload(), proxy.payload());
        assert_ok!(store(&mut journal, &[entry(1, 74)]));
        assert_ok!(store(&mut journal, &[entry_radius(1, 74, 3)]));
        assert_eq!(journal.storage.data[..SLOT], sink_like);
        journal = assert_some!(reopen(journal));
        let expected = assert_ok!(capture(&[entry_radius(1, 74, 3)]));
        assert_eq!(assert_some!(load(&mut journal)).payload(), expected.payload());
    }

    #[test]
    fn foreign_bytes_in_both_sectors_are_erased_before_use() {
        const ROLLOVER_STORES: usize = SLOTS + 1;
        // A window that held the tail of a larger application image or a
        // test pattern: nothing loads, and every sector is erased before
        // the journal writes into it.
        let mut flash = MockFlash::new();
        for (index, byte) in flash.data.iter_mut().enumerate() {
            let [low, ..] = index.to_le_bytes();
            *byte = low.wrapping_mul(31) ^ 0x5A;
        }
        let mut journal = assert_some!(open(flash));
        let mut snapshot = PersistentGpProxyTable::default();
        assert_eq!(journal.load_into(&mut snapshot), Ok(false));
        let first = assert_ok!(capture(&[entry(7, 100)]));
        assert_ok!(journal.store(&first));
        assert_eq!(assert_some!(load(&mut journal)).payload(), first.payload());
        // Roll over into the second (foreign) sector.
        let mut last_radius = 0_u8;
        for radius in (0_u8..).take(ROLLOVER_STORES) {
            last_radius = radius;
            assert_ok!(store(&mut journal, &[entry_radius(7, 200, radius)]));
        }
        let last = assert_ok!(capture(&[entry_radius(7, 200, last_radius)]));
        assert!(journal.storage.erases >= 2);
        journal = assert_some!(reopen(journal));
        assert_eq!(assert_some!(load(&mut journal)).payload(), last.payload());
    }
}
