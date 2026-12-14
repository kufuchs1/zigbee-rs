//! Crash-safe persistence for APS binding and group tables.
//!
//! APS tables are network-scoped application state. They are stored separately
//! from the high-frequency security counter journal and are bound to the
//! extended PAN ID, so stale bindings from a previous network are never
//! restored into a newly commissioned one.

use crate::{
    ncp_capacity,
    nv_crc::{crc32_checked, crc32_matches},
};
use embedded_storage::nor_flash::NorFlash;
use heapless::Vec;
use zigbee_aps::{
    binding::{self, MAX_BINDING_ENTRIES},
    group::{self, MAX_ENDPOINTS_PER_GROUP, MAX_GROUPS},
    security::{self, ApsKeyType, ApsLinkKeyEntry, MAX_KEY_TABLE_ENTRIES},
};
use zigbee_types::IeeeAddress;

/// Encoded size of one binding entry: source address (8), source endpoint
/// (1), cluster (2), destination mode (1), then a group address (2) and seven
/// zero bytes or a destination address (8) and endpoint (1).
const BINDING_ENTRY_LEN: usize = 21;
/// Encoded size of the largest group entry: group address (2), endpoint
/// count (1) and the endpoints.
const GROUP_ENTRY_MAX_LEN: usize = 3 + MAX_ENDPOINTS_PER_GROUP;
/// Encoded size of one application link key: partner address (8), key (16),
/// outgoing counter limit (4), incoming counter (4) and its validity (1).
const APPLICATION_KEY_ENTRY_LEN: usize = 33;
/// Outgoing frame counters left below an application key's reserved limit at
/// which a capture reserves a new range.
pub(crate) const APPLICATION_KEY_LOW_WATER: u32 = 32;
/// Outgoing frame counters one capture reserves for an application key.
pub(crate) const APPLICATION_KEY_RESERVATION: u32 = 0x400;

/// Application link keys one APS-table snapshot persists.
///
/// This is the APS key-table capacity, except on the coordinator NCP
/// (`ncp-capacity`), whose 256-entry key table exists for Trust Center link
/// keys. Its application keys keep the
/// previous Trust Center bound of 32 so the snapshot still fits a 2 KiB slot;
/// a capture with more application keys fails with
/// [`Error::Full`].
pub const MAX_PERSISTED_APPLICATION_KEYS: usize = ncp_capacity(MAX_KEY_TABLE_ENTRIES, 32);

/// Groups one APS-table snapshot persists: the group table's capacity, at
/// most 16.
///
/// The coordinator NCP's group table holds 26 (`zigbee_aps` `MAX_GROUPS`,
/// the stock NCP's multicast table). Its record keeps the bound of 16 that
/// every earlier image wrote and reads: 26 groups do not fit a 2 KiB slot
/// next to 32 bindings and 32 application keys, and an earlier image refuses
/// a record with more than 16 groups as corrupt, so going back to it must
/// never find one. A capture therefore persists the first 16 groups and
/// leaves the rest in RAM; an NCP's host subscribes all of its groups again
/// after every reset (bellows: `setMulticastTableEntry` for each group of
/// the coordinator's endpoints at start-up), so nothing depends on the rest
/// surviving a reset.
pub const MAX_PERSISTED_GROUPS: usize = if MAX_GROUPS < 16 { MAX_GROUPS } else { 16 };

/// Largest encoded APS table snapshot for the selected role feature set.
pub const MAX_ENCODED_APS_TABLES_LEN: usize = 8
    + 1
    + MAX_BINDING_ENTRIES * BINDING_ENTRY_LEN
    + 1
    + MAX_PERSISTED_GROUPS * GROUP_ENTRY_MAX_LEN
    + 1
    + MAX_PERSISTED_APPLICATION_KEYS * APPLICATION_KEY_ENTRY_LEN;

/// Erase-unit size assumed for each journal sector.
pub const APS_TABLE_JOURNAL_SECTOR_SIZE: usize = 4096;
/// Size of one APS-table journal slot.
pub const APS_TABLE_JOURNAL_SLOT_SIZE: usize = 2048;
/// Committed-record slots in one default 4 KiB journal sector.
pub const APS_TABLE_JOURNAL_SLOTS_PER_SECTOR: usize =
    APS_TABLE_JOURNAL_SECTOR_SIZE.div_euclid(APS_TABLE_JOURNAL_SLOT_SIZE);

/// Magic number at the start of every record.
const RECORD_MAGIC: [u8; 4] = *b"ZBAT";
/// Version of the records this firmware writes.
const RECORD_VERSION: u8 = 2;
/// Encoded tables start here (magic 4 + version 1 + length 2 + reserved 1 +
/// generation 4).
const RECORD_ENCODED_OFFSET: usize = 12;
/// Offset of the CRC over everything before it.
const RECORD_CRC_OFFSET: usize = APS_TABLE_JOURNAL_SLOT_SIZE - 12;
/// Bytes programmed before the commit marker.
const RECORD_PREFIX_LEN: usize = APS_TABLE_JOURNAL_SLOT_SIZE - 8;
/// Offset of the commit marker, programmed last.
const RECORD_COMMIT_OFFSET: usize = APS_TABLE_JOURNAL_SLOT_SIZE - 8;
/// Commit marker of a complete record.
const RECORD_COMMIT: [u8; 4] = *b"CMIT";
/// Size of one version-1 slot.
const LEGACY_SLOT_SIZE: usize = 1024;
/// Offset of a version-1 record's CRC.
const LEGACY_CRC_OFFSET: usize = LEGACY_SLOT_SIZE - 12;
/// Offset of a version-1 record's commit marker.
const LEGACY_COMMIT_OFFSET: usize = LEGACY_SLOT_SIZE - 8;

/// Bounded read-back window for erase checks and committed-record
/// verification, so neither needs a second full slot buffer on the stack.
const READBACK_CHUNK: usize = 128;

const _: () = assert!(
    RECORD_ENCODED_OFFSET + MAX_ENCODED_APS_TABLES_LEN <= RECORD_CRC_OFFSET,
    "the largest snapshot fits a slot"
);
const _: () = assert!(APS_TABLE_JOURNAL_SLOT_SIZE.is_multiple_of(READBACK_CHUNK), "chunks tile a slot");
const _: () = assert!(
    MAX_BINDING_ENTRIES <= 0xFF && MAX_PERSISTED_GROUPS <= 0xFF && MAX_PERSISTED_APPLICATION_KEYS <= 0xFF,
    "the table counts fit their count bytes"
);

/// APS table persistence failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A snapshot or record failed structural validation.
    Corrupt,
    /// An application key's outgoing frame counter range cannot be extended.
    CounterExhausted,
    /// The stored tables belong to a different network than the one this
    /// device is commissioned on.
    ForeignNetwork,
    /// The snapshot cannot hold another entry.
    Full,
    /// The two-sector generation counter would wrap.
    GenerationExhausted,
    /// Underlying storage read/write/erase failed, or the journal geometry
    /// does not fit the storage.
    Hardware,
    /// The live APS tables must be stored before the operation can complete.
    PersistenceRequired,
}

/// One application link key as persisted, with the exclusive upper bound of
/// its durably reserved outgoing frame counter range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PersistentApplicationLinkKey {
    /// Last authenticated incoming frame counter.
    pub incoming_frame_counter: u32,
    /// Whether `incoming_frame_counter` was committed.
    pub incoming_frame_counter_valid: bool,
    /// The 128-bit link key.
    pub key: [u8; 16],
    /// Exclusive upper bound of the reserved outgoing frame counter range.
    pub outgoing_frame_counter_limit: u32,
    /// IEEE address of the partner device.
    pub partner_address: IeeeAddress,
}

/// Network-bound APS binding and group table snapshot.
#[derive(Debug, PartialEq, Eq)]
pub struct PersistentApsTables {
    /// The persisted application link keys.
    application_keys: Vec<PersistentApplicationLinkKey, MAX_PERSISTED_APPLICATION_KEYS>,
    /// The binding table.
    bindings:         binding::Table,
    /// The network the tables belong to.
    extended_pan_id:  IeeeAddress,
    /// The group table.
    groups:           group::Table,
}

impl Clone for PersistentApsTables {
    #[inline]
    fn clone(&self) -> Self {
        Self {
            application_keys: self.application_keys.clone(),
            bindings:         self.bindings.clone(),
            extended_pan_id:  self.extended_pan_id,
            groups:           self.groups.clone(),
        }
    }

    /// Field-wise, so a reload into caller-owned storage never materializes
    /// a whole second snapshot on the stack (HW-04).
    #[inline]
    fn clone_from(&mut self, source: &Self) {
        self.extended_pan_id = source.extended_pan_id;
        self.bindings.clone_from(&source.bindings);
        self.groups.clone_from(&source.groups);
        self.application_keys.clone_from(&source.application_keys);
    }
}

impl PersistentApsTables {
    /// The persisted application link keys.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub fn application_keys(&self) -> &[PersistentApplicationLinkKey] { self.application_keys.as_slice() }

    /// Mutable access to the persisted application link keys.
    pub(crate) fn application_keys_mut(&mut self) -> &mut [PersistentApplicationLinkKey] {
        self.application_keys.as_mut_slice()
    }

    /// The binding table.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub const fn bindings(&self) -> &binding::Table { &self.bindings }

    /// Capture the live APS tables.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the tables do not validate.
    #[inline]
    pub fn capture(
        extended_pan_id: IeeeAddress,
        bindings: &binding::Table,
        groups: &group::Table,
    ) -> Result<Self, Error> {
        let mut snapshot = Self::new(extended_pan_id);
        snapshot.bindings.clone_from(bindings);
        snapshot.groups.clone_from(groups);
        // GPEP memberships are owned and restored by the GP Proxy Table.
        #[cfg(feature = "green-power")]
        snapshot.groups.remove_all_groups(zigbee_gp::GP_ENDPOINT);
        snapshot.groups.truncate(MAX_PERSISTED_GROUPS);
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Capture APS tables and reserve finite counter ranges for every
    /// application link key.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the tables do not validate,
    /// [`Error::Full`] for more application keys than a snapshot
    /// persists and [`Error::CounterExhausted`] when a key's
    /// outgoing counter range cannot be extended.
    #[inline]
    pub fn capture_with_security(
        extended_pan_id: IeeeAddress,
        bindings: &binding::Table,
        groups: &group::Table,
        security: &security::Context,
    ) -> Result<Self, Error> {
        let mut snapshot = Self::new(extended_pan_id);
        snapshot.capture_with_security_into(extended_pan_id, bindings, groups, security)?;
        Ok(snapshot)
    }

    /// [`capture_with_security`](Self::capture_with_security) into existing
    /// storage, so callers keep exactly one snapshot on the stack.
    pub(crate) fn capture_with_security_into(
        &mut self,
        extended_pan_id: IeeeAddress,
        bindings: &binding::Table,
        groups: &group::Table,
        security: &security::Context,
    ) -> Result<(), Error> {
        self.extended_pan_id = extended_pan_id;
        self.bindings.clone_from(bindings);
        self.groups.clone_from(groups);
        // GPEP memberships are owned and restored by the GP Proxy Table.
        #[cfg(feature = "green-power")]
        self.groups.remove_all_groups(zigbee_gp::GP_ENDPOINT);
        self.groups.truncate(MAX_PERSISTED_GROUPS);
        self.application_keys.clear();
        self.validate()?;
        for entry in security.key_table().iter().filter(|entry| entry.key_type == ApsKeyType::ApplicationLinkKey) {
            let low = entry.outgoing_frame_counter_limit.saturating_sub(entry.outgoing_frame_counter)
                <= APPLICATION_KEY_LOW_WATER;
            let limit = if entry.outgoing_frame_counter >= entry.outgoing_frame_counter_limit || low {
                let current = entry.outgoing_frame_counter.max(entry.outgoing_frame_counter_limit);
                current.checked_add(APPLICATION_KEY_RESERVATION).ok_or(Error::CounterExhausted)?
            } else {
                entry.outgoing_frame_counter_limit
            };
            self.application_keys
                .push(PersistentApplicationLinkKey {
                    incoming_frame_counter: entry.incoming_frame_counter,
                    incoming_frame_counter_valid: entry.incoming_frame_counter_valid,
                    key: entry.key,
                    outgoing_frame_counter_limit: limit,
                    partner_address: entry.partner_address,
                })
                .or(Err(Error::Full))?;
        }
        self.validate()
    }

    /// Decode and validate a version-1 payload.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when `bytes` is not a valid snapshot.
    #[inline]
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut snapshot = Self::default();
        Self::decode_into(bytes, &mut snapshot)?;
        Ok(snapshot)
    }

    /// [`decode`](Self::decode) into existing storage without a by-value
    /// temporary. On error `snapshot` holds an unspecified partial value and
    /// must be discarded by the caller.
    pub(crate) fn decode_into(bytes: &[u8], snapshot: &mut Self) -> Result<(), Error> {
        let mut reader = Reader::new(bytes);
        let extended_pan_id = reader.array()?;
        let binding_count = usize::from(reader.byte()?);
        if binding_count > MAX_BINDING_ENTRIES {
            return Err(Error::Corrupt);
        }

        snapshot.extended_pan_id = extended_pan_id;
        snapshot.bindings.clear();
        snapshot.groups.clear();
        snapshot.application_keys.clear();
        for _ in 0..binding_count {
            let binding = decode_binding(&reader.array::<BINDING_ENTRY_LEN>()?)?;
            snapshot.bindings.add(binding).or(Err(Error::Corrupt))?;
        }

        let group_count = usize::from(reader.byte()?);
        if group_count > MAX_PERSISTED_GROUPS {
            return Err(Error::Corrupt);
        }
        for _ in 0..group_count {
            let group_address = reader.u16()?;
            let endpoint_count = usize::from(reader.byte()?);
            if endpoint_count == 0
                || endpoint_count > MAX_ENDPOINTS_PER_GROUP
                || snapshot.groups.find(group_address).is_some()
            {
                return Err(Error::Corrupt);
            }
            let mut endpoints = reader.bytes(endpoint_count)?;
            while let Some((endpoint, later)) = endpoints.split_first() {
                if later.contains(endpoint) || !snapshot.groups.add_group(group_address, *endpoint) {
                    return Err(Error::Corrupt);
                }
                endpoints = later;
            }
        }
        // Version-1 snapshots ended after the group table. Treat them as
        // carrying no application keys.
        if reader.is_empty() {
            return snapshot.validate();
        }
        let application_key_count = usize::from(reader.byte()?);
        if application_key_count > MAX_PERSISTED_APPLICATION_KEYS {
            return Err(Error::Corrupt);
        }
        for _ in 0..application_key_count {
            let partner_address = reader.array()?;
            let key = reader.array()?;
            let outgoing_frame_counter_limit = reader.u32()?;
            let incoming_frame_counter = reader.u32()?;
            let incoming_frame_counter_valid = match reader.byte()? {
                0 => false,
                1 => true,
                _ => return Err(Error::Corrupt),
            };
            snapshot
                .application_keys
                .push(PersistentApplicationLinkKey {
                    incoming_frame_counter,
                    incoming_frame_counter_valid,
                    key,
                    outgoing_frame_counter_limit,
                    partner_address,
                })
                .or(Err(Error::Full))?;
        }
        if !reader.is_empty() {
            return Err(Error::Corrupt);
        }
        snapshot.validate()
    }

    /// Encode the version-1 payload and return its used length.
    #[inline]
    pub fn encode(&self, out: &mut [u8; MAX_ENCODED_APS_TABLES_LEN]) -> usize {
        out.fill(0);
        let mut writer = Writer::new(out);
        // The tables are bounded so that the largest snapshot fits `out`.
        self.encode_fields(&mut writer).unwrap_or(());
        writer.len
    }

    /// Write the version-1 payload to `writer`, `None` once it is full.
    fn encode_fields(&self, writer: &mut Writer<'_>) -> Option<()> {
        writer.put(&self.extended_pan_id)?;
        writer.byte(low_byte(self.bindings.len()))?;
        for entry in self.bindings.entries() {
            writer.put(&entry.src_addr)?;
            writer.byte(entry.src_endpoint)?;
            writer.put(&entry.cluster_id.to_le_bytes())?;
            writer.byte(dst_mode_code(entry.dst_addr_mode))?;
            match entry.dst {
                binding::Destination::Group(group) => {
                    writer.put(&group.to_le_bytes())?;
                    // The zero-filled tail of a group entry.
                    writer.put(&[0; 7])?;
                },
                binding::Destination::Unicast { dst_addr, dst_endpoint } => {
                    writer.put(&dst_addr)?;
                    writer.byte(dst_endpoint)?;
                },
                // The record has no encoding for another destination kind.
                _unknown => return None,
            }
        }

        writer.byte(low_byte(self.groups.len()))?;
        for group in self.groups.groups() {
            writer.put(&group.group_address.to_le_bytes())?;
            writer.byte(low_byte(group.endpoint_list.len()))?;
            writer.put(&group.endpoint_list)?;
        }
        writer.byte(low_byte(self.application_keys.len()))?;
        for key in &self.application_keys {
            writer.put(&key.partner_address)?;
            writer.put(&key.key)?;
            writer.put(&key.outgoing_frame_counter_limit.to_le_bytes())?;
            writer.put(&key.incoming_frame_counter.to_le_bytes())?;
            writer.byte(u8::from(key.incoming_frame_counter_valid))?;
        }
        Some(())
    }

    /// The network the tables belong to.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub const fn extended_pan_id(&self) -> IeeeAddress { self.extended_pan_id }

    /// The [`aps_table_fingerprint`] of the persisted tables, comparable with
    /// the live tables' after a restore.
    #[inline]
    #[must_use = "the fingerprint is only computed"]
    pub fn fingerprint(&self) -> u32 {
        let mut security = security::Context::new();
        for stored in &self.application_keys {
            // The key table holds at least the persisted keys.
            security
                .add_key(ApsLinkKeyEntry::new(
                    stored.incoming_frame_counter,
                    stored.incoming_frame_counter_valid,
                    stored.key,
                    ApsKeyType::ApplicationLinkKey,
                    stored.outgoing_frame_counter_limit.saturating_sub(1),
                    stored.outgoing_frame_counter_limit,
                    stored.partner_address,
                ))
                .unwrap_or_else(drop);
        }
        aps_table_fingerprint(self.extended_pan_id, &self.bindings, &self.groups, &security)
    }

    /// The group table.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub const fn groups(&self) -> &group::Table { &self.groups }

    /// Whether the snapshot holds no binding, group or application key.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub const fn is_empty(&self) -> bool {
        self.bindings.is_empty() && self.groups.is_empty() && self.application_keys.is_empty()
    }

    /// Whether the tables belong to the network `extended_pan_id`.
    #[inline]
    #[must_use = "the snapshot is only queried"]
    pub const fn matches_network(&self, extended_pan_id: &IeeeAddress) -> bool {
        self.extended_pan_id == *extended_pan_id
    }

    /// Empty snapshot bound to `extended_pan_id`.
    #[inline]
    #[must_use = "the snapshot is only built"]
    pub const fn new(extended_pan_id: IeeeAddress) -> Self {
        Self {
            application_keys: Vec::new(),
            bindings: binding::Table::new(),
            extended_pan_id,
            groups: group::Table::new(),
        }
    }

    /// Mutable table access for moving a consumed snapshot into the live APS
    /// layer without materializing a clone (HW-04).
    pub(crate) const fn tables_mut(&mut self) -> (&mut binding::Table, &mut group::Table) {
        (&mut self.bindings, &mut self.groups)
    }

    /// Validate the snapshot: a non-empty one names a real network, and
    /// every binding, group and application key is structurally valid and
    /// unique.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when the snapshot does not validate.
    #[inline]
    pub fn validate(&self) -> Result<(), Error> {
        if !self.is_empty() && (self.extended_pan_id == [0_u8; 8] || self.extended_pan_id == [0xFF_u8; 8]) {
            return Err(Error::Corrupt);
        }

        for entry in self.bindings.entries() {
            if entry.src_addr == [0_u8; 8] || !(1..=240).contains(&entry.src_endpoint) {
                return Err(Error::Corrupt);
            }
            match (entry.dst_addr_mode, entry.dst) {
                (binding::DestinationMode::Group, binding::Destination::Group(_)) => {},
                (binding::DestinationMode::Extended, binding::Destination::Unicast { dst_addr, dst_endpoint })
                    if dst_addr != [0_u8; 8] && dst_addr != [0xFF_u8; 8] && (1..=240).contains(&dst_endpoint) => {},
                _ => return Err(Error::Corrupt),
            }
        }

        if self.groups.len() > MAX_PERSISTED_GROUPS {
            return Err(Error::Corrupt);
        }
        for group in self.groups.groups() {
            if group.endpoint_list.is_empty() {
                return Err(Error::Corrupt);
            }
            let mut endpoints = group.endpoint_list.as_slice();
            while let Some((endpoint, later)) = endpoints.split_first() {
                if !(1..=240).contains(endpoint) || later.contains(endpoint) {
                    return Err(Error::Corrupt);
                }
                endpoints = later;
            }
        }
        let mut keys = self.application_keys.as_slice();
        while let Some((key, later)) = keys.split_first() {
            if key.partner_address == [0_u8; 8]
                || key.partner_address == [0xFF_u8; 8]
                || key.outgoing_frame_counter_limit == 0
                || later.iter().any(|other| other.partner_address == key.partner_address)
            {
                return Err(Error::Corrupt);
            }
            keys = later;
        }
        Ok(())
    }
}

impl Default for PersistentApsTables {
    #[inline]
    fn default() -> Self { Self::new([0_u8; 8]) }
}

/// Durable APS-table storage.
pub trait ApsTableStore {
    /// Load the persisted snapshot, or `None` if nothing is stored yet.
    ///
    /// # Errors
    ///
    /// The store's error, e.g. [`Error::Hardware`] when the
    /// storage cannot be read.
    fn load(&mut self) -> Result<Option<PersistentApsTables>, Error>;

    /// [`load`](Self::load) into caller-owned storage. Returns `Ok(false)`
    /// and leaves `tables` untouched when no snapshot is stored.
    ///
    /// # Errors
    ///
    /// The errors of [`load`](Self::load).
    #[inline]
    fn load_into(&mut self, tables: &mut PersistentApsTables) -> Result<bool, Error> {
        let Some(loaded) = self.load()? else {
            return Ok(false);
        };
        *tables = loaded;
        Ok(true)
    }

    /// Persist `tables`, superseding any previous snapshot.
    ///
    /// # Errors
    ///
    /// [`Error::Corrupt`] when `tables` does not validate, or
    /// the store's error, e.g. [`Error::Hardware`].
    fn store(&mut self, tables: &PersistentApsTables) -> Result<(), Error>;

    /// Whether [`load`](Self::load) would return a non-empty snapshot,
    /// without materializing it.
    ///
    /// # Errors
    ///
    /// The errors of [`load`](Self::load).
    #[inline]
    fn stored_is_nonempty(&mut self) -> Result<bool, Error> {
        Ok(self.load()?.is_some_and(|tables| !tables.is_empty()))
    }
}

/// Volatile APS table backend for tests and products without a partition.
#[derive(Debug, Default)]
pub struct Ram {
    /// The snapshot of the current power cycle.
    tables: Option<PersistentApsTables>,
}

impl Ram {
    /// A store with no snapshot yet.
    #[inline]
    #[must_use = "the store is only built"]
    pub const fn new() -> Self { Self { tables: None } }
}

impl ApsTableStore for Ram {
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentApsTables>, Error> { Ok(self.tables.clone()) }

    #[inline]
    fn load_into(&mut self, tables: &mut PersistentApsTables) -> Result<bool, Error> {
        let Some(stored) = self.tables.as_ref() else {
            return Ok(false);
        };
        tables.clone_from(stored);
        Ok(true)
    }

    #[inline]
    fn store(&mut self, tables: &PersistentApsTables) -> Result<(), Error> {
        tables.validate()?;
        self.tables = Some(tables.clone());
        Ok(())
    }

    #[inline]
    fn stored_is_nonempty(&mut self) -> Result<bool, Error> {
        Ok(self.tables.as_ref().is_some_and(|tables| !tables.is_empty()))
    }
}

/// Atomic two-sector APS table journal.
///
/// `SECTOR_SIZE` defaults to 4 KiB; products with larger erase pages select
/// their sector size in the type, mirroring
/// [`SecurityStateJournal`](crate::security_journal::SecurityStateJournal).
pub struct ApsTableJournal<S, const SECTOR_SIZE: usize = APS_TABLE_JOURNAL_SECTOR_SIZE> {
    /// The newest decodable record, once scanned.
    cached:  Option<LocatedTables>,
    /// Whether `cached` reflects the storage.
    scanned: bool,
    /// Start addresses of the two logical sectors.
    sectors: [u32; 2],
    /// The flash the journal lives in.
    storage: S,
}

/// A decoded record and where it was committed.
struct LocatedTables {
    /// The record's generation.
    generation: u32,
    /// The logical sector (0 or 1) holding the record.
    sector:     usize,
    /// The decoded tables.
    tables:     PersistentApsTables,
}

impl LocatedTables {
    /// An empty placeholder, filled in place.
    fn empty() -> Self { Self { generation: 0, sector: 0, tables: PersistentApsTables::default() } }
}

impl<S, const SECTOR_SIZE: usize> ApsTableJournal<S, SECTOR_SIZE> {
    /// Version-1 slots in one configured journal sector.
    const LEGACY_SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(LEGACY_SLOT_SIZE);
    /// v2 slots plus v1 legacy slots across both sectors.
    const SCAN_CANDIDATES: usize = 2 * (Self::SLOTS_PER_SECTOR + Self::LEGACY_SLOTS_PER_SECTOR);
    /// Bytes in one configured logical journal sector.
    pub const SECTOR_SIZE: usize = SECTOR_SIZE;
    /// Committed-record slots in one configured journal sector.
    pub const SLOTS_PER_SECTOR: usize = SECTOR_SIZE.div_euclid(APS_TABLE_JOURNAL_SLOT_SIZE);
}

impl<S: NorFlash> ApsTableJournal<S> {
    /// Construct the default 4 KiB-sector journal.
    #[inline]
    #[must_use = "the journal is only built"]
    pub const fn new(storage: S, first_sector: u32, second_sector: u32) -> Self {
        Self::new_with_sector_size(storage, first_sector, second_sector)
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ApsTableJournal<S, SECTOR_SIZE> {
    /// Commit the outcome of a store of `tables` as `generation` into
    /// `sector`: the cache follows a committed record, and anything else
    /// forces a rescan.
    fn cache_result(&mut self, committed: bool, generation: u32, sector: usize, tables: &PersistentApsTables) {
        if committed {
            let located = self.cached.get_or_insert_with(LocatedTables::empty);
            located.generation = generation;
            located.sector = sector;
            located.tables.clone_from(tables);
        } else {
            self.cached = None;
            self.scanned = false;
        }
    }

    /// The logical sector and slot of scan candidate `index` (v2 slots
    /// first, then v1 legacy slots, each in sector/slot order) and whether it
    /// is a legacy slot.
    const fn candidate(index: usize) -> Option<(usize, usize, bool)> {
        let v2_slots = Self::SLOTS_PER_SECTOR.saturating_mul(2);
        if let Some(legacy_index) = index.checked_sub(v2_slots) {
            let Some(sector) = legacy_index.checked_div(Self::LEGACY_SLOTS_PER_SECTOR) else {
                return None;
            };
            let Some(slot) = legacy_index.checked_rem(Self::LEGACY_SLOTS_PER_SECTOR) else {
                return None;
            };
            Some((sector, slot, true))
        } else {
            let Some(sector) = index.checked_div(Self::SLOTS_PER_SECTOR) else {
                return None;
            };
            let Some(slot) = index.checked_rem(Self::SLOTS_PER_SECTOR) else {
                return None;
            };
            Some((sector, slot, false))
        }
    }

    /// Generation and sector of the newest committed record, without
    /// copying the tables.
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

    /// Erase the logical `sector`.
    fn erase_sector(&mut self, sector: usize) -> Result<(), Error> {
        let start = self.sector_start(sector)?;
        let end = offset_address(start, SECTOR_SIZE)?;
        self.storage.erase(start, end).or(Err(Error::Hardware))
    }

    /// The first slot of the logical `sector` that is still erased.
    fn first_erased_slot(&mut self, sector: usize) -> Result<Option<usize>, Error> {
        let mut chunk = [0_u8; READBACK_CHUNK];
        'slots: for slot in 0..Self::SLOTS_PER_SECTOR {
            let base = self.slot_address(sector, slot, APS_TABLE_JOURNAL_SLOT_SIZE)?;
            for offset in (0..APS_TABLE_JOURNAL_SLOT_SIZE).step_by(READBACK_CHUNK) {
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
            && APS_TABLE_JOURNAL_SLOT_SIZE.is_multiple_of(S::READ_SIZE)
            && READBACK_CHUNK.is_multiple_of(S::READ_SIZE)
            && APS_TABLE_JOURNAL_SLOT_SIZE.is_multiple_of(S::WRITE_SIZE)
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

    /// Construct a journal whose two logical sectors are `SECTOR_SIZE` bytes.
    ///
    /// `SECTOR_SIZE` must be a whole number of journal slots. The check runs at
    /// compile time, when the journal is instantiated: a journal of another
    /// sector size does not build.
    #[inline]
    #[must_use = "the journal is only built"]
    pub const fn new_with_sector_size(storage: S, first_sector: u32, second_sector: u32) -> Self {
        const {
            assert!(SECTOR_SIZE >= APS_TABLE_JOURNAL_SLOT_SIZE, "a sector holds at least one slot");
            assert!(SECTOR_SIZE.is_multiple_of(APS_TABLE_JOURNAL_SLOT_SIZE), "slots tile a sector");
        }
        Self { cached: None, scanned: false, sectors: [first_sector, second_sector], storage }
    }

    /// Read candidate `index` (v2 slots first, then v1 legacy slots, each in
    /// sector/slot order) into `record` and validate its header.
    fn read_candidate(
        &mut self,
        index: usize,
        record: &mut [u8; APS_TABLE_JOURNAL_SLOT_SIZE],
    ) -> Result<Option<(u32, usize)>, Error> {
        let Some((sector, slot, legacy)) = Self::candidate(index) else {
            return Ok(None);
        };
        if !legacy {
            let address = self.slot_address(sector, slot, APS_TABLE_JOURNAL_SLOT_SIZE)?;
            self.storage.read(address, record).or(Err(Error::Hardware))?;
            return Ok(record_header(record));
        }
        if !LEGACY_SLOT_SIZE.is_multiple_of(S::READ_SIZE) {
            return Ok(None);
        }
        let address = self.slot_address(sector, slot, LEGACY_SLOT_SIZE)?;
        let (legacy_record, _) = record.split_at_mut(LEGACY_SLOT_SIZE);
        self.storage.read(address, legacy_record).or(Err(Error::Hardware))?;
        Ok(legacy_record_header(legacy_record))
    }

    /// Select the newest decodable record and decode it straight into the
    /// cache with one reusable slot buffer.
    ///
    /// Equivalent to decoding every committed record and keeping the first
    /// one with the highest generation: candidates are tried in descending
    /// generation and, for equal generations, in scan order, and the first one
    /// whose payload decodes wins. A malformed payload falls through to the
    /// next candidate exactly as before.
    fn scan_into_cache(&mut self) -> Result<(), Error> {
        self.cached = None;
        let mut record = [0_u8; APS_TABLE_JOURNAL_SLOT_SIZE];
        // (generation, index) of the last candidate tried; the next pass
        // selects the best candidate strictly after it in that order.
        let mut tried: Option<(u32, usize)> = None;
        loop {
            let mut best: Option<(u32, usize)> = None;
            for index in 0..Self::SCAN_CANDIDATES {
                let Some((generation, _)) = self.read_candidate(index, &mut record)? else {
                    continue;
                };
                if tried.is_some_and(|(tried_generation, tried_index)| {
                    generation > tried_generation || (generation == tried_generation && index <= tried_index)
                }) {
                    continue;
                }
                if best.is_none_or(|(best_generation, _)| generation > best_generation) {
                    best = Some((generation, index));
                }
            }
            let Some((generation, index)) = best else {
                break;
            };
            tried = best;
            let Some((read_generation, encoded_len)) = self.read_candidate(index, &mut record)? else {
                continue;
            };
            let (Some((sector, _, _)), Some(encoded)) = (
                Self::candidate(index),
                RECORD_ENCODED_OFFSET.checked_add(encoded_len).and_then(|end| record.get(RECORD_ENCODED_OFFSET..end)),
            ) else {
                continue;
            };
            if read_generation != generation {
                continue;
            }
            let located = self.cached.get_or_insert_with(LocatedTables::empty);
            located.generation = read_generation;
            located.sector = sector;
            if PersistentApsTables::decode_into(encoded, &mut located.tables).is_ok() {
                return Ok(());
            }
        }
        self.cached = None;
        Ok(())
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

    /// Commit `tables` as `generation` into `slot` of the logical `sector`
    /// and verify it byte by byte.
    fn write_record(
        &mut self,
        sector: usize,
        slot: usize,
        generation: u32,
        tables: &PersistentApsTables,
    ) -> Result<(), Error> {
        tables.validate()?;
        let mut record = [0xFF_u8; APS_TABLE_JOURNAL_SLOT_SIZE];
        stage_record(&mut record, generation, tables).ok_or(Error::Corrupt)?;

        let address = self.slot_address(sector, slot, APS_TABLE_JOURNAL_SLOT_SIZE)?;
        let (prefix, _) = record.split_at(RECORD_PREFIX_LEN);
        self.storage.write(address, prefix).or(Err(Error::Hardware))?;
        // TLSR8258 can only program from SRAM; stage the marker on the stack.
        let (_, marker_onwards) = record.split_at_mut(RECORD_COMMIT_OFFSET);
        let (marker, _) = marker_onwards.split_at_mut(RECORD_COMMIT.len());
        marker.copy_from_slice(&RECORD_COMMIT);
        self.storage.write(offset_address(address, RECORD_COMMIT_OFFSET)?, marker).or(Err(Error::Hardware))?;

        // Byte-exact read-back of the whole committed slot against the staged
        // record (header, payload, erased tail, CRC and commit marker).
        let mut chunk = [0_u8; READBACK_CHUNK];
        let mut chunk_address = address;
        for expected in record.as_chunks::<READBACK_CHUNK>().0 {
            self.storage.read(chunk_address, &mut chunk).or(Err(Error::Hardware))?;
            if chunk != *expected {
                return Err(Error::Hardware);
            }
            chunk_address = offset_address(chunk_address, READBACK_CHUNK)?;
        }
        Ok(())
    }
}

impl<S: NorFlash, const SECTOR_SIZE: usize> ApsTableStore for ApsTableJournal<S, SECTOR_SIZE> {
    #[inline]
    fn load(&mut self) -> Result<Option<PersistentApsTables>, Error> {
        self.ensure_scanned()?;
        Ok(self.cached.as_ref().map(|located| located.tables.clone()))
    }

    #[inline]
    fn load_into(&mut self, tables: &mut PersistentApsTables) -> Result<bool, Error> {
        self.ensure_scanned()?;
        let Some(located) = self.cached.as_ref() else {
            return Ok(false);
        };
        tables.clone_from(&located.tables);
        Ok(true)
    }

    #[inline]
    fn store(&mut self, tables: &PersistentApsTables) -> Result<(), Error> {
        let current = self.current_location()?;
        let generation = match current {
            Some((generation, _)) => generation.checked_add(1).ok_or(Error::GenerationExhausted)?,
            None => 0,
        };

        if let Some((_, current_sector)) = current {
            if let Some(slot) = self.first_erased_slot(current_sector)? {
                let result = self.write_record(current_sector, slot, generation, tables);
                self.cache_result(result.is_ok(), generation, current_sector, tables);
                return result;
            }
            let target = other_sector(current_sector);
            let result = self.erase_sector(target).and_then(|()| self.write_record(target, 0, generation, tables));
            self.cache_result(result.is_ok(), generation, target, tables);
            return result;
        }

        let result = self.erase_sector(0).and_then(|()| self.write_record(0, 0, generation, tables));
        self.cache_result(result.is_ok(), generation, 0, tables);
        result
    }

    #[inline]
    fn stored_is_nonempty(&mut self) -> Result<bool, Error> {
        self.ensure_scanned()?;
        Ok(self.cached.as_ref().is_some_and(|located| !located.tables.is_empty()))
    }
}

/// Reads the fields of an encoded snapshot front to back.
struct Reader<'data> {
    /// The bytes not read yet.
    rest: &'data [u8],
}

impl<'data> Reader<'data> {
    /// The next `N` bytes.
    const fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, rest) = self.rest.split_first_chunk::<N>().ok_or(Error::Corrupt)?;
        self.rest = rest;
        Ok(*head)
    }

    /// The next byte.
    const fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.rest.split_first().ok_or(Error::Corrupt)?;
        self.rest = rest;
        Ok(byte)
    }

    /// The next `len` bytes.
    const fn bytes(&mut self, len: usize) -> Result<&'data [u8], Error> {
        let (head, rest) = self.rest.split_at_checked(len).ok_or(Error::Corrupt)?;
        self.rest = rest;
        Ok(head)
    }

    /// Whether every byte was read.
    const fn is_empty(&self) -> bool { self.rest.is_empty() }

    /// A reader of `data`.
    const fn new(data: &'data [u8]) -> Self { Self { rest: data } }

    /// The next little-endian 16-bit field.
    const fn u16(&mut self) -> Result<u16, Error> { self.array().map(u16::from_le_bytes) }

    /// The next little-endian 32-bit field.
    const fn u32(&mut self) -> Result<u32, Error> { self.array().map(u32::from_le_bytes) }
}

/// Writes the fields of an encoded snapshot front to back, never past the end
/// of its buffer.
struct Writer<'buf> {
    /// The buffer the snapshot goes to.
    buf: &'buf mut [u8],
    /// The bytes written so far.
    len: usize,
}

impl<'buf> Writer<'buf> {
    /// Write `byte`, `None` when the buffer is full.
    const fn byte(&mut self, byte: u8) -> Option<()> { self.put(&[byte]) }

    /// A writer at the start of `buf`.
    const fn new(buf: &'buf mut [u8]) -> Self { Self { buf, len: 0 } }

    /// Write `bytes`, `None` when they do not fit.
    const fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }
}

/// Stable fingerprint of the live APS tables and their Zigbee network.
///
/// Comparing this value with the last successful checkpoint makes every
/// binding/group mutation path persistence-aware without maintaining dirty
/// flags at each ZDO, ZCL, or Finding & Binding call site.
#[inline]
#[must_use = "the fingerprint is only computed"]
pub fn aps_table_fingerprint(
    extended_pan_id: IeeeAddress,
    bindings: &binding::Table,
    groups: &group::Table,
    security: &security::Context,
) -> u32 {
    let application_key_count =
        security.key_table().iter().filter(|entry| entry.key_type == ApsKeyType::ApplicationLinkKey).count();
    let mut hash =
        fnv1a(0x811C_9DC5, &[low_byte(bindings.len()), low_byte(groups.len()), low_byte(application_key_count)]);
    if bindings.is_empty() && groups.is_empty() && application_key_count == 0 {
        return hash;
    }
    hash = fnv1a(hash, &extended_pan_id);
    for entry in bindings.entries() {
        hash = fnv1a(hash, &entry.src_addr);
        hash = fnv1a(hash, &[entry.src_endpoint]);
        hash = fnv1a(hash, &entry.cluster_id.to_le_bytes());
        match entry.dst {
            binding::Destination::Group(group) => {
                hash = fnv1a(hash, &[dst_mode_code(binding::DestinationMode::Group)]);
                hash = fnv1a(hash, &group.to_le_bytes());
            },
            binding::Destination::Unicast { dst_addr, dst_endpoint } => {
                hash = fnv1a(hash, &[dst_mode_code(binding::DestinationMode::Extended)]);
                hash = fnv1a(hash, &dst_addr);
                hash = fnv1a(hash, &[dst_endpoint]);
            },
            _unknown => hash = fnv1a(hash, &[0xFF]),
        }
    }
    for group in groups.groups() {
        hash = fnv1a(hash, &group.group_address.to_le_bytes());
        hash = fnv1a(hash, &[low_byte(group.endpoint_list.len())]);
        hash = fnv1a(hash, group.endpoint_list.as_slice());
    }
    for entry in security.key_table().iter().filter(|entry| entry.key_type == ApsKeyType::ApplicationLinkKey) {
        hash = fnv1a(hash, &entry.partner_address);
        hash = fnv1a(hash, &entry.key);
        hash = fnv1a(hash, &entry.outgoing_frame_counter_limit.to_le_bytes());
    }
    hash
}

/// Decode one encoded binding entry.
const fn decode_binding(encoded: &[u8; BINDING_ENTRY_LEN]) -> Result<binding::Entry, Error> {
    let mut fields = Reader::new(encoded);
    let src_addr = fields.array()?;
    let src_endpoint = fields.byte()?;
    let cluster_id = fields.u16()?;
    let mode = fields.byte()?;
    if mode == dst_mode_code(binding::DestinationMode::Group) {
        let group = fields.u16()?;
        if fields.array::<7>()? != [0; 7] {
            return Err(Error::Corrupt);
        }
        Ok(binding::Entry::group(src_addr, src_endpoint, cluster_id, group))
    } else if mode == dst_mode_code(binding::DestinationMode::Extended) {
        let dst_addr = fields.array()?;
        let dst_endpoint = fields.byte()?;
        Ok(binding::Entry::unicast(src_addr, src_endpoint, cluster_id, dst_addr, dst_endpoint))
    } else {
        Err(Error::Corrupt)
    }
}

/// The wire code of a binding destination address mode (Table 2-13).
const fn dst_mode_code(mode: binding::DestinationMode) -> u8 { u8::from(mode) }

/// `N` bytes of `record` at `offset`, `None` past its end.
fn field<const N: usize>(record: &[u8], offset: usize) -> Option<[u8; N]> {
    record.get(offset..)?.first_chunk::<N>().copied()
}

/// One FNV-1a step over `bytes` from `hash`.
fn fnv1a(mut hash: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        hash ^= u32::from(*byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// v1 counterpart of [`record_header`], over a [`LEGACY_SLOT_SIZE`]-byte
/// `record`.
fn legacy_record_header(record: &[u8]) -> Option<(u32, usize)> {
    if field(record, 0)? != RECORD_MAGIC
        || field::<1>(record, 4)? != [1]
        || field(record, LEGACY_COMMIT_OFFSET)? != RECORD_COMMIT
    {
        return None;
    }
    let encoded_len = usize::from(u16::from_le_bytes(field(record, 5)?));
    if RECORD_ENCODED_OFFSET.checked_add(encoded_len)? > LEGACY_CRC_OFFSET {
        return None;
    }
    let expected_crc = u32::from_le_bytes(field(record, LEGACY_CRC_OFFSET)?);
    if !crc32_matches(record.get(..LEGACY_CRC_OFFSET)?, expected_crc) {
        return None;
    }
    let generation = u32::from_le_bytes(field(record, 8)?);
    Some((generation, encoded_len))
}

/// The low byte of `value`: the count byte of a bounded table.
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

/// Validate a committed v2 record's header, length and CRC and return its
/// generation and payload length. The payload itself is decoded only for
/// the selected candidate.
fn record_header(record: &[u8; APS_TABLE_JOURNAL_SLOT_SIZE]) -> Option<(u32, usize)> {
    if field(record, 0)? != RECORD_MAGIC
        || !matches!(field(record, 4)?, [1 | RECORD_VERSION])
        || field(record, RECORD_COMMIT_OFFSET)? != RECORD_COMMIT
    {
        return None;
    }
    let encoded_len = usize::from(u16::from_le_bytes(field(record, 5)?));
    if encoded_len > MAX_ENCODED_APS_TABLES_LEN || RECORD_ENCODED_OFFSET.checked_add(encoded_len)? > RECORD_CRC_OFFSET {
        return None;
    }
    let expected_crc = u32::from_le_bytes(field(record, RECORD_CRC_OFFSET)?);
    if !crc32_matches(record.get(..RECORD_CRC_OFFSET)?, expected_crc) {
        return None;
    }
    let generation = u32::from_le_bytes(field(record, 8)?);
    Some((generation, encoded_len))
}

/// Stage the uncommitted v2 record of `tables` as `generation` in the erased
/// `record`: header, payload, erased tail and CRC; the commit marker stays
/// erased. `None` when the encoded tables do not fit.
fn stage_record(
    record: &mut [u8; APS_TABLE_JOURNAL_SLOT_SIZE],
    generation: u32,
    tables: &PersistentApsTables,
) -> Option<()> {
    let payload_end = RECORD_ENCODED_OFFSET.checked_add(MAX_ENCODED_APS_TABLES_LEN)?;
    let payload =
        <&mut [u8; MAX_ENCODED_APS_TABLES_LEN]>::try_from(record.get_mut(RECORD_ENCODED_OFFSET..payload_end)?).ok()?;
    let encoded_len = tables.encode(payload);
    // `encode` zero-fills its whole buffer; unused payload bytes stay
    // erased exactly as in the original separately-encoded record.
    payload.get_mut(encoded_len..)?.fill(0xFF);
    let encoded_len_field = u16::try_from(encoded_len).ok()?.to_le_bytes();

    let mut header = Writer::new(record);
    header.put(&RECORD_MAGIC)?;
    header.byte(RECORD_VERSION)?;
    header.put(&encoded_len_field)?;
    header.byte(0)?;
    header.put(&generation.to_le_bytes())?;

    let crc = crc32_checked(record.get(..RECORD_CRC_OFFSET)?);
    let (_, crc_onwards) = record.split_at_mut(RECORD_CRC_OFFSET);
    Writer::new(crc_onwards).put(&crc.to_le_bytes())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "green-power")]
    use super::security;
    use super::{
        APS_TABLE_JOURNAL_SECTOR_SIZE,
        APS_TABLE_JOURNAL_SLOT_SIZE,
        ApsTableJournal,
        ApsTableStore,
        Error,
        LEGACY_COMMIT_OFFSET,
        LEGACY_CRC_OFFSET,
        LEGACY_SLOT_SIZE,
        MAX_BINDING_ENTRIES,
        MAX_ENCODED_APS_TABLES_LEN,
        MAX_ENDPOINTS_PER_GROUP,
        MAX_GROUPS,
        MAX_PERSISTED_APPLICATION_KEYS,
        MAX_PERSISTED_GROUPS,
        PersistentApplicationLinkKey,
        PersistentApsTables,
        RECORD_COMMIT,
        RECORD_COMMIT_OFFSET,
        RECORD_CRC_OFFSET,
        RECORD_ENCODED_OFFSET,
        RECORD_MAGIC,
        RECORD_VERSION,
        Ram,
        binding,
        crc32_checked,
        group,
    };
    use crate::flash_source_guard::StaticSourceGuard;
    use embedded_storage::nor_flash::{ErrorType, NorFlash, NorFlashError, NorFlashErrorKind, ReadNorFlash};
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

    /// Byte size of the 8 KiB erase pages of the EFR32 Series 2 flash.
    const PAGE_8K: usize = 8 * 1024;
    /// Start address of the second sector of a default journal.
    const SECOND_SECTOR: u32 = 4096;
    /// Start address of the second sector of an 8 KiB-page journal.
    const SECOND_PAGE: u32 = 8192;
    /// The device's own IEEE address.
    const LOCAL: IeeeAddress = [0x11; 8];
    /// A remote device's IEEE address.
    const REMOTE: IeeeAddress = [0x22; 8];
    /// The extended PAN ID of the network.
    const EPID: IeeeAddress = [0x33; 8];

    /// An 8 KiB-page journal.
    type Journal8K = ApsTableJournal<PageFlash8K, PAGE_8K>;

    /// The flash error of the mocks.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct MockError;

    impl NorFlashError for MockError {
        fn kind(&self) -> NorFlashErrorKind { NorFlashErrorKind::Other }
    }

    /// Two 4 KiB sectors of byte-programmable flash with fault injection.
    #[derive(Clone)]
    struct MockFlash {
        /// The flash contents.
        bytes:                   [u8; APS_TABLE_JOURNAL_SECTOR_SIZE * 2],
        /// Absolute offset whose programming is silently skipped (a write
        /// that reports success but does not stick).
        drop_program_at:         Option<usize>,
        /// Every read fails.
        fail_reads:              bool,
        /// Programs that succeed before every further one fails.
        programs_before_failure: Option<usize>,
    }

    impl MockFlash {
        /// Erased flash without faults.
        const fn new() -> Self {
            Self {
                bytes:                   [0xFF; APS_TABLE_JOURNAL_SECTOR_SIZE * 2],
                drop_program_at:         None,
                fail_reads:              false,
                programs_before_failure: None,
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
            if self.fail_reads {
                return Err(MockError);
            }
            let start = usize::try_from(offset).or(Err(MockError))?;
            let end = start.checked_add(bytes.len()).ok_or(MockError)?;
            let source = self.bytes.get(start..end).ok_or(MockError)?;
            bytes.copy_from_slice(source);
            Ok(())
        }
    }

    impl NorFlash for MockFlash {
        const ERASE_SIZE: usize = APS_TABLE_JOURNAL_SECTOR_SIZE;
        const WRITE_SIZE: usize = 1;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let start = usize::try_from(from).or(Err(MockError))?;
            let end = usize::try_from(to).or(Err(MockError))?;
            let range = self.bytes.get_mut(start..end).ok_or(MockError)?;
            range.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if let Some(remaining) = self.programs_before_failure.as_mut() {
                *remaining = remaining.checked_sub(1).ok_or(MockError)?;
            }
            let start = usize::try_from(offset).or(Err(MockError))?;
            let end = start.checked_add(bytes.len()).ok_or(MockError)?;
            let drop_at = self.drop_program_at;
            let destination = self.bytes.get_mut(start..end).ok_or(MockError)?;
            for (index, (stored, programmed)) in destination.iter_mut().zip(bytes).enumerate() {
                if (*stored & *programmed) != *programmed {
                    return Err(MockError);
                }
                if drop_at != start.checked_add(index) {
                    *stored &= *programmed;
                }
            }
            Ok(())
        }
    }

    // ── 8 KiB erase pages (EFR32 Series 2 internal flash) ──────────

    /// Two 8 KiB pages of word-programmable flash.
    struct PageFlash8K {
        /// The flash contents.
        bytes:                   [u8; PAGE_8K * 2],
        /// Programs that succeed before every further one fails.
        programs_before_failure: Option<usize>,
    }

    impl PageFlash8K {
        /// Erased flash without faults.
        const fn new() -> Self { Self { bytes: [0xFF; PAGE_8K * 2], programs_before_failure: None } }
    }

    impl ErrorType for PageFlash8K {
        type Error = MockError;
    }

    impl ReadNorFlash for PageFlash8K {
        const READ_SIZE: usize = 4;

        fn capacity(&self) -> usize { self.bytes.len() }

        fn read(&mut self, offset: u32, bytes: &mut [u8]) -> Result<(), Self::Error> {
            let start = usize::try_from(offset).or(Err(MockError))?;
            let end = start.checked_add(bytes.len()).ok_or(MockError)?;
            let source = self.bytes.get(start..end).ok_or(MockError)?;
            bytes.copy_from_slice(source);
            Ok(())
        }
    }

    impl NorFlash for PageFlash8K {
        const ERASE_SIZE: usize = PAGE_8K;
        const WRITE_SIZE: usize = 4;

        fn erase(&mut self, from: u32, to: u32) -> Result<(), Self::Error> {
            let start = usize::try_from(from).or(Err(MockError))?;
            let end = usize::try_from(to).or(Err(MockError))?;
            if !start.is_multiple_of(PAGE_8K) || !end.is_multiple_of(PAGE_8K) {
                return Err(MockError);
            }
            self.bytes.get_mut(start..end).ok_or(MockError)?.fill(0xFF);
            Ok(())
        }

        fn write(&mut self, offset: u32, bytes: &[u8]) -> Result<(), Self::Error> {
            if let Some(remaining) = self.programs_before_failure.as_mut() {
                *remaining = remaining.checked_sub(1).ok_or(MockError)?;
            }
            let start = usize::try_from(offset).or(Err(MockError))?;
            if !start.is_multiple_of(4) || !bytes.len().is_multiple_of(4) {
                return Err(MockError);
            }
            let end = start.checked_add(bytes.len()).ok_or(MockError)?;
            let destination = self.bytes.get_mut(start..end).ok_or(MockError)?;
            for (stored, programmed) in destination.iter_mut().zip(bytes) {
                *stored &= *programmed;
            }
            Ok(())
        }
    }

    /// GPEP (242) memberships belong to the GP Proxy Table: the APS snapshot
    /// drops them instead of rejecting the whole table as corrupt.
    #[cfg(feature = "green-power")]
    #[test]
    fn capture_excludes_green_power_endpoint_groups() {
        let mut groups = group::Table::new();
        assert!(groups.add_group(0x1234, 1));
        assert!(groups.add_group(0x0B84, zigbee_gp::GP_ENDPOINT));
        let bindings = binding::Table::new();
        let plain = assert_ok!(PersistentApsTables::capture(EPID, &bindings, &groups));
        assert!(plain.groups().is_member(0x1234, 1));
        assert!(!plain.groups().is_member(0x0B84, zigbee_gp::GP_ENDPOINT));
        let secured =
            assert_ok!(PersistentApsTables::capture_with_security(EPID, &bindings, &groups, &security::Context::new()));
        assert!(secured.groups().is_member(0x1234, 1));
        assert!(!secured.groups().is_member(0x0B84, zigbee_gp::GP_ENDPOINT));
    }

    #[test]
    fn default_journal_rejects_8k_erase_pages() {
        let mut journal = ApsTableJournal::new(PageFlash8K::new(), 0, SECOND_PAGE);
        assert_eq!(journal.load(), Err(Error::Hardware));
    }

    /// The encoded `tables` and their length.
    fn encoded(tables: &PersistentApsTables) -> ([u8; MAX_ENCODED_APS_TABLES_LEN], usize) {
        let mut encoded = [0_u8; MAX_ENCODED_APS_TABLES_LEN];
        let len = tables.encode(&mut encoded);
        (encoded, len)
    }

    /// HW-04 HIL fixture: a valid APS journal owned by a foreign network, so a
    /// router restore takes `ForeignNetwork` -> clear ->
    /// `ApsTableStore::store`. Run with `HW04_FOREIGN_APS_IMAGE=<path> cargo
    /// test -- --ignored`.
    #[test]
    #[ignore = "writes the HW-04 HIL foreign-APS NV image"]
    fn hw04_dump_foreign_aps_image() {
        let path = assert_ok!(env::var("HW04_FOREIGN_APS_IMAGE"));
        // HW04_APS_EPID (16 hex digits, on-air byte order) binds the fixture
        // to a real network so restore keeps it; default is foreign.
        let epid = match env::var("HW04_APS_EPID") {
            Ok(hex) => assert_some!(parse_ieee(&hex), "HW04_APS_EPID is not 16 hex digits"),
            Err(_) => [0x5A; 8],
        };
        let mut journal = ApsTableJournal::new(MockFlash::new(), 0, SECOND_SECTOR);
        let mut tables = PersistentApsTables::new(epid);
        assert!(tables.groups.add_group(0x4242, 1));
        // HW04_APS_SRC_IEEE / HW04_APS_DST_IEEE (on-air order) add a group
        // and a unicast Identify binding owned by the device under test.
        if let Ok(src_hex) = env::var("HW04_APS_SRC_IEEE") {
            let src = assert_some!(parse_ieee(&src_hex), "HW04_APS_SRC_IEEE is not 16 hex digits");
            assert_eq!(tables.bindings.add(binding::Entry::group(src, 1, 0x0003, 0x4242)), Ok(()));
            if let Ok(dst_hex) = env::var("HW04_APS_DST_IEEE") {
                let dst = assert_some!(parse_ieee(&dst_hex), "HW04_APS_DST_IEEE is not 16 hex digits");
                assert_eq!(tables.bindings.add(binding::Entry::unicast(src, 1, 0x0003, dst, 1)), Ok(()));
            }
        }
        assert_eq!(journal.store(&tables), Ok(()));
        let flash = journal.into_storage();
        assert_ok!(fs::write(path, flash.bytes.as_slice()));
    }

    #[test]
    fn hw03_commit_marker_is_not_programmed_from_static_constant() {
        /// The commit marker constant the journal must not program from.
        static FORBIDDEN: [&[u8]; 1] = [&RECORD_COMMIT];
        let mut journal = ApsTableJournal::new(StaticSourceGuard::new(MockFlash::new(), &FORBIDDEN), 0, SECOND_SECTOR);
        let tables = snapshot();
        assert_eq!(journal.store(&tables), Ok(()));
        assert_eq!(journal.storage().rejected, 0);
        assert_eq!(journal.load(), Ok(Some(tables)));
    }

    #[test]
    fn hw04_equal_generations_keep_the_first_record_in_scan_order() {
        let first = snapshot();
        let mut second = snapshot();
        assert!(second.groups.add_group(0x5555, 4));
        let mut flash = MockFlash::new();
        let (first_payload, first_len) = encoded(&first);
        let first_record = raw_record(4, assert_some!(first_payload.get(..first_len), "the payload fits"));
        assert_some!(flash.bytes.get_mut(..2048), "the slot fits").copy_from_slice(&first_record);
        let (second_payload, second_len) = encoded(&second);
        let second_record = raw_record(4, assert_some!(second_payload.get(..second_len), "the payload fits"));
        assert_some!(flash.bytes.get_mut(4096..6144), "the slot fits").copy_from_slice(&second_record);
        assert_eq!(open_journal(flash).load(), Ok(Some(first)));
    }

    #[test]
    fn hw04_in_place_encoding_keeps_exact_on_flash_bytes() {
        for tables in [PersistentApsTables::new(EPID), snapshot(), maximal_snapshot()] {
            let mut journal = open_journal(MockFlash::new());
            assert_eq!(journal.store(&tables), Ok(()));
            assert_eq!(journal.store(&tables), Ok(()));
            let flash = journal.into_storage();
            assert_eq!(flash.bytes.get(..2048), Some(reference_record(0, &tables).as_slice()));
            assert_eq!(flash.bytes.get(2048..4096), Some(reference_record(1, &tables).as_slice()));
            let mut reopened = open_journal(flash);
            assert_eq!(reopened.load(), Ok(Some(tables)));
        }
    }

    /// HW-04: the journal's `load_into` / `stored_is_nonempty` overrides
    /// agree with `load` and with the trait defaults (via `Ram`)
    /// for absent, empty and populated snapshots, including after reopen.
    #[test]
    fn hw04_load_into_and_stored_is_nonempty_match_load() {
        let sentinel = maximal_snapshot();
        let mut ram = Ram::new();
        let mut journal = open_journal(MockFlash::new());

        let mut target = sentinel.clone();
        assert_eq!(journal.load_into(&mut target), Ok(false));
        assert_eq!(target, sentinel);
        assert_eq!(ram.load_into(&mut target), Ok(false));
        assert_eq!(target, sentinel);
        assert_eq!(journal.stored_is_nonempty(), Ok(false));
        assert_eq!(ram.stored_is_nonempty(), Ok(false));

        for tables in [PersistentApsTables::new(EPID), snapshot()] {
            assert_eq!(journal.store(&tables), Ok(()));
            assert_eq!(ram.store(&tables), Ok(()));
            let expected_nonempty = !tables.is_empty();
            let stores: [&mut dyn ApsTableStore; 2] = [&mut journal, &mut ram];
            for store in stores {
                let mut loaded = sentinel.clone();
                assert_eq!(store.load_into(&mut loaded), Ok(true));
                assert_eq!(loaded, tables);
                assert_eq!(store.stored_is_nonempty(), Ok(expected_nonempty));
            }
        }

        let mut reopened = open_journal(journal.into_storage());
        assert_eq!(reopened.stored_is_nonempty(), Ok(true));
        let mut reloaded = sentinel;
        assert_eq!(reopened.load_into(&mut reloaded), Ok(true));
        assert_eq!(reloaded, snapshot());

        reopened.storage.fail_reads = true;
        let mut failing = open_journal(reopened.into_storage());
        assert_eq!(failing.stored_is_nonempty(), Err(Error::Hardware));
        let mut untouched = snapshot();
        assert_eq!(failing.load_into(&mut untouched), Err(Error::Hardware));
        assert_eq!(untouched, snapshot());
    }

    #[test]
    fn hw04_malformed_newest_payload_falls_back_to_previous_generation() {
        let older = snapshot();
        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.store(&older), Ok(()));
        let mut flash = journal.into_storage();
        // CRC-valid, committed, higher generation, but undecodable payload.
        let (mut payload, len) = encoded(&older);
        *assert_some!(payload.get_mut(9 + 11), "the first binding is encoded") = 0xFF;
        let record = raw_record(9, assert_some!(payload.get(..len), "the payload fits"));
        assert_some!(flash.bytes.get_mut(4096..6144), "the slot fits").copy_from_slice(&record);

        let mut reopened = open_journal(flash);
        assert_eq!(reopened.load(), Ok(Some(older.clone())));
        // The next generation follows the selected decodable record.
        let mut newer = older;
        assert!(newer.groups.add_group(0x7777, 3));
        assert_eq!(reopened.store(&newer), Ok(()));
        let rewritten = reopened.into_storage();
        assert_eq!(rewritten.bytes.get(2048..4096), Some(reference_record(1, &newer).as_slice()));
        assert_eq!(open_journal(rewritten).load(), Ok(Some(newer)));
    }

    #[test]
    fn hw04_scan_read_error_leaves_no_cached_state() {
        let expected = snapshot();
        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.store(&expected), Ok(()));
        let mut flash = journal.into_storage();
        flash.fail_reads = true;
        let mut reopened = open_journal(flash);
        assert_eq!(reopened.load(), Err(Error::Hardware));
        assert!(reopened.cached.is_none() && !reopened.scanned, "a failed scan caches nothing");
        assert_eq!(reopened.store(&expected), Err(Error::Hardware));
        reopened.storage.fail_reads = false;
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn hw04_store_after_restore_uses_cached_location_without_clone() {
        // Restore, then store twice more: generations 1 and 2 roll into the
        // second sector exactly as before, from location metadata alone.
        let mut tables = snapshot();
        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.store(&tables), Ok(()));
        assert_eq!(journal.store(&tables), Ok(()));
        let mut reopened = open_journal(journal.into_storage());
        assert_eq!(reopened.load(), Ok(Some(tables.clone())));
        assert!(tables.groups.add_group(0x6666, 5));
        assert_eq!(reopened.store(&tables), Ok(()));
        let flash = reopened.into_storage();
        assert_eq!(flash.bytes.get(4096..6144), Some(reference_record(2, &tables).as_slice()));
        assert_eq!(open_journal(flash).load(), Ok(Some(tables)));
    }

    #[test]
    fn hw04_verify_mismatch_is_a_hardware_error_and_invalidates_the_cache() {
        let expected = snapshot();
        let mut journal = open_journal(MockFlash::new());
        assert_eq!(journal.store(&expected), Ok(()));

        let mut replacement = expected.clone();
        assert!(replacement.groups.add_group(0x4567, 1));
        // A payload byte in slot 1 silently fails to program.
        journal.storage.drop_program_at = Some(2048 + RECORD_ENCODED_OFFSET);
        assert_eq!(journal.store(&replacement), Err(Error::Hardware));
        assert!(journal.cached.is_none() && !journal.scanned, "a failed verification forces a rescan");
        journal.storage.drop_program_at = None;
        // The CRC no longer matches, so the rescan returns the old generation.
        assert_eq!(journal.load(), Ok(Some(expected)));
    }

    #[test]
    fn interrupted_commit_preserves_the_previous_generation() {
        let mut journal = ApsTableJournal::new(MockFlash::new(), 0, SECOND_SECTOR);
        let expected = snapshot();
        assert_eq!(journal.store(&expected), Ok(()));

        let mut flash = journal.into_storage();
        flash.programs_before_failure = Some(1);
        let mut interrupted = ApsTableJournal::new(flash, 0, SECOND_SECTOR);
        let mut replacement = expected.clone();
        assert!(replacement.groups.add_group(0x4567, 1));
        assert_eq!(interrupted.store(&replacement), Err(Error::Hardware));

        let survived = interrupted.into_storage();
        let mut reopened = ApsTableJournal::new(survived, 0, SECOND_SECTOR);
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn interrupted_sector_rollover_preserves_the_full_previous_sector() {
        let mut journal = ApsTableJournal::new(MockFlash::new(), 0, SECOND_SECTOR);
        let mut expected = snapshot();
        for endpoint in 3..=6 {
            assert!(expected.groups.add_group(0x1234, endpoint));
            assert_eq!(journal.store(&expected), Ok(()));
        }

        let mut flash = journal.into_storage();
        flash.programs_before_failure = Some(1);
        let mut interrupted = ApsTableJournal::new(flash, 0, SECOND_SECTOR);
        let mut replacement = expected.clone();
        assert!(replacement.groups.add_group(0x1234, 7));
        assert_eq!(interrupted.store(&replacement), Err(Error::Hardware));

        let survived = interrupted.into_storage();
        let mut reopened = ApsTableJournal::new(survived, 0, SECOND_SECTOR);
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn invalid_journal_geometry_is_rejected() {
        let mut journal = ApsTableJournal::new(MockFlash::new(), 0, 0);
        assert_eq!(journal.load(), Err(Error::Hardware));
    }

    #[test]
    fn journal_8k_rolls_over_and_survives_interruption() {
        assert_eq!(Journal8K::SLOTS_PER_SECTOR, 4);
        let mut journal = journal_8k(PageFlash8K::new());
        let mut expected = snapshot();
        // Ten commits: two rollovers across the 8 KiB pages.
        for round in 0..10_u8 {
            if round < 5 {
                assert!(expected.groups.add_group(0x1234, round.saturating_add(3)));
            }
            assert_eq!(journal.store(&expected), Ok(()));
        }
        let mut flash = journal.into_storage();
        flash.programs_before_failure = Some(1);
        let mut interrupted = journal_8k(flash);
        let mut replacement = expected.clone();
        assert!(replacement.groups.add_group(0x1234, 20));
        assert_eq!(interrupted.store(&replacement), Err(Error::Hardware));
        let mut survived = interrupted.into_storage();
        survived.programs_before_failure = None;
        let mut reopened = journal_8k(survived);
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    #[test]
    fn journal_migrates_version_one_1024_byte_slots() {
        let expected = snapshot();
        let (encoded, current_len) = encoded(&expected);
        // The version-1 payload: the current one without the key count.
        let legacy_len = assert_some!(current_len.checked_sub(1), "the payload has a key count");
        let legacy_payload = assert_some!(encoded.get(..legacy_len), "the payload fits");
        let legacy_len_field = assert_ok!(u16::try_from(legacy_len)).to_le_bytes();
        let mut record = [0xFF_u8; LEGACY_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = 1;
        record[5..7].copy_from_slice(&legacy_len_field);
        record[8..12].copy_from_slice(&7_u32.to_le_bytes());
        let payload_end = assert_some!(RECORD_ENCODED_OFFSET.checked_add(legacy_len), "the payload fits");
        assert_some!(record.get_mut(RECORD_ENCODED_OFFSET..payload_end), "the payload fits")
            .copy_from_slice(legacy_payload);
        let crc = crc32_checked(&record[..LEGACY_CRC_OFFSET]);
        record[LEGACY_CRC_OFFSET..LEGACY_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        record[LEGACY_COMMIT_OFFSET..LEGACY_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);

        let mut flash = MockFlash::new();
        flash.bytes[..LEGACY_SLOT_SIZE].copy_from_slice(&record);
        let mut journal = ApsTableJournal::new(flash, 0, SECOND_SECTOR);
        assert_eq!(journal.load(), Ok(Some(expected.clone())));

        let mut replacement = expected;
        assert!(replacement.groups.add_group(0x4567, 1));
        assert_eq!(journal.store(&replacement), Ok(()));
        let migrated = journal.into_storage();
        let mut reopened = ApsTableJournal::new(migrated, 0, SECOND_SECTOR);
        assert_eq!(reopened.load(), Ok(Some(replacement)));
    }

    #[test]
    fn journal_round_trip_and_generation_rollover() {
        let mut journal = ApsTableJournal::new(MockFlash::new(), 0, SECOND_SECTOR);
        let mut expected = snapshot();
        for endpoint in 3..=7 {
            assert!(expected.groups.add_group(0x1234, endpoint));
            assert_eq!(journal.store(&expected), Ok(()));
        }

        let flash = journal.into_storage();
        let mut reopened = ApsTableJournal::new(flash, 0, SECOND_SECTOR);
        assert_eq!(reopened.load(), Ok(Some(expected)));
    }

    /// An 8 KiB-page journal on `flash`.
    const fn journal_8k(flash: PageFlash8K) -> Journal8K { Journal8K::new_with_sector_size(flash, 0, SECOND_PAGE) }

    /// Tables at every capacity limit, so the in-place encoding covers the
    /// largest payload the record can carry.
    fn maximal_snapshot() -> PersistentApsTables {
        let mut tables = PersistentApsTables::new(EPID);
        for (index, cluster) in (0..MAX_BINDING_ENTRIES).zip(0_u16..) {
            let entry = if index.is_multiple_of(2) {
                let endpoint = u8::try_from(index.rem_euclid(200)).unwrap_or(u8::MAX).saturating_add(1);
                binding::Entry::unicast(LOCAL, 1, cluster, REMOTE, endpoint)
            } else {
                binding::Entry::group(LOCAL, 2, cluster, cluster.saturating_add(0x1000))
            };
            assert_eq!(tables.bindings.add(entry), Ok(()));
        }
        for (_, group) in (0..MAX_PERSISTED_GROUPS).zip(0x2000_u16..) {
            for (_, endpoint) in (0..MAX_ENDPOINTS_PER_GROUP).zip(1_u8..) {
                assert!(tables.groups.add_group(group, endpoint));
            }
        }
        for (index, number) in (0..MAX_PERSISTED_APPLICATION_KEYS).zip(0_u8..) {
            let mut partner_address = [0x40; 8];
            partner_address[7] = number.saturating_add(1);
            assert_eq!(
                tables.application_keys.push(PersistentApplicationLinkKey {
                    incoming_frame_counter: u32::from(number),
                    incoming_frame_counter_valid: index.is_multiple_of(2),
                    key: [number; 16],
                    outgoing_frame_counter_limit: 0x1000_u32.saturating_add(u32::from(number)),
                    partner_address,
                }),
                Ok(())
            );
        }
        assert_eq!(tables.validate(), Ok(()));
        tables
    }

    /// A full group table (26 groups on the coordinator NCP) persists its
    /// first 16 groups: the record is the one a 16-group table encodes, which
    /// every earlier image reads, and it loads back as those 16 groups.
    #[test]
    fn a_capture_persists_at_most_sixteen_groups() {
        assert_eq!(MAX_PERSISTED_GROUPS, MAX_GROUPS.min(16));
        let mut live = group::Table::new();
        let mut first = group::Table::new();
        for (index, address) in (0..MAX_GROUPS).zip(0x3000_u16..) {
            assert!(live.add_group(address, 1));
            if index < MAX_PERSISTED_GROUPS {
                assert!(first.add_group(address, 1));
            }
        }
        let bindings = binding::Table::new();
        let captured = assert_ok!(PersistentApsTables::capture(EPID, &bindings, &live));
        let expected = assert_ok!(PersistentApsTables::capture(EPID, &bindings, &first));
        assert_eq!(captured.groups().len(), MAX_PERSISTED_GROUPS);
        let mut encoded = [0_u8; MAX_ENCODED_APS_TABLES_LEN];
        let mut reference = [0_u8; MAX_ENCODED_APS_TABLES_LEN];
        let len = captured.encode(&mut encoded);
        assert_eq!(len, expected.encode(&mut reference));
        assert_eq!(encoded, reference, "the record of the first 16 groups");
        let stored = assert_some!(encoded.get(..len), "the record's payload");
        assert_eq!(assert_ok!(PersistentApsTables::decode(stored)), expected);
        let mut journal = open_journal(MockFlash::new());
        assert_ok!(journal.store(&captured));
        assert_eq!(assert_some!(assert_ok!(journal.load()), "a stored snapshot"), expected);
    }

    /// A default journal on `flash`.
    const fn open_journal(flash: MockFlash) -> ApsTableJournal<MockFlash> {
        ApsTableJournal::new(flash, 0, SECOND_SECTOR)
    }

    /// The IEEE address spelled by the first 16 hexadecimal digits of `hex`.
    fn parse_ieee(hex: &str) -> Option<IeeeAddress> {
        let mut address = [0_u8; 8];
        let (digits, _) = hex.as_bytes().as_chunks::<2>();
        for (byte, pair) in address.iter_mut().zip(digits) {
            *byte = u8::from_str_radix(str::from_utf8(pair).ok()?, 16).ok()?;
        }
        if digits.len() < address.len() {
            return None;
        }
        Some(address)
    }

    /// Committed v2 record with a valid CRC around an arbitrary payload.
    fn raw_record(generation: u32, payload: &[u8]) -> [u8; 2048] {
        let mut record = [0xFF_u8; APS_TABLE_JOURNAL_SLOT_SIZE];
        record[0..4].copy_from_slice(&RECORD_MAGIC);
        record[4] = RECORD_VERSION;
        record[5..7].copy_from_slice(&u16::try_from(payload.len()).unwrap_or(u16::MAX).to_le_bytes());
        record[7] = 0;
        record[8..12].copy_from_slice(&generation.to_le_bytes());
        if let Some(stored) =
            RECORD_ENCODED_OFFSET.checked_add(payload.len()).and_then(|end| record.get_mut(RECORD_ENCODED_OFFSET..end))
        {
            stored.copy_from_slice(payload);
        }
        let crc = crc32_checked(&record[..RECORD_CRC_OFFSET]);
        record[RECORD_CRC_OFFSET..RECORD_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        record[RECORD_COMMIT_OFFSET..RECORD_COMMIT_OFFSET + 4].copy_from_slice(&RECORD_COMMIT);
        record
    }

    /// Independent reference for the committed v2 slot layout, built the way
    /// the journal did before HW-04 (separate encode buffer, then copy).
    fn reference_record(generation: u32, tables: &PersistentApsTables) -> [u8; 2048] {
        let (encoded, encoded_len) = encoded(tables);
        raw_record(generation, encoded.get(..encoded_len).unwrap_or_default())
    }

    /// A unicast and a group binding and one group with two endpoints.
    fn snapshot() -> PersistentApsTables {
        let mut tables = PersistentApsTables::new(EPID);
        assert_eq!(tables.bindings.add(binding::Entry::unicast(LOCAL, 1, 0x0402, REMOTE, 2)), Ok(()));
        assert_eq!(tables.bindings.add(binding::Entry::group(LOCAL, 1, 0x0006, 0x1234)), Ok(()));
        assert!(tables.groups.add_group(0x1234, 1));
        assert!(tables.groups.add_group(0x1234, 2));
        tables
    }

    #[test]
    fn snapshot_rejects_foreign_or_malformed_state() {
        let mut tables = snapshot();
        tables.extended_pan_id = [0; 8];
        assert_eq!(tables.validate(), Err(Error::Corrupt));

        let (mut encoded, len) = encoded(&snapshot());
        *assert_some!(encoded.get_mut(9 + 11), "the first binding is encoded") = 0xFF;
        let payload = assert_some!(encoded.get(..len), "the payload fits");
        assert_eq!(PersistentApsTables::decode(payload), Err(Error::Corrupt));
    }

    #[test]
    fn snapshot_round_trip() {
        let expected = snapshot();
        let (encoded, len) = encoded(&expected);
        let payload = assert_some!(encoded.get(..len), "the payload fits");
        assert_eq!(PersistentApsTables::decode(payload), Ok(expected));
    }
}
