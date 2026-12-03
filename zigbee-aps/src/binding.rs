//! APS binding table (Zigbee spec 2.2.8.2).
//!
//! The binding table maps (source address, source endpoint, cluster) to
//! one or more destinations. It is used for indirect addressing: when
//! the APS layer receives a data request with address mode = Indirect,
//! it looks up matching binding entries to determine where to send the frame.

use zigbee_types::IeeeAddress;

/// Maximum number of entries in the binding table.
pub const MAX_BINDING_ENTRIES: usize = 32;

// ── Destination address in a binding entry ──────────────────────

/// Binding destination — either a group or a specific device+endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-zdo and zigbee-runtime match both destinations without a wildcard; the switch belongs to the \
              integration step"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-zdo, zigbee-bdb, zigbee-runtime and the stack's tests name `binding::BindingDst`; the rename \
              belongs to the integration step"
)]
pub enum BindingDst {
    /// Group address (16-bit).
    Group(u16),
    /// Unicast: IEEE address + endpoint.
    Unicast {
        /// IEEE address of the destination device.
        dst_addr:     IeeeAddress,
        /// Destination endpoint.
        dst_endpoint: u8,
    },
}

/// Destination address mode in a binding entry (Zigbee spec Table 2-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-zdo and zigbee-runtime match both modes and cast them to their wire code with `as`, which a \
              non-exhaustive enum forbids; the switch belongs to the integration step"
)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-zdo and zigbee-runtime name `binding::BindingDstMode`; the rename belongs to the integration step"
)]
pub enum BindingDstMode {
    /// 16-bit group address.
    Group    = 0x01,
    /// 64-bit IEEE address + endpoint.
    Extended = 0x03,
}

// ── Binding entry ───────────────────────────────────────────────

/// A single binding table entry (Zigbee spec Table 2-13).
///
/// Each entry maps the source address, source endpoint and cluster
/// (`src_addr`, `src_endpoint`, `cluster_id`) to a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-zdo, zigbee-bdb, zigbee-runtime, the router application and the stack's tests name \
              `binding::BindingEntry`; the rename belongs to the integration step"
)]
pub struct BindingEntry {
    /// Cluster identifier.
    pub cluster_id:    u16,
    /// Destination.
    pub dst:           BindingDst,
    /// Destination address mode.
    pub dst_addr_mode: BindingDstMode,
    /// Source IEEE address (this device, typically).
    pub src_addr:      IeeeAddress,
    /// Source endpoint (1-240).
    pub src_endpoint:  u8,
}

impl BindingEntry {
    /// Whether this entry binds the source endpoint `src_endpoint` of
    /// `src_addr` for the cluster `cluster_id`.
    fn binds_source(&self, src_addr: IeeeAddress, src_endpoint: u8, cluster_id: u16) -> bool {
        self.src_addr == src_addr && self.src_endpoint == src_endpoint && self.cluster_id == cluster_id
    }

    /// Create a group binding entry.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn group(src_addr: IeeeAddress, src_endpoint: u8, cluster_id: u16, group_address: u16) -> Self {
        Self {
            src_addr,
            src_endpoint,
            cluster_id,
            dst_addr_mode: BindingDstMode::Group,
            dst: BindingDst::Group(group_address),
        }
    }

    /// Whether this entry binds the source endpoint `src_endpoint` of
    /// `src_addr` for the cluster `cluster_id` to the destination `dst`.
    fn same_binding(&self, src_addr: IeeeAddress, src_endpoint: u8, cluster_id: u16, dst: &BindingDst) -> bool {
        self.binds_source(src_addr, src_endpoint, cluster_id) && self.dst == *dst
    }

    /// Create a unicast binding entry.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn unicast(
        src_addr: IeeeAddress,
        src_endpoint: u8,
        cluster_id: u16,
        dst_addr: IeeeAddress,
        dst_endpoint: u8,
    ) -> Self {
        Self {
            src_addr,
            src_endpoint,
            cluster_id,
            dst_addr_mode: BindingDstMode::Extended,
            dst: BindingDst::Unicast { dst_addr, dst_endpoint },
        }
    }
}

// ── Binding table ───────────────────────────────────────────────

/// Fixed-capacity binding table.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::module_name_repetitions,
    reason = "zigbee-runtime, the router application and the stack's tests name `binding::BindingTable`; the rename \
              belongs to the integration step"
)]
pub struct BindingTable {
    /// The entries, in insertion order (a removal moves the last entry into
    /// the freed slot).
    entries: heapless::Vec<BindingEntry, MAX_BINDING_ENTRIES>,
}

impl BindingTable {
    /// Add a binding entry.
    ///
    /// # Errors
    ///
    /// Hands `entry` back if the table already holds the same binding or is
    /// full.
    #[inline]
    pub fn add(&mut self, entry: BindingEntry) -> Result<(), BindingEntry> {
        if self.find_exact(&entry).is_some() {
            return Err(entry);
        }
        self.entries.push(entry)
    }

    /// Remove all binding entries.
    #[inline]
    pub fn clear(&mut self) { self.entries.clear(); }

    /// Get all entries as a slice.
    #[inline]
    #[must_use = "the entries are only read"]
    pub fn entries(&self) -> &[BindingEntry] { &self.entries }

    /// Find all entries matching a given cluster ID (across all endpoints).
    #[inline]
    pub fn find_by_cluster(&self, cluster_id: u16) -> impl Iterator<Item = &BindingEntry> {
        self.entries.iter().filter(move |entry| entry.cluster_id == cluster_id)
    }

    /// Find all entries for a given source endpoint.
    #[inline]
    pub fn find_by_endpoint(&self, src_endpoint: u8) -> impl Iterator<Item = &BindingEntry> {
        self.entries.iter().filter(move |entry| entry.src_endpoint == src_endpoint)
    }

    /// Find all entries matching (`src_addr`, `src_endpoint`, `cluster_id`).
    ///
    /// Returns an iterator over matching entries — used for indirect
    /// addressing.
    #[inline]
    pub fn find_by_source(
        &self,
        src_addr: &IeeeAddress,
        src_endpoint: u8,
        cluster_id: u16,
    ) -> impl Iterator<Item = &BindingEntry> {
        self.entries.iter().filter(move |entry| entry.binds_source(*src_addr, src_endpoint, cluster_id))
    }

    /// The index of the entry that holds the same binding as `entry`.
    fn find_exact(&self, entry: &BindingEntry) -> Option<usize> {
        self.entries
            .iter()
            .position(|held| held.same_binding(entry.src_addr, entry.src_endpoint, entry.cluster_id, &entry.dst))
    }

    /// Whether the table is empty.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn is_empty(&self) -> bool { self.entries.is_empty() }

    /// Whether the table is full.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_full(&self) -> bool { self.entries.is_full() }

    /// Number of entries currently in the table.
    #[inline]
    #[must_use = "the table is only queried"]
    pub const fn len(&self) -> usize { self.entries.len() }

    /// Create an empty binding table.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self { Self { entries: heapless::Vec::new() } }

    /// Remove a binding entry matching all fields. Returns true if found.
    #[inline]
    pub fn remove(&mut self, src_addr: &IeeeAddress, src_endpoint: u8, cluster_id: u16, dst: &BindingDst) -> bool {
        let Some(index) =
            self.entries.iter().position(|entry| entry.same_binding(*src_addr, src_endpoint, cluster_id, dst))
        else {
            return false;
        };
        self.entries.swap_remove(index);
        true
    }
}

impl Default for BindingTable {
    #[inline]
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::{BindingDst, BindingEntry, BindingTable, MAX_BINDING_ENTRIES};
    use zigbee_types::IeeeAddress;

    const SOURCE: IeeeAddress = [0x11; 8];
    const TARGET: IeeeAddress = [0x22; 8];

    #[test]
    fn a_binding_is_held_once_and_removed_by_its_destination() {
        let mut table = BindingTable::new();
        let entry = BindingEntry::unicast(SOURCE, 1, 0x0006, TARGET, 2);
        assert_ok!(table.add(entry.clone()));
        assert_eq!(table.add(entry.clone()), Err(entry), "a duplicate is handed back");
        assert_ok!(table.add(BindingEntry::group(SOURCE, 1, 0x0006, 0x1234)));
        assert_eq!(table.find_by_source(&SOURCE, 1, 0x0006).count(), 2);
        assert_eq!(table.find_by_source(&SOURCE, 2, 0x0006).count(), 0);

        assert!(!table.remove(&SOURCE, 1, 0x0006, &BindingDst::Group(0x4321)), "no such binding");
        assert!(
            table.remove(&SOURCE, 1, 0x0006, &BindingDst::Unicast { dst_addr: TARGET, dst_endpoint: 2 }),
            "the unicast binding is removed"
        );
        assert_eq!(table.entries(), &[BindingEntry::group(SOURCE, 1, 0x0006, 0x1234)]);
    }

    #[test]
    fn a_full_table_hands_the_entry_back() {
        let mut table = BindingTable::new();
        for cluster_id in 0..assert_ok!(u16::try_from(MAX_BINDING_ENTRIES)) {
            assert_ok!(table.add(BindingEntry::group(SOURCE, 1, cluster_id, 0x1234)));
        }
        assert!(table.is_full(), "every slot is taken");
        let extra = BindingEntry::group(SOURCE, 1, 0xFFFF, 0x1234);
        assert_eq!(table.add(extra.clone()), Err(extra));
        table.clear();
        assert!(table.is_empty(), "clear empties the table");
    }
}
