//! APS group table (Zigbee spec 2.2.8.5).
//!
//! The group table maps group addresses to local endpoints. When a frame
//! arrives addressed to a group, the APS layer delivers it to each endpoint
//! that is a member of that group.

/// Maximum number of groups in the table (coordinator NCP).
///
/// 26, the multicast table of the stock `EmberZNet` NCP
/// (`SL_ZIGBEE_MULTICAST_TABLE_SIZE`), which a host fills with every group
/// its coordinator endpoints belong to.
#[cfg(feature = "ncp-capacity")]
pub const MAX_GROUPS: usize = 26;
/// Maximum number of groups in the table.
#[cfg(all(feature = "router", not(feature = "ncp-capacity")))]
pub const MAX_GROUPS: usize = 16;
/// Maximum number of groups in the table.
#[cfg(not(feature = "router"))]
pub const MAX_GROUPS: usize = 4;

/// Maximum number of endpoints per group.
pub const MAX_ENDPOINTS_PER_GROUP: usize = 8;

// ── Group entry ─────────────────────────────────────────────────

/// A single group table entry.
///
/// Each entry maps a 16-bit group address to a list of local endpoints
/// that are members of the group.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry {
    /// Endpoints that belong to this group.
    pub endpoint_list: heapless::Vec<u8, MAX_ENDPOINTS_PER_GROUP>,
    /// 16-bit group address (0x0000-0xFFFF).
    pub group_address: u16,
}

// ── Group table ─────────────────────────────────────────────────

/// Fixed-capacity APS group table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Table {
    /// The groups, each with at least one member endpoint.
    groups: heapless::Vec<Entry, MAX_GROUPS>,
}

impl Table {
    /// Add an endpoint to a group. Creates the group if it doesn't exist.
    ///
    /// Returns `true` if the endpoint was added (or already present).
    /// Returns `false` if the group table is full or the endpoint list is full.
    #[inline]
    pub fn add_group(&mut self, group_address: u16, endpoint: u8) -> bool {
        // Find existing group
        if let Some(group) = self.groups.iter_mut().find(|group| group.group_address == group_address) {
            // Already a member?
            if group.endpoint_list.contains(&endpoint) {
                return true;
            }
            // Add endpoint to existing group
            return group.endpoint_list.push(endpoint).is_ok();
        }

        // Create new group
        let Ok(endpoint_list) = heapless::Vec::from_slice(&[endpoint]) else {
            return false;
        };
        self.groups.push(Entry { endpoint_list, group_address }).is_ok()
    }

    /// Remove all groups.
    #[inline]
    pub fn clear(&mut self) { self.groups.clear(); }

    /// Find a group by address. Returns the endpoint list.
    #[inline]
    #[must_use = "the group is only looked up"]
    pub fn find(&self, group_address: u16) -> Option<&Entry> {
        self.groups.iter().find(|group| group.group_address == group_address)
    }

    /// Get all groups as a slice.
    #[inline]
    #[must_use = "the groups are only read"]
    pub fn groups(&self) -> &[Entry] { &self.groups }

    /// Whether the table is empty.
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn is_empty(&self) -> bool { self.groups.is_empty() }

    /// Check whether an endpoint is a member of a group.
    #[inline]
    #[must_use = "the membership is only read"]
    pub fn is_member(&self, group_address: u16, endpoint: u8) -> bool {
        self.groups.iter().any(|group| group.group_address == group_address && group.endpoint_list.contains(&endpoint))
    }

    /// Number of groups currently in the table.
    #[inline]
    #[must_use = "the count is only read"]
    pub const fn len(&self) -> usize { self.groups.len() }

    /// Create an empty group table.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self { Self { groups: heapless::Vec::new() } }

    /// Remove all groups for a given endpoint.
    #[inline]
    pub fn remove_all_groups(&mut self, endpoint: u8) {
        // Remove the endpoint from every group; drop groups that become empty.
        let mut index = 0;
        while let Some(group) = self.groups.get_mut(index) {
            if let Some(member) = group.endpoint_list.iter().position(|&member| member == endpoint) {
                group.endpoint_list.swap_remove(member);
            }
            if group.endpoint_list.is_empty() {
                // The swapped-in group is now at `index`: look at it next.
                self.groups.swap_remove(index);
            } else {
                index = index.saturating_add(1);
            }
        }
    }

    /// Remove an endpoint from a group. If the group becomes empty, it is
    /// removed from the table.
    ///
    /// Returns `true` if the endpoint was removed.
    #[inline]
    pub fn remove_group(&mut self, group_address: u16, endpoint: u8) -> bool {
        let Some(index) = self.groups.iter().position(|group| group.group_address == group_address) else {
            return false;
        };
        let Some(group) = self.groups.get_mut(index) else {
            return false;
        };
        let Some(member) = group.endpoint_list.iter().position(|&member| member == endpoint) else {
            return false;
        };
        group.endpoint_list.swap_remove(member);
        // Remove the group entirely if no endpoints remain
        if group.endpoint_list.is_empty() {
            self.groups.swap_remove(index);
        }
        true
    }

    /// Keep the first `len` groups and drop the rest.
    #[inline]
    pub fn truncate(&mut self, len: usize) { self.groups.truncate(len); }
}

impl Default for Table {
    #[inline]
    fn default() -> Self { Self::new() }
}
