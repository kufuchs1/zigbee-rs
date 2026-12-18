//! NWK neighbor table.
//!
//! Tracks all known neighbors (parents, children, siblings) with
//! their addresses, relationship, LQI, and aging information.

use crate::{
    field_ptr,
    frames::{ED_TIMEOUT_ENUM_DEFAULT, LinkStatusEntry, ed_timeout_enum_to_seconds},
};
use core::mem::offset_of;
use heapless::Vec;
use zigbee_types::{IeeeAddress, ShortAddress};

/// `nwkLinkStatusPeriod` — seconds between Link Status command frames
/// (R22 Table 3-58 default `0x0f`).
pub const LINK_STATUS_PERIOD_SECS: u16 = 15;

/// Maximum number of neighbors we track.
#[cfg(feature = "router")]
pub const MAX_NEIGHBORS: usize = crate::ncp_capacity_tier(32, 160, 64);
/// Maximum number of neighbors we track: an end device's small cache.
#[cfg(not(feature = "router"))]
pub const MAX_NEIGHBORS: usize = 8;

/// `nwkRouterAgeLimit` — missed Link Status frames after which a router
/// neighbor's outgoing cost is discarded (R22 Table 3-58 default `3`).
pub const ROUTER_AGE_LIMIT: u8 = 3;

/// Relationship with a neighbor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Relationship {
    /// Our child (device that joined through us).
    Child,
    /// Our parent (coordinator or router we joined through).
    Parent,
    /// Previous child (was our child, now re-joined elsewhere).
    PreviousChild,
    /// Sibling (same parent, used for routing).
    Sibling,
    /// Unauthenticated child (joined but not yet authenticated).
    UnauthenticatedChild,
}

impl From<Relationship> for u8 {
    /// The `nwkNeighborTable` relationship code of R22 Table 3-58.
    #[inline]
    fn from(relationship: Relationship) -> Self {
        match relationship {
            Relationship::Parent => 0,
            Relationship::Child => 1,
            Relationship::Sibling => 2,
            Relationship::PreviousChild => 4,
            Relationship::UnauthenticatedChild => 5,
        }
    }
}

/// Device type of a neighbor.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum DeviceType {
    /// The Zigbee coordinator.
    Coordinator,
    /// A Zigbee end device.
    EndDevice,
    /// A Zigbee router.
    Router,
    /// Not known (e.g. learned from an announcement).
    Unknown,
}

impl From<DeviceType> for u8 {
    /// The `nwkNeighborTable` device type code of R22 Table 3-58.
    #[inline]
    fn from(device_type: DeviceType) -> Self {
        match device_type {
            DeviceType::Coordinator => 0,
            DeviceType::Router => 1,
            DeviceType::EndDevice => 2,
            DeviceType::Unknown => 3,
        }
    }
}

/// A single neighbor entry.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one public field per Neighbor Table attribute, read by name in zigbee-runtime, \
              zigbee-tests and kufuchs1/pmg24_rust (ezsp-ncp neighbor and child tables)"
)]
#[non_exhaustive]
pub struct Entry {
    /// Whether this entry is occupied.
    pub active: bool,
    /// Age counter — incremented on each aging tick, reset on frame receipt.
    pub age: u16,
    /// A router child admitted (or restored) by this parent that has not yet
    /// sent a Link Status covering this device.
    ///
    /// Its association or rejoin was a two-way MAC exchange, so it is a
    /// usable direct hop until its first Link Status reports the real link
    /// costs (R22 §3.6.3.4.2) or `nwkRouterAgeLimit` periods pass without one
    /// (§3.6.3.4.3). Cleared by that Link Status and by a MAC `NoAck` to it.
    #[cfg(feature = "router")]
    pub awaiting_link_status: bool,
    /// This sleepy child has not yet polled for the broadcast to all devices
    /// held for it (module `sleepy_broadcast`).
    #[cfg(feature = "router")]
    pub broadcast_pending: bool,
    /// Network depth of the neighbor.
    pub depth: u8,
    /// Device type.
    pub device_type: DeviceType,
    /// R22 accepted End Device Timeout enumeration (0..=14) for an end-device
    /// child. Only meaningful when this entry is an authenticated end-device
    /// [`Relationship::Child`]; other entries leave it at the default.
    ///
    /// A child that never negotiates keeps [`ED_TIMEOUT_ENUM_DEFAULT`] (8), the
    /// value a R22 parent applies by default, so a missing negotiation can
    /// never grant a longer child lifetime than the parent actually intended.
    pub end_device_timeout: u8,
    /// Extended PAN ID of neighbor's network.
    pub extended_pan_id: IeeeAddress,
    /// Extended IEEE address.
    pub ieee_address: IeeeAddress,
    /// Incoming cost (1-7) — this device's own estimate of the cost of the
    /// link *from* this neighbor, derived from [`Self::lqi`] (R22 §3.6.3.1).
    ///
    /// This is the value advertised in the incoming-cost field of a Link
    /// Status entry naming this neighbor (R22 §3.4.8.3.2).
    pub incoming_cost: u8,
    /// Whether this child has proven liveness in the current power cycle.
    ///
    /// `true` for a child admitted or kept alive at runtime (association,
    /// rejoin, key proof, MAC poll, End Device Timeout Request, valid secured
    /// traffic); `false` for a child re-installed from durable persistence
    /// that has not yet been heard from. Used by Parent Announce so a router
    /// yields an unconfirmed restored child to whichever parent it actually
    /// keeps alive with, and defends a child it is actively parenting.
    pub keepalive_confirmed: bool,
    /// R22 End Device Timeout deadline countdown, in whole seconds.
    ///
    /// Armed to `ed_timeout_enum_to_seconds(end_device_timeout)` when an
    /// end-device child becomes authenticated and reset on every keepalive the
    /// parent advertises (MAC Data Poll, End Device Timeout Request) plus valid
    /// secured traffic. Aged down each tick with saturating subtraction; when
    /// it reaches `0` the child is evicted. `u32` because enum 14 is
    /// ≈ 11 days (983040 s), which overflows the `u16` [`Self::age`] counter.
    /// `0` on a non-child / unauthenticated entry means "not armed" and is
    /// never aged.
    pub keepalive_remaining_secs: u32,
    /// Number of `nwkLinkStatusPeriod` intervals since the last Link Status
    /// command frame was received from this neighbor (R22 §3.6.1.5), saturated
    /// at [`ROUTER_AGE_LIMIT`] + 1.
    ///
    /// Separate from [`Self::age`], which counts seconds and drives neighbor
    /// eviction ordering and provisional-child expiry.
    pub link_status_age: u8,
    /// Link Quality Indicator (rolling average).
    pub lqi: u8,
    /// Short network address.
    pub network_address: ShortAddress,
    /// Outgoing cost (0-7) — the cost of the link *to* this neighbor, as
    /// measured by the neighbor itself (R22 §3.6.1.5).
    ///
    /// Only ever written from a received Link Status command that names this
    /// device, or reset to `0` by router aging. `0` means "no Link Status
    /// listing this device has been received", which R22 §3.6.3.5.2 treats as
    /// "this link may not be used for many-to-one or symmetric-link routing".
    pub outgoing_cost: u8,
    /// This end-device child still has to be named in a R22 Parent Announce
    /// (§2.4.3.1.12).
    ///
    /// Set for every end-device child when the `apsParentAnnounceTimer` first
    /// expires after a reboot ("construct the message"; the spec explicitly
    /// ignores Keepalive Received at that point), cleared as each child is
    /// packed into a broadcast chunk. A keepalive received *after* that
    /// construction also clears it, which is R22's "if the device must send
    /// multiple `Parent_annce` messages but receives a keepalive from an end
    /// device before it has sent the message, it shall not include that device
    /// in the message".
    ///
    /// Keeping the pending set as one bit per neighbour avoids a second
    /// 32×8-byte IEEE snapshot buffer in a router build, and gating it on the
    /// `router` feature keeps an end-device neighbour table exactly the size
    /// it was: only a parent ever sends a Parent Announce.
    #[cfg(feature = "router")]
    pub parent_annce_pending: bool,
    /// Permit joining (for routers/coordinator).
    pub permit_joining: bool,
    /// Relationship to us.
    pub relationship: Relationship,
    /// Rx on when idle (false = sleepy end device).
    pub rx_on_when_idle: bool,
    /// Security-capable bit supplied by the device during admission.
    pub security_capable: bool,
}

impl Entry {
    /// A child this parent admits (or restores) as `relationship`, with the
    /// identity and position it is given here.
    ///
    /// Its receiver is off and it is not security capable until the caller
    /// records its capabilities; it keeps the R22 default End Device Timeout
    /// with the countdown not armed, and has not been heard from this power
    /// cycle. Its link counts as perfect until frames from it are heard
    /// (LQI 255); the outgoing cost is the neighbor's own measurement and
    /// stays unknown until a Link Status naming this device arrives (R22
    /// §3.6.1.5, §3.6.3.4.2). A router child is a usable direct hop until
    /// then.
    #[must_use = "the entry is only built"]
    pub(crate) const fn admitted_child(
        ieee_address: IeeeAddress,
        network_address: ShortAddress,
        device_type: DeviceType,
        relationship: Relationship,
        depth: u8,
        extended_pan_id: IeeeAddress,
    ) -> Self {
        let mut entry = Self::new_from_annce(network_address, ieee_address);
        entry.device_type = device_type;
        entry.relationship = relationship;
        entry.lqi = 0xFF;
        entry.incoming_cost = link_cost_from_lqi(0xFF);
        entry.depth = depth;
        entry.extended_pan_id = extended_pan_id;
        #[cfg(feature = "router")]
        {
            entry.awaiting_link_status = matches!(device_type, DeviceType::Router);
        };
        entry
    }

    /// An unoccupied entry.
    const fn empty() -> Self {
        Self {
            active: false,
            age: 0,
            #[cfg(feature = "router")]
            awaiting_link_status: false,
            #[cfg(feature = "router")]
            broadcast_pending: false,
            depth: 0,
            device_type: DeviceType::Unknown,
            end_device_timeout: ED_TIMEOUT_ENUM_DEFAULT,
            extended_pan_id: [0; 8],
            ieee_address: [0; 8],
            incoming_cost: link_cost_from_lqi(0),
            keepalive_confirmed: false,
            keepalive_remaining_secs: 0,
            link_status_age: 0,
            lqi: 0,
            network_address: ShortAddress::new(0xFFFF),
            outgoing_cost: 0,
            #[cfg(feature = "router")]
            parent_annce_pending: false,
            permit_joining: false,
            relationship: Relationship::Sibling,
            rx_on_when_idle: false,
            security_capable: false,
        }
    }

    /// Order among evictable entries: the largest rank is overwritten first.
    ///
    /// A router build also evicts stale router children, but only after every
    /// non-child entry; within each class the longest-silent entry goes.
    #[cfg(feature = "router")]
    const fn eviction_rank(&self) -> (bool, u16) { (!matches!(self.relationship, Relationship::Child), self.age) }

    /// Order among evictable entries: the longest-silent entry goes first.
    #[cfg(not(feature = "router"))]
    const fn eviction_rank(&self) -> u16 { self.age }

    /// Whether a unicast addressed to this neighbor may be handed to it
    /// directly without further evidence (R22 §3.6.3.3, §3.6.3.4).
    ///
    /// * An end-device child is always one hop away: it can only be reached
    ///   through us.
    /// * A router child is confirmed by its association or rejoin (a two-way
    ///   MAC exchange) only until its first Link Status covering us arrives,
    ///   and only while that Link Status is not overdue (R22 §3.6.3.4.3). After
    ///   that it is judged like every other router neighbor, so a `NoAck`
    ///   penalty or a Link Status that omits us takes effect.
    /// * Any other neighbor needs a known cost in *both* directions below the
    ///   worst link cost 7: an outgoing cost reported in its Link Status (`0` =
    ///   it does not hear us, or never told us; R22 §3.6.3.4.2) and our own
    ///   LQI-based incoming cost (§3.6.3.1). Hearing a device — even a
    ///   coordinator that never ACKs us — does not make the link usable for
    ///   transmission (§3.6.3.4: links may be asymmetric).
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the link is only judged"]
    pub const fn is_confirmed_direct_hop(&self) -> bool {
        let bidirectional = (1..7).contains(&self.outgoing_cost) && (1..7).contains(&self.incoming_cost);
        match self.relationship {
            Relationship::Child | Relationship::UnauthenticatedChild if !self.is_router() => true,
            Relationship::Child | Relationship::UnauthenticatedChild => {
                bidirectional || (self.awaiting_link_status && self.link_status_age <= ROUTER_AGE_LIMIT)
            },
            Relationship::Parent | Relationship::PreviousChild | Relationship::Sibling => bidirectional,
        }
    }

    /// Whether a full table may overwrite this entry: anything outside an
    /// active parent/child authorization relationship, plus a stale router
    /// child.
    const fn is_evictable(&self) -> bool {
        #[cfg(feature = "router")]
        if self.is_stale_router_child() {
            return true;
        }
        !matches!(self.relationship, Relationship::Parent | Relationship::Child | Relationship::UnauthenticatedChild)
    }

    /// Whether this neighbor is a router or the coordinator, i.e. a device
    /// that participates in routing and exchanges Link Status frames.
    #[inline]
    #[must_use = "the device type is only queried"]
    pub const fn is_router(&self) -> bool { matches!(self.device_type, DeviceType::Router | DeviceType::Coordinator) }

    /// A router child that has missed more than `nwkRouterAgeLimit` Link
    /// Status periods: R22 §3.6.3.4.3 lets its table entry be reused.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the entry is only queried"]
    pub const fn is_stale_router_child(&self) -> bool {
        matches!(self.relationship, Relationship::Child) && self.is_router() && self.link_status_age > ROUTER_AGE_LIMIT
    }

    /// The active entry of the neighbor `ieee_address` at `network_address`,
    /// a `device_type` in `relationship` to this device; every other
    /// attribute unknown or zero until set.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn new(
        ieee_address: IeeeAddress,
        network_address: ShortAddress,
        device_type: DeviceType,
        relationship: Relationship,
    ) -> Self {
        Self { active: true, device_type, ieee_address, network_address, relationship, ..Self::empty() }
    }

    /// Create a minimal neighbor entry from a `Device_annce`.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn new_from_annce(nwk_addr: ShortAddress, ieee_addr: IeeeAddress) -> Self {
        let mut entry = Self::empty();
        entry.network_address = nwk_addr;
        entry.ieee_address = ieee_addr;
        entry.active = true;
        entry
    }

    /// Fold a freshly received frame's LQI into the rolling average and
    /// refresh the incoming link cost.
    ///
    /// R22 §3.6.1.5 requires a neighbor table entry to be updated on every
    /// frame received from that neighbor; §3.6.3.1 requires the initial cost
    /// estimate to be based on *average* LQI rather than a single sample.
    #[inline]
    pub const fn observe_frame(&mut self, lqi: u8) {
        self.lqi = if self.lqi == 0 {
            lqi
        } else {
            // Three parts history, one part sample: at most 255.
            self.lqi.widen::<u16>().saturating_mul(3).saturating_add(lqi.widen()).div_euclid(4).truncate()
        };
        self.update_incoming_cost_from_lqi();
    }

    /// Re-arm the R22 End Device Timeout deadline from the stored enumeration.
    ///
    /// Called when an end-device child is authenticated and on every keepalive
    /// it performs. Falls back to the default enumeration's window if the
    /// stored enumeration is somehow undefined, so an armed child always has a
    /// finite, positive deadline rather than an immediate eviction.
    #[inline]
    pub fn refresh_end_device_timeout(&mut self) {
        self.keepalive_remaining_secs = ed_timeout_enum_to_seconds(self.end_device_timeout)
            .or_else(|| ed_timeout_enum_to_seconds(ED_TIMEOUT_ENUM_DEFAULT))
            .unwrap_or(1);
    }

    /// Calculate the incoming link cost from LQI (R22 §3.6.3.1).
    ///
    /// Only the *incoming* cost is a local measurement. The outgoing cost is
    /// the neighbor's own measurement and may only be written by Link Status
    /// receive processing (R22 §3.6.3.4.2) or cleared by router aging
    /// (§3.6.3.4.3).
    #[inline]
    pub const fn update_incoming_cost_from_lqi(&mut self) { self.incoming_cost = link_cost_from_lqi(self.lqi); }

    /// It with `active` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_active(mut self, value: bool) -> Self {
        self.active = value;
        self
    }

    /// It with `age` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_age(mut self, value: u16) -> Self {
        self.age = value;
        self
    }

    /// It with `awaiting_link_status` set to `value`.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_awaiting_link_status(mut self, value: bool) -> Self {
        self.awaiting_link_status = value;
        self
    }

    /// It with `depth` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_depth(mut self, value: u8) -> Self {
        self.depth = value;
        self
    }

    /// It with `end_device_timeout` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_end_device_timeout(mut self, value: u8) -> Self {
        self.end_device_timeout = value;
        self
    }

    /// It with `extended_pan_id` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_extended_pan_id(mut self, value: IeeeAddress) -> Self {
        self.extended_pan_id = value;
        self
    }

    /// It with `incoming_cost` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_incoming_cost(mut self, value: u8) -> Self {
        self.incoming_cost = value;
        self
    }

    /// It with `keepalive_confirmed` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_keepalive_confirmed(mut self, value: bool) -> Self {
        self.keepalive_confirmed = value;
        self
    }

    /// It with `keepalive_remaining_secs` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_keepalive_remaining_secs(mut self, value: u32) -> Self {
        self.keepalive_remaining_secs = value;
        self
    }

    /// It with `link_status_age` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_link_status_age(mut self, value: u8) -> Self {
        self.link_status_age = value;
        self
    }

    /// It with `lqi` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_lqi(mut self, value: u8) -> Self {
        self.lqi = value;
        self
    }

    /// It with `outgoing_cost` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_outgoing_cost(mut self, value: u8) -> Self {
        self.outgoing_cost = value;
        self
    }

    /// It with `parent_annce_pending` set to `value`.
    #[cfg(feature = "router")]
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_parent_annce_pending(mut self, value: bool) -> Self {
        self.parent_annce_pending = value;
        self
    }

    /// It with `permit_joining` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_permit_joining(mut self, value: bool) -> Self {
        self.permit_joining = value;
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

/// Neighbour table events counted since the table was built (or the counts
/// last cleared, [`Table::clear_counts`]), each count wrapping: the
/// neighbour side of `EmberZNet`'s counters, for a host's diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Counts {
    /// Neighbours entered into a free or evicted slot.
    pub added:   u32,
    /// Neighbours removed: by address, an unauthenticated child's window
    /// that ran out, an entry evicted for a new one, or a duplicate merged
    /// into its twin. Emptying the whole table (NLME-RESET, leave) is not
    /// counted.
    pub removed: u32,
    /// Router neighbours that turned stale: [`ROUTER_AGE_LIMIT`] Link Status
    /// periods without one ([`Table::age_router_link_status`]).
    pub stale:   u32,
}

/// NWK neighbor table.
pub struct Table {
    /// Slots below this index may be occupied; every slot from it on is free.
    count:   usize,
    /// What the table counted.
    counts:  Counts,
    /// The slots, occupied or not ([`Entry::active`]).
    entries: [Entry; MAX_NEIGHBORS],
}

impl Table {
    /// Add or update a neighbor entry.
    ///
    /// # Errors
    ///
    /// [`TableFull`] when the table is full and no entry may be evicted.
    #[inline]
    pub fn add_or_update(&mut self, entry: Entry) -> Result<(), TableFull> {
        // Both addresses are unique identifiers. Merge any stale entries that
        // match either one so IEEE and short-address lookups cannot disagree.
        let mut existing = None;
        let mut merged = 0_u32;
        for (index, slot) in self.occupied_mut().iter_mut().enumerate() {
            if slot.active && (slot.network_address == entry.network_address || slot.ieee_address == entry.ieee_address)
            {
                if existing.is_none() {
                    existing = Some(index);
                } else {
                    slot.active = false;
                    merged = merged.wrapping_add(1);
                }
            }
        }
        self.counts.removed = self.counts.removed.wrapping_add(merged);
        if let Some(slot) = existing.and_then(|index| self.entries.get_mut(index)) {
            *slot = entry;
            slot.active = true;
            return Ok(());
        }

        // Find empty slot
        if let Some(slot) = self.entries.iter_mut().find(|slot| !slot.active) {
            *slot = entry;
            slot.active = true;
            self.count = self.count.saturating_add(1).min(MAX_NEIGHBORS);
            self.counts.added = self.counts.added.wrapping_add(1);
            return Ok(());
        }
        // Table full — evict only entries outside an active parent/child
        // authorization relationship, or a router child that stopped sending
        // Link Status (R22 §3.6.3.4.3), in `eviction_rank` order.
        let victim = self
            .entries
            .iter_mut()
            .filter(|slot| slot.active && slot.is_evictable())
            .max_by_key(|slot| slot.eviction_rank())
            .ok_or(TableFull)?;
        *victim = entry;
        victim.active = true;
        self.counts.removed = self.counts.removed.wrapping_add(1);
        self.counts.added = self.counts.added.wrapping_add(1);
        Ok(())
    }

    /// Age router neighbors by one `nwkLinkStatusPeriod` (R22 §3.6.3.4.3).
    ///
    /// A router that fails to send [`ROUTER_AGE_LIMIT`] Link Status frames in
    /// a row has its outgoing cost discarded: the reverse-direction cost we
    /// hold for it is no longer evidence of a working link, so it must not
    /// keep feeding many-to-one or symmetric-link route decisions. End devices
    /// never issue Link Status frames and are therefore never aged this way.
    #[inline]
    pub fn age_router_link_status(&mut self) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active && entry.is_router()) {
            entry.link_status_age = entry.link_status_age.saturating_add(1).min(ROUTER_AGE_LIMIT.saturating_add(1));
            if entry.link_status_age > ROUTER_AGE_LIMIT && entry.outgoing_cost != 0 {
                self.counts.stale = self.counts.stale.wrapping_add(1);
                log::debug!(
                    "[NWK] Router neighbor 0x{:04X} stale after {} missed link status frames",
                    entry.network_address.get(),
                    entry.link_status_age,
                );
                entry.outgoing_cost = 0;
            }
        }
    }

    /// Age all entries. Called periodically to expire stale neighbors.
    #[inline]
    pub fn age_tick(&mut self) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            entry.age = entry.age.saturating_add(1);
        }
    }

    /// Get all children.
    #[inline]
    pub fn children(&self) -> impl Iterator<Item = &Entry> {
        self.occupied().iter().filter(|entry| {
            entry.active && matches!(entry.relationship, Relationship::Child | Relationship::UnauthenticatedChild)
        })
    }

    /// Clear [`Self::counts`].
    #[inline]
    pub fn clear_counts(&mut self) { self.counts = Counts::default(); }

    /// What the table counted since it was built (or the counts last
    /// cleared); emptying the table keeps them.
    #[inline]
    #[must_use = "the counts are only read"]
    pub const fn counts(&self) -> Counts { self.counts }

    /// Remove provisional children that did not prove network-key possession.
    #[inline]
    pub fn expire_unauthenticated(&mut self, max_age: u16) -> Vec<ShortAddress, MAX_NEIGHBORS> {
        let mut expired = Vec::new();
        for entry in self.entries.iter_mut().filter(|entry| {
            entry.active && entry.relationship == Relationship::UnauthenticatedChild && entry.age >= max_age
        }) {
            // One address per slot: the list cannot overflow.
            expired.push(entry.network_address).unwrap_or_else(drop);
            entry.active = false;
        }
        self.counts.removed = self.counts.removed.wrapping_add(u32::try_from(expired.len()).unwrap_or(u32::MAX));
        expired
    }

    /// Find neighbor by IEEE address.
    #[inline]
    #[must_use = "the neighbor is only looked up"]
    pub fn find_by_ieee(&self, addr: &IeeeAddress) -> Option<&Entry> {
        self.occupied().iter().find(|entry| entry.active && entry.ieee_address == *addr)
    }

    /// Find neighbor by IEEE address (mutable).
    #[inline]
    pub fn find_by_ieee_mut(&mut self, addr: &IeeeAddress) -> Option<&mut Entry> {
        self.occupied_mut().iter_mut().find(|entry| entry.active && entry.ieee_address == *addr)
    }

    /// Find neighbor by short address.
    #[inline]
    #[must_use = "the neighbor is only looked up"]
    pub fn find_by_short(&self, addr: ShortAddress) -> Option<&Entry> {
        self.occupied().iter().find(|entry| entry.active && entry.network_address == addr)
    }

    /// Find neighbor by short address (mutable).
    #[inline]
    pub fn find_by_short_mut(&mut self, addr: ShortAddress) -> Option<&mut Entry> {
        self.occupied_mut().iter_mut().find(|entry| entry.active && entry.network_address == addr)
    }

    /// Whether a child can be inserted without evicting a parent or a live
    /// child.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn has_child_slot(&self) -> bool {
        self.entries.iter().any(|entry| !entry.active)
            || self.entries.iter().any(|entry| entry.active && entry.is_evictable())
    }

    /// Whether no entry is active.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Iterate all active neighbors.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &Entry> { self.entries.iter().filter(|entry| entry.active) }

    /// Iterate all active neighbors (mutable).
    #[inline]
    pub fn iter_mut_all(&mut self) -> impl Iterator<Item = &mut Entry> {
        self.entries.iter_mut().filter(|entry| entry.active)
    }

    /// Number of active entries.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn len(&self) -> usize { self.entries.iter().filter(|entry| entry.active).count() }

    /// An empty table.
    #[inline]
    #[must_use = "the table is only built"]
    pub const fn new() -> Self {
        Self {
            count:   0,
            counts:  Counts { added: 0, removed: 0, stale: 0 },
            entries: [const { Entry::empty() }; MAX_NEIGHBORS],
        }
    }

    /// The slots that may be occupied.
    const fn occupied(&self) -> &[Entry] { self.entries.get(..self.count).unwrap_or(&[]) }

    /// The slots that may be occupied (mutable).
    const fn occupied_mut(&mut self) -> &mut [Entry] { self.entries.get_mut(..self.count).unwrap_or(&mut []) }

    /// Get our parent entry.
    #[inline]
    #[must_use = "the parent is only looked up"]
    pub fn parent(&self) -> Option<&Entry> {
        self.occupied().iter().find(|entry| entry.active && entry.relationship == Relationship::Parent)
    }

    /// Remove a neighbor by short address.
    #[inline]
    pub fn remove(&mut self, addr: ShortAddress) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.active && entry.network_address == addr) {
            entry.active = false;
            self.counts.removed = self.counts.removed.wrapping_add(1);
        }
    }

    /// Empty the table in place: the same state as [`Self::new`], without
    /// building a table-sized temporary (NLME-RESET and leave run deep in the
    /// tick's call chain).
    #[inline]
    pub fn reset(&mut self) {
        let counts = self.counts;
        // SAFETY: `self` is valid and aligned; the entries own no resources
        // (plain data), so overwriting them without a drop leaks nothing.
        unsafe { Self::write_empty(self) }
        self.counts = counts;
    }

    /// Collect this device's router neighbors, sorted ascending by network
    /// address as R22 §3.4.8.3.2 requires of the link status list.
    ///
    /// The list is built by insertion rather than by sorting afterwards:
    /// `[T]::sort_unstable_by_key` instantiates the generic pattern-defeating
    /// quicksort, which costs several kilobytes of flash — far more than the
    /// whole link status path — for a list bounded by
    /// [`MAX_NEIGHBORS`] entries.
    #[inline]
    #[must_use = "the list is only built"]
    pub fn router_link_status_entries(&self) -> Vec<LinkStatusEntry, MAX_NEIGHBORS> {
        let mut entries: Vec<LinkStatusEntry, MAX_NEIGHBORS> = Vec::new();
        for neighbor in self.iter().filter(|neighbor| neighbor.is_router() && neighbor.network_address.get() < 0xFFF8) {
            let entry = LinkStatusEntry {
                address:       neighbor.network_address,
                // R22 §3.4.8.3.2: our own estimate of the link from them, and
                // the outgoing cost field straight out of the neighbor table.
                incoming_cost: neighbor.incoming_cost.clamp(1, 7),
                outgoing_cost: neighbor.outgoing_cost,
            };
            let position = entries
                .iter()
                .position(|existing| existing.address.get() > entry.address.get())
                .unwrap_or(entries.len());
            if entries.insert(position, entry).is_err() {
                break;
            }
        }
        entries
    }

    /// Construct an empty table in place, entry by entry, without a
    /// table-sized temporary on the stack (the layers are built in static
    /// storage at boot, see `NwkLayer::write_into`).
    ///
    /// # Safety
    /// `slot` must be valid for writes and properly aligned. Any previous
    /// value is overwritten without being dropped.
    #[inline(never)]
    pub unsafe fn write_empty(slot: *mut Self) {
        let entries = field_ptr(slot, offset_of!(Self, entries), |table: &Self| &table.entries).cast::<Entry>();
        for index in 0..MAX_NEIGHBORS {
            let entry = entries.wrapping_add(index);
            // SAFETY: `slot` is valid, aligned storage for a table (the
            // caller's contract), so `entry` is the valid, aligned storage of
            // the entry at `index`, below `MAX_NEIGHBORS`.
            unsafe { entry.write(Entry::empty()) }
        }
        let count = field_ptr(slot, offset_of!(Self, count), |table: &Self| &table.count);
        // SAFETY: as above, for the count.
        unsafe { count.write(0) }
        let counts = field_ptr(slot, offset_of!(Self, counts), |table: &Self| &table.counts);
        // SAFETY: as above, for the counts.
        unsafe { counts.write(Counts { added: 0, removed: 0, stale: 0 }) }
    }
}

impl Default for Table {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// The neighbor table is full and no entry may be evicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableFull;

/// Convert a received-frame LQI into the bounded Zigbee link cost used by
/// route discovery and by parent selection (R22 §3.6.3.1).
///
/// The result is always in `1..=7`; `1` is the best link and `7` the worst.
#[inline]
#[must_use = "the cost is only computed"]
pub const fn link_cost_from_lqi(lqi: u8) -> u8 {
    match lqi {
        0..=50 => 7,
        51..=100 => 5,
        101..=150 => 3,
        151..=200 => 2,
        201..=255 => 1,
    }
}

#[cfg(test)]
#[cfg(feature = "router")]
mod tests {
    use super::*;
    use alloc::{boxed::Box, format};
    use core::{mem::MaybeUninit, ptr::write_bytes};

    /// A neighbor numbered `index` (address and IEEE address `index + 1`,
    /// silent for `index` seconds).
    fn entry(index: u8, relationship: Relationship) -> Entry {
        let number = index.wrapping_add(1);
        let mut entry = Entry::new_from_annce(ShortAddress::new(number.widen()), [number; 8]);
        entry.relationship = relationship;
        entry.age = index.widen();
        entry
    }

    /// Fill `storage` with 0xA5 bytes.
    fn poison(storage: &mut MaybeUninit<Table>) {
        let bytes = storage.as_mut_ptr().cast::<u8>();
        // SAFETY: `storage` holds `size_of::<Table>()` writable bytes.
        unsafe { write_bytes(bytes, 0xA5, size_of::<Table>()) }
    }

    /// Build an empty table in `storage` with `write_empty`.
    fn build_in_place(storage: &mut MaybeUninit<Table>) -> &mut Table {
        // SAFETY: `storage` is valid, aligned storage for a table.
        unsafe { Table::write_empty(storage.as_mut_ptr()) }
        // SAFETY: `write_empty` initialized every field.
        unsafe { storage.assume_init_mut() }
    }

    #[test]
    fn in_place_construction_and_reset_match_new() {
        let fresh = format!("{:?}", Table::new().entries);
        let mut storage = Box::new(MaybeUninit::<Table>::uninit());
        // Poisoned storage: a field `write_empty` skipped would keep 0xA5.
        poison(&mut storage);
        let table = build_in_place(&mut storage);
        assert_eq!(format!("{:?}", table.entries), fresh, "built in place");
        assert!(table.is_empty(), "built empty");
        assert_eq!(table.counts(), Counts::default(), "counts built in place");

        for index in 0..4 {
            assert_ok!(table.add_or_update(entry(index, Relationship::Child)));
        }
        assert_eq!(table.len(), 4);
        table.reset();
        assert_eq!(format!("{:?}", table.entries), fresh, "reset");
        assert!(table.is_empty(), "reset empty");
        assert_eq!(table.counts().added, 4, "emptying the table keeps the counts");
    }

    #[test]
    fn additions_removals_and_stale_routers_are_counted() {
        let mut table = Table::new();
        for index in 0..3 {
            assert_ok!(table.add_or_update(entry(index, Relationship::Sibling)));
        }
        // An update is no addition; a duplicate merged into its twin is a
        // removal.
        assert_ok!(table.add_or_update(entry(0, Relationship::Sibling)));
        let mut twin = entry(1, Relationship::Sibling);
        twin.ieee_address = entry(2, Relationship::Sibling).ieee_address;
        assert_ok!(table.add_or_update(twin));
        assert_eq!((table.counts().added, table.counts().removed), (3, 1), "{:?}", table.counts());

        table.remove(ShortAddress::new(1));
        table.remove(ShortAddress::new(1));
        assert_eq!(table.counts().removed, 2, "a missing address removes nothing");

        assert_ok!(table.add_or_update(entry(4, Relationship::UnauthenticatedChild)));
        assert_eq!(table.expire_unauthenticated(4).len(), 1);
        assert_eq!((table.counts().added, table.counts().removed), (4, 3));

        // A full table evicts a sibling for the new neighbour.
        for index in (8..).take(MAX_NEIGHBORS.saturating_sub(table.len())) {
            assert_ok!(table.add_or_update(entry(index, Relationship::Child)));
        }
        let before = table.counts();
        assert_ok!(table.add_or_update(entry(0xF0, Relationship::Child)));
        assert_eq!(
            (table.counts().added, table.counts().removed),
            (before.added.wrapping_add(1), before.removed.wrapping_add(1)),
            "evicted"
        );

        // A router that misses its Link Status turns stale once.
        let mut router = Table::new();
        let mut neighbour = entry(0, Relationship::Sibling);
        neighbour.device_type = DeviceType::Router;
        neighbour.outgoing_cost = 3;
        assert_ok!(router.add_or_update(neighbour));
        for _ in 0..=ROUTER_AGE_LIMIT.saturating_add(2) {
            router.age_router_link_status();
        }
        assert_eq!(router.counts().stale, 1);
        router.clear_counts();
        assert_eq!(router.counts(), Counts::default());
    }

    #[test]
    fn provisional_child_is_not_evicted_from_a_full_table() {
        let mut table = Table::new();
        assert_ok!(table.add_or_update(entry(0, Relationship::UnauthenticatedChild)));
        for index in (1..).take(MAX_NEIGHBORS.saturating_sub(1)) {
            assert_ok!(table.add_or_update(entry(index, Relationship::Child)));
        }

        assert_eq!(table.add_or_update(entry(0xF0, Relationship::Sibling)), Err(TableFull));
        let provisional = assert_some!(table.find_by_short(ShortAddress::new(1)));
        assert_eq!(provisional.relationship, Relationship::UnauthenticatedChild);
    }

    #[test]
    fn ieee_address_update_reuses_the_existing_neighbor_slot() {
        let mut table = Table::new();
        let announced = entry(0, Relationship::Sibling);
        let ieee = announced.ieee_address;
        assert_ok!(table.add_or_update(announced));

        let mut child = entry(1, Relationship::UnauthenticatedChild);
        child.ieee_address = ieee;
        assert_ok!(table.add_or_update(child));

        assert_eq!(table.len(), 1);
        assert!(table.find_by_short(ShortAddress::new(1)).is_none(), "the old address is gone");
        let found = assert_some!(table.find_by_ieee(&ieee));
        assert_eq!(found.network_address, ShortAddress::new(2));
        assert_eq!(found.relationship, Relationship::UnauthenticatedChild);
    }

    #[test]
    fn neighbor_codes_follow_the_nib_table() {
        let device_types =
            [DeviceType::Coordinator, DeviceType::Router, DeviceType::EndDevice, DeviceType::Unknown].map(u8::from);
        assert_eq!(device_types, [0, 1, 2, 3]);
        let relationships = [
            Relationship::Parent,
            Relationship::Child,
            Relationship::Sibling,
            Relationship::PreviousChild,
            Relationship::UnauthenticatedChild,
        ]
        .map(u8::from);
        assert_eq!(relationships, [0, 1, 2, 4, 5]);
    }
}
