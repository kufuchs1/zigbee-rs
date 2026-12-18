//! NWK routing table and route discovery (AODV mesh routing).

use crate::field_ptr;
#[cfg(feature = "router")]
use crate::neighbor::MAX_NEIGHBORS;
#[cfg(feature = "router")]
use crate::nlde::MAX_NWK_FRAME;
use core::{
    array,
    mem::{MaybeUninit, offset_of},
};
use zigbee_types::ShortAddress;

/// Maximum relays in a source route and in a Route Record: 11, as
/// `EmberZNet` keeps.
///
/// The specification's `nwkMaxSourceRoute` defaults to 12. A frame
/// source-routed over all of them carries a 24-byte subframe
/// (`ZDP_SOURCE_ROUTE_RESERVE` in zigbee-zdo keeps a ZDP reply below it); a
/// Route Record of more relays is dropped, a longer route is refused.
pub const MAX_SOURCE_ROUTE_RELAYS: usize = 11;

/// Maximum number of source route table entries.
#[cfg(feature = "router")]
pub const MAX_SOURCE_ROUTES: usize = crate::ncp_capacity_tier(32, 256, 64);

#[cfg(not(feature = "router"))]
pub const MAX_SOURCE_ROUTES: usize = 0;

/// Maximum routing table entries.
///
/// The coordinator NCP (`ncp-capacity`) keeps 254, as the stock xG24 NCP
/// does (`SL_ZIGBEE_ROUTE_TABLE_SIZE`): with a host that does not source
/// route (ZHA's default), every unicast the coordinator originates needs a
/// route here, one per destination it talks to.
#[cfg(feature = "router")]
pub const MAX_ROUTES: usize = crate::ncp_capacity_tier(32, 254, 64);

#[cfg(not(feature = "router"))]
pub const MAX_ROUTES: usize = 0;

/// Maximum pending route discoveries.
#[cfg(feature = "router")]
pub const MAX_ROUTE_DISCOVERIES: usize = 8;

#[cfg(not(feature = "router"))]
pub const MAX_ROUTE_DISCOVERIES: usize = 0;

/// Idle time after which an unused normal route or source route is retired
/// ([`ROUTE_IDLE_EXPIRY_SECS`]).
///
/// R22 does not fix a routing-table entry lifetime; ten minutes keeps a route
/// across a sleepy end device's slowest normal reporting cadence while
/// letting the table forget destinations that have left or moved.
pub const ROUTE_EXPIRY_SECS: u16 = 600;

/// The idle expiry of normal routes and source routes, if any.
///
/// [`ROUTE_EXPIRY_SECS`] in a router image. The coordinator NCP
/// (`ncp-capacity`) retires no route for being idle, as `EmberZNet` does
/// (its route ages only choose the entry a full table gives up): a route
/// to a device the host talks to a few times a day (a light, a plug, a
/// valve) is still there for its next command, which otherwise starts with
/// a network-wide Route Request (and a 20-light scene with 20 of them).
/// Routes still go when they fail: a next hop that does not acknowledge
/// (`note_link_failure`), a Network Status, a newer Route Reply or Route
/// Record, the device leaving; a full table gives up its least recently
/// used entry ([`Table::update_route`], [`SourceRouteTable::insert`]).
pub const ROUTE_IDLE_EXPIRY_SECS: Option<u16> =
    if cfg!(feature = "ncp-capacity") { None } else { Some(ROUTE_EXPIRY_SECS) };

/// Minimum idle time before a full table may displace an `Active` route.
///
/// `nwkRouteDiscoveryTime` (10 s), so a route just installed by a discovery
/// is not reclaimed before it carries its frame.
pub const ROUTE_EVICTION_MIN_AGE_SECS: u16 = 10;

/// `nwkRouteDiscoveryTime` (spec default 10 s) expressed in microseconds.
///
/// A discovery older than this is failed so the destination becomes eligible
/// for a fresh Route Request.
pub const ROUTE_DISCOVERY_TIMEOUT_US: u32 = 10_000_000;

/// Maximum BTR entries for broadcast deduplication.
///
/// The broadcasts this router has seen within `nwkBroadcastDeliveryTime`
/// (9 s). A full table drops the next new broadcast (R22 3.6.5), so the
/// coordinator NCP of a large network (`ncp-capacity`) keeps twice the
/// default.
#[cfg(feature = "router")]
pub const MAX_BTR: usize = crate::ncp_capacity_tier(16, 32, 16);

#[cfg(not(feature = "router"))]
pub const MAX_BTR: usize = 0;

/// Broadcasts this router still has to put on air: relays waiting out their
/// jitter, and transmitted broadcasts kept for passive acknowledgement or
/// Route Request retries.
#[cfg(feature = "router")]
pub const MAX_PENDING_BROADCASTS: usize = 4;

/// Router neighbours remembered per broadcast as having relayed it.
#[cfg(feature = "router")]
pub const MAX_PASSIVE_ACK_NEIGHBORS: usize = 8;

/// Maximum route-request forwarding records.
///
/// One entry per (originator, route request ID) pair currently being
/// propagated. Sized like the route discovery table: a router only has to
/// remember the discoveries that are still inside their lifetime.
#[cfg(feature = "router")]
pub(crate) const MAX_RREQ_RECORDS: usize = 8;

/// Lifetime of a route-request forwarding record, in seconds.
///
/// `nwkRouteDiscoveryTime` is 10 s; the record has to outlive the discovery it
/// describes so a late duplicate of the *same* request cannot restart the
/// propagation after the broadcast transaction record has already expired
/// (BTR entries live 9 s).
#[cfg(feature = "router")]
const RREQ_RECORD_LIFETIME_SECS: u8 = 12;

/// Senders remembered per route request: at most one per neighbor.
#[cfg(feature = "router")]
const MAX_RREQ_SENDERS: usize = MAX_NEIGHBORS;

/// Many-to-one concentrator type (Zigbee R22 §3.4.1.3.1.1, bits 3-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConcentratorType {
    /// High-RAM concentrator (many-to-one value 1): it maintains a Route
    /// Record table, so a new Route Record is needed only for a new or changed
    /// path.
    HighRam,
    /// Low-RAM concentrator (many-to-one value 2): it does not maintain a
    /// complete Route Record table, so routers send a Route Record before
    /// every data frame routed to it.
    LowRam,
}

impl ConcentratorType {
    /// Decode the many-to-one sub-field from a Route Request command-options
    /// byte. Zero is a normal Route Request and value three is reserved.
    #[inline]
    #[must_use = "the concentrator type is only decoded"]
    pub const fn from_rreq_options(options: u8) -> Option<Self> {
        match (options >> 3_u32) & 0x03 {
            1 => Some(Self::HighRam),
            2 => Some(Self::LowRam),
            _ => None,
        }
    }

    /// Route Request `command_options` byte for MTOR RREQ.
    ///
    /// The two-bit many-to-one sub-field occupies bits 3-4:
    /// value 1 (`0x08`) means a Route Record table is available, value 2
    /// (`0x10`) means it is not, and value 3 (`0x18`) is reserved.
    #[inline]
    #[must_use = "the options byte is only encoded"]
    pub const fn rreq_options(self) -> u8 {
        match self {
            Self::HighRam => 0x08,
            Self::LowRam => 0x10,
        }
    }
}

/// A source route table entry — stores the full relay path to a destination.
/// Populated from incoming Route Record commands at the concentrator.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct SourceRouteEntry {
    /// Whether this entry is occupied.
    pub active:      bool,
    /// Seconds since the route was learned or last carried a frame.
    pub age:         u16,
    /// The device the route leads to.
    pub destination: ShortAddress,
    /// The relays from the destination's side towards the concentrator, as
    /// the Route Record listed them.
    pub relay_list:  heapless::Vec<ShortAddress, MAX_SOURCE_ROUTE_RELAYS>,
}

impl SourceRouteEntry {
    /// A free entry.
    const fn empty() -> Self {
        Self {
            active:      false,
            age:         0,
            destination: ShortAddress::new(0xFFFF),
            relay_list:  heapless::Vec::new(),
        }
    }

    /// Take `relay_list` (at most [`MAX_SOURCE_ROUTE_RELAYS`] relays) as the
    /// route to `destination`, restarting its age.
    fn learn(&mut self, destination: ShortAddress, relay_list: &[ShortAddress]) {
        self.destination = destination;
        self.relay_list.clear();
        self.relay_list.extend(relay_list.iter().take(MAX_SOURCE_ROUTE_RELAYS).copied());
        self.age = 0;
        self.active = true;
    }

    /// Whether this entry holds the route to `destination`.
    const fn routes_to(&self, destination: ShortAddress) -> bool { self.active && self.destination == destination }
}

/// Source Route Table — the relay paths a concentrator learned.
///
/// The paths come from Route Record commands. When sending data to a device,
/// the concentrator looks up the path here and attaches it as a source route
/// subframe.
///
/// `repr(transparent)`: the table is its entries, a zero-length array in
/// images without `router`.
#[repr(transparent)]
pub struct SourceRouteTable {
    /// The entries, free ones included.
    entries: [SourceRouteEntry; MAX_SOURCE_ROUTES],
}

impl SourceRouteTable {
    /// Age all entries by elapsed seconds and expire those exceeding `max_age`.
    #[inline]
    pub fn age_and_expire(&mut self, elapsed_secs: u16, max_age: u16) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            entry.age = entry.age.saturating_add(elapsed_secs);
            if entry.age > max_age {
                entry.active = false;
                log::debug!("[NWK] Source route to 0x{:04X} expired (age={})", entry.destination.get(), entry.age);
            }
        }
    }

    /// Age all entries by elapsed seconds without imposing an
    /// implementation-specific expiry policy.
    #[inline]
    pub fn age_by(&mut self, elapsed_secs: u16) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            entry.age = entry.age.saturating_add(elapsed_secs);
        }
    }

    /// Remove every source route.
    #[inline]
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            entry.active = false;
        }
    }

    /// Current age of a stored source route, in seconds.
    #[inline]
    #[must_use = "the age is only looked up"]
    pub fn entry_age(&self, destination: ShortAddress) -> Option<u16> {
        self.entries.iter().find(|entry| entry.routes_to(destination)).map(|entry| entry.age)
    }

    /// The hop after `relay` on the stored route to `destination`: the relay
    /// on the destination's side of it, or the destination itself
    /// (`adaptive-policy`). `None` when the route does not run through
    /// `relay`.
    #[cfg(feature = "adaptive-policy")]
    #[inline]
    #[must_use = "the hop is only looked up"]
    pub fn hop_after(&self, destination: ShortAddress, relay: ShortAddress) -> Option<ShortAddress> {
        let relays = self.lookup(destination)?;
        let mut toward_destination = destination;
        for &hop in relays {
            if hop == relay {
                return Some(toward_destination);
            }
            toward_destination = hop;
        }
        None
    }

    /// Insert or update a source route for a destination.
    #[inline]
    pub fn insert(&mut self, destination: ShortAddress, relay_list: &[ShortAddress]) {
        // An existing entry for the destination, else a free one, else the
        // oldest one is evicted.
        let target = if let Some(index) = self.entries.iter().position(|entry| entry.routes_to(destination)) {
            self.entries.get_mut(index)
        } else if let Some(index) = self.entries.iter().position(|entry| !entry.active) {
            self.entries.get_mut(index)
        } else {
            self.entries.iter_mut().filter(|entry| entry.active).max_by_key(|entry| entry.age)
        };
        if let Some(slot) = target {
            slot.learn(destination, relay_list);
        }
    }

    /// Whether no source route is stored.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// The stored source routes, in table order.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &SourceRouteEntry> { self.entries.iter().filter(|entry| entry.active) }

    /// Number of active entries.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn len(&self) -> usize { self.entries.iter().filter(|entry| entry.active).count() }

    /// Look up the source route (relay list) for a destination.
    #[inline]
    #[must_use = "the route is only looked up"]
    pub fn lookup(&self, destination: ShortAddress) -> Option<&[ShortAddress]> {
        self.entries.iter().find(|entry| entry.routes_to(destination)).map(|entry| entry.relay_list.as_slice())
    }

    /// An empty table.
    #[inline]
    #[must_use = "the table is only built"]
    pub fn new() -> Self { Self { entries: array::from_fn(|_| SourceRouteEntry::empty()) } }

    /// Restart the idle age of a source route that just carried a frame.
    #[inline]
    pub fn note_used(&mut self, destination: ShortAddress) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.routes_to(destination)) {
            entry.age = 0;
        }
    }

    /// Remove a source route entry.
    #[inline]
    pub fn remove(&mut self, destination: ShortAddress) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.routes_to(destination)) {
            entry.active = false;
        }
    }

    /// Remove every source route on which `from` hands the frame to `to`,
    /// telling `on_removed` each destination (`adaptive-policy`).
    #[cfg(feature = "adaptive-policy")]
    #[inline]
    pub fn remove_over_link<F>(&mut self, from: ShortAddress, to: ShortAddress, mut on_removed: F)
    where
        F: FnMut(ShortAddress),
    {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            // The path from the destination's side: the destination, then
            // each relay towards this concentrator.
            let mut toward_destination = entry.destination;
            let mut crosses = false;
            for &hop in &entry.relay_list {
                if hop == from && toward_destination == to {
                    crosses = true;
                    break;
                }
                toward_destination = hop;
            }
            if crosses {
                entry.active = false;
                on_removed(entry.destination);
            }
        }
    }

    /// Construct an empty table in place, entry by entry, without a
    /// table-sized temporary on the stack (the layers are built in static
    /// storage at boot, see `NwkLayer::write_into`). Built with
    /// [`Self::new`], even in a frame of its own
    /// (`zigbee_types::init_field`), the table can be filled in a temporary
    /// and copied: at `opt-level = 3` the frame holds all of it (7 KiB with
    /// `ncp-capacity`, 256 entries), on the deepest path of the boot.
    ///
    /// # Safety
    /// `slot` must be valid for writes and properly aligned. Any previous
    /// value is overwritten without being dropped.
    #[inline(never)]
    pub unsafe fn write_empty(slot: *mut Self) {
        let storage =
            field_ptr(slot, offset_of!(Self, entries), |table: &Self| &table.entries)
                .cast::<[MaybeUninit<SourceRouteEntry>; MAX_SOURCE_ROUTES]>();
        // SAFETY: `slot` is valid, aligned storage for a table (the caller's
        // contract), so `storage` is the valid, aligned storage of its
        // entries, which nothing else borrows; `MaybeUninit` entries may be
        // uninitialized.
        let entries = unsafe { &mut *storage };
        for entry in entries {
            entry.write(SourceRouteEntry::empty());
        }
    }
}

impl Default for SourceRouteTable {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Route table entry status.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
#[non_exhaustive]
pub enum RouteStatus {
    /// The route is usable.
    Active,
    /// The route discovery failed.
    DiscoveryFailed,
    /// A route discovery for the destination is in progress.
    DiscoveryUnderway,
    /// The entry holds no route.
    Inactive,
    /// The route is being validated.
    ValidationUnderway,
}

impl From<RouteStatus> for u8 {
    /// The status code of R22 Table 3-63, as `Mgmt_Rtg_rsp` reports it.
    #[inline]
    fn from(status: RouteStatus) -> Self {
        match status {
            RouteStatus::Active => 0,
            RouteStatus::DiscoveryUnderway => 1,
            RouteStatus::DiscoveryFailed => 2,
            RouteStatus::Inactive => 3,
            RouteStatus::ValidationUnderway => 4,
        }
    }
}

/// A single routing table entry (Zigbee spec Table 3-62).
#[derive(Debug, Clone)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one public field per Routing Table flag, read by name in kufuchs1/pmg24_rust \
              (ezsp-ncp routing table)"
)]
pub struct RouteEntry {
    /// Whether this entry is occupied.
    pub active: bool,
    /// Age counter for expiration.
    pub age: u16,
    /// The destination's short address.
    pub destination: ShortAddress,
    /// Whether the destination is a group address.
    pub group_id: bool,
    /// Whether the destination is a concentrator (many-to-one).
    pub many_to_one: bool,
    /// The neighbor frames to the destination are sent to.
    pub next_hop: ShortAddress,
    /// Path cost (sum of link costs along the route).
    pub path_cost: u8,
    /// Concentrators without a Route Record table require a Route Record
    /// before every data frame.
    pub route_record_every_frame: bool,
    /// Whether a route record is required.
    pub route_record_required: bool,
    /// The route's state.
    pub status: RouteStatus,
}

impl RouteEntry {
    /// A free entry.
    const fn empty() -> Self {
        Self {
            active: false,
            age: 0,
            destination: ShortAddress::new(0xFFFF),
            group_id: false,
            many_to_one: false,
            next_hop: ShortAddress::new(0xFFFF),
            path_cost: 0xFF,
            route_record_every_frame: false,
            route_record_required: false,
            status: RouteStatus::Inactive,
        }
    }

    /// Whether this entry is occupied by `destination`, whatever its status.
    const fn holds(&self, destination: ShortAddress) -> bool { self.active && self.destination == destination }

    /// Whether this entry holds a usable route to `destination`.
    const fn is_active_route_to(&self, destination: ShortAddress) -> bool {
        self.holds(destination) && self.status == RouteStatus::Active
    }

    /// Whether this entry is the route to `destination` its discovery is
    /// still underway for.
    const fn is_discovering(&self, destination: ShortAddress) -> bool {
        self.destination == destination && self.status == RouteStatus::DiscoveryUnderway
    }
}

/// Route discovery table entry (R22 Table 3-68).
///
/// One route discovery is identified network-wide by the pair
/// (`originator`, `request_id`): route request IDs are allocated per
/// originator, so the ID alone is ambiguous on any router that relays
/// discoveries for several devices.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RouteDiscovery {
    /// Whether this entry is occupied.
    pub active:        bool,
    /// The destination the route is discovered for.
    pub destination:   ShortAddress,
    /// Lowest accumulated cost from the originator to this device.
    pub forward_cost:  u8,
    /// Network address of the device that initiated the route request.
    pub originator:    ShortAddress,
    /// The originator's route request identifier.
    pub request_id:    u8,
    /// Lowest cost reported back from the destination to this device.
    pub residual_cost: u8,
    /// Neighbour that sent the lowest-cost copy of the route request: the
    /// next hop a Route Reply is forwarded to on its way to the originator.
    pub sender:        ShortAddress,
    /// When the discovery started (µs of the platform clock).
    pub timestamp:     u32,
}

impl RouteDiscovery {
    /// A free entry.
    const fn empty() -> Self {
        Self {
            active:        false,
            destination:   ShortAddress::new(0xFFFF),
            forward_cost:  0xFF,
            originator:    ShortAddress::new(0xFFFF),
            request_id:    0,
            residual_cost: 0xFF,
            sender:        ShortAddress::new(0xFFFF),
            timestamp:     0,
        }
    }

    /// Whether this entry is a live discovery with request ID `request_id`,
    /// whoever originated it.
    const fn has_request_id(&self, request_id: u8) -> bool { self.active && self.request_id == request_id }

    /// Whether this entry is the live discovery (`originator`, `request_id`).
    const fn is(&self, originator: ShortAddress, request_id: u8) -> bool {
        self.active && self.originator.get() == originator.get() && self.request_id == request_id
    }
}

/// The routing table or the route discovery table is full and no entry may
/// be reclaimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TableFull;

/// NWK routing table — supports both tree and AODV mesh routing.
///
/// `repr(C)`: both tables are zero-length arrays in images without `router`.
#[repr(C)]
pub struct Table {
    /// The route discovery table, free entries included.
    discoveries: [RouteDiscovery; MAX_ROUTE_DISCOVERIES],
    /// The routing table, free entries included.
    routes:      [RouteEntry; MAX_ROUTES],
}

impl Table {
    /// Add a pending route discovery.
    ///
    /// # Errors
    ///
    /// [`TableFull`] when the route discovery table has no free entry.
    #[inline]
    pub fn add_discovery(&mut self, discovery: RouteDiscovery) -> Result<(), TableFull> {
        let slot = self.discoveries.iter_mut().find(|slot| !slot.active).ok_or(TableFull)?;
        *slot = discovery;
        slot.active = true;
        Ok(())
    }

    /// Age all route entries by elapsed seconds.
    #[inline]
    pub fn age_by(&mut self, elapsed_secs: u16) {
        for route in self.routes.iter_mut().filter(|route| route.active) {
            route.age = route.age.saturating_add(elapsed_secs);
        }
    }

    /// Forget every route and route discovery, entry by entry: no
    /// table-sized temporary (254 routes with `ncp-capacity`) on the stack
    /// of a leave or reset.
    #[inline]
    pub fn clear(&mut self) {
        for discovery in &mut self.discoveries {
            *discovery = RouteDiscovery::empty();
        }
        for route in &mut self.routes {
            *route = RouteEntry::empty();
        }
    }

    /// Clear a one-shot Route Record requirement after successful transmission.
    ///
    /// Low-RAM concentrators have no Route Record table and therefore require
    /// a fresh Route Record before every data frame.
    #[inline]
    pub fn clear_route_record_required(&mut self, destination: ShortAddress) {
        if let Some(entry) = self.routes.iter_mut().find(|route| route.holds(destination))
            && !entry.route_record_every_frame
        {
            entry.route_record_required = false;
        }
    }

    /// Complete a route discovery by request ID alone.
    ///
    /// Ambiguous on a router that relays discoveries for several
    /// originators; prefer [`Self::complete_discovery_for`].
    #[inline]
    pub fn complete_discovery(&mut self, request_id: u8) {
        if let Some(discovery) = self.discoveries.iter_mut().find(|discovery| discovery.has_request_id(request_id)) {
            discovery.active = false;
        }
    }

    /// Complete the route discovery identified by (`originator`,
    /// `request_id`).
    #[inline]
    pub fn complete_discovery_for(&mut self, originator: ShortAddress, request_id: u8) {
        if let Some(discovery) = self.find_discovery_for_mut(originator, request_id) {
            discovery.active = false;
        }
    }

    /// Active route discovery table entries.
    #[inline]
    pub fn discoveries(&self) -> impl Iterator<Item = &RouteDiscovery> {
        self.discoveries.iter().filter(|discovery| discovery.active)
    }

    /// Fail discoveries that have been active longer than `max_age` ticks.
    #[inline]
    pub fn expire_discoveries(&mut self, max_age: u32, current_time: u32) {
        for discovery in self.discoveries.iter_mut().filter(|discovery| discovery.active) {
            let elapsed = current_time.wrapping_sub(discovery.timestamp);
            if elapsed > max_age {
                log::debug!(
                    "[NWK] Route discovery for 0x{:04X} timed out (elapsed={})",
                    discovery.destination.get(),
                    elapsed
                );
                Self::fail_discovery_entry(discovery, &mut self.routes);
            }
        }
    }

    /// Retire normal routes that have been idle for longer than `max_age`
    /// seconds.
    ///
    /// Many-to-one routes are kept: they are refreshed by the concentrator's
    /// periodic MTOR and must not be rediscovered on demand. A route whose
    /// discovery is underway is left to [`Self::expire_discoveries`].
    #[inline]
    pub fn expire_stale(&mut self, max_age: u16) {
        for route in self
            .routes
            .iter_mut()
            .filter(|route| route.active && !route.many_to_one && route.status != RouteStatus::DiscoveryUnderway)
        {
            if route.age > max_age {
                route.status = RouteStatus::Inactive;
                route.active = false;
                log::debug!("[NWK] Route to 0x{:04X} expired (age={})", route.destination.get(), route.age);
            }
        }
    }

    /// Abandon a route discovery that never reached the air.
    ///
    /// Route discovery state is installed *before* the Route Request is
    /// transmitted, so a burst of data requests for the same destination
    /// cannot flood the mesh. When the transmission itself fails — no network
    /// key, an exhausted frame-counter reservation, a MAC error — nothing was
    /// broadcast, so the record must not keep suppressing the immediate retry
    /// either. The route entry is left in [`RouteStatus::DiscoveryFailed`],
    /// the same state [`Table::expire_discoveries`] leaves behind.
    #[inline]
    pub fn fail_discovery(&mut self, request_id: u8) {
        let Some(discovery) = self.discoveries.iter_mut().find(|discovery| discovery.has_request_id(request_id)) else {
            return;
        };
        Self::fail_discovery_entry(discovery, &mut self.routes);
    }

    /// End `discovery` and leave the route it was for in
    /// [`RouteStatus::DiscoveryFailed`].
    fn fail_discovery_entry(discovery: &mut RouteDiscovery, routes: &mut [RouteEntry]) {
        discovery.active = false;
        let destination = discovery.destination;
        if let Some(route) = routes.iter_mut().find(|route| route.is_discovering(destination)) {
            route.status = RouteStatus::DiscoveryFailed;
        }
    }

    /// Abandon the route discovery identified by (`originator`,
    /// `request_id`); see [`Self::fail_discovery`].
    #[inline]
    pub fn fail_discovery_for(&mut self, originator: ShortAddress, request_id: u8) {
        let Some(discovery) = self.discoveries.iter_mut().find(|discovery| discovery.is(originator, request_id)) else {
            return;
        };
        Self::fail_discovery_entry(discovery, &mut self.routes);
    }

    /// Find a pending route discovery by request ID alone.
    ///
    /// Ambiguous on a router that relays discoveries for several
    /// originators; prefer [`Self::find_discovery_for`].
    #[inline]
    #[must_use = "the discovery is only looked up"]
    pub fn find_discovery(&self, request_id: u8) -> Option<&RouteDiscovery> {
        self.discoveries.iter().find(|discovery| discovery.has_request_id(request_id))
    }

    /// The route discovery identified by (`originator`, `request_id`).
    #[inline]
    #[must_use = "the discovery is only looked up"]
    pub fn find_discovery_for(&self, originator: ShortAddress, request_id: u8) -> Option<&RouteDiscovery> {
        self.discoveries.iter().find(|discovery| discovery.is(originator, request_id))
    }

    /// Mutable access to the route discovery identified by (`originator`,
    /// `request_id`).
    #[inline]
    pub fn find_discovery_for_mut(&mut self, originator: ShortAddress, request_id: u8) -> Option<&mut RouteDiscovery> {
        self.discoveries.iter_mut().find(|discovery| discovery.is(originator, request_id))
    }

    /// Look up a route entry for a destination (read-only).
    #[inline]
    #[must_use = "the route is only looked up"]
    pub fn get_entry(&self, destination: ShortAddress) -> Option<&RouteEntry> {
        self.routes.iter().find(|route| route.is_active_route_to(destination))
    }

    /// Whether a route discovery for `destination` is still outstanding.
    ///
    /// Used to suppress repeated Route Requests while an earlier discovery
    /// for the same destination is still within its timeout window.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn has_active_discovery(&self, destination: ShortAddress) -> bool {
        self.discoveries.iter().any(|discovery| discovery.active && discovery.destination == destination)
    }

    /// Whether a many-to-one route was retired after failure and has not yet
    /// been replaced by a new MTOR discovery.
    ///
    /// R22 explicitly forbids automatic rediscovery of a failed many-to-one
    /// route. Keeping this tombstone prevents tree/parent fallback from
    /// silently reusing the destination until a new MTOR Route Request
    /// installs an active entry.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn has_failed_many_to_one(&self, destination: ShortAddress) -> bool {
        if self.get_entry(destination).is_some() {
            return false;
        }
        self.routes.iter().any(|route| !route.active && route.destination == destination && route.many_to_one)
    }

    /// Whether no route is active.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_empty(&self) -> bool { self.len() == 0 }

    /// Iterate over active route entries.
    #[inline]
    pub fn iter(&self) -> impl Iterator<Item = &RouteEntry> { self.routes.iter().filter(|route| route.active) }

    /// Number of active routes.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn len(&self) -> usize { self.routes.iter().filter(|route| route.active).count() }

    /// Mark a route as discovery underway.
    #[inline]
    pub fn mark_discovery(&mut self, destination: ShortAddress) {
        if let Some(entry) = self.routes.iter_mut().find(|route| route.holds(destination)) {
            entry.status = RouteStatus::DiscoveryUnderway;
        }
    }

    /// An empty routing table and route discovery table.
    #[inline]
    #[must_use = "the table is only built"]
    pub fn new() -> Self {
        Self {
            discoveries: array::from_fn(|_| RouteDiscovery::empty()),
            routes:      array::from_fn(|_| RouteEntry::empty()),
        }
    }

    /// Look up the next hop for a destination.
    #[inline]
    #[must_use = "the next hop is only looked up"]
    pub fn next_hop(&self, destination: ShortAddress) -> Option<ShortAddress> {
        self.get_entry(destination).map(|route| route.next_hop)
    }

    /// A frame was delivered to `next_hop` on the route to `destination`:
    /// the route is in use, so its idle age restarts.
    #[inline]
    pub fn note_used(&mut self, destination: ShortAddress, next_hop: ShortAddress) {
        if let Some(entry) =
            self.routes.iter_mut().find(|route| route.is_active_route_to(destination) && route.next_hop == next_hop)
        {
            entry.age = 0;
        }
    }

    /// The slot a new route may take when no entry exists for its destination.
    ///
    /// R22 §3.6.3.2 leaves routing-table capacity management to the
    /// implementation; entries are reclaimed in this order:
    ///
    /// 1. a free slot that does not hold a failed many-to-one tombstone;
    /// 2. the oldest entry whose status is not `Active` (failed or abandoned
    ///    discovery, validation);
    /// 3. the least recently used `Active` normal route that has been idle for
    ///    at least [`ROUTE_EVICTION_MIN_AGE_SECS`], so a route that a discovery
    ///    in flight has just installed is never displaced;
    /// 4. a failed many-to-one tombstone, which only suppresses rediscovery
    ///    toward a concentrator that has not re-announced itself.
    ///
    /// An `Active` many-to-one route is never reclaimed: losing it would
    /// silently cut every upstream path to its concentrator until the next
    /// MTOR, and R22 forbids rediscovering it on demand.
    fn reclaim_slot(&mut self) -> Option<&mut RouteEntry> {
        let routes = &self.routes;
        let oldest = |reclaimable: fn(&RouteEntry) -> bool| {
            routes
                .iter()
                .enumerate()
                .filter(|&(_, route)| reclaimable(route))
                .max_by_key(|&(_, route)| route.age)
                .map(|(index, _)| index)
        };
        let index = routes
            .iter()
            .position(|route| !route.active && !route.many_to_one)
            .or_else(|| oldest(|route| route.active && route.status != RouteStatus::Active))
            .or_else(|| {
                oldest(|route| {
                    route.active
                        && route.status == RouteStatus::Active
                        && !route.many_to_one
                        && route.age >= ROUTE_EVICTION_MIN_AGE_SECS
                })
            })
            .or_else(|| routes.iter().position(|route| !route.active))?;
        self.routes.get_mut(index)
    }

    /// Remove a route.
    #[inline]
    pub fn remove(&mut self, destination: ShortAddress) {
        if let Some(entry) = self.routes.iter_mut().find(|route| route.holds(destination)) {
            entry.active = false;
            entry.status = RouteStatus::Inactive;
        }
    }

    /// Remove every normal route to `addr` or through `addr` as next hop: the
    /// address no longer names a device. Many-to-one routes keep their own
    /// failure path (R22 §3.6.3.7.1), so their tombstones stay meaningful.
    #[inline]
    pub fn remove_through(&mut self, addr: ShortAddress) {
        for entry in self
            .routes
            .iter_mut()
            .filter(|route| route.active && !route.many_to_one && (route.destination == addr || route.next_hop == addr))
        {
            entry.active = false;
            entry.status = RouteStatus::Inactive;
        }
    }

    /// End the discovery `originator` started for `destination` once a
    /// Route Reply answered it: the route it found is gone again (a Network
    /// Status, a link failure, a forced rediscovery), and a frame for the
    /// destination needs a new discovery instead of waiting out the
    /// answered one's `nwkRouteDiscoveryTime`. Whether one was ended.
    #[inline]
    pub fn retire_answered_discovery(&mut self, originator: ShortAddress, destination: ShortAddress) -> bool {
        let Some(discovery) = self.discoveries.iter_mut().find(|discovery| {
            discovery.active
                && discovery.originator == originator
                && discovery.destination == destination
                && discovery.residual_cost != 0xFF
        }) else {
            return false;
        };
        discovery.active = false;
        true
    }

    /// Tree routing: calculate next hop using `CSkip` algorithm.
    ///
    /// For tree topology, the next hop is either:
    /// - Parent (if destination is outside our subtree)
    /// - One of our children (if destination is in their subtree)
    #[inline]
    #[must_use = "the next hop is only computed"]
    pub fn tree_route(
        &self,
        our_addr: ShortAddress,
        dst_addr: ShortAddress,
        depth: u8,
        max_routers: u8,
        max_depth: u8,
    ) -> Option<ShortAddress> {
        let cskip = u32::from(cskip_value(depth, max_routers, max_depth));
        if cskip == 0 {
            return None; // Leaf node, must route to parent
        }

        let dst = u32::from(dst_addr.get());
        let our = u32::from(our_addr.get());

        // Not in our address space: route to the parent. (The sums stay far
        // below `u32::MAX`: addresses and `CSkip` are 16-bit.)
        if dst <= our || dst >= our.saturating_add(cskip) {
            return None;
        }
        // Destination is one of our children: find which child subtree it
        // belongs to.
        for child in 0..u32::from(max_routers) {
            let child_addr = our.saturating_add(child.saturating_mul(cskip)).saturating_add(1);
            if dst >= child_addr && dst < child_addr.saturating_add(cskip) {
                // `child_addr <= dst`, so it is a 16-bit address.
                return u16::try_from(child_addr).ok().map(ShortAddress::new);
            }
        }
        // Must be an end device child (address = our + Rm*Cskip + n)
        Some(dst_addr)
    }

    /// Add or update a route entry.
    ///
    /// # Errors
    ///
    /// [`TableFull`] when the destination has no entry and none may be
    /// reclaimed.
    #[inline]
    pub fn update_route(
        &mut self,
        destination: ShortAddress,
        next_hop: ShortAddress,
        cost: u8,
    ) -> Result<(), TableFull> {
        // Update existing
        if let Some(entry) = self.routes.iter_mut().find(|route| route.holds(destination)) {
            entry.next_hop = next_hop;
            entry.path_cost = cost;
            entry.status = RouteStatus::Active;
            entry.age = 0;
            return Ok(());
        }

        let slot = self.reclaim_slot().ok_or(TableFull)?;
        *slot = RouteEntry {
            active: true,
            destination,
            next_hop,
            path_cost: cost,
            status: RouteStatus::Active,
            ..RouteEntry::empty()
        };
        Ok(())
    }

    /// Add or update a route to a many-to-one concentrator.
    ///
    /// `concentrator_type` controls the Route Record cadence:
    /// - `LowRam`: always set because the concentrator has no route cache.
    /// - `HighRam`: set on a new path or when the next hop changes.
    ///
    /// # Errors
    ///
    /// [`TableFull`] when the concentrator has no entry and none may be
    /// reclaimed.
    #[inline]
    pub fn update_route_many_to_one(
        &mut self,
        destination: ShortAddress,
        next_hop: ShortAddress,
        cost: u8,
        concentrator_type: ConcentratorType,
    ) -> Result<(), TableFull> {
        let no_route_cache = concentrator_type == ConcentratorType::LowRam;

        // Update an existing or retired entry for this destination before
        // consuming an unrelated free slot. Reusing a failed MTOR tombstone
        // also makes the new discovery immediately authoritative.
        if let Some(entry) = self.routes.iter_mut().find(|route| route.destination == destination) {
            let new_or_changed_path = !entry.active || entry.next_hop != next_hop;
            entry.next_hop = next_hop;
            entry.path_cost = cost;
            entry.status = RouteStatus::Active;
            entry.many_to_one = true;
            entry.route_record_every_frame = no_route_cache;
            if no_route_cache || new_or_changed_path {
                entry.route_record_required = true;
            }
            entry.age = 0;
            entry.active = true;
            return Ok(());
        }

        let slot = self.reclaim_slot().ok_or(TableFull)?;
        *slot = RouteEntry {
            active: true,
            destination,
            many_to_one: true,
            next_hop,
            path_cost: cost,
            route_record_every_frame: no_route_cache,
            // Always required on first install.
            route_record_required: true,
            status: RouteStatus::Active,
            ..RouteEntry::empty()
        };
        Ok(())
    }

    /// Construct an empty table in place, entry by entry, without a
    /// table-sized temporary on the stack (see
    /// [`SourceRouteTable::write_empty`]; with `ncp-capacity` the routing
    /// table holds 254 entries).
    ///
    /// # Safety
    /// `slot` must be valid for writes and properly aligned. Any previous
    /// value is overwritten without being dropped.
    #[inline(never)]
    pub unsafe fn write_empty(slot: *mut Self) {
        let discovery_storage = field_ptr(slot, offset_of!(Self, discoveries), |table: &Self| &table.discoveries)
            .cast::<[MaybeUninit<RouteDiscovery>; MAX_ROUTE_DISCOVERIES]>();
        let route_storage = field_ptr(slot, offset_of!(Self, routes), |table: &Self| &table.routes)
            .cast::<[MaybeUninit<RouteEntry>; MAX_ROUTES]>();
        // SAFETY: `slot` is valid, aligned storage for a table (the caller's
        // contract), so `discovery_storage` is the valid, aligned storage of
        // its discoveries, which nothing else borrows; `MaybeUninit` entries
        // may be uninitialized.
        let discoveries = unsafe { &mut *discovery_storage };
        for discovery in discoveries {
            discovery.write(RouteDiscovery::empty());
        }
        // SAFETY: as above, for the routes, disjoint from the discoveries.
        let routes = unsafe { &mut *route_storage };
        for route in routes {
            route.write(RouteEntry::empty());
        }
    }
}

impl Default for Table {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// Broadcast Transaction Record — tracks seen broadcasts to prevent storms.
/// Spec: Table 3-68.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct BtrEntry {
    /// Whether this entry is occupied.
    pub active:     bool,
    /// Remaining lifetime in seconds (spec default: 9s =
    /// `nwkNetworkBroadcastDeliveryTime`).
    pub expiry:     u8,
    /// NWK sequence number of the broadcast.
    pub seq_number: u8,
    /// NWK source of the broadcast.
    pub src_addr:   ShortAddress,
}

impl BtrEntry {
    /// A free entry.
    const fn empty() -> Self { Self { active: false, expiry: 0, seq_number: 0, src_addr: ShortAddress::new(0xFFFF) } }
}

/// BTR table for broadcast relay deduplication.
///
/// `repr(transparent)`: the table is its entries, a zero-length array in
/// images without `router`.
#[repr(transparent)]
pub struct BtrTable {
    /// The entries, free ones included.
    entries: [BtrEntry; MAX_BTR],
}

impl BtrTable {
    /// Age entries. Call every second.
    #[inline]
    pub fn age(&mut self) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            entry.expiry = entry.expiry.saturating_sub(1);
            if entry.expiry == 0 {
                entry.active = false;
            }
        }
    }

    /// Check if this broadcast was already seen. Returns true if duplicate.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_duplicate(&self, src: ShortAddress, seq: u8) -> bool {
        self.entries.iter().any(|entry| entry.active && entry.src_addr == src && entry.seq_number == seq)
    }

    /// Whether every entry is live, so a new broadcast cannot be recorded.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn is_full(&self) -> bool { self.entries.iter().all(|entry| entry.active) }

    /// An empty table.
    #[inline]
    #[must_use = "the table is only built"]
    pub fn new() -> Self { Self { entries: array::from_fn(|_| BtrEntry::empty()) } }

    /// How many entries are live.
    #[inline]
    #[must_use = "the table is only queried"]
    pub fn occupied(&self) -> usize { self.entries.iter().filter(|entry| entry.active).count() }

    /// Record a broadcast (must call after `is_duplicate` check).
    ///
    /// Returns `false` when the table is full. A live entry is never evicted
    /// (R22 §3.6.5): forgetting a broadcast that is still circulating would
    /// make this router accept and relay it again when a neighbour's copy
    /// arrives, so the caller drops the *new* broadcast instead — see
    /// [`Self::is_full`].
    #[inline]
    pub fn record(&mut self, src: ShortAddress, seq: u8) -> bool {
        let Some(slot) = self.entries.iter_mut().find(|entry| !entry.active) else {
            return false;
        };
        *slot = BtrEntry { active: true, expiry: 9, seq_number: seq, src_addr: src };
        true
    }
}

impl Default for BtrTable {
    #[inline]
    fn default() -> Self { Self::new() }
}

/// A broadcast this router transmits on a deadline instead of waiting for it
/// in line.
///
/// A relayed broadcast or Route Request is first held for its random jitter
/// (`sent == false`). Once on air, an ordinary broadcast is kept for
/// retransmission until each of its router neighbours has been heard relaying
/// it (passive acknowledgement) or `nwkMaxBroadcastRetries` is exhausted; a
/// forwarded Route Request is repeated `nwkcRREQRetries` times at
/// `nwkcRREQRetryInterval` regardless of what was overheard.
///
/// Every deadline is serviced from the maintenance pass, so the receive path
/// keeps draining the radio while a broadcast waits.
#[cfg(feature = "router")]
pub(crate) struct PendingBroadcast {
    /// When the next transmission is due.
    pub deadline_us:  u32,
    /// The exact NWK frame put on air. A retransmission repeats it verbatim:
    /// it is the same broadcast transaction, not a new one, so neighbours
    /// that already received it drop the copy as a duplicate/replay.
    pub frame:        heapless::Vec<u8, MAX_NWK_FRAME>,
    /// MAC handle reused for every copy of a Route Request.
    pub handle:       u8,
    /// Neighbours heard (re)transmitting this broadcast.
    pub heard:        heapless::Vec<ShortAddress, MAX_PASSIVE_ACK_NEIGHBORS>,
    /// Transmissions still owed after the next one goes on air.
    pub retries_left: u8,
    /// A forwarded Route Request: fixed retries, passive acks ignored.
    pub rreq:         bool,
    /// Whether the frame has been put on air at least once.
    pub sent:         bool,
    /// NWK sequence number of the broadcast.
    pub seq:          u8,
    /// NWK source of the broadcast.
    pub src:          ShortAddress,
}

/// Broadcasts waiting for their next transmission deadline.
#[cfg(feature = "router")]
pub(crate) struct BroadcastTxTable {
    /// The broadcasts, in no particular order.
    pub entries: heapless::Vec<PendingBroadcast, MAX_PENDING_BROADCASTS>,
}

#[cfg(feature = "router")]
impl BroadcastTxTable {
    /// Whether a broadcast that has not been put on air yet would be
    /// accepted by [`Self::schedule`].
    pub fn can_schedule(&self) -> bool { !self.entries.is_full() || self.entries.iter().any(|entry| entry.sent) }

    /// Whether a queued Route Request forward may take an entry now.
    ///
    /// A forward is held back while scheduling it would leave no entry for
    /// an ordinary relay: Route Request forwards wait in their own queue,
    /// whereas a relay that finds the schedule full is lost. One discovery
    /// flood heard over many neighbours therefore cannot crowd out a
    /// `Device_annce` or a ZDO request broadcast arriving at the same time.
    pub fn can_schedule_route_request(&self) -> bool { self.unsent() < MAX_PENDING_BROADCASTS.saturating_sub(1) }

    /// Drop every broadcast.
    pub fn clear(&mut self) { self.entries.clear(); }

    /// An empty schedule.
    pub const fn new() -> Self { Self { entries: heapless::Vec::new() } }

    /// Note that `by` was heard transmitting broadcast (`src`, `seq`).
    pub fn note_relay(&mut self, src: ShortAddress, seq: u8, by: ShortAddress) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.src == src && entry.seq == seq)
            && !entry.heard.contains(&by)
        {
            // A full list keeps the neighbours heard first; the others are
            // waited for until the retries run out.
            entry.heard.push(by).unwrap_or_default();
        }
    }

    /// Hold a broadcast for its next transmission.
    ///
    /// A broadcast that has not been on air yet outranks the optional
    /// retransmissions of one that has: with no free entry it displaces a
    /// transmitted broadcast (an ordinary one before a Route Request, whose
    /// retries are unconditional). A broadcast that was already transmitted
    /// never displaces anything, and one still waiting for its first
    /// transmission is never displaced.
    pub fn schedule(&mut self, pending: PendingBroadcast) -> bool {
        if self.entries.is_full() && !pending.sent {
            let victim = self
                .entries
                .iter()
                .position(|entry| entry.sent && !entry.rreq)
                .or_else(|| self.entries.iter().position(|entry| entry.sent));
            if let Some(index) = victim {
                self.entries.swap_remove(index);
            }
        }
        self.entries.push(pending).is_ok()
    }

    /// Entries still waiting for their first transmission. Only these can
    /// make the schedule refuse a new broadcast.
    fn unsent(&self) -> usize { self.entries.iter().filter(|entry| !entry.sent).count() }

    /// Unsent Route Request forwards, for the schedule-full diagnostic.
    pub fn unsent_route_requests(&self) -> usize {
        self.entries.iter().filter(|entry| entry.rreq && !entry.sent).count()
    }
}

/// A route request this device has already acted upon.
///
/// Keyed by the *original* NWK originator and the route request ID carried in
/// the command payload — the pair that identifies one route discovery across
/// every hop it is propagated over. The NWK sequence number cannot be used for
/// this: a retry from the originator carries a fresh sequence number, so the
/// broadcast transaction record no longer suppresses it.
#[cfg(feature = "router")]
#[derive(Debug, Clone)]
pub(crate) struct RreqRecord {
    /// Whether this record is live.
    active:           bool,
    /// Seconds the record stays live.
    expiry:           u8,
    /// Best (lowest) accumulated cost this request has arrived with.
    forward_cost:     u8,
    /// NWK address of the device that originated the request.
    originator:       ShortAddress,
    /// The originator's route request identifier.
    route_request_id: u8,
    /// Immediate neighbors whose copies were accepted at the current best
    /// cost. Retained so their interleaved MAC retries stay suppressed.
    senders:          heapless::Vec<ShortAddress, MAX_RREQ_SENDERS>,
}

#[cfg(feature = "router")]
impl RreqRecord {
    /// A free record.
    const fn empty() -> Self {
        Self {
            active:           false,
            expiry:           0,
            forward_cost:     0xFF,
            originator:       ShortAddress::new(0xFFFF),
            route_request_id: 0,
            senders:          heapless::Vec::new(),
        }
    }

    /// Whether this is the live record of (`originator`, `route_request_id`).
    const fn is(&self, originator: ShortAddress, route_request_id: u8) -> bool {
        self.active && self.originator == originator && self.route_request_id == route_request_id
    }
}

/// Route request forwarding records — deduplicates route discoveries per
/// (originator, route request ID), path cost, and immediate sender.
///
/// Compiled to zero capacity without the `router` feature, where nothing may
/// be forwarded in the first place.
#[cfg(feature = "router")]
pub(crate) struct RreqRecordTable {
    /// The records, free ones included.
    entries: [RreqRecord; MAX_RREQ_RECORDS],
}

#[cfg(feature = "router")]
impl RreqRecordTable {
    /// Decide whether a route request may be acted upon, recording it.
    ///
    /// Returns `true` for a request that has not been seen inside the record
    /// lifetime, a lower-cost copy, or an equal-cost copy from another
    /// neighbor. R22 drops only a strictly more expensive path, while the
    /// sender set lets NWK suppress repeated MAC transmissions of the same
    /// copy without hiding an equal-cost alternate path.
    pub(crate) fn admit(
        &mut self,
        originator: ShortAddress,
        route_request_id: u8,
        sender: ShortAddress,
        forward_cost: u8,
    ) -> bool {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.is(originator, route_request_id)) {
            if forward_cost > entry.forward_cost {
                return false;
            }
            if forward_cost == entry.forward_cost && entry.senders.contains(&sender) {
                return false;
            }
            if forward_cost < entry.forward_cost {
                entry.senders.clear();
            }
            // A full sender set takes no other equal-cost copy.
            if entry.senders.push(sender).is_err() {
                return false;
            }
            entry.forward_cost = forward_cost;
            entry.expiry = RREQ_RECORD_LIFETIME_SECS;
            return true;
        }

        // A live route-discovery entry cannot be evicted: without a free
        // entry this device has no routing capacity for another request.
        let Some(slot) = self.entries.iter_mut().find(|entry| !entry.active) else {
            return false;
        };
        let mut senders = heapless::Vec::new();
        if senders.push(sender).is_err() {
            return false;
        }
        *slot = RreqRecord {
            active: true,
            expiry: RREQ_RECORD_LIFETIME_SECS,
            forward_cost,
            originator,
            route_request_id,
            senders,
        };
        true
    }

    /// Age entries. Call every second.
    pub(crate) fn age(&mut self) {
        for entry in self.entries.iter_mut().filter(|entry| entry.active) {
            entry.expiry = entry.expiry.saturating_sub(1);
            if entry.expiry == 0 {
                entry.active = false;
            }
        }
    }

    /// No records.
    pub(crate) const fn new() -> Self { Self { entries: [const { RreqRecord::empty() }; MAX_RREQ_RECORDS] } }

    /// Best cost recorded for a route request, while the record is still live.
    pub(crate) fn recorded_cost(&self, originator: ShortAddress, route_request_id: u8) -> Option<u8> {
        self.entries.iter().find(|entry| entry.is(originator, route_request_id)).map(|entry| entry.forward_cost)
    }

    /// Forget a request that could not allocate its corresponding routing
    /// state. A device without both table entries has no routing capacity and
    /// must not retain a half-created discovery.
    pub(crate) fn remove(&mut self, originator: ShortAddress, route_request_id: u8) {
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.is(originator, route_request_id)) {
            entry.active = false;
        }
    }
}

#[cfg(feature = "router")]
impl Default for RreqRecordTable {
    fn default() -> Self { Self::new() }
}

/// Mix local timing and routing state for protocol jitter/neighbor selection.
///
/// Zigbee requires pseudo-random routing choices, not cryptographic entropy.
/// Keeping this mixer inside NWK avoids pulling a platform entropy harvester
/// and DRBG into constrained router images solely for a millisecond backoff.
///
/// Public because R22 requires the same class of non-cryptographic jitter
/// above NWK as well — `apsParentAnnounceTimer` (§2.4.3.1.12) is drawn from it
/// by ZDO. It must never be used where unpredictability matters: keys, frame
/// counters, nonces and address selection against an adversary all require
/// `PlatformServices::fill_random`.
#[inline]
#[must_use = "the sample is only computed"]
pub const fn random_sample(mut seed: u32) -> u32 {
    seed ^= 0xA511_E9B3;
    seed ^= seed << 13_u32;
    seed ^= seed >> 17_u32;
    seed ^ (seed << 5_u32)
}

/// `CSkip` value calculation for tree addressing.
///
/// Spec form: `CSkip(d) = (1 + Cm - Rm - Cm * Rm^(Lm-d-1)) / (1 - Rm)` for
/// `Rm != 1`. Both the numerator and the denominator of that expression are
/// negative, so it is evaluated here in the algebraically identical unsigned
/// form `(Cm * Rm^(Lm-d-1) + Rm - Cm - 1) / (Rm - 1)`.
///
/// `Rm^(Lm-d-1)` overflows 32 bits for ordinary parameters (for example the
/// NIB defaults `Rm = 5`, `Lm = 15`, `d = 0`), and the result may exceed the
/// 16-bit address space. Every step is therefore checked, and a value that
/// cannot be represented yields 0 — "no tree route from here", which makes
/// [`Table::tree_route`] fall through to the parent instead of routing
/// on a wrapped, meaningless `CSkip`.
fn cskip_value(depth: u8, max_routers: u8, max_depth: u8) -> u16 {
    /// `Cm`: the NIB's default maximum number of children.
    const MAX_CHILDREN: u32 = 20;
    if depth >= max_depth {
        return 0;
    }
    let rm = u32::from(max_routers);
    if rm == 0 {
        return 0;
    }
    if rm == 1 {
        return 1;
    }
    // `depth < max_depth`, so this is `Lm - d - 1` exactly.
    let remaining = u32::from(max_depth.saturating_sub(depth).saturating_sub(1));
    rm.checked_pow(remaining)
        .and_then(|rm_pow| MAX_CHILDREN.checked_mul(rm_pow))
        .and_then(|product| product.checked_add(rm))
        .and_then(|sum| sum.checked_sub(MAX_CHILDREN.saturating_add(1)))
        .and_then(|numerator| numerator.checked_div(rm.saturating_sub(1)))
        .and_then(|cskip| u16::try_from(cskip).ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{boxed::Box, format};
    use core::{mem::MaybeUninit, ptr::write_bytes};

    #[test]
    fn a_routing_table_built_in_place_matches_new() {
        let fresh = Table::new();
        let mut storage = Box::new(MaybeUninit::<Table>::uninit());
        // Poisoned storage: an entry `write_empty` skipped would keep 0xA5.
        // SAFETY: `storage` holds `size_of::<Table>()` writable bytes.
        unsafe { write_bytes(storage.as_mut_ptr().cast::<u8>(), 0xA5, size_of::<Table>()) }
        // SAFETY: `storage` is valid, aligned storage for a table.
        unsafe { Table::write_empty(storage.as_mut_ptr()) }
        // SAFETY: `write_empty` initialized both of the table's fields.
        let table = unsafe { storage.assume_init_ref() };
        assert_eq!(format!("{:?}", table.routes), format!("{:?}", fresh.routes));
        assert_eq!(format!("{:?}", table.discoveries), format!("{:?}", fresh.discoveries));
    }

    #[test]
    #[cfg(feature = "router")]
    fn a_cleared_routing_table_matches_new() {
        let mut table = Table::new();
        table.update_route(ShortAddress::new(0x1234), ShortAddress::new(0x5678), 3).unwrap_or_default();
        table.add_discovery(RouteDiscovery { request_id: 7, ..RouteDiscovery::empty() }).unwrap_or_default();
        assert_eq!(table.len(), 1);
        table.clear();
        let fresh = Table::new();
        assert_eq!(format!("{:?}", table.routes), format!("{:?}", fresh.routes));
        assert_eq!(format!("{:?}", table.discoveries), format!("{:?}", fresh.discoveries));
    }

    #[test]
    fn a_source_route_table_built_in_place_matches_new() {
        let fresh = format!("{:?}", SourceRouteTable::new().entries);
        let mut storage = Box::new(MaybeUninit::<SourceRouteTable>::uninit());
        // Poisoned storage: an entry `write_empty` skipped would keep 0xA5.
        // SAFETY: `storage` holds `size_of::<SourceRouteTable>()` writable
        // bytes.
        unsafe { write_bytes(storage.as_mut_ptr().cast::<u8>(), 0xA5, size_of::<SourceRouteTable>()) }
        // SAFETY: `storage` is valid, aligned storage for a table.
        unsafe { SourceRouteTable::write_empty(storage.as_mut_ptr()) }
        // SAFETY: `write_empty` initialized every entry, the table's only
        // field.
        let table = unsafe { storage.assume_init_ref() };
        assert_eq!(format!("{:?}", table.entries), fresh);
    }
}
