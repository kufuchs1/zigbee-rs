//! Production Trust Center policy, key-table, and durable transaction executor.
//!
//! # Journal stores
//!
//! Every store writes the whole Trust Center snapshot (with `ncp-capacity`,
//! `trust_center_stream` has its slots and erases). The runtime
//! stores:
//!
//! * once per start (the restored reservations);
//! * for each decision that changes a device: an admission (about five stores
//!   for a join with the link-key exchange, one for a legacy join), a rejoin
//!   that moves the device, a departure (one store when the device is kept with
//!   its key, two for a revocation), a removal, the registration of a router of
//!   a restored network that proved its derived key (once per router; a router
//!   on the default global key is never stored, so a forged global-key command
//!   stores nothing);
//! * once per outgoing APS reservation (1 024 APS-secured frames sent);
//! * for APS counters that moved and nothing else stored, at most once per six
//!   hours of polling (four a day): incoming floors are durable in the security
//!   journal's replay log, outgoing values in their reservation, so an
//!   APS-secured frame never stores the snapshot itself.
//!
//! A home network with a few restarts, a few joins and some tens of rejoins
//! a day stores some tens of snapshots a day. With the coordinator NCP's
//! 2 × 32 KiB journal (8 KiB pages, 10 000 erase cycles each), a snapshot
//! of up to 44 devices (one slot) wears a page every 16 stores, up to 98
//! devices (two slots) every 8, up to 152 every 4: 160 000, 80 000 and
//! 40 000 stores over the pages' life, so 100 stores a day last about 4,
//! 2 and 1 years, and 40 a day 11, 5 and 2.7 years.
//!
//! # What the default global link key proves
//!
//! Nothing beyond the network key: anyone holding the network key can secure
//! an APS command with `ZigBeeAlliance09` in any device's name. So a command
//! under it changes no stored key and hands out no secret outside a device's
//! own join:
//!
//! * an Update-Device of a router not in the table is honoured for its one
//!   decision, without a record or key pair for the router;
//! * a Request-Key under it is answered only within 60 s of the device's
//!   admission on that key (`GLOBAL_KEY_REQUEST_WINDOW_US`);
//! * a Trust Center rejoin of a device on it is admitted only while joining is
//!   open (or with the explicit `bdbTrustCenterAllowRejoins`);
//! * a departure reported under it (or under NWK security alone) keeps a device
//!   whose key is secret with that key (only its location is forgotten), so a
//!   forged one loses nothing, and never marks it departed, so it never makes
//!   the device one to evict (see "Departed devices");
//! * a command claiming the Trust Center's own address is dropped by the APS
//!   layer;
//! * a device whose key is the restored root's guess, not yet proven by a frame
//!   under it, may still report under the global key (the APS layer tries it
//!   after the guess): a legacy router of the restored network, which then
//!   keeps the global key (`adopt_global_key_of_legacy_parent`); a proven key
//!   never changes so. Its Update-Devices, like every Update-Device under the
//!   global key, keep out of the one APS replay floor that key has for every
//!   sender and are held to a durable floor of their sender's own instead (the
//!   16 most recently heard senders): incoming NWK floors are RAM-only, so
//!   after a restart only that floor drops a captured report replayed before
//!   the hop's next frame. Anyone holding the network key can still forge such
//!   a report (the global key proves nothing more), so moving a router onto the
//!   global key needs no more than that, as `EmberZNet`'s global-key reports
//!   do.
//!
//! # Departed devices
//!
//! `EmberZNet`'s Trust Center takes no action when a device leaves: its
//! key-table entry stays (in hashed-TCLK mode there is none, the key is
//! derived again). A device with a key nobody can derive again (generated
//! by this Trust Center, from an install code, provisioned) therefore stays
//! in the journal with that key after any departure, only its location
//! forgotten, its APS key and replay floors installed: it comes back with a
//! secured or Trust Center rejoin under its own key, also after a restart
//! (only the same EUI-64; no key is ever sent for it). With its location
//! unknown its admission is not complete, so the rules are stricter than for
//! a device that never left (whose rejoins are admitted whatever the
//! policy): a secured rejoin needs `bdbTrustCenterAdmitSecuredRejoins` (on by
//! default) or the rejoin policy, and a Trust Center rejoin needs the rejoin
//! policy (`bdbTrustCenterAllowRejoins`; on an NCP the host's
//! `ALLOW_UNSECURED_REJOINS`, which bellows sets). Open joining alone does
//! not admit its Trust Center rejoin. A device on the global, a derived or
//! an unknown key is revoked.
//!
//! With `ncp-capacity`, a departure reported by a parent under its own key
//! (or of this Trust Center's own child) also marks the device departed: a
//! [`security_store::DepartedKey`] in the security journal (one 28-byte
//! replay-log entry that earlier images skip). At most
//! `DEPARTED_KEYS` (8) devices are marked; the next trusted departure revokes
//! the one that departed longest ago. A marker goes when its device is back
//! (any rejoin that gives it a location), removed or re-keyed (one
//! security-journal generation, at the owner's next service), and a marker that
//! names no such device is dropped at start. Without a marker (a departure
//! reported under the global key, or after a rollback to an image that drops
//! markers) a kept device is never evicted. Without `ncp-capacity` a trusted
//! departure revokes the device.
//!
//! NV budget of a departure: one snapshot store and one replay-log entry
//! (a revocation took two snapshot stores and a security-journal
//! generation); the eviction it may cause is one revocation; the device's
//! return one store (as any rejoin that moves a device) and one
//! security-journal generation. A departure needs a device on the network,
//! so this is bounded by joins and rejoins; a repeated report of the same
//! departure stores nothing. The kept devices add at most 8 × 75 bytes to the
//! snapshot.

//! # Deny list
//!
//! The owner can refuse devices: blocked ones (until the owner clears the
//! entry) and removed ones (a tombstone, until the device associates afresh
//! while the host has joining open). A join or Trust Center rejoin of such a
//! device is refused without a command, a secured rejoin answered with a
//! Remove-Device to its parent, its Request-Key and Verify-Key ignored, and a
//! denied router's reports dropped. The list cannot take back a network key a
//! device holds. It lives in the security journal
//! ([`security_store::DeniedDevice`], one replay-log entry per device that
//! earlier images skip; 16 with `ncp-capacity`, none otherwise): the owner
//! commits an entry before the runtime applies it
//! ([`TrustCenterRuntime::stage_denied_device`]), and a full list makes room
//! by its oldest tombstone, never by a blocked device.

#[cfg(test)]
use crate::security_store::RamSecurityStateStore;
#[cfg(feature = "ncp-capacity")]
use crate::security_store::{DepartedKey, MAX_PERSISTENT_DEPARTED_KEYS};
use crate::{
    role::Router,
    security_store::{self, DeniedDevice, DenyKind, MAX_PERSISTENT_DENIED_DEVICES, SecurityStateStore},
    trust_center_store::{
        self,
        NetworkKeyRotation,
        NetworkKeyRotationPhase,
        PendingApplicationLinkKey,
        PendingTrustCenterLinkKey,
        PendingUnknownRemoval,
        PersistentTrustCenterDevice,
        PersistentTrustCenterState,
        TrustCenterDeviceStore,
    },
};
#[cfg(any(feature = "host-passthrough", feature = "ncp-capacity"))]
use core::mem;
#[cfg(feature = "host-passthrough")]
use heapless::Deque;
use heapless::Vec;
// Only the EZSP hashed link keys of the NCP build hand out raw keys.
#[cfg(feature = "ncp-capacity")]
use zigbee_aps::security::{AesKey, derive_ezsp_hashed_link_key_with};
use zigbee_aps::{
    ApsStatus,
    apsme::{self, ApsFrameCounterReservation, ApsRequestKeyType, ApsUpdateDeviceStatus},
    security::{ApsKeyType, ApsLinkKeyEntry, DEFAULT_TC_LINK_KEY},
};
use zigbee_bdb::{
    attributes,
    trust_center::{self, MAX_TRUST_CENTER_DEVICES},
};
#[cfg(feature = "ncp-capacity")]
use zigbee_crypto::key_fingerprint;
use zigbee_mac::MacDriver;
use zigbee_nwk::{DeviceType, NwkStatus, nlde::SecuredOrigin};
use zigbee_types::{IeeeAddress, ShortAddress};

/// Frame counter values reserved durably at once for an APS key (and for
/// the global APS counter).
const APS_COUNTER_RESERVATION: u32 = 0x400;
/// Microseconds in one second.
const MICROS_PER_SECOND: u64 = 1_000_000;
/// First retry delay of an unacknowledged initial network key transport.
const INITIAL_NETWORK_KEY_RETRY_US: u32 = 5_000_000;
/// Network-key transports a new admission gets before the Trust Center
/// removes it ([`KeyAttempt`]): the device has not proved the key
/// (`Device_annce`, an APS-secured command, an NWK-secured frame it
/// originated, heard directly or relayed) [`INITIAL_NETWORK_KEY_RETRY_US`]
/// after the last one (at 0, 5 and 10 s, removed at 15 s:
/// `bdbTrustCenterNodeJoinTimeout`'s default).
const MAX_INITIAL_NETWORK_KEY_DELIVERIES: u8 = 3;
/// Wait between the network key distribution and the switch. Product
/// policy, not an R22-mandated switch delay.
const NETWORK_KEY_PROPAGATION_DELAY_US: u32 = 30_000_000;
/// Remaining values below which the global APS reservation is extended
/// (`global-aps-counter`): half a reservation, so a burst between two polls
/// never reaches the limit in practice.
///
/// If it does, sends are refused, never a counter reused.
#[cfg(feature = "global-aps-counter")]
pub const GLOBAL_APS_LOW_WATER: u32 = APS_COUNTER_RESERVATION.div_euclid(2);
/// Trust Center host events held until the owner drains them.
///
/// 32 on the coordinator NCP (`ncp-capacity`), so a burst of joins and
/// rejoins (a large network coming back after a power cut) waits for a busy
/// host link instead of being dropped.
#[cfg(feature = "host-passthrough")]
pub const TRUST_CENTER_HOST_EVENTS: usize = crate::ncp_capacity(8, 32);
/// How long the single pending application link key may wait for both
/// deliveries before it is dropped (the partners then ask again).
pub const APPLICATION_LINK_KEY_TIMEOUT_SECS: u32 = 60;
/// How long live APS counters that moved may wait in RAM before the Trust
/// Center journal stores them (when nothing else stores it first), in
/// seconds of [`TrustCenterRuntime::poll`] time.
///
/// Neither kind needs an earlier store: an incoming floor is durable in the
/// security journal's replay log the moment its frame is accepted (which
/// re-applies it at boot over the snapshot's copy), and an outgoing value
/// is covered by the durable reservation it was drawn from (a restart
/// resumes above the reservation's limit). The snapshot's copies only keep
/// the journal close to the live state: at most four stores a day for
/// counter movement, against one per APS-secured frame before.
const COUNTER_CHECKPOINT_INTERVAL_SECS: u64 = 6 * 60 * 60;
/// Devices a parent reported gone under its own key (or children of this
/// Trust Center that left) that stay in the journal with their unique link
/// key (`ncp-capacity`): the oldest departure is evicted (revoked) to make
/// room for a new one. Each is marked durably in the security journal
/// ([`DepartedKey`]), so the bound and the order survive a restart.
#[cfg(feature = "ncp-capacity")]
const DEPARTED_KEYS: usize = MAX_PERSISTENT_DEPARTED_KEYS;
/// Devices admitted on the default global link key whose Request-Key for a
/// Trust Center link key is still answered ([`GLOBAL_KEY_REQUEST_WINDOW_US`]):
/// a burst of joins (several devices paired at once) fits.
const GLOBAL_KEY_ADMISSIONS: usize = crate::ncp_capacity(4, 32);
/// How long after its admission on the default global link key (an
/// unsecured join, or a Trust Center rejoin under that key while joining is
/// open) a device's Request-Key for a Trust Center link key is answered.
/// Such a request is secured with the global key, and so is the
/// Transport-Key that answers it (its key-load key is derived from the
/// global key): anyone holding the network key could ask in the device's
/// name and read the answer, so it is answered only during the device's own
/// join, as BDB's link-key exchange runs right after it. 60 s covers the
/// joiner's whole exchange (`bdbTCLinkKeyExchangeAttemptsMax` attempts of
/// `bdbcTCLinkKeyExchangeTimeout`, 3 x 5 s, after its announcement) with
/// room for a sleepy child's polls. A device on the global key that asks
/// later keeps the global key (as a legacy device does).
const GLOBAL_KEY_REQUEST_WINDOW_US: u32 = 60 * 1_000_000;
/// Pending-transaction flag of one device in `resume_pending`: a removal.
const PENDING_REMOVAL: u8 = 0x01;
/// Pending-transaction flag: the network key transport.
const PENDING_NETWORK_KEY: u8 = 0x02;
/// Pending-transaction flag: a Trust Center link key transport.
const PENDING_LINK_KEY: u8 = 0x04;
/// Pending-transaction flag: the Confirm-Key of a verified link key.
const PENDING_CONFIRM_KEY: u8 = 0x08;

/// The network key update method of the rotation API (BDB
/// `bdbTrustCenterNetworkKeyUpdateMethod`).
pub type NetworkKeyUpdateMethod = attributes::NetworkKeyUpdateMethod;
/// The coordinator device a Trust Center runtime serves.
type ZigbeeDevice<M> = crate::ZigbeeDevice<M, Router>;

/// The kind of a Trust Center frame awaiting its MAC/APS outcome.
#[derive(Debug, Clone, Copy, Eq)]
#[derive_const(PartialEq)]
enum TrustCenterDeliveryKind {
    /// The application link key to the requesting initiator.
    ApplicationKeyInitiator,
    /// The application link key to the responder.
    ApplicationKeyResponder,
    /// Confirm-Key of a verified Trust Center link key.
    ConfirmKey,
    /// Remove-Device (or Leave) of a rejected or revoked device.
    RemoveDevice,
}

/// A Trust Center frame awaiting its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingTrustCenterDelivery {
    /// The device the frame is about.
    address: IeeeAddress,
    /// What was sent.
    kind:    TrustCenterDeliveryKind,
}

/// Progress of a Trust Center frame transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeliveryProgress {
    /// Another delivery is still in flight.
    Busy,
    /// Nothing is in flight: the frame may be sent.
    Ready,
    /// The frame was submitted; its outcome is pending.
    Submitted,
}

/// What [`sync_live_counters`] changed in the live state.
#[derive(Debug, Clone, Copy, Default)]
struct CounterSync {
    /// An outgoing, incoming or validity value moved.
    counters_moved: bool,
    /// An outgoing reservation limit moved.
    limits_moved:   bool,
}

/// Why a Trust Center runtime operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The APS layer refused a frame.
    Aps(ApsStatus),
    /// A frame counter range is exhausted.
    CounterExhausted,
    /// The deny list holds its maximum of blocked devices (a removal
    /// tombstone makes room for a new entry; a blocked one does not).
    DenyListFull,
    /// The random source failed or returned an unusable key.
    EntropyUnavailable,
    /// The APS key table is full.
    KeyTableFull,
    /// No active network key is installed.
    MissingNetworkKey,
    /// The new network key could not be installed or switched to.
    NetworkKeyActivationFailed,
    /// The previous key switch's broadcasts have not expired yet.
    NetworkKeyRotationCooldown,
    /// A network key rotation is already running.
    NetworkKeyRotationInProgress,
    /// No staged next network key matches the rotation.
    NetworkKeyRotationNotPrepared,
    /// The device is not the coordinator.
    NotCoordinator,
    /// No network is formed, or the runtime is not initialized for it.
    NotJoined,
    /// The NWK layer refused a frame.
    Nwk(NwkStatus),
    /// The replay or security journal failed.
    Persistence(security_store::Error),
    /// The Trust Center policy refused the operation.
    Policy(trust_center::Error),
    /// A unicast key update needs every router known, and one is not.
    RouterListIncomplete,
    /// The Trust Center journal failed.
    Store(trust_center_store::Error),
}

/// Owns the authoritative per-device Trust Center state for one Coordinator.
pub struct TrustCenterRuntime<S> {
    /// When the pending application link key was staged (or first seen
    /// after a reboot), for [`APPLICATION_LINK_KEY_TIMEOUT_SECS`].
    application_key_since: Option<u32>,
    /// Seconds since live APS counters moved without a store
    /// ([`COUNTER_CHECKPOINT_INTERVAL_SECS`]); `None` while the journal holds
    /// them.
    counters_dirty_secs: Option<u64>,
    /// Devices this Trust Center refuses (the owner's deny list and removal
    /// tombstones), as durable in the security store.
    deny_list: DenyList,
    /// Devices a parent reported gone (Update-Device "device left") under
    /// its own key, kept in the journal with their unique link key
    /// ([`DEPARTED_KEYS`]), and the markers the owner has to make durable.
    #[cfg(feature = "ncp-capacity")]
    departed_keys: DepartedKeys,
    /// Durable global APS reservations committed since construction.
    #[cfg(feature = "global-aps-counter")]
    global_aps_commits: u32,
    /// Devices admitted on the default global link key, with the monotonic
    /// time of their admission, whose Request-Key is still answered
    /// ([`GLOBAL_KEY_REQUEST_WINDOW_US`]).
    global_key_admissions: Vec<(IeeeAddress, u32), GLOBAL_KEY_ADMISSIONS>,
    /// What an NCP host lets in beyond the coordinator's own permit.
    host_admission: HostAdmission,
    /// Decisions reported to a network co-processor host.
    #[cfg(feature = "host-passthrough")]
    host_events: HostEvents,
    /// Devices awaiting their first use of the network key, with the time
    /// of the last transport and how many a new admission got.
    initial_key_attempts: Vec<KeyAttempt, MAX_TRUST_CENTER_DEVICES>,
    /// The runtime is restored but its transactions have not resumed yet.
    initialization_pending: bool,
    /// Monotonic time of the previous poll.
    last_poll_us: u32,
    /// The last deferred transmission failure.
    last_transport_error: Option<Error>,
    /// `state` is the live, durably committed state.
    live: bool,
    /// When the last network key switch started, while its broadcasts may
    /// still be in flight.
    network_key_cooldown_started: Option<u32>,
    /// When the network key distribution of a rotation started.
    network_key_propagation_started: Option<u32>,
    /// Seconds since the last network key update.
    network_key_update_elapsed_secs: u64,
    /// The Trust Center frame awaiting its outcome.
    pending_delivery: Option<PendingTrustCenterDelivery>,
    /// A device whose replay state must be tombstoned by the owner.
    pending_device_replay_tombstone: Option<IeeeAddress>,
    /// Microseconds not yet counted as whole seconds.
    residual_us: u64,
    /// Live state, mutated in place (never cloned: about 23 KiB with
    /// `ncp-capacity`). While `live`, it equals the last durably committed
    /// state: every mutation ends in [`Self::commit`], and an uncommitted
    /// one is dropped by [`Self::discard`].
    state: PersistentTrustCenterState,
    /// The Trust Center journal.
    store: S,
    /// The Trust Center policy table.
    table: trust_center::Table,
}

/// What an NCP host lets the Trust Center admit beyond the coordinator's
/// own permit (`EmberZNet`'s join window and `ALLOW_UNSECURED_REJOINS`).
#[derive(Debug, Clone, Copy, Default)]
struct HostAdmission {
    /// The host's join window is open (an NCP host's transient link key
    /// window, see [`TrustCenterRuntime::set_join_window`]): new devices are
    /// admitted through any parent, not only while this coordinator permits
    /// joining.
    join_window:       bool,
    /// Trust Center (unsecured) rejoins of devices this Trust Center has not
    /// admitted are let in under their `EmberZNet` hashed link key (see
    /// [`TrustCenterRuntime::set_unsecured_rejoins`]).
    unsecured_rejoins: bool,
}

/// Devices the Trust Center refuses ([`DeniedDevice`]), as the security
/// store holds them, and the tombstones a fresh association cleared that the
/// owner has to drop from the store.
#[derive(Debug)]
struct DenyList {
    /// Tombstones cleared in RAM whose durable removal is due.
    cleared:       Vec<IeeeAddress, MAX_PERSISTENT_DENIED_DEVICES>,
    /// The entries.
    entries:       Vec<DeniedDevice, MAX_PERSISTENT_DENIED_DEVICES>,
    /// The sequence of the next entry.
    next_sequence: u32,
}

impl DenyList {
    /// Why `address` is refused, if it is.
    fn kind_of(&self, address: IeeeAddress) -> Option<DenyKind> {
        self.entries.iter().find(|entry| entry.address == address).map(|entry| entry.kind)
    }

    /// No entries.
    const fn new() -> Self { Self { cleared: Vec::new(), entries: Vec::new(), next_sequence: 0 } }
}

/// Devices kept in the journal with their unique link key after a parent
/// reported them gone under its own key (`ncp-capacity`).
#[cfg(feature = "ncp-capacity")]
#[derive(Debug)]
struct DepartedKeys {
    /// The kept devices' markers, oldest departure first.
    kept:          Vec<DepartedKey, DEPARTED_KEYS>,
    /// The departure sequence of the next one.
    next_sequence: u32,
    /// The security store may hold markers no kept device has any more
    /// (it rejoined, was removed or got another key).
    retire:        bool,
    /// Markers of `kept` the owner has to commit to the security store.
    to_commit:     Vec<DepartedKey, DEPARTED_KEYS>,
}

#[cfg(feature = "ncp-capacity")]
impl DepartedKeys {
    /// Forget every kept device and pending marker.
    fn clear(&mut self) { *self = Self::new(); }

    /// None kept.
    const fn new() -> Self { Self { kept: Vec::new(), next_sequence: 0, retire: false, to_commit: Vec::new() } }
}

/// State of the global outgoing APS counter for host checkpoints
/// (`EVT_FC_CHECKPOINT{domain = 2}`, `SEC_GET_FRAME_COUNTERS`).
#[cfg(feature = "global-aps-counter")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct GlobalApsCheckpoint {
    /// Reservation commits since start (changes with every new limit).
    pub commits:       u32,
    /// Next value to use.
    pub current:       u32,
    /// Durable, exclusive limit; no value at or above it was ever used.
    pub durable_limit: u32,
}

/// A Trust Center decision for a network co-processor host
/// (`host-passthrough`, ZRHP `EVT_DEVICE_JOINED` / `EVT_DEVICE_LEFT`).
#[cfg(feature = "host-passthrough")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "kufuchs1/pmg24_rust (crates/ncp-core, `left_event`) matches every host event exhaustively"
)]
pub enum TrustCenterHostEvent {
    /// Key establishment progressed: the device proved it holds the
    /// network key (its first authenticated `Device_annce` or Request-Key,
    /// whichever comes first; `result` 0), or answered the unique Trust
    /// Center link key's Verify-Key (`result` 1 verified, 2 failed). A
    /// legacy device that never starts the link-key exchange only gets
    /// `result` 0.
    Authorized {
        device_address:  IeeeAddress,
        short_address:   ShortAddress,
        result:          u8,
        /// The device's key with the Trust Center is its own (`true`:
        /// unique, install-code or provisioned TCLK) or the global default
        /// TCLK.
        unique_link_key: bool,
    },
    /// An Update-Device join or rejoin (from a parent router, or from this
    /// coordinator for its own child) was decided.
    Joined {
        device_address: IeeeAddress,
        short_address:  ShortAddress,
        /// The reporting parent; this coordinator's own IEEE for its child.
        parent_address: IeeeAddress,
        /// Unsecured join (association), secured rejoin, or Trust Center
        /// (unsecured) rejoin.
        status:         ApsUpdateDeviceStatus,
        /// Admitted (network key sent, or rejoin accepted); `false` when
        /// rejected or removed by policy.
        admitted:       bool,
    },
    /// A parent reported, with Update-Device "device left", that the device
    /// left the network (this coordinator's own IEEE for its own child).
    Left { device_address: IeeeAddress, short_address: ShortAddress, parent_address: IeeeAddress },
    /// The Trust Center removed an admitted device (Remove-Device or Leave
    /// request: a rejected rejoin, an expired join timeout, a failed key
    /// exchange).
    Removed { device_address: IeeeAddress, short_address: ShortAddress, parent_address: IeeeAddress },
}

/// The bounded queue of Trust Center host events.
#[cfg(feature = "host-passthrough")]
struct HostEvents {
    /// Events lost because the queue was full, since the last drain.
    dropped: u16,
    /// Events not taken yet, oldest first.
    queue:   Deque<TrustCenterHostEvent, TRUST_CENTER_HOST_EVENTS>,
}

impl From<trust_center_store::Error> for Error {
    #[inline]
    fn from(error: trust_center_store::Error) -> Self { Self::Store(error) }
}

impl From<trust_center::Error> for Error {
    #[inline]
    fn from(error: trust_center::Error) -> Self { Self::Policy(error) }
}

impl From<security_store::Error> for Error {
    #[inline]
    fn from(error: security_store::Error) -> Self { Self::Persistence(error) }
}

#[cfg(feature = "host-passthrough")]
impl HostEvents {
    /// Drop every queued event and the dropped count.
    fn clear(&mut self) {
        self.dropped = 0;
        self.queue.clear();
    }

    /// An empty queue.
    const fn new() -> Self { Self { dropped: 0, queue: Deque::new() } }

    /// Queue `event`, or count it as dropped when the queue is full.
    fn push(&mut self, event: TrustCenterHostEvent) {
        if self.queue.push_back(event).is_err() {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// Report an Update-Device decision. `accepted`: a join was admitted,
    /// or a departure report accepted.
    fn update_device(&mut self, indication: apsme::UpdateDeviceIndication, accepted: bool) {
        let event = if indication.status == ApsUpdateDeviceStatus::DeviceLeft {
            if !accepted {
                return;
            }
            TrustCenterHostEvent::Left {
                device_address: indication.device_address,
                short_address:  indication.device_short_address,
                parent_address: indication.source_address,
            }
        } else {
            TrustCenterHostEvent::Joined {
                device_address: indication.device_address,
                short_address:  indication.device_short_address,
                parent_address: indication.source_address,
                status:         indication.status,
                admitted:       accepted,
            }
        };
        self.push(event);
    }
}

/// The network-key transports of a device awaiting its first use of the
/// key (RAM only; as small as an address and a timestamp: the table has a
/// place per Trust Center device).
///
/// A new admission ([`Self::new_admission`]: the association, an unsecured
/// join, of a device the Trust Center had no record of, or only the
/// provisioned key of a device that never joined) gets
/// [`MAX_INITIAL_NETWORK_KEY_DELIVERIES`] transports; one that has not
/// proved the key by then (no announcement, no NWK-secured frame it
/// originated: a wrong install-code key, a device that went away) is removed
/// ([`TrustCenterRuntime::resume_network_key`]) instead of being sent the key
/// every [`INITIAL_NETWORK_KEY_RETRY_US`] for good. One that proved it
/// ([`Self::prove`]: an NWK-secured frame it originated,
/// [`TrustCenterRuntime::note_secured_origin`], heard directly or relayed by a
/// router, or a replay floor recorded for it under the active key) is sent the
/// key no more and never removed for it; its intent stays open until it
/// announces itself (or asks for a link key). A device the Trust Center
/// already knew, and every rejoin (a member's Trust Center rejoin, a
/// restored or legacy device without a record), is never removed for it,
/// nor is a delivery that a reboot interrupted: neither the count nor the
/// proof is kept across a reboot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KeyAttempt {
    /// The device.
    address: IeeeAddress,
    /// The monotonic time of the last transport in µs, rounded down to
    /// [`KeyAttempt::TIME_MASK`]; the low bits hold the transports so far
    /// ([`KeyAttempt::COUNT_MASK`]), whether the count bounds them
    /// ([`KeyAttempt::BOUNDED`]) and whether the device proved the key
    /// ([`KeyAttempt::PROVED`]).
    packed:  u32,
}

impl KeyAttempt {
    /// The flag of a new admission's bounded transports.
    const BOUNDED: u32 = 0x8;
    /// The bits of the transport count (saturating at 7).
    const COUNT_MASK: u32 = 0x7;
    /// The flag of a new admission that proved the key.
    const PROVED: u32 = 0x10;
    /// The bits of the time (32 µs steps: far below the retry interval).
    const TIME_MASK: u32 = !0x1F;

    /// Whether the count bounds the transports.
    const fn bounded(self) -> bool { self.packed & Self::BOUNDED != 0 }

    /// Transports so far.
    const fn deliveries(self) -> u8 { (self.packed & Self::COUNT_MASK).to_le_bytes()[0] }

    /// It again, the key due at `now_us` (a device that joins again while
    /// its admission is unproven): the count and the bound stay.
    const fn due(self, now_us: u32) -> Self {
        Self {
            address: self.address,
            packed:  now_us.wrapping_sub(INITIAL_NETWORK_KEY_RETRY_US) & Self::TIME_MASK
                | self.packed & (Self::BOUNDED | Self::COUNT_MASK),
        }
    }

    /// A new admission of `address`, not sent the key yet.
    const fn new_admission(address: IeeeAddress) -> Self { Self { address, packed: Self::BOUNDED } }

    /// The device proved that it holds the network key: no more transports,
    /// no removal.
    const fn prove(&mut self) { self.packed |= Self::PROVED; }

    /// Whether the device proved that it holds the network key.
    const fn proved(self) -> bool { self.packed & Self::PROVED != 0 }

    /// The transport at `now_us`: one more counted.
    const fn record(&mut self, now_us: u32) {
        let count = (self.packed & Self::COUNT_MASK).saturating_add(1).min(Self::COUNT_MASK);
        self.packed = now_us & Self::TIME_MASK | self.packed & Self::BOUNDED | count;
    }

    /// The first transport to `address` (after a reboot, or of a device the
    /// Trust Center already knew), at `now_us`: not bounded.
    const fn sent(address: IeeeAddress, now_us: u32) -> Self { Self { address, packed: now_us & Self::TIME_MASK | 1 } }

    /// Whether the last transport was less than
    /// [`INITIAL_NETWORK_KEY_RETRY_US`] before `now_us` (never for one not
    /// sent yet).
    const fn waits(self, now_us: u32) -> bool {
        self.deliveries() != 0 && now_us.wrapping_sub(self.packed & Self::TIME_MASK) < INITIAL_NETWORK_KEY_RETRY_US
    }
}

#[cfg(feature = "host-passthrough")]
impl<S> TrustCenterRuntime<S> {
    /// Oldest Trust Center decision for the host (`host-passthrough`).
    #[inline]
    pub fn take_host_event(&mut self) -> Option<TrustCenterHostEvent> { self.host_events.queue.pop_front() }

    /// Host events lost because the queue was full, since the last call.
    #[inline]
    pub fn take_host_events_dropped(&mut self) -> u16 { mem::take(&mut self.host_events.dropped) }
}

impl<S: TrustCenterDeviceStore> TrustCenterRuntime<S> {
    /// Whether the sender of `indication` is a parent this Trust Center
    /// takes Update-Devices from: itself, a device it holds a known key for,
    /// or a router of a restored network ([`Self::register_forwarding_parent`]:
    /// registered when it proved its derived key, honoured for this one
    /// decision when it used the default global key). Possession of the
    /// network key alone (a NWK-only command) does not make an unregistered
    /// forwarder an authoritative parent, nor does a registration with an
    /// unknown key (anyone holding the network key can get one with a
    /// secured rejoin). A claim of this Trust Center's own address never
    /// arrives here: the APS layer drops it.
    fn accepts_parent<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        if indication.source_address == device.aps().nwk().nib().ieee_address
            || self.table.device(&indication.source_address).is_some_and(trust_center::Device::link_key_known)
        {
            return Ok(true);
        }
        self.register_forwarding_parent(device, indication)
    }

    /// Activate the key selected by a durably recorded Switch-Key phase.
    ///
    /// The caller must checkpoint the security journal before completing the
    /// Trust Center transaction.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::NetworkKeyRotationNotPrepared`] without a
    /// rotation to activate,
    /// [`Error::NetworkKeyActivationFailed`] if the key
    /// cannot be switched to.
    #[inline]
    pub fn activate_pending_network_key<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let target_sequence = self.pending_network_key_activation().ok_or(Error::NetworkKeyRotationNotPrepared)?;
        let nwk = device.aps_mut().nwk_mut();
        let already_active = nwk.security().active_key().is_some_and(|entry| entry.seq_number == target_sequence)
            && nwk.nib().active_key_seq_number == target_sequence;
        if already_active {
            return Ok(false);
        }
        if !nwk.switch_active_network_key(target_sequence) {
            return Err(Error::NetworkKeyActivationFailed);
        }
        Ok(true)
    }

    /// The bound of the network-key transports of admitting `address` at
    /// `now_us` ([`KeyAttempt`]), asked before the admission is stored: only
    /// a new device's association (`status` an unsecured join) of which the
    /// durable state has no record, or only the key provisioned for it
    /// before it ever joined, starts one; a device that associates again
    /// while its earlier admission is still unproven keeps its count (the
    /// key is due at once), one whose earlier admission proved the key
    /// starts over (the association shows it lost the key, as a factory
    /// reset does). `None` for a device the Trust Center already
    /// knew, and for every rejoin: a Trust Center rejoin without a record is
    /// a member of a restored network (the key the restored root derives,
    /// [`Self::prepare_rejoin_key`]) or a legacy device on the global key,
    /// never removed for an unproven key.
    fn admission_bound(&self, address: IeeeAddress, status: ApsUpdateDeviceStatus, now_us: u32) -> Option<KeyAttempt> {
        if status != ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin {
            return None;
        }
        if let Some(earlier) =
            self.initial_key_attempts.iter().find(|attempt| attempt.address == address && attempt.bounded())
        {
            return Some(if earlier.proved() { KeyAttempt::new_admission(address) } else { earlier.due(now_us) });
        }
        live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .is_none_or(|stored| {
                stored.device.key_origin == trust_center::KeyOrigin::ApplicationProvisioned
                    && stored.device.key_attributes == trust_center::KeyAttributes::Provisional
                    && stored.device.short_address.get() >= 0xFFF8
            })
            .then_some(KeyAttempt::new_admission(address))
    }

    /// A parent whose key is a provisional guess of the restored root
    /// ([`Self::derive_unknown_ezsp_key`]: it secured-rejoined, and no frame
    /// has proven the key yet) reported under the default global key, which
    /// the APS layer still tries for it
    /// ([`zigbee_aps::security::ApsLinkKeyEntry::global_key_fallback`]): a
    /// legacy router of the restored network, which never held a key of its
    /// own. It keeps the global key from now on, as a router that joined on it
    /// does (origin `DefaultGlobal`, provisional), so the Trust Center secures
    /// what it sends the router under the key the router holds, and no key is
    /// derived for it again. Nothing is handed out or registered: the global
    /// key proves nothing beyond the network key. A key that a frame proved
    /// (verified) never changes this way. Stored once.
    fn adopt_global_key_of_legacy_parent<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let router = indication.source_address;
        if indication.source_security != apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey {
            return Ok(());
        }
        let Some(entry) = self.table.device(&router).filter(|entry| has_unproven_derived_key(entry)).copied() else {
            return Ok(());
        };
        let location = (entry.parent_address != [0; 8]).then_some((entry.parent_address, entry.short_address));
        self.table.restore_link_key(
            router,
            DEFAULT_TC_LINK_KEY,
            trust_center::KeyOrigin::DefaultGlobal,
            trust_center::KeyAttributes::Provisional,
            location,
        )?;
        if let Some(stored) = self.table.device_mut(&router) {
            stored.join_timeout_remaining_secs = entry.join_timeout_remaining_secs;
        }
        self.upsert_table_device(device, router, false)?;
        log::info!("[TC] {router:02X?} holds the global link key, not its derived one: kept on the global key");
        Ok(())
    }

    /// Add one directional application-link-key request pair to the durable
    /// allowlist.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, a
    /// refused pair, or a failed journal commit.
    #[inline]
    pub fn allow_application_key_request<M>(
        &mut self,
        device: &ZigbeeDevice<M>,
        initiator_address: IeeeAddress,
        responder_address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let state = live_mut(&mut self.state, self.live)?;
        // The entry is pushed before validation: drop it on a refusal.
        if let Err(error) = state.allow_application_key_request(initiator_address, responder_address) {
            self.discard();
            return Err(error.into());
        }
        self.commit()
    }

    /// Whether a Trust Center link key request of `address` is answered: it
    /// holds a key of its own, or it holds the default global key and was
    /// admitted on it within [`GLOBAL_KEY_REQUEST_WINDOW_US`] (its join).
    fn answers_global_key_request<M>(&self, device: &ZigbeeDevice<M>, address: IeeeAddress) -> bool
    where
        M: MacDriver,
    {
        if self.table.device(&address).is_none_or(|entry| entry.link_key != DEFAULT_TC_LINK_KEY) {
            return true;
        }
        let now = device.mac().monotonic_micros();
        self.global_key_admissions
            .iter()
            .any(|&(admitted, at)| admitted == address && now.wrapping_sub(at) < GLOBAL_KEY_REQUEST_WINDOW_US)
    }

    /// Bound the network-key transports of the admission just stored
    /// ([`Self::upsert_table_device`]) when [`Self::admission_bound`] gave
    /// a bound.
    fn bound_admission(&mut self, bound: Option<KeyAttempt>) -> Result<(), Error> {
        let Some(attempt) = bound else {
            return Ok(());
        };
        self.initial_key_attempts.retain(|kept| kept.address != attempt.address);
        self.initial_key_attempts.push(attempt).map_err(|_full| Error::Store(trust_center_store::Error::Full))
    }

    /// Forget the in-flight delivery marker.
    const fn cancel_delivery(&mut self) { self.pending_delivery = None; }

    /// Copy the APS counters of the live keys into the live state: a moved
    /// reservation limit is committed now, moved counters wait for the next
    /// store (at most [`COUNTER_CHECKPOINT_INTERVAL_SECS`]).
    fn checkpoint_live_counters<M>(&mut self, device: &ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        let sync = sync_live_counters(state, device);
        self.settle_counter_sync(sync, false)
    }

    /// Durably commit the policy table's changes to the stored devices
    /// (only the location of a device in a link-key exchange) and the live
    /// APS counters.
    fn checkpoint_table<M>(&mut self, device: &ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        let mut changed = false;
        for table_device in self.table.devices() {
            if let Some(stored) = state.device_mut(&table_device.ieee_address) {
                if stored.pending_link_key.is_none() {
                    if stored.device != *table_device {
                        stored.device = *table_device;
                        changed = true;
                    }
                } else {
                    if stored.device.parent_address != table_device.parent_address {
                        stored.device.parent_address = table_device.parent_address;
                        changed = true;
                    }
                    if stored.device.short_address != table_device.short_address {
                        stored.device.short_address = table_device.short_address;
                        changed = true;
                    }
                    if stored.device.join_timeout_remaining_secs != table_device.join_timeout_remaining_secs {
                        stored.device.join_timeout_remaining_secs = table_device.join_timeout_remaining_secs;
                        changed = true;
                    }
                }
            }
        }
        let sync = sync_live_counters(state, device);
        self.settle_counter_sync(sync, changed)
    }

    /// Forget every device, close the runtime and clear the journal.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] if the journal cannot be cleared.
    #[inline]
    pub fn clear<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if let Some(state) = live_ref(&self.state, self.live) {
            for stored in state.devices() {
                device.aps_mut().security_mut().remove_key(&stored.device.ieee_address, ApsKeyType::TrustCenterLinkKey);
            }
        }
        self.table.clear();
        #[cfg(feature = "ncp-capacity")]
        device.aps_mut().security_mut().set_ezsp_hashed_link_key_root(None);
        self.live = false;
        self.last_poll_us = 0;
        self.residual_us = 0;
        self.network_key_update_elapsed_secs = 0;
        self.network_key_cooldown_started = None;
        self.last_transport_error = None;
        self.counters_dirty_secs = None;
        #[cfg(feature = "ncp-capacity")]
        self.departed_keys.clear();
        self.global_key_admissions.clear();
        self.host_admission.join_window = false;
        self.pending_device_replay_tombstone = None;
        self.initialization_pending = false;
        self.initial_key_attempts.clear();
        self.network_key_propagation_started = None;
        self.cancel_delivery();
        #[cfg(feature = "host-passthrough")]
        self.host_events.clear();
        self.store.clear()?;
        Ok(())
    }

    /// Durably commit the live state after an in-place mutation. A failed
    /// store re-synchronises the live state from the journal
    /// ([`Self::discard`]), so RAM never runs ahead of flash.
    fn commit(&mut self) -> Result<(), Error> {
        if let Err(error) = self.store.store(&self.state) {
            self.discard();
            return Err(error.into());
        }
        // The stored snapshot carries every counter synced so far.
        self.counters_dirty_secs = None;
        #[cfg(feature = "ncp-capacity")]
        self.settle_departed_keys();
        Ok(())
    }

    /// Durably record the Confirm-Key of `status` owed to `address` (with
    /// the verified key on success), then install the key and tell the host.
    fn commit_and_stage_confirm_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        status: u8,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let table_device = *self.table.device(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        let state = live_mut(&mut self.state, self.live)?;
        let stored = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        let previous_status = stored.confirm_key_pending;
        if status == 0 {
            if let Some(pending) = stored.pending_link_key {
                if !pending.transported || table_device.link_key != pending.key {
                    return Err(Error::Policy(trust_center::Error::RequestNotPermitted));
                }
                stored.device = table_device;
                stored.outgoing_frame_counter = pending.outgoing_frame_counter;
                stored.outgoing_frame_counter_limit = pending.outgoing_frame_counter_limit;
                stored.incoming_frame_counter = 0;
                stored.incoming_frame_counter_valid = false;
                stored.pending_link_key = None;
            } else if stored.device.link_key != table_device.link_key
                || table_device.key_attributes != trust_center::KeyAttributes::Verified
            {
                return Err(Error::Policy(trust_center::Error::RequestNotPermitted));
            } else {
                stored.device = table_device;
            }
            stored.network_key_pending = false;
        }
        stored.confirm_key_pending = Some(status);
        if let Err(error) = self.commit() {
            // Verify-Key mutates the policy table first. Restore it too if
            // the verified key and response obligation cannot be committed
            // (`commit` reloaded the durable state; a closed runtime
            // rebuilds the table on re-initialization).
            if self.live {
                self.restore_policy_device_from_state(address)?;
            }
            return Err(error);
        }
        if previous_status.is_some_and(|previous| previous != status)
            && self.pending_delivery.is_some_and(|pending| {
                pending.kind == TrustCenterDeliveryKind::ConfirmKey && pending.address == address
            })
        {
            self.cancel_delivery();
        }
        if status == 0 {
            self.install_live_key(device, address)?;
            self.initial_key_attempts.retain(|attempt| attempt.address != address);
        }
        #[cfg(feature = "host-passthrough")]
        self.host_events.push(TrustCenterHostEvent::Authorized {
            device_address:  address,
            short_address:   table_device.short_address,
            result:          if status == 0 { 1 } else { 2 },
            unique_link_key: true,
        });
        Ok(())
    }

    /// Durably commit `limit`, then install `start..limit` as the live
    /// reservation. Nothing is installed if the commit fails.
    #[cfg(feature = "global-aps-counter")]
    fn commit_global_aps<M>(&mut self, device: &mut ZigbeeDevice<M>, start: u32, limit: u32) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        if !state.set_global_aps_limit(limit) {
            return Err(Error::CounterExhausted);
        }
        self.commit()?;
        self.global_aps_commits = self.global_aps_commits.wrapping_add(1);
        if !device.aps_mut().security_mut().set_global_outgoing_counter(start, limit) {
            return Err(Error::CounterExhausted);
        }
        Ok(())
    }

    /// Commit the durable Trust Center intent after the staged NWK key is
    /// already durable in the security journal.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::NetworkKeyRotationInProgress`],
    /// [`Error::RouterListIncomplete`] for a unicast
    /// update,
    /// [`Error::MissingNetworkKey`],
    /// [`Error::NetworkKeyRotationNotPrepared`] without the
    /// staged next key, or a failed journal commit.
    #[inline]
    pub fn commit_network_key_rotation<M>(
        &mut self,
        device: &ZigbeeDevice<M>,
        target_sequence: u8,
        method: NetworkKeyUpdateMethod,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let state = live_mut(&mut self.state, self.live)?;
        if state.rotation().is_some() {
            return Err(Error::NetworkKeyRotationInProgress);
        }
        if method == NetworkKeyUpdateMethod::Unicast
            && state.devices().iter().any(|stored| {
                stored.device.short_address.get() < 0xFFF8
                    && !stored.removal_pending
                    && stored.device.link_key_known()
                    && stored.is_router.is_none()
            })
        {
            return Err(Error::RouterListIncomplete);
        }
        let security = device.aps().nwk().security();
        let active_sequence = security.active_key().map(|entry| entry.seq_number).ok_or(Error::MissingNetworkKey)?;
        if target_sequence != active_sequence.wrapping_add(1)
            || security.staged_key().is_none_or(|entry| entry.seq_number != target_sequence)
        {
            return Err(Error::NetworkKeyRotationNotPrepared);
        }
        state.set_rotation(Some(NetworkKeyRotation {
            phase: NetworkKeyRotationPhase::Distributing,
            method,
            target_sequence,
        }));
        self.commit()?;
        self.network_key_update_elapsed_secs = 0;
        self.network_key_cooldown_started = Some(device.mac().monotonic_micros());
        Ok(())
    }

    /// Re-store the live state when the journal asks for it
    /// ([`TrustCenterDeviceStore::wants_compaction`]): the live state is
    /// the durable one (every mutation commits before it is published), so
    /// this only moves it into the pre-erased spare sector. Returns whether
    /// it stored. Call it only in a quiet window.
    ///
    /// # Errors
    ///
    /// A failed journal write.
    #[cfg(feature = "journal-pre-erase")]
    #[inline]
    pub fn compact_journal(&mut self) -> Result<bool, Error> {
        if !self.is_initialized() || !self.store.wants_compaction() {
            return Ok(false);
        }
        if let Err(error) = self.store.compact(&self.state) {
            self.discard();
            return Err(error.into());
        }
        Ok(true)
    }

    /// The owner dropped the tombstone of `address` from the security store.
    #[inline]
    pub fn complete_denied_clearance(&mut self, address: &IeeeAddress) {
        self.deny_list.cleared.retain(|cleared| cleared != address);
    }

    /// Apply an entry staged by [`Self::stage_denied_device`] once the owner
    /// has made it durable (and dropped `evicted` from the store).
    #[inline]
    pub fn complete_denied_device(&mut self, entry: DeniedDevice, evicted: Option<IeeeAddress>) {
        let list = &mut self.deny_list;
        if let Some(gone) = evicted {
            list.entries.retain(|kept| kept.address != gone);
        }
        list.cleared.retain(|cleared| *cleared != entry.address);
        list.entries.retain(|kept| kept.address != entry.address);
        if list.entries.push(entry).is_err() {
            log::error!("[TC] Deny list entry of {:02X?} staged without room", entry.address);
        }
        list.next_sequence = list.next_sequence.max(entry.sequence.wrapping_add(1));
        log::info!("[TC] {:02X?} refused: {:?}", entry.address, entry.kind);
    }

    /// The owner committed `departed` ([`Self::pending_departed_key`]).
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    pub fn complete_departed_key(&mut self, departed: security_store::DepartedKey) {
        self.departed_keys.to_commit.retain(|pending| *pending != departed);
    }

    /// The owner committed `departed` ([`Self::pending_departed_key`]):
    /// nothing to do without `ncp-capacity`, which marks no departure.
    #[cfg(not(feature = "ncp-capacity"))]
    #[inline]
    pub const fn complete_departed_key(&mut self, _departed: security_store::DepartedKey) {}

    /// The owner dropped the stale departure markers
    /// ([`Self::departed_keys_to_retire`]).
    #[inline]
    pub const fn complete_departed_key_retirement(&mut self) {
        #[cfg(feature = "ncp-capacity")]
        {
            self.departed_keys.retire = false;
        }
    }

    /// Queue acceptance (including a remote parent's Tunnel acceptance) is
    /// not delivery. Only authenticated child traffic closes the durable
    /// intent.
    fn complete_initial_network_key(&mut self, address: IeeeAddress) -> Result<(), Error> {
        let state = live_mut(&mut self.state, self.live)?;
        if let Some(stored) = state.device_mut(&address)
            && stored.network_key_pending
        {
            stored.network_key_pending = false;
            #[cfg(feature = "host-passthrough")]
            let (short_address, unique_link_key) = (stored.device.short_address, holds_unique_link_key(&stored.device));
            self.commit()?;
            #[cfg(feature = "host-passthrough")]
            self.host_events.push(TrustCenterHostEvent::Authorized {
                device_address: address,
                short_address,
                result: 0,
                unique_link_key,
            });
        }
        self.initial_key_attempts.retain(|attempt| attempt.address != address);
        Ok(())
    }

    /// Clear the transaction only after the active key and NIB sequence have
    /// both been durably checkpointed by the caller.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::NetworkKeyActivationFailed`] before the
    /// target key is active, a failed security-state refresh, or a failed
    /// journal commit.
    #[inline]
    pub fn complete_network_key_rotation<M, R>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        replay_store: &mut R,
    ) -> Result<(), Error>
    where
        M: MacDriver,
        R: SecurityStateStore,
    {
        self.require_initialized_network(device)?;
        let target_sequence = self.pending_network_key_activation().ok_or(Error::NetworkKeyRotationNotPrepared)?;
        let nwk = device.aps().nwk();
        if nwk.security().active_key().is_none_or(|entry| entry.seq_number != target_sequence)
            || nwk.nib().active_key_seq_number != target_sequence
        {
            return Err(Error::NetworkKeyActivationFailed);
        }
        // A sleepy peer may have stored the new key without seeing Switch-Key.
        // Retain the old key until the next staged update replaces its slot.
        // Its next authenticated new-key packet can activate the staged key.
        device.refresh_security_state(replay_store)?;
        let state = live_mut(&mut self.state, self.live)?;
        state.set_rotation(None);
        self.commit()?;
        self.network_key_update_elapsed_secs = 0;
        Ok(())
    }

    /// Finish a device revocation only after its replay domains were durably
    /// tombstoned by the caller.
    ///
    /// # Errors
    ///
    /// [`trust_center::Error::RequestNotPermitted`] unless `address` is
    /// [`Self::pending_device_replay_tombstone`], or a failed journal commit.
    #[inline]
    pub fn complete_pending_device_revocation<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if self.pending_device_replay_tombstone != Some(address) {
            return Err(Error::Policy(trust_center::Error::RequestNotPermitted));
        }
        self.revoke(device, address)?;
        self.pending_device_replay_tombstone = None;
        Ok(())
    }

    /// Keep a transport failure for a later retry
    /// ([`Self::last_transport_error`]) and pass any other error on.
    fn defer_transport_error(&mut self, result: Result<(), Error>) -> Result<(), Error> {
        match result {
            Ok(()) => Ok(()),
            Err(error @ (Error::Aps(_) | Error::Nwk(_))) => {
                log::warn!("Trust Center transaction deferred: {error:?}");
                self.last_transport_error = Some(error);
                Ok(())
            },
            Err(error) => Err(error),
        }
    }

    /// Where the delivery of `kind` to `address` stands.
    const fn delivery_progress(&self, kind: TrustCenterDeliveryKind, address: IeeeAddress) -> DeliveryProgress {
        let Some(pending) = self.pending_delivery else {
            return DeliveryProgress::Ready;
        };
        if pending.kind != kind || pending.address != address {
            return DeliveryProgress::Busy;
        }
        DeliveryProgress::Submitted
    }

    /// The devices this Trust Center refuses: the owner's deny list
    /// ([`DenyKind::Blocked`]) and removal tombstones
    /// ([`DenyKind::Removed`]), as durable in the security store.
    #[inline]
    #[must_use = "the list is only read"]
    pub fn denied_devices(&self) -> &[DeniedDevice] { &self.deny_list.entries }

    /// Remove one directional pair from the durable application-key allowlist.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, or a
    /// failed journal commit.
    #[inline]
    pub fn deny_application_key_request<M>(
        &mut self,
        device: &ZigbeeDevice<M>,
        initiator_address: &IeeeAddress,
        responder_address: &IeeeAddress,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let state = live_mut(&mut self.state, self.live)?;
        let removed = state.deny_application_key_request(initiator_address, responder_address);
        if removed {
            self.commit()?;
        }
        Ok(removed)
    }

    /// A departure (Update-Device "device left") of a device that holds a
    /// key nobody can derive again (generated by this Trust Center, from an
    /// install code, provisioned): the device stays in the journal with that
    /// key, its location unknown ([`trust_center::Table::depart`]); its APS
    /// key and replay floors stay installed, and it may come back with a
    /// secured or Trust Center rejoin under that key (only the same EUI-64;
    /// a Trust Center rejoin only under the rejoin policy, never because
    /// joining is open, see "Departed devices" in the module docs), also
    /// after this Trust Center restarted. `EmberZNet`'s Trust Center takes no
    /// action on a departure: the device's key-table entry stays.
    ///
    /// * Reported by a parent that authenticated only with the default global
    ///   link key or NWK security (anyone holding the network key could send
    ///   it, as a legacy router honoured without a record): no proof, so it
    ///   costs nothing, and such a device is never evicted.
    /// * Reported by a parent under its own key, or by this Trust Center for
    ///   its own child (`ncp-capacity`): the device is marked departed
    ///   ([`DepartedKey`], durable once the owner commits it,
    ///   [`Self::pending_departed_key`]); when [`DEPARTED_KEYS`] are kept
    ///   already, the one that departed longest ago is revoked. Without
    ///   `ncp-capacity` such a device is revoked (`false`).
    ///
    /// A device on the global, a derived or an unknown key is revoked
    /// (`false`): there is nothing secret to keep. Whether it was kept.
    fn depart_keeping_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        let address = indication.device_address;
        let trusted = matches!(
            indication.source_security,
            apsme::UpdateDeviceSecurity::LinkKey | apsme::UpdateDeviceSecurity::Local
        );
        if indication.status != ApsUpdateDeviceStatus::DeviceLeft
            || (trusted && !cfg!(feature = "ncp-capacity"))
            || !self.table.device(&address).is_some_and(holds_secret_key)
        {
            return Ok(false);
        }
        #[cfg(feature = "ncp-capacity")]
        if trusted {
            self.make_room_for_departure(device, address)?;
        }
        #[cfg(not(feature = "ncp-capacity"))]
        let _: &mut ZigbeeDevice<M> = device;
        let state = live_mut(&mut self.state, self.live)?;
        let stored = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        let departed = PersistentTrustCenterDevice {
            confirm_key_pending: None,
            network_key_pending: false,
            pending_link_key: None,
            removal_pending: false,
            device: stored
                .device
                .with_parent_address([0_u8; 8])
                .with_short_address(ShortAddress::new(0xFFFF))
                .with_join_timeout_remaining_secs(0),
            ..*stored
        };
        if *stored != departed {
            *stored = departed;
            if !self.table.depart(&address) {
                log::warn!("[TC] {address:02X?} left without a policy table entry");
            }
            self.commit()?;
        }
        #[cfg(feature = "ncp-capacity")]
        if trusted {
            self.mark_departed(address);
        }
        if self
            .pending_delivery
            .is_some_and(|pending| pending.address == address && pending.kind == TrustCenterDeliveryKind::ConfirmKey)
        {
            self.cancel_delivery();
        }
        self.initial_key_attempts.retain(|attempt| attempt.address != address);
        self.global_key_admissions.retain(|admission| admission.0 != address);
        log::info!("[TC] {address:02X?} left; kept with its key");
        Ok(true)
    }

    /// Whether the security store may hold markers of departed devices
    /// this Trust Center no longer keeps (the device rejoined, was removed
    /// or holds another key): the owner then drops every marker
    /// [`Self::keeps_departed_key`] rejects
    /// ([`SecurityStateStore::retain_departed_keys`]) and calls
    /// [`Self::complete_departed_key_retirement`].
    #[inline]
    #[must_use = "the flag is only read"]
    pub const fn departed_keys_to_retire(&self) -> bool {
        #[cfg(feature = "ncp-capacity")]
        return self.departed_keys.retire;
        #[cfg(not(feature = "ncp-capacity"))]
        false
    }

    /// The link key the `EmberZNet` Trust Center of a restored network gave
    /// `address`, derived with the platform AES engine; `None` without a
    /// root or on an AES failure.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    pub fn derive_ezsp_link_key<M>(&self, device: &mut ZigbeeDevice<M>, address: &IeeeAddress) -> Option<AesKey>
    where
        M: MacDriver,
    {
        let root = self.ezsp_hashed_link_key_root()?;
        derive_ezsp_hashed_link_key_with(device.mac_mut(), &root, address)
    }

    /// A device admitted with an unknown link key gets the key an `EmberZNet`
    /// Trust Center in hashed mode gave it, when a restore kept that Trust
    /// Center's root ([`Self::set_ezsp_hashed_link_key_root`]). The derived
    /// key is only a guess for a device that was revoked (removed, or evicted
    /// as the departure longest ago: it may hold a random key this Trust
    /// Center generated and no longer has), so it is registered provisional
    /// and becomes verified once an APS frame under it authenticates
    /// ([`Self::verify_proven_derived_keys`]). A departed device with a
    /// secret key stays in the journal with it ([`Self::depart_keeping_key`]),
    /// so that device never gets here.
    #[cfg(feature = "ncp-capacity")]
    fn derive_unknown_ezsp_key<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let Some(entry) = self.table.device(&address).filter(|entry| !entry.link_key_known()).copied() else {
            return Ok(());
        };
        let Some(key) = self.derive_ezsp_link_key(device, &address) else {
            return Ok(());
        };
        let location = (entry.parent_address != [0; 8]).then_some((entry.parent_address, entry.short_address));
        self.table.restore_link_key(
            address,
            key,
            trust_center::KeyOrigin::EzspHashed,
            trust_center::KeyAttributes::Provisional,
            location,
        )?;
        // `restore_link_key` keeps the location only when given; restore the
        // join deadline as well (none for an admitted unknown key).
        if let Some(stored) = self.table.device_mut(&address) {
            stored.join_timeout_remaining_secs = entry.join_timeout_remaining_secs;
        }
        Ok(())
    }

    /// The stored short address of `address`, or, for a device stored
    /// without a location (a router registered when it forwarded a join, whose
    /// parent is unknown, or a device that departed) and for a router that is
    /// not stored (a legacy router on the default global key, honoured as a
    /// parent without a record), the one the NWK layer knows it by.
    fn device_short<M>(&self, device: &ZigbeeDevice<M>, address: IeeeAddress) -> Result<ShortAddress, Error>
    where
        M: MacDriver,
    {
        let stored = live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .map(|stored| stored.device.short_address);
        if let Some(short) = stored.filter(|short| short.get() <= 0xFFF7) {
            return Ok(short);
        }
        device.aps().nwk().find_short_by_ieee(&address).ok_or_else(|| trust_center::Error::DeviceNotFound.into())
    }

    /// Drop an uncommitted in-place mutation of the live state by reloading
    /// the last durably committed state into it (in place). If that is not
    /// possible the runtime closes: it is not initialized until the next
    /// [`Self::initialize_with_security_store`] restores everything.
    fn discard(&mut self) {
        if !self.live {
            return;
        }
        let extended_pan_id = self.state.extended_pan_id();
        let reloaded =
            matches!(self.store.load_into(&mut self.state), Ok(true)) && self.state.matches_network(&extended_pan_id);
        if !reloaded {
            log::error!("[TC] Trust Center state reload failed; re-initialization required");
            self.live = false;
        }
    }

    /// `trust_center::Table::tick` abandons an unfinished replacement key
    /// without removing the device: a voluntary re-key of an already
    /// verified device, or any exchange while
    /// `bdbTrustCenterRequireKeyExchange` is FALSE (the device keeps its
    /// admission key). Drop the persisted replacement as well so it is not
    /// resurrected on restore.
    fn discard_abandoned_link_keys(&mut self) -> Result<(), Error> {
        let Some(state) = live_mut(&mut self.state, self.live).ok() else {
            return Ok(());
        };
        let mut changed = false;
        for table_device in self.table.devices() {
            if self.table.has_pending_link_key_for(&table_device.ieee_address) {
                continue;
            }
            if let Some(stored) = state.device_mut(&table_device.ieee_address)
                && stored.confirm_key_pending.is_none()
                && stored
                    .pending_link_key
                    .is_some_and(|pending| pending.transported && pending.key != table_device.link_key)
            {
                stored.pending_link_key = None;
                stored.device = *table_device;
                changed = true;
            }
        }
        if changed {
            self.commit()?;
        }
        Ok(())
    }

    /// Durably drop the pending application link key and its delivery.
    fn drop_application_link_key(&mut self) -> Result<(), Error> {
        let state = live_mut(&mut self.state, self.live)?;
        state.set_pending_application_key(None);
        self.commit()?;
        self.application_key_since = None;
        if self.pending_delivery.is_some_and(|pending| {
            matches!(
                pending.kind,
                TrustCenterDeliveryKind::ApplicationKeyInitiator | TrustCenterDeliveryKind::ApplicationKeyResponder
            )
        }) {
            self.cancel_delivery();
        }
        Ok(())
    }

    /// One global reservation covers every key: per-key counters are unused.
    #[cfg(feature = "global-aps-counter")]
    fn ensure_counter_available<M>(&mut self, device: &mut ZigbeeDevice<M>, _address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.maintain_global_aps_reservation(device)
    }

    /// Reserve a fresh counter range for the key of `address` when it is
    /// exhausted.
    #[cfg(not(feature = "global-aps-counter"))]
    fn ensure_counter_available<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let exhausted =
            device.aps().security().find_key(&address, ApsKeyType::TrustCenterLinkKey).is_none_or(|entry| {
                entry.outgoing_frame_counter.saturating_add(1) >= entry.outgoing_frame_counter_limit
            });
        if exhausted {
            let state = live_mut(&mut self.state, self.live)?;
            let stored = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
            // Fallible part first: nothing is changed on an error.
            let start = stored.outgoing_frame_counter_limit;
            let limit = reserve_end(start)?;
            stored.outgoing_frame_counter = start;
            stored.outgoing_frame_counter_limit = limit;
            self.commit()?;
            self.install_live_key(device, address)?;
        }
        Ok(())
    }

    /// Carry out a policy decision of the table.
    async fn execute_action<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        action: trust_center::Action,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        match action {
            trust_center::Action::TransportNetworkKey {
                device_address,
                device_short_address: _,
                link_key: _,
                parent_address: _,
                require_link_key_update: _,
            } => {
                // No Update-Device says this is a new device's association:
                // not bounded ([`Self::admission_bound`]).
                self.upsert_table_device(device, device_address, true)?;
                let result = self.resume_network_key(device, device_address).await;
                self.defer_transport_error(result)?;
            },
            trust_center::Action::GenerateTrustCenterLinkKey { device_address } => {
                self.stage_trust_center_link_key(device, device_address)?;
                let result = self.resume_trust_center_link_key(device, device_address).await;
                self.defer_transport_error(result)?;
            },
            trust_center::Action::GenerateApplicationLinkKey { initiator_address, responder_address } => {
                self.stage_application_link_key(device, initiator_address, responder_address)?;
                let result = self.resume_application_link_key(device).await;
                self.defer_transport_error(result)?;
            },
            trust_center::Action::ConfirmKey { device_address, status } => {
                self.commit_and_stage_confirm_key(device, device_address, status)?;
            },
            trust_center::Action::RemoveDevice { parent_address, device_address, device_short_address } => {
                let known =
                    live_ref(&self.state, self.live).is_some_and(|state| state.device(&device_address).is_some());
                let result = if known {
                    self.stage_removal(device, device_address, parent_address, device_short_address)?;
                    #[cfg(feature = "host-passthrough")]
                    self.host_events.push(TrustCenterHostEvent::Removed {
                        device_address,
                        short_address: device_short_address,
                        parent_address,
                    });
                    self.resume_removal(device, device_address).await
                } else {
                    self.stage_unknown_removal(device, parent_address, device_address)?;
                    self.resume_unknown_removal(device).await
                };
                self.defer_transport_error(result)?;
            },
            trust_center::Action::RevokeDevice { device_address } => {
                if let Some(stored) =
                    live_ref(&self.state, self.live).and_then(|state| state.device(&device_address)).copied()
                {
                    self.stage_removal(
                        device,
                        device_address,
                        stored.device.parent_address,
                        stored.device.short_address,
                    )?;
                }
                self.pending_device_replay_tombstone = Some(device_address);
            },
            trust_center::Action::None | trust_center::Action::RejectedWithoutCommand { device_address: _ } => {},
            _unknown => log::warn!("[TC] unknown action ignored"),
        }
        Ok(())
    }

    /// Drop a pending application link key that could not be delivered to
    /// both partners within [`APPLICATION_LINK_KEY_TIMEOUT_SECS`] (counted
    /// from its staging, or from the first poll after a reboot): it is the
    /// only one, and while it is pending every other pair is refused.
    fn expire_application_link_key<M>(&mut self, device: &ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if live_ref(&self.state, self.live).and_then(PersistentTrustCenterState::pending_application_key).is_none() {
            self.application_key_since = None;
            return Ok(());
        }
        let now = device.mac().monotonic_micros();
        let since = *self.application_key_since.get_or_insert(now);
        if u64::from(now.wrapping_sub(since)) < u64::from(APPLICATION_LINK_KEY_TIMEOUT_SECS) * MICROS_PER_SECOND {
            return Ok(());
        }
        log::warn!("[TC] Application link key not delivered in time: dropped");
        self.drop_application_link_key()
    }

    /// The EZSP hashed link-key root kept from a restore.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    pub const fn ezsp_hashed_link_key_root(&self) -> Option<AesKey> {
        live_ref(&self.state, self.live)?.ezsp_hashed_link_key_root()
    }

    /// Keep the NWK route to a device in step with its parent's
    /// Update-Device: an admitted join or rejoin is routed through the
    /// reporting parent, which is where the Trust Center already sends the
    /// device its network key
    /// ([`zigbee_nwk::NwkLayer::note_device_joined_through`]); "device left"
    /// drops a route through that parent. A device that joined through this
    /// node is its child and needs neither.
    ///
    /// An end-device child of this node that another router reports admitted
    /// moved there (a sleepy sensor that looked for a new parent without a
    /// Leave): it is evicted first ([`ZigbeeDevice::yield_moved_child`]), so
    /// its unicasts go through the new parent instead of waiting in this
    /// node's indirect queue for a poll that never comes.
    fn follow_parent_route<M>(
        &self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
        action: &trust_center::Action,
    ) where
        M: MacDriver,
    {
        let nwk = device.aps().nwk();
        if indication.source_address == nwk.nib().ieee_address {
            return;
        }
        let Some(parent) = nwk
            .find_short_by_ieee(&indication.source_address)
            .or_else(|| self.device_short(device, indication.source_address).ok())
        else {
            return;
        };
        if indication.status == ApsUpdateDeviceStatus::DeviceLeft {
            device.aps_mut().nwk_mut().note_device_left_parent(indication.device_short_address, parent);
            return;
        }
        if matches!(
            action,
            trust_center::Action::TransportNetworkKey {
                device_address:          _,
                device_short_address:    _,
                link_key:                _,
                parent_address:          _,
                require_link_key_update: _,
            } | trust_center::Action::None
        ) {
            if let Some(short) = device.yield_moved_child(&indication.device_address) {
                log::info!(
                    "[TC] {:02X?} (0x{:04X}) moved to parent {:02X?}",
                    indication.device_address,
                    short.get(),
                    indication.source_address
                );
            }
            device.aps_mut().nwk_mut().note_device_joined_through(
                indication.device_short_address,
                indication.device_address,
                parent,
            );
        }
    }

    /// Forget the entry of `address` once the owner has dropped it from the
    /// security store ([`SecurityStateStore::retain_denied_devices`]).
    /// Whether there was one.
    #[inline]
    pub fn forget_denied_device(&mut self, address: &IeeeAddress) -> bool {
        let list = &mut self.deny_list;
        list.cleared.retain(|cleared| cleared != address);
        let before = list.entries.len();
        list.entries.retain(|entry| entry.address != *address);
        before != list.entries.len()
    }

    /// Forget a device at the host's request (`TBL_INVALIDATE`, spec 8.3
    /// I5): its Trust Center record and unique link key are durably dropped
    /// without sending anything on air. `Ok(false)` when it was unknown.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, or a
    /// failed journal commit.
    #[inline]
    pub fn forget_device<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        if self.table.device(&address).is_none() {
            return Ok(false);
        }
        self.revoke(device, address)?;
        Ok(true)
    }

    /// The global outgoing APS counter, once a reservation is installed.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub const fn global_aps_counter<M>(&self, device: &ZigbeeDevice<M>) -> Option<GlobalApsCheckpoint>
    where
        M: MacDriver,
    {
        let live = device.aps().security().global_outgoing_counter()?;
        let durable_limit = live_ref(&self.state, self.live)?.global_aps_limit();
        Some(GlobalApsCheckpoint { current: live.current, durable_limit, commits: self.global_aps_commits })
    }

    /// The Trust Center link key to hand out to `address` without drawing a
    /// random one: the verified key it already holds, else (`ncp-capacity`)
    /// the key the `EmberZNet` hashed link-key root derives for it.
    #[cfg(feature = "ncp-capacity")]
    fn hand_out_link_key<M>(&self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Option<AesKey>
    where
        M: MacDriver,
    {
        held_link_key(&self.table, address).or_else(|| self.derive_ezsp_link_key(device, &address))
    }

    /// The Trust Center link key to hand out to `address` without drawing a
    /// random one: the verified key it already holds.
    #[cfg(not(feature = "ncp-capacity"))]
    fn hand_out_link_key<M>(&self, _device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Option<[u8; 16]>
    where
        M: MacDriver,
    {
        held_link_key(&self.table, address)
    }

    /// Note an authenticated Device-Announce: the device's role, and the
    /// first use of the network key it was sent.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, or a
    /// failed journal commit.
    #[inline]
    pub fn handle_device_announce<M>(
        &mut self,
        device: &ZigbeeDevice<M>,
        address: IeeeAddress,
        short_address: ShortAddress,
        capabilities: u8,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let state = live_mut(&mut self.state, self.live)?;
        let Some(stored) = state.device_mut(&address) else {
            log::debug!("[TC] Ignoring announcement from an unadmitted peer");
            return Ok(());
        };
        if stored.removal_pending || stored.device.short_address != short_address {
            log::warn!("[TC] Ignoring announcement with a stale or rejected location");
            return Ok(());
        }
        let is_router = Some(capabilities & 0x02 != 0);
        // An authenticated announcement is the device's first use of the
        // network key it was sent: tell the host that it holds it (the
        // device is admitted and can be interviewed). A legacy device that
        // never starts the link-key exchange gives no other signal.
        #[cfg(feature = "host-passthrough")]
        let delivered =
            stored.network_key_pending.then(|| (stored.device.short_address, holds_unique_link_key(&stored.device)));
        if stored.is_router != is_router || stored.network_key_pending {
            stored.is_router = is_router;
            stored.network_key_pending = false;
            self.commit()?;
        }
        #[cfg(feature = "host-passthrough")]
        if let Some((announced_short, unique_link_key)) = delivered {
            self.host_events.push(TrustCenterHostEvent::Authorized {
                device_address: address,
                short_address: announced_short,
                result: 0,
                unique_link_key,
            });
        }
        self.initial_key_attempts.retain(|attempt| attempt.address != address);
        Ok(())
    }

    /// Execute one authenticated APS security command indication.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, a
    /// failed journal commit or counter reservation. Transport failures are
    /// deferred ([`Self::last_transport_error`]).
    #[inline]
    pub async fn handle_indication<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: apsme::SecurityIndication,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        #[cfg(feature = "global-aps-counter")]
        self.maintain_global_aps_reservation(device)?;
        self.checkpoint_live_counters(device)?;
        let mut policy = trust_center::Policy::from_attributes(device.bdb().attributes());
        policy.allow_joins &= self.host_admission.join_window || device.aps().nwk().nib().permit_joining;
        match indication {
            apsme::SecurityIndication::UpdateDevice(update) => {
                self.handle_update_device(device, policy, update).await?;
            },
            apsme::SecurityIndication::RequestKey(request) => {
                self.complete_initial_network_key(request.source_address)?;
                self.handle_request_key(device, policy, request).await?;
            },
            apsme::SecurityIndication::VerifyKey(verify) => {
                self.handle_verify_key(device, verify).await?;
            },
            apsme::SecurityIndication::RemoveDevice(remove) => {
                log::warn!(
                    "[TC] Ignoring unauthorized Remove-Device from {:02X?} for {:02X?}",
                    remove.source_address,
                    remove.child_address
                );
            },
            // An indication of a later APS revision has no Trust Center
            // procedure here.
            _unknown => log::warn!("[TC] Ignoring an unknown APSME security indication"),
        }
        #[cfg(feature = "ncp-capacity")]
        self.verify_proven_derived_keys(device)?;
        self.checkpoint_live_counters(device)?;
        Ok(())
    }

    /// Answer a Request-Key.
    async fn handle_request_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        mut policy: trust_center::Policy,
        indication: apsme::RequestKeyIndication,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if self.deny_list.kind_of(indication.source_address).is_some() {
            log::warn!("[TC] Ignoring Request-Key from denied {:02X?}", indication.source_address);
            return Ok(());
        }
        if indication.key_type == ApsRequestKeyType::TrustCenterLink
            && !self.answers_global_key_request(device, indication.source_address)
        {
            log::warn!(
                "[TC] Ignoring Request-Key under the global key from {:02X?} outside its join",
                indication.source_address
            );
            return Ok(());
        }
        if indication.key_type == ApsRequestKeyType::TrustCenterLink
            && live_ref(&self.state, self.live)
                .and_then(|state| state.device(&indication.source_address))
                .is_some_and(|stored| stored.pending_link_key.is_some())
        {
            self.stage_trust_center_link_key(device, indication.source_address)?;
            let result = self.resume_trust_center_link_key(device, indication.source_address).await;
            return self.defer_transport_error(result);
        }
        if indication.key_type == ApsRequestKeyType::ApplicationLink
            && policy.application_key_requests == attributes::ApplicationLinkKeyRequestPolicy::AllowListOnly
        {
            let Some(responder_address) = indication.partner_address else {
                log::warn!(
                    "[TC] Rejected allowlisted Request-Key without a responder from {:02X?}",
                    indication.source_address
                );
                return Ok(());
            };
            let allowed = live_ref(&self.state, self.live).is_some_and(|state| {
                state.application_key_request_allowed(&indication.source_address, &responder_address)
            });
            if !allowed {
                log::warn!(
                    "[TC] Rejected non-allowlisted application key pair {:02X?} -> {:02X?}",
                    indication.source_address,
                    responder_address
                );
                return Ok(());
            }
            policy.application_key_requests = attributes::ApplicationLinkKeyRequestPolicy::AnyPair;
        }
        let local_ieee = device.aps().nwk().nib().ieee_address;
        let action = match self.table.handle_request_key(policy, indication, local_ieee) {
            Ok(action) => action,
            Err(error) => {
                log::warn!("[TC] Rejected Request-Key from {:02X?}: {:?}", indication.source_address, error);
                return Ok(());
            },
        };
        match action {
            trust_center::Action::GenerateTrustCenterLinkKey { device_address } => {
                self.stage_trust_center_link_key(device, device_address)?;
                let result = self.resume_trust_center_link_key(device, device_address).await;
                self.defer_transport_error(result)?;
            },
            trust_center::Action::GenerateApplicationLinkKey { initiator_address, responder_address } => {
                self.stage_application_link_key(device, initiator_address, responder_address)?;
                let result = self.resume_application_link_key(device).await;
                self.defer_transport_error(result)?;
            },
            other @ (trust_center::Action::ConfirmKey { device_address: _, status: _ }
            | trust_center::Action::None
            | trust_center::Action::RejectedWithoutCommand { device_address: _ }
            | trust_center::Action::RemoveDevice {
                device_address: _,
                device_short_address: _,
                parent_address: _,
            }
            | trust_center::Action::RevokeDevice { device_address: _ }
            | trust_center::Action::TransportNetworkKey {
                device_address: _,
                device_short_address: _,
                link_key: _,
                parent_address: _,
                require_link_key_update: _,
            }
            | _) => self.execute_action(device, other).await?,
        }
        Ok(())
    }

    /// Answer a parent's Update-Device.
    async fn handle_update_device<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        mut policy: trust_center::Policy,
        indication: apsme::UpdateDeviceIndication,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if self.screens_out(device, &indication).await? {
            return Ok(());
        }
        let private_key = self.rejoin_private_key(device, &mut policy, &indication);
        if self.superseded_departure(&indication) {
            log::warn!("[TC] Ignoring DeviceLeft for a superseded parent/address");
            return Ok(());
        }
        // Do not admit a peer while a previously committed rejection is still
        // being delivered. Repeated updates refresh its parent, not its trust.
        if indication.status != ApsUpdateDeviceStatus::DeviceLeft
            && live_ref(&self.state, self.live).is_some_and(|state| {
                state
                    .pending_unknown_removals()
                    .iter()
                    .any(|pending| pending.device_address == indication.device_address)
            })
        {
            #[cfg(feature = "host-passthrough")]
            self.host_events.update_device(indication, false);
            self.stage_unknown_removal(device, indication.source_address, indication.device_address)?;
            let result = self.resume_unknown_removal(device).await;
            return self.defer_transport_error(result);
        }
        #[cfg(feature = "ncp-capacity")]
        let rejoin_key_installed = self.prepare_rejoin_key(device, &mut policy, &indication)?;
        let decided = self.table.handle_update_device(policy, indication);
        #[cfg(feature = "ncp-capacity")]
        self.settle_rejoin_key(rejoin_key_installed, indication.device_address, decided)?;
        let action = match decided {
            Ok(action) => action,
            Err(error) => {
                log::warn!("[TC] Rejected Update-Device for {:02X?}: {:?}", indication.device_address, error);
                #[cfg(feature = "host-passthrough")]
                self.host_events.update_device(indication, false);
                return Ok(());
            },
        };
        #[cfg(feature = "host-passthrough")]
        self.host_events.update_device(
            indication,
            matches!(
                action,
                trust_center::Action::TransportNetworkKey {
                    device_address:          _,
                    device_short_address:    _,
                    link_key:                _,
                    parent_address:          _,
                    require_link_key_update: _,
                } | trust_center::Action::None
                    | trust_center::Action::RevokeDevice { device_address: _ }
            ),
        );
        self.follow_parent_route(device, &indication, &action);
        match action {
            trust_center::Action::TransportNetworkKey {
                device_address,
                device_short_address: _,
                link_key: _,
                parent_address: _,
                require_link_key_update: _,
            } => {
                forget_earlier_nwk_floor(device, &indication);
                let bound = self.admission_bound(device_address, indication.status, device.mac().monotonic_micros());
                self.upsert_table_device(device, device_address, true)?;
                self.bound_admission(bound)?;
                self.note_global_key_admission(device, device_address);
                let result = self.resume_network_key(device, device_address).await;
                self.defer_transport_error(result)?;
            },
            trust_center::Action::None => {
                if let Some(entry) = self.table.device_mut(&indication.device_address) {
                    if let Some(key) = private_key
                        && needs_private_key(entry)
                    {
                        entry.link_key = key;
                    }
                    #[cfg(feature = "ncp-capacity")]
                    self.derive_unknown_ezsp_key(device, indication.device_address)?;
                    self.upsert_table_device(device, indication.device_address, false)?;
                }
            },
            trust_center::Action::RevokeDevice { device_address: _ }
                if self.depart_keeping_key(device, &indication)? => {},
            other @ (trust_center::Action::ConfirmKey { device_address: _, status: _ }
            | trust_center::Action::GenerateApplicationLinkKey {
                initiator_address: _,
                responder_address: _,
            }
            | trust_center::Action::GenerateTrustCenterLinkKey { device_address: _ }
            | trust_center::Action::RejectedWithoutCommand { device_address: _ }
            | trust_center::Action::RemoveDevice {
                device_address: _,
                device_short_address: _,
                parent_address: _,
            }
            | trust_center::Action::RevokeDevice { device_address: _ }
            | _) => self.execute_action(device, other).await?,
        }
        self.checkpoint_table(device)
    }

    /// Answer a Verify-Key.
    async fn handle_verify_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: apsme::VerifyKeyIndication,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if self.deny_list.kind_of(indication.source_address).is_some() {
            log::warn!("[TC] Ignoring Verify-Key from denied {:02X?}", indication.source_address);
            return Ok(());
        }
        let action = match self.table.handle_verify_key(device.mac_mut(), indication) {
            Ok(action) => action,
            Err(error) => {
                log::warn!("[TC] Rejected Verify-Key from {:02X?}: {:?}", indication.source_address, error);
                return Ok(());
            },
        };
        // The key the hashed link-key root derives is the device's
        // `EmberZNet` key, not one this Trust Center made up: it stays out of
        // the key table a host backs up, as on `EmberZNet`.
        #[cfg(feature = "ncp-capacity")]
        if let Some(derived) = self.derive_ezsp_link_key(device, &indication.source_address)
            && let Some(entry) = self.table.device_mut(&indication.source_address)
            && entry.key_origin == trust_center::KeyOrigin::GeneratedUnique
            && entry.link_key == derived
        {
            entry.key_origin = trust_center::KeyOrigin::EzspHashed;
        }
        self.execute_action(device, action).await
    }

    /// Return a staged next-sequence key that was durably checkpointed before
    /// the Trust Center transaction record could be committed.
    #[inline]
    pub fn has_orphaned_network_key_preparation<M>(&self, device: &ZigbeeDevice<M>) -> bool
    where
        M: MacDriver,
    {
        if live_ref(&self.state, self.live).is_none_or(|state| state.rotation().is_some()) {
            return false;
        }
        let security = device.aps().nwk().security();
        let Some(active) = security.active_key() else {
            return false;
        };
        security.staged_key().is_some_and(|staged| staged.seq_number == active.seq_number.wrapping_add(1))
    }

    /// Whether a durable Trust Center transaction is still open.
    #[inline]
    pub fn has_pending_transactions(&self) -> bool {
        live_ref(&self.state, self.live).is_some_and(|state| {
            state.rotation().is_some()
                || state.pending_application_key().is_some()
                || !state.pending_unknown_removals().is_empty()
                || state.devices().iter().any(|stored| {
                    stored.network_key_pending
                        || stored.pending_link_key.is_some()
                        || stored.confirm_key_pending.is_some()
                        || stored.removal_pending
                })
        })
    }

    /// Whether the table still keeps `departed` as departed: its device
    /// stored without a location, with a secret key of that fingerprint.
    #[cfg(feature = "ncp-capacity")]
    fn holds_departed(&self, departed: &DepartedKey) -> bool {
        self.table.device(&departed.address).is_some_and(|entry| {
            entry.parent_address == [0_u8; 8]
                && entry.short_address == ShortAddress::new(0xFFFF)
                && holds_secret_key(entry)
                && key_fingerprint(&entry.link_key) == departed.key_fingerprint
        })
    }

    /// Initialize with an empty replay log. Unit fixtures without an
    /// external replay log still use the very same initialization path; there
    /// is no journal-bypassing production API.
    #[cfg(test)]
    async fn initialize<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.initialize_with_security_store(device, &mut RamSecurityStateStore::new()).await
    }

    /// Restore all TC keys and reservations, re-apply the authoritative replay
    /// journal, then resume transactions. No await/transmit occurs before the
    /// replay barrier. Failure leaves `poll` and indications disabled.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] off a coordinator network,
    /// a journal or replay-log failure, an exhausted counter or key table.
    #[inline]
    pub async fn initialize_with_security_store<M, R>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        replay_store: &mut R,
    ) -> Result<(), Error>
    where
        M: MacDriver,
        R: SecurityStateStore,
    {
        self.restore_before_replay(device)?;
        #[cfg(feature = "ncp-capacity")]
        self.restore_departed_keys(replay_store)?;
        self.restore_deny_list(replay_store)?;
        device.restore_incoming_replay_state(replay_store)?;
        if live_ref(&self.state, self.live).and_then(PersistentTrustCenterState::rotation).is_some_and(|rotation| {
            rotation.method == NetworkKeyUpdateMethod::Broadcast
                && rotation.phase != NetworkKeyRotationPhase::Activating
        }) && !device.begin_network_key_forwarding(replay_store)?
        {
            return Err(Error::NetworkKeyRotationNotPrepared);
        }
        self.resume_after_replay_restore(device).await
    }

    /// Install the stored key of `address` in the APS key table.
    fn install_live_key<M>(&self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let stored = live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .ok_or(trust_center::Error::DeviceNotFound)?;
        install_key(device, stored)
    }

    /// Whether initialization completed (indications and `poll` are
    /// enabled).
    #[inline]
    pub const fn is_initialized(&self) -> bool { self.live && !self.initialization_pending }

    /// Whether the host's join window is open ([`Self::set_join_window`]).
    #[inline]
    #[must_use = "the window is only read"]
    pub const fn join_window(&self) -> bool { self.host_admission.join_window }

    /// Whether `departed` names a device this Trust Center keeps as
    /// departed, with the key the marker was made for.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    #[must_use = "the answer is only read"]
    pub fn keeps_departed_key(&self, departed: security_store::DepartedKey) -> bool {
        self.departed_keys
            .kept
            .iter()
            .any(|kept| kept.address == departed.address && kept.key_fingerprint == departed.key_fingerprint)
    }

    /// Whether `departed` names a device this Trust Center keeps as
    /// departed: never without `ncp-capacity`, which marks no departure.
    #[cfg(not(feature = "ncp-capacity"))]
    #[inline]
    #[must_use = "the answer is only read"]
    pub const fn keeps_departed_key(&self, _departed: security_store::DepartedKey) -> bool { false }

    /// The transport failure that deferred a transaction during the last
    /// resumption, if any.
    #[inline]
    pub const fn last_transport_error(&self) -> Option<Error> { self.last_transport_error }

    /// The live persistent state, if initialized.
    #[cfg(test)]
    const fn live_state(&self) -> Option<&PersistentTrustCenterState> { live_ref(&self.state, self.live) }

    /// Keep a global APS reservation installed and ahead of use: re-install
    /// one from the durable limit if it was dropped, extend it when fewer
    /// than [`GLOBAL_APS_LOW_WATER`] values remain.
    #[cfg(feature = "global-aps-counter")]
    fn maintain_global_aps_reservation<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_ref(&self.state, self.live).ok_or(Error::NotJoined)?;
        match device.aps().security().global_outgoing_counter() {
            None => {
                let start = global_aps_start(state, device);
                self.commit_global_aps(device, start, reserve_end(start)?)
            },
            Some(counter) if counter.limit.saturating_sub(counter.current) <= GLOBAL_APS_LOW_WATER => {
                let limit = reserve_end(counter.current)?.max(counter.limit);
                self.commit_global_aps(device, counter.current, limit)
            },
            Some(_) => Ok(()),
        }
    }

    /// Before a trusted departure of `address`: with [`DEPARTED_KEYS`]
    /// devices kept already (and `address` not one of them), the one that
    /// departed longest ago is revoked as a removal staged without its parent
    /// (it is gone): its record, key and replay floors (and with them its
    /// marker) are dropped as for any revocation.
    #[cfg(feature = "ncp-capacity")]
    fn make_room_for_departure<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if !self.departed_keys.kept.is_full() || self.departed_keys.kept.iter().any(|kept| kept.address == address) {
            return Ok(());
        }
        let oldest = self.departed_keys.kept.remove(0);
        self.departed_keys.to_commit.retain(|pending| pending.address != oldest.address);
        log::info!("[TC] {:02X?} departed longest ago: revoked", oldest.address);
        self.stage_removal(device, oldest.address, [0_u8; 8], ShortAddress::new(0xFFFF))?;
        // Revoked locally (no parent to tell): the owner tombstones its replay
        // floors and marker; another revocation still pending leaves it to
        // the next poll's resumption.
        if self.pending_device_replay_tombstone.is_none() {
            self.pending_device_replay_tombstone = Some(oldest.address);
        }
        Ok(())
    }

    /// Mark `address`, just kept after a trusted departure, as departed
    /// (most recent last), for the owner to commit.
    #[cfg(feature = "ncp-capacity")]
    fn mark_departed(&mut self, address: IeeeAddress) {
        let Some(entry) = self.table.device(&address) else {
            return;
        };
        let key_fingerprint = key_fingerprint(&entry.link_key);
        if self.departed_keys.kept.iter().any(|kept| kept.address == address && kept.key_fingerprint == key_fingerprint)
        {
            return;
        }
        self.departed_keys.kept.retain(|kept| kept.address != address);
        let marker = DepartedKey::new(address, key_fingerprint, self.departed_keys.next_sequence);
        self.departed_keys.next_sequence = self.departed_keys.next_sequence.wrapping_add(1);
        // `make_room_for_departure` left room in both.
        if self.departed_keys.kept.push(marker).is_err() || self.departed_keys.to_commit.push(marker).is_err() {
            log::warn!("[TC] {address:02X?} kept without a departure marker");
        }
    }

    /// The open network-key rotation, if any.
    #[inline]
    pub const fn network_key_rotation(&self) -> Option<NetworkKeyRotation> {
        if self.live { self.state.rotation() } else { None }
    }

    /// Whether the configured periodic key-update interval has elapsed.
    #[inline]
    pub fn network_key_rotation_due<M>(&self, device: &ZigbeeDevice<M>) -> bool
    where
        M: MacDriver,
    {
        let period_minutes = device.bdb().attributes().trust_center_network_key_update_period;
        period_minutes != 0
            && live_ref(&self.state, self.live).is_some_and(|state| state.rotation().is_none())
            && self.network_key_update_elapsed_secs >= u64::from(period_minutes).saturating_mul(60)
    }

    /// A closed runtime over `store`; [`Self::initialize_with_security_store`]
    /// opens it.
    #[inline]
    pub fn new(store: S) -> Self {
        Self {
            store,
            table: trust_center::Table::new(),
            state: PersistentTrustCenterState::new([0; 8]),
            live: false,
            last_poll_us: 0,
            residual_us: 0,
            network_key_update_elapsed_secs: 0,
            network_key_cooldown_started: None,
            last_transport_error: None,
            counters_dirty_secs: None,
            deny_list: DenyList::new(),
            #[cfg(feature = "ncp-capacity")]
            departed_keys: DepartedKeys::new(),
            global_key_admissions: Vec::new(),
            host_admission: HostAdmission { join_window: false, unsecured_rejoins: false },
            pending_delivery: None,
            pending_device_replay_tombstone: None,
            initialization_pending: false,
            initial_key_attempts: Vec::new(),
            network_key_propagation_started: None,
            application_key_since: None,
            #[cfg(feature = "global-aps-counter")]
            global_aps_commits: 0,
            #[cfg(feature = "host-passthrough")]
            host_events: HostEvents::new(),
        }
    }

    /// Note that `address` was just admitted (the network key is on its
    /// way), when that was on the default global key: its Request-Key is
    /// answered for [`GLOBAL_KEY_REQUEST_WINDOW_US`]. The oldest admission
    /// makes room for a new one.
    fn note_global_key_admission<M>(&mut self, device: &ZigbeeDevice<M>, address: IeeeAddress)
    where
        M: MacDriver,
    {
        if self.table.device(&address).is_none_or(|entry| entry.link_key != DEFAULT_TC_LINK_KEY) {
            return;
        }
        let now = device.mac().monotonic_micros();
        self.global_key_admissions
            .retain(|&(admitted, at)| admitted != address && now.wrapping_sub(at) < GLOBAL_KEY_REQUEST_WINDOW_US);
        if self.global_key_admissions.is_full() {
            self.global_key_admissions.remove(0);
        }
        if self.global_key_admissions.push((address, now)).is_err() {
            log::warn!("[TC] Admission of {address:02X?} on the global key not noted");
        }
    }

    /// Note the originator of a frame the coordinator authenticated under
    /// the active network key ([`zigbee_nwk::NwkLayer::take_secured_origin`],
    /// once per received frame): a device that is sent the network key
    /// ([`KeyAttempt`]) and originated it holds the key. That is a new
    /// admission awaiting its first use of the key, or a device whose open
    /// intent resumed its unbounded transports after a reboot. It is sent the
    /// key no more and a new admission is not removed, also when its
    /// announcement was lost and the coordinator hears it only through a
    /// router. RAM only: nothing is stored, the intent stays open until the
    /// device announces itself, so after a reboot the device is sent the key
    /// again until its next noted frame (one transport for a device that
    /// talks more often than every 5 s).
    ///
    /// The frame names the device by the short address its admission reported
    /// (the association's Update-Device), never by another, and by its IEEE
    /// address where the frame carries one (the auxiliary header of a frame it
    /// secured itself, the extended source of a relayed one): a frame that
    /// names another IEEE address proves nothing for it, and neither does one
    /// without an IEEE address when the coordinator maps that short address to
    /// another device. A frame received before the admission never counts (each
    /// frame is noted as it arrives, before the events it raises are handled).
    /// Not ruled out: a frame without an extended source from another device at
    /// the same short address that the coordinator does not know of (an
    /// undetected conflict), or one a router delivers late from the device's
    /// earlier membership at the same address. NWK security is hop by hop, so a
    /// relayed frame proves the key as far as the relaying routers are trusted:
    /// a router holds the network key and could forge the NWK source, as it
    /// could forge the `Device_annce` it relays.
    #[inline]
    pub fn note_secured_origin<M>(&mut self, device: &ZigbeeDevice<M>, origin: SecuredOrigin)
    where
        M: MacDriver,
    {
        // Called for every secured frame: nothing to look up while no
        // device that is sent the key awaits its proof (the common case).
        // A new admission's bounded transports and the unbounded ones that
        // resume an open intent after a reboot are proved alike: the stored
        // intent below decides which device a frame can prove.
        if !self.initial_key_attempts.iter().any(|attempt| !attempt.proved()) {
            return;
        }
        let Some(state) = live_ref(&self.state, self.live) else {
            return;
        };
        let mapped = device.aps().nwk().find_ieee_by_short(origin.short);
        for attempt in self.initial_key_attempts.iter_mut().filter(|attempt| !attempt.proved()) {
            let address = attempt.address;
            let named = origin.ieee.map_or_else(|| mapped.is_none_or(|known| known == address), |ieee| ieee == address);
            if named
                && state.device(&address).is_some_and(|stored| {
                    stored.network_key_pending && !stored.removal_pending && stored.device.short_address == origin.short
                })
            {
                attempt.prove();
                log::info!(
                    "[TC] {address:02X?} used the network key ({} frame): no more network-key transports",
                    if origin.relayed { "a relayed" } else { "its own" }
                );
            }
        }
    }

    /// The highest global outgoing APS counter any key may have used: the
    /// live state, or (closed runtime) the journal read in place into the
    /// state buffer, which stays closed. A caller that wipes and installs a
    /// network with the same keys (an NCP restore) floors the new counter
    /// here so no key/counter pair is reused. 0 without a journal.
    ///
    /// # Errors
    ///
    /// A failed journal read.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub fn outgoing_aps_bound<M>(&mut self, device: &ZigbeeDevice<M>) -> Result<u32, Error>
    where
        M: MacDriver,
    {
        if self.live {
            return Ok(global_aps_start(&self.state, device));
        }
        if self.store.load_into(&mut self.state)? {
            let bound = global_aps_start(&self.state, device);
            // Scratch only: initialization reloads and resets it.
            self.state.reset([0; 8]);
            Ok(bound)
        } else {
            self.state.reset([0; 8]);
            Ok(0)
        }
    }

    /// A removal tombstone a fresh association cleared, which the owner
    /// drops from the security store
    /// ([`SecurityStateStore::retain_denied_devices`]) and then completes
    /// ([`Self::complete_denied_clearance`]). Until then the store still
    /// holds it: a restart before that refuses the device again (fail
    /// closed), until its next fresh association.
    #[inline]
    #[must_use = "the clearance is only read"]
    pub fn pending_denied_clearance(&self) -> Option<IeeeAddress> { self.deny_list.cleared.first().copied() }

    /// The markers of departed devices kept with their key (a departure
    /// reported under the parent's own key) that the owner has yet to commit to
    /// the security store ([`SecurityStateStore::commit_departed_key`]), one
    /// at a time; [`Self::complete_departed_key`] once it is durable.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    #[must_use = "the marker is only read"]
    pub fn pending_departed_key(&self) -> Option<security_store::DepartedKey> {
        self.departed_keys.to_commit.first().copied()
    }

    /// The departure marker the owner has yet to commit: none without
    /// `ncp-capacity`, which marks no departure.
    #[cfg(not(feature = "ncp-capacity"))]
    #[inline]
    #[must_use = "the marker is only read"]
    pub const fn pending_departed_key(&self) -> Option<security_store::DepartedKey> { None }

    /// A device whose replay domains the caller must durably tombstone
    /// before [`Self::complete_pending_device_revocation`].
    #[inline]
    pub const fn pending_device_replay_tombstone(&self) -> Option<IeeeAddress> { self.pending_device_replay_tombstone }

    /// Return a TC removal that must be executed through the local parent's
    /// crash-safe child journal before the TC record is revoked.
    #[inline]
    pub fn pending_local_child_removal<M>(&self, device: &ZigbeeDevice<M>) -> Option<IeeeAddress>
    where
        M: MacDriver,
    {
        let local_ieee = device.aps().nwk().nib().ieee_address;
        live_ref(&self.state, self.live)
            .and_then(|state| {
                state.devices().iter().find_map(|stored| {
                    (stored.removal_pending
                        && stored.device.parent_address == local_ieee
                        && device.aps().nwk().known_child_by_ieee(&stored.device.ieee_address).is_some())
                    .then_some(stored.device.ieee_address)
                })
            })
            .or_else(|| {
                live_ref(&self.state, self.live)?.pending_unknown_removals().iter().find_map(|pending| {
                    (pending.parent_address == local_ieee
                        && device.aps().nwk().known_child_by_ieee(&pending.device_address).is_some())
                    .then_some(pending.device_address)
                })
            })
    }

    /// The sequence number of the network key to activate, once the
    /// rotation reached its activation phase.
    #[inline]
    pub fn pending_network_key_activation(&self) -> Option<u8> {
        live_ref(&self.state, self.live)?
            .rotation()
            .filter(|rotation| rotation.phase == NetworkKeyRotationPhase::Activating)
            .map(|rotation| rotation.target_sequence)
    }

    /// Advance Trust Center deadlines and retry crash-safe transactions.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, a
    /// failed journal commit or counter reservation. Transport failures are
    /// deferred ([`Self::last_transport_error`]).
    #[inline]
    pub async fn poll<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        #[cfg(feature = "global-aps-counter")]
        self.maintain_global_aps_reservation(device)?;
        self.expire_application_link_key(device)?;
        self.resume_pending(device, true).await?;
        let now = device.mac().monotonic_micros();
        let delta = u64::from(now.wrapping_sub(self.last_poll_us));
        self.last_poll_us = now;
        // Expired before the monotonic clock could wrap back into the window.
        self.global_key_admissions.retain(|&(_, at)| now.wrapping_sub(at) < GLOBAL_KEY_REQUEST_WINDOW_US);
        if self.network_key_cooldown_started.is_some_and(|started| {
            now.wrapping_sub(started) >= u32::from(device.aps().nwk().nib().broadcast_delivery_time) * 1_000_000
        }) {
            self.network_key_cooldown_started = None;
        }
        self.residual_us = self.residual_us.saturating_add(delta);
        let elapsed_total_secs = self.residual_us.div_euclid(MICROS_PER_SECOND);
        self.residual_us = self.residual_us.rem_euclid(MICROS_PER_SECOND);
        if live_ref(&self.state, self.live).is_some_and(|state| state.rotation().is_none()) {
            self.network_key_update_elapsed_secs =
                self.network_key_update_elapsed_secs.saturating_add(elapsed_total_secs);
        }
        if let Some(dirty) = self.counters_dirty_secs.as_mut() {
            *dirty = dirty.saturating_add(elapsed_total_secs);
        }
        let elapsed_secs = u8::try_from(elapsed_total_secs).unwrap_or(u8::MAX);
        if elapsed_secs != 0 {
            let policy = trust_center::Policy::from_attributes(device.bdb().attributes());
            let action = self.table.tick(policy, elapsed_secs);
            self.execute_action(device, action).await?;
            self.discard_abandoned_link_keys()?;
            #[cfg(feature = "ncp-capacity")]
            self.verify_proven_derived_keys(device)?;
            self.checkpoint_table(device)?;
        }
        Ok(())
    }

    /// Stage the next sequential NWK key in RAM.
    ///
    /// The caller must checkpoint the security store before calling
    /// [`Self::commit_network_key_rotation`].
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::NetworkKeyRotationInProgress`],
    /// [`Error::MissingNetworkKey`],
    /// [`Error::NetworkKeyRotationCooldown`] while the
    /// previous broadcasts may still be in flight,
    /// [`Error::EntropyUnavailable`], or
    /// [`Error::NetworkKeyActivationFailed`] if the key
    /// cannot be staged.
    #[inline]
    pub fn prepare_network_key_rotation<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<u8, Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        if live_ref(&self.state, self.live).is_some_and(|state| state.rotation().is_some()) {
            return Err(Error::NetworkKeyRotationInProgress);
        }
        let active_sequence =
            device.aps().nwk().security().active_key().map(|entry| entry.seq_number).ok_or(Error::MissingNetworkKey)?;
        let target_sequence = active_sequence.wrapping_add(1);
        if device.aps().nwk().security().staged_key().is_some_and(|entry| entry.seq_number == target_sequence) {
            return Ok(target_sequence);
        }

        // R22 4.7.3.10.6 recommends expiring the preceding broadcasts
        // before starting another update/switch pair. Restart this guard
        // after reboot, when the previous-key slot proves a prior switch.
        if let Some(started) = self.network_key_cooldown_started {
            let cooldown_us = u32::from(device.aps().nwk().nib().broadcast_delivery_time) * 1_000_000;
            if device.mac().monotonic_micros().wrapping_sub(started) < cooldown_us {
                return Err(Error::NetworkKeyRotationCooldown);
            }
            self.network_key_cooldown_started = None;
        }

        let mut key = [0_u8; 16];
        device.mac_mut().fill_random(&mut key).map_err(|_entropy| Error::EntropyUnavailable)?;
        if !device.aps_mut().nwk_mut().security_mut().stage_network_key(key, target_sequence) {
            return Err(Error::NetworkKeyActivationFailed);
        }
        Ok(target_sequence)
    }

    /// Install the link key a Trust Center rejoin of `indication` needs,
    /// before the policy table decides on it, when the host lets unsecured
    /// rejoins in ([`Self::set_unsecured_rejoins`]): a device the table holds
    /// a secret key for is let in under it, and one it holds no key for gets
    /// (with a root) the key an `EmberZNet` Trust Center in hashed mode gave
    /// it; the rejoin is then admitted under that key, through any accepted
    /// parent. A device on the default global key is not let in here: the
    /// network key would go out under a key everyone knows (the policy table
    /// admits it only while joining is open). Without the host's consent, or
    /// without a key for the device, nothing changes and such a rejoin stays
    /// refused. Whether a key was installed in the table (it is journalled
    /// only once the rejoin is admitted). A derived key is registered
    /// provisional, as for a secured rejoin
    /// ([`Self::derive_unknown_ezsp_key`]). A departed device kept with its
    /// secret key ([`Self::depart_keeping_key`]) is one the table holds a
    /// secret key for.
    #[cfg(feature = "ncp-capacity")]
    fn prepare_rejoin_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        policy: &mut trust_center::Policy,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        let address = indication.device_address;
        if indication.status != ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
            || !self.host_admission.unsecured_rejoins
        {
            return Ok(false);
        }
        if let Some(entry) = self.table.device(&address).filter(|entry| entry.link_key_known()) {
            if entry.link_key != DEFAULT_TC_LINK_KEY {
                policy.allow_rejoins = true;
            }
            return Ok(false);
        }
        let Some(key) = self.derive_ezsp_link_key(device, &address) else {
            return Ok(false);
        };
        self.table.restore_link_key(
            address,
            key,
            trust_center::KeyOrigin::EzspHashed,
            trust_center::KeyAttributes::Provisional,
            None,
        )?;
        policy.allow_rejoins = true;
        Ok(true)
    }

    /// Provision and durably install an install-code-derived key before join.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, an
    /// invalid install code, a full table, or a failed journal commit.
    #[inline]
    pub fn provision_install_code<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        install_code: &[u8],
    ) -> Result<[u8; 16], Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let key = self.table.provision_install_code(device.mac_mut(), address, install_code)?;
        self.upsert_table_device(device, address, false)?;
        Ok(key)
    }

    /// Provision an application-supplied unique TCLK before join.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, a
    /// full table, or a failed journal commit.
    #[inline]
    pub fn provision_link_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        key: [u8; 16],
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        self.table.provision_link_key(address, key, trust_center::KeyOrigin::ApplicationProvisioned)?;
        self.upsert_table_device(device, address, false)
    }

    /// Raise the global outgoing APS counter to at least `floor` (a host
    /// checkpoint floor or a restore start) and durably reserve a range
    /// above it before any further APS-secured transmission.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::CounterExhausted`], or a failed journal
    /// commit.
    #[cfg(feature = "global-aps-counter")]
    #[inline]
    pub fn raise_global_aps_floor<M>(&mut self, device: &mut ZigbeeDevice<M>, floor: u32) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let live = device.aps().security().global_outgoing_counter();
        let current = live.map_or(0, |counter| counter.current);
        if live.is_some() && floor <= current {
            return Ok(());
        }
        let state = live_ref(&self.state, self.live).ok_or(Error::NotJoined)?;
        let start = floor.max(current).max(state.global_aps_limit());
        self.commit_global_aps(device, start, reserve_end(start)?)
    }

    /// Refuse an Update-Device that concerns a denied device; whether it was
    /// refused (nothing else is done for it then).
    ///
    /// * a denied parent's reports are ignored;
    /// * a join or Trust Center rejoin of a denied device is refused without a
    ///   command, unless a fresh association (an unsecured join) of a removed
    ///   device comes while the host has joining open: that clears its
    ///   tombstone and the join goes on as any other;
    /// * a secured rejoin (the device holds the network key) is answered with a
    ///   Remove-Device to its parent;
    /// * a departure goes through.
    async fn refuses_denied<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        if self.deny_list.kind_of(indication.source_address).is_some() {
            log::warn!("[TC] Ignoring Update-Device from denied parent {:02X?}", indication.source_address);
            return Ok(true);
        }
        let Some(kind) = self.deny_list.kind_of(indication.device_address) else {
            return Ok(false);
        };
        let address = indication.device_address;
        match indication.status {
            ApsUpdateDeviceStatus::DeviceLeft => return Ok(false),
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
                if kind == DenyKind::Removed && self.host_admission.join_window =>
            {
                let list = &mut self.deny_list;
                list.entries.retain(|entry| entry.address != address);
                if !list.cleared.contains(&address) && list.cleared.push(address).is_err() {
                    log::error!("[TC] No room to clear the tombstone of {address:02X?} durably");
                }
                log::info!("[TC] {address:02X?} joins afresh: its removal tombstone is cleared");
                return Ok(false);
            },
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin => {
                log::warn!("[TC] Denied {address:02X?} rejoined: removed through its parent");
                #[cfg(feature = "host-passthrough")]
                self.host_events.update_device(*indication, false);
                self.execute_action(device, trust_center::Action::RemoveDevice {
                    device_address:       address,
                    device_short_address: indication.device_short_address,
                    parent_address:       indication.source_address,
                })
                .await?;
                return Ok(true);
            },
            ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
            | ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
            | _ => {},
        }
        log::warn!("[TC] Denied {address:02X?} refused ({:?}, {kind:?})", indication.status);
        #[cfg(feature = "host-passthrough")]
        self.host_events.update_device(*indication, false);
        Ok(true)
    }

    /// Register the router that sent `indication` without being in the
    /// table, when it authenticated as a router of the network this Trust
    /// Center took over does (`EmberZNet` accepts both):
    ///
    /// * with the link key an `EmberZNet` Trust Center in hashed mode gave it
    ///   (the APS layer verified the command with the key the root derives for
    ///   it, `ncp-capacity`): registered with that key, verified;
    /// * with the default global link key (a legacy router, or one that never
    ///   asked for a key of its own; it holds the current network key): its
    ///   Update-Device is honoured for this one decision, as `EmberZNet` does,
    ///   but it is not registered. The global key proves nothing beyond the
    ///   network key, so a record (or an APS key pair) for it would let anyone
    ///   holding the network key claim any address as a router of the network:
    ///   lock the real router out of its own key, fill the table, and ask for
    ///   that router's key in its name.
    ///
    /// A registered router's parent stays unknown, so it is stored without a
    /// location. Either way its network address is kept in the NWK address
    /// map, where `device_short` finds it. A NWK-only command, a router whose
    /// key is unknown and one without a unicast address are not accepted.
    /// Whether it was.
    fn register_forwarding_parent<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        let router = indication.source_address;
        let short = indication.source_short_address;
        if self.table.device(&router).is_some() || short.get() > 0xFFF7 || short == ShortAddress::COORDINATOR {
            return Ok(false);
        }
        let registered = match indication.source_security {
            apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey => false,
            #[cfg(feature = "ncp-capacity")]
            apsme::UpdateDeviceSecurity::LinkKey => {
                let Some(key) = self.derive_ezsp_link_key(device, &router) else {
                    return Ok(false);
                };
                let proven = device
                    .aps()
                    .security()
                    .find_key(&router, ApsKeyType::TrustCenterLinkKey)
                    .is_some_and(|entry| entry.key == key);
                if !proven {
                    return Ok(false);
                }
                self.table.restore_link_key(
                    router,
                    key,
                    trust_center::KeyOrigin::EzspHashed,
                    trust_center::KeyAttributes::Verified,
                    None,
                )?;
                true
            },
            _ => return Ok(false),
        };
        // The journal keeps a device either with its location (parent and
        // address) or with none; the router's parent is unknown, so its
        // address goes to the NWK address map, where `device_short` finds it.
        device.aps_mut().nwk_mut().update_address_map(short, router);
        if registered {
            self.upsert_table_device(device, router, false)?;
            log::info!(
                "[TC] Registered router {router:02X?} (0x{:04X}) as a parent: {:?}",
                short.get(),
                indication.source_security
            );
        } else {
            log::info!("[TC] Update-Device of legacy router {router:02X?} (0x{:04X}) honoured", short.get());
        }
        Ok(true)
    }

    /// The private key of a device that a secured rejoin may register with
    /// an unknown key. It is drawn first, so a missing entropy source denies
    /// the rejoin (in `policy`) instead of leaving a device without one.
    fn rejoin_private_key<M>(
        &self,
        device: &mut ZigbeeDevice<M>,
        policy: &mut trust_center::Policy,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Option<[u8; 16]>
    where
        M: MacDriver,
    {
        if indication.status != ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            || !policy.admit_secured_rejoins
            || self.table.device(&indication.device_address).is_some_and(|entry| !needs_private_key(entry))
        {
            return None;
        }
        match private_unknown_key(device) {
            Ok(key) => Some(key),
            Err(error) => {
                log::warn!("[TC] No key for an unknown device: {error:?}");
                policy.admit_secured_rejoins = false;
                None
            },
        }
    }

    /// Remove the new admission of `address` (`stored`), which did not use
    /// the network key [`MAX_INITIAL_NETWORK_KEY_DELIVERIES`] transports
    /// gave it: a Remove-Device to its router parent, or the removal of a
    /// child of this coordinator, as after a required link-key exchange that
    /// timed out; the host hears that the Trust Center removed it.
    async fn remove_unproven_admission<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        stored: &PersistentTrustCenterDevice,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        log::warn!(
            "[TC] {address:02X?} did not use the network key after {MAX_INITIAL_NETWORK_KEY_DELIVERIES} transports: \
             removed"
        );
        self.initial_key_attempts.retain(|attempt| attempt.address != address);
        self.stage_removal(device, address, stored.device.parent_address, stored.device.short_address)?;
        #[cfg(feature = "host-passthrough")]
        self.host_events.push(TrustCenterHostEvent::Removed {
            device_address: address,
            short_address:  stored.device.short_address,
            parent_address: stored.device.parent_address,
        });
        self.resume_removal(device, address).await
    }

    /// Refuse unless the runtime is initialized for the coordinator's
    /// current network.
    fn require_initialized_network<M>(&self, device: &ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let extended_pan_id = validate_coordinator(device)?;
        if live_ref(&self.state, self.live).is_some_and(|state| state.matches_network(&extended_pan_id))
            && !self.initialization_pending
        {
            Ok(())
        } else {
            Err(Error::NotJoined)
        }
    }

    /// Restore the network-bound database, reserve fresh counter ranges, and
    /// install every live key without transmitting or accepting transactions.
    ///
    /// The caller must restore the durable replay journal and then call
    /// [`Self::resume_after_replay_restore`] before exposing the coordinator
    /// receive loop.
    fn restore_before_replay<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        // Close the barrier before the first fallible operation, including a
        // re-initialization of a previously live runtime. A partial key-table
        // restore must never be mistaken for a completed restore.
        self.initialization_pending = true;
        self.live = false;
        self.cancel_delivery();
        self.initial_key_attempts.clear();
        self.network_key_propagation_started = None;
        let extended_pan_id = validate_coordinator(device)?;
        // Decode straight into the (not yet live) state: no by-value copy.
        if self.store.load_into(&mut self.state)? {
            if !self.state.matches_network(&extended_pan_id) {
                self.store.clear()?;
                self.state.reset(extended_pan_id);
            }
        } else {
            self.state.reset(extended_pan_id);
        }
        let state = &mut self.state;
        self.table.clear();
        for stored in state.devices() {
            self.table.restore_device(stored.device)?;
            if let Some(pending) = stored.pending_link_key {
                self.table.install_generated_trust_center_link_key(
                    stored.device.ieee_address,
                    pending.key,
                    stored.device.join_timeout_remaining_secs.max(1),
                )?;
            }
        }
        reserve_restored_ranges(state)?;
        // Global APS counter: resume at (or migrate to) the highest value any
        // key could have used, reserved in the same atomic journal write as
        // the restored per-key ranges.
        #[cfg(feature = "global-aps-counter")]
        let global_start = {
            let start = global_aps_start(state, device);
            if !state.set_global_aps_limit(reserve_end(start)?) {
                return Err(Error::CounterExhausted);
            }
            start
        };
        self.store.store(state)?;
        for stored in state.devices() {
            install_key(device, stored)?;
        }
        // The APS layer tries the derived key of a partner without an entry
        // (a router of the restored network the table has not met yet).
        #[cfg(feature = "ncp-capacity")]
        device.aps_mut().security_mut().set_ezsp_hashed_link_key_root(state.ezsp_hashed_link_key_root());
        #[cfg(feature = "global-aps-counter")]
        {
            self.global_aps_commits = self.global_aps_commits.wrapping_add(1);
            if !device.aps_mut().security_mut().set_global_outgoing_counter(global_start, state.global_aps_limit()) {
                return Err(Error::CounterExhausted);
            }
        }
        self.live = true;
        self.last_poll_us = device.mac().monotonic_micros();
        self.residual_us = 0;
        self.network_key_update_elapsed_secs = 0;
        self.network_key_cooldown_started =
            device.aps().nwk().security().secondary_key().is_some().then_some(self.last_poll_us);
        self.last_transport_error = None;
        self.counters_dirty_secs = None;
        Ok(())
    }

    /// Load the deny list of the security store: the newest entry of each
    /// device.
    fn restore_deny_list<R>(&mut self, replay_store: &mut R) -> Result<(), Error>
    where
        R: SecurityStateStore,
    {
        let list = &mut self.deny_list;
        *list = DenyList::new();
        replay_store.visit_denied_devices(&mut |entry| match list
            .entries
            .iter_mut()
            .find(|stored| stored.address == entry.address)
        {
            Some(stored) => {
                if entry.sequence >= stored.sequence {
                    *stored = entry;
                }
            },
            None => {
                if list.entries.push(entry).is_err() {
                    log::warn!("[TC] Deny list entry of {:02X?} beyond the list's room skipped", entry.address);
                }
            },
        })?;
        list.next_sequence = list.entries.iter().map(|entry| entry.sequence.wrapping_add(1)).max().unwrap_or_default();
        Ok(())
    }

    /// Restore the departure markers of the security store: those that
    /// still name a device the journal keeps without a location under the
    /// same key, oldest first; any other (the device rejoined or was revoked
    /// before its marker went) is dropped from the store.
    #[cfg(feature = "ncp-capacity")]
    fn restore_departed_keys<R>(&mut self, replay_store: &mut R) -> Result<(), Error>
    where
        R: SecurityStateStore,
    {
        self.departed_keys.clear();
        let mut stale = false;
        let mut restored: Vec<DepartedKey, DEPARTED_KEYS> = Vec::new();
        replay_store.visit_departed_keys(&mut |departed| {
            let fresh = self.holds_departed(&departed) && !restored.iter().any(|kept| kept.address == departed.address);
            if !fresh || restored.push(departed).is_err() {
                stale = true;
            }
        })?;
        restored.sort_unstable_by_key(|departed| departed.sequence);
        self.departed_keys.next_sequence = restored.last().map_or(0, |newest| newest.sequence.wrapping_add(1));
        self.departed_keys.kept = restored;
        if stale {
            let kept = &self.departed_keys.kept;
            let dropped = replay_store.retain_departed_keys(&|departed| kept.contains(&departed))?;
            log::info!("[TC] {dropped} stale departure markers dropped");
        }
        Ok(())
    }

    /// Restore a device's link key from a backup with its origin,
    /// verification state and location
    /// ([`zigbee_bdb::trust_center::Table::restore_link_key`]).
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization,
    /// [`Error::EntropyUnavailable`] for an unknown key, a
    /// full table, or a failed journal commit.
    #[inline]
    pub fn restore_link_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        key: [u8; 16],
        origin: trust_center::KeyOrigin,
        attributes: trust_center::KeyAttributes,
        location: Option<(IeeeAddress, ShortAddress)>,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        // A device restored without its key gets a private one (see
        // `trust_center::KeyOrigin::Unknown`), never the caller's.
        let link_key = if origin == trust_center::KeyOrigin::Unknown { private_unknown_key(device)? } else { key };
        self.table.restore_link_key(address, link_key, origin, attributes, location)?;
        self.upsert_table_device(device, address, false)
    }

    /// Realign the policy table entry of `address` with the durable state.
    fn restore_policy_device_from_state(&mut self, address: IeeeAddress) -> Result<(), Error> {
        let state = live_ref(&self.state, self.live).ok_or(Error::NotJoined)?;
        if let Some(stored) = state.device(&address) {
            self.table.restore_device(stored.device)?;
            if let Some(pending) = stored.pending_link_key {
                self.table.install_generated_trust_center_link_key(
                    address,
                    pending.key,
                    stored.device.join_timeout_remaining_secs.max(1),
                )?;
            }
        } else {
            self.table.revoke(&address);
        }
        Ok(())
    }

    /// Resume durable Trust Center transactions after replay floors have been
    /// re-applied against the restored per-device keys.
    async fn resume_after_replay_restore<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if !self.live {
            return Err(Error::NotJoined);
        }
        if !self.initialization_pending {
            return Ok(());
        }
        // A successful pending Confirm-Key may represent a key replacement.
        // The composition root must first tombstone replay state against the
        // fully restored Trust Center key table, so initialization resumes all
        // other transactions but defers Confirm-Key transmission to `poll`.
        self.resume_pending(device, false).await?;
        self.initialization_pending = false;
        Ok(())
    }

    /// Deliver the pending application link key to each partner in turn.
    async fn resume_application_link_key<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let Some(mut pending) =
            live_ref(&self.state, self.live).and_then(PersistentTrustCenterState::pending_application_key)
        else {
            return Ok(());
        };
        // Both partners need a key shared with this Trust Center and an
        // address; otherwise the request can never complete.
        let reachable = |address: &IeeeAddress| {
            self.table
                .device(address)
                .is_some_and(|entry| entry.link_key_known() && entry.short_address.get() <= 0xFFF7)
        };
        if !reachable(&pending.initiator_address) || !reachable(&pending.responder_address) {
            log::warn!("[TC] Application link key partner unreachable: dropped");
            return self.drop_application_link_key();
        }
        if !pending.delivered_to_initiator {
            match self.delivery_progress(TrustCenterDeliveryKind::ApplicationKeyInitiator, pending.initiator_address) {
                DeliveryProgress::Busy => return Ok(()),
                DeliveryProgress::Submitted => {
                    pending.delivered_to_initiator = true;
                    let state = live_mut(&mut self.state, self.live)?;
                    state.set_pending_application_key(Some(pending));
                    self.commit()?;
                    self.cancel_delivery();
                },
                DeliveryProgress::Ready => {
                    self.ensure_counter_available(device, pending.initiator_address)?;
                    let initiator_short = self.device_short(device, pending.initiator_address)?;
                    device
                        .aps_mut()
                        .send_application_link_key_to(
                            initiator_short,
                            &pending.initiator_address,
                            &pending.responder_address,
                            &pending.key,
                            true,
                        )
                        .await
                        .map_err(Error::Aps)?;
                    self.start_delivery(TrustCenterDeliveryKind::ApplicationKeyInitiator, pending.initiator_address);
                    self.checkpoint_live_counters(device)?;
                    return Ok(());
                },
            }
        }
        if !pending.delivered_to_responder {
            match self.delivery_progress(TrustCenterDeliveryKind::ApplicationKeyResponder, pending.responder_address) {
                DeliveryProgress::Busy => return Ok(()),
                DeliveryProgress::Submitted => {
                    pending.delivered_to_responder = true;
                    let state = live_mut(&mut self.state, self.live)?;
                    state.set_pending_application_key(Some(pending));
                    self.commit()?;
                    self.cancel_delivery();
                },
                DeliveryProgress::Ready => {
                    self.ensure_counter_available(device, pending.responder_address)?;
                    let responder_short = self.device_short(device, pending.responder_address)?;
                    device
                        .aps_mut()
                        .send_application_link_key_to(
                            responder_short,
                            &pending.responder_address,
                            &pending.initiator_address,
                            &pending.key,
                            false,
                        )
                        .await
                        .map_err(Error::Aps)?;
                    self.start_delivery(TrustCenterDeliveryKind::ApplicationKeyResponder, pending.responder_address);
                    self.checkpoint_live_counters(device)?;
                    return Ok(());
                },
            }
        }
        let state = live_mut(&mut self.state, self.live)?;
        state.set_pending_application_key(None);
        self.commit()?;
        Ok(())
    }

    /// Send (or close after its submission) the Confirm-Key owed to
    /// `address`.
    async fn resume_confirm_key<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let status = live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .and_then(|stored| stored.confirm_key_pending)
            .ok_or(trust_center::Error::DeviceNotFound)?;
        match self.delivery_progress(TrustCenterDeliveryKind::ConfirmKey, address) {
            DeliveryProgress::Busy => return Ok(()),
            DeliveryProgress::Submitted => {
                let state = live_mut(&mut self.state, self.live)?;
                // Fallible lookup first: nothing is changed on an error.
                if state.device(&address).is_none() {
                    return Err(trust_center::Error::DeviceNotFound.into());
                }
                sync_live_counters(state, device);
                if let Some(stored) = state.device_mut(&address) {
                    stored.confirm_key_pending = None;
                }
                self.commit()?;
                self.cancel_delivery();
                return Ok(());
            },
            DeliveryProgress::Ready => {},
        }
        if status == 0 {
            self.ensure_counter_available(device, address)?;
        }
        let destination_short = self.device_short(device, address)?;
        device.aps_mut().send_confirm_key_to(destination_short, &address, status, 0x04).await.map_err(Error::Aps)?;
        self.start_delivery(TrustCenterDeliveryKind::ConfirmKey, address);
        self.checkpoint_live_counters(device)?;
        Ok(())
    }

    /// Send the initial network key to `address` through its parent, paced
    /// by [`INITIAL_NETWORK_KEY_RETRY_US`],
    /// [`MAX_INITIAL_NETWORK_KEY_DELIVERIES`] times for a new admission
    /// ([`KeyAttempt`]).
    async fn resume_network_key<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let stored = *live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .ok_or(trust_center::Error::DeviceNotFound)?;
        if !stored.network_key_pending {
            return Ok(());
        }
        // Restored neighbor authorization may belong to an earlier join.
        // Only a fresh authenticated announcement/security exchange closes
        // this intent; neither a cached neighbor nor a MAC poll proves receipt.
        let now = device.mac().monotonic_micros();
        let previous = self.initial_key_attempts.iter().find(|attempt| attempt.address == address).copied();
        // A new admission that proved the key (its announcement was lost)
        // needs no more transports.
        if previous.is_some_and(|sent| sent.proved() || sent.waits(now)) {
            return Ok(());
        }
        if previous.is_some_and(|sent| sent.bounded() && sent.deliveries() >= MAX_INITIAL_NETWORK_KEY_DELIVERIES) {
            if !used_network_key(device, address) {
                return self.remove_unproven_admission(device, address, &stored).await;
            }
            // A frame it secured itself left a replay floor, though no
            // originator note reached the Trust Center
            // ([`Self::note_secured_origin`]): it holds the key as well.
            log::info!(
                "[TC] {address:02X?} sent NWK-secured frames but no announcement: the network key is not resent"
            );
            if let Some(attempt) = self.initial_key_attempts.iter_mut().find(|attempt| attempt.address == address) {
                attempt.prove();
            }
            return Ok(());
        }
        self.ensure_counter_available(device, address)?;
        let network_key = device.aps().nwk().security().active_key().cloned().ok_or(Error::MissingNetworkKey)?;
        let local_ieee = device.aps().nwk().nib().ieee_address;
        let parent_short = if stored.device.parent_address == local_ieee {
            ShortAddress::COORDINATOR
        } else {
            self.device_short(device, stored.device.parent_address)?
        };
        // Paced before the attempt: a failed send (the child expired, no
        // route) is retried after the same interval as an unanswered one,
        // not on every step.
        if let Some(attempt) = self.initial_key_attempts.iter_mut().find(|attempt| attempt.address == address) {
            attempt.record(now);
        } else {
            self.initial_key_attempts
                .push(KeyAttempt::sent(address, now))
                .map_err(|_full| Error::Store(trust_center_store::Error::Full))?;
        }
        device
            .aps_mut()
            .send_initial_network_key_to(
                parent_short,
                &stored.device.parent_address,
                stored.device.short_address,
                &address,
                &network_key.key,
                network_key.seq_number,
            )
            .await
            .map_err(Error::Aps)?;
        self.checkpoint_live_counters(device)?;
        Ok(())
    }

    /// Advance the open network-key rotation as far as it can go now.
    async fn resume_network_key_rotation<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        loop {
            let Some(rotation) = live_ref(&self.state, self.live).and_then(PersistentTrustCenterState::rotation) else {
                return Ok(());
            };
            match rotation.phase {
                NetworkKeyRotationPhase::Distributing => {
                    let key = device
                        .aps()
                        .nwk()
                        .security()
                        .key_by_seq(rotation.target_sequence)
                        .map(|entry| entry.key)
                        .ok_or(Error::NetworkKeyRotationNotPrepared)?;
                    let local_ieee = device.aps().nwk().nib().ieee_address;
                    let unicast_target = if rotation.method == NetworkKeyUpdateMethod::Broadcast {
                        device
                            .aps_mut()
                            .send_transport_key(
                                ShortAddress::BROADCAST,
                                &[0; 8],
                                0x01,
                                &key,
                                rotation.target_sequence,
                                &local_ieee,
                            )
                            .await
                            .map_err(Error::Aps)?;
                        None
                    } else {
                        live_ref(&self.state, self.live).and_then(|state| {
                            state.devices().iter().find_map(|stored| {
                                // An unknown-key router shares no key to
                                // carry the new network key: it is skipped
                                // (broadcast distribution reaches it).
                                (stored.is_router == Some(true)
                                    && !stored.new_network_key_delivered
                                    && !stored.removal_pending
                                    && stored.device.link_key_known()
                                    && stored.device.short_address.get() < 0xFFF8)
                                    .then_some(stored.device.ieee_address)
                            })
                        })
                    };
                    if let Some(address) = unicast_target {
                        self.ensure_counter_available(device, address)?;
                        let destination = self.device_short(device, address)?;
                        device
                            .aps_mut()
                            .send_transport_key(
                                destination,
                                &address,
                                0x01,
                                &key,
                                rotation.target_sequence,
                                &local_ieee,
                            )
                            .await
                            .map_err(Error::Aps)?;
                        self.checkpoint_live_counters(device)?;
                        let state = live_mut(&mut self.state, self.live)?;
                        // The flag is set before validation: drop it on a
                        // refusal.
                        if let Err(error) = state.mark_network_key_delivered(&address) {
                            self.discard();
                            return Err(error.into());
                        }
                        self.commit()?;
                        return Ok(());
                    }
                    self.set_network_key_rotation_phase(NetworkKeyRotationPhase::WaitingForPropagation)?;
                    self.network_key_propagation_started = Some(device.mac().monotonic_micros());
                },
                NetworkKeyRotationPhase::WaitingForPropagation => {
                    let now = device.mac().monotonic_micros();
                    let started = *self.network_key_propagation_started.get_or_insert(now);
                    let has_peers = device.aps().nwk().neighbor_table().children().next().is_some()
                        || live_ref(&self.state, self.live).is_some_and(|state| {
                            state
                                .devices()
                                .iter()
                                .any(|stored| !stored.removal_pending && stored.device.short_address.get() < 0xFFF8)
                        });
                    let grace_us = NETWORK_KEY_PROPAGATION_DELAY_US.max(device.network_key_forwarding_window_us());
                    if has_peers && now.wrapping_sub(started) < grace_us {
                        return Ok(());
                    }
                    self.set_network_key_rotation_phase(NetworkKeyRotationPhase::Switching)?;
                },
                NetworkKeyRotationPhase::Switching => {
                    device
                        .aps_mut()
                        .send_switch_key(ShortAddress::BROADCAST_RX_ON_WHEN_IDLE, &[0xFF; 8], rotation.target_sequence)
                        .await
                        .map_err(Error::Aps)?;
                    self.set_network_key_rotation_phase(NetworkKeyRotationPhase::Activating)?;
                },
                NetworkKeyRotationPhase::Activating => return Ok(()),
            }
        }
    }

    /// Resume every durable transaction; Confirm-Key transmission only when
    /// `resume_confirm_key` is set. Transport failures are deferred.
    async fn resume_pending<M>(&mut self, device: &mut ZigbeeDevice<M>, resume_confirm_key: bool) -> Result<(), Error>
    where
        M: MacDriver,
    {
        // One snapshot of the pending devices, in table order, taken before
        // any transaction runs (they may reorder or remove table entries).
        // It lives across awaits, so it is part of the caller's future: one
        // address plus flags per device, not one array per kind.
        let mut pending: Vec<(IeeeAddress, u8), MAX_TRUST_CENTER_DEVICES> = Vec::new();
        self.last_transport_error = None;
        if let Some(state) = live_ref(&self.state, self.live) {
            for stored in state.devices() {
                let flags = if stored.removal_pending {
                    PENDING_REMOVAL
                } else {
                    (if stored.network_key_pending { PENDING_NETWORK_KEY } else { 0 })
                        | (if stored.pending_link_key.is_some() { PENDING_LINK_KEY } else { 0 })
                        | (if stored.confirm_key_pending.is_some() { PENDING_CONFIRM_KEY } else { 0 })
                };
                // Bounded by the device table: cannot fail.
                if flags != 0 && pending.push((stored.device.ieee_address, flags)).is_err() {
                    break;
                }
            }
        }
        for &(address, flags) in &pending {
            if flags & PENDING_REMOVAL != 0 {
                let removal = self.resume_removal(device, address).await;
                self.defer_transport_error(removal)?;
            }
        }
        let unknown_removal = self.resume_unknown_removal(device).await;
        self.defer_transport_error(unknown_removal)?;
        for &(address, flags) in &pending {
            if flags & PENDING_NETWORK_KEY != 0 {
                let network_key = self.resume_network_key(device, address).await;
                self.defer_transport_error(network_key)?;
            }
        }
        for &(address, flags) in &pending {
            if flags & PENDING_LINK_KEY != 0 {
                let link_key = self.resume_trust_center_link_key(device, address).await;
                self.defer_transport_error(link_key)?;
            }
        }
        if resume_confirm_key {
            for &(address, flags) in &pending {
                if flags & PENDING_CONFIRM_KEY != 0 {
                    let confirm_key = self.resume_confirm_key(device, address).await;
                    self.defer_transport_error(confirm_key)?;
                }
            }
        }
        let application_key = self.resume_application_link_key(device).await;
        self.defer_transport_error(application_key)?;
        let rotation = self.resume_network_key_rotation(device).await;
        self.defer_transport_error(rotation)
    }

    /// Advance the removal of `address`: send the Remove-Device to its
    /// parent, or hand the revocation to the caller.
    async fn resume_removal<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let stored = *live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .ok_or(trust_center::Error::DeviceNotFound)?;
        if !stored.removal_pending {
            return Ok(());
        }
        if self.pending_device_replay_tombstone == Some(address) {
            return Ok(());
        }
        let local_ieee = device.aps().nwk().nib().ieee_address;
        if stored.device.parent_address == local_ieee {
            if device.aps().nwk().known_child_by_ieee(&address).is_some() {
                return Ok(());
            }
            self.pending_device_replay_tombstone = Some(address);
            return Ok(());
        }
        if live_ref(&self.state, self.live).and_then(|state| state.device(&stored.device.parent_address)).is_none() {
            // Its parent was revoked first (removed, or reported gone): no
            // Remove-Device can be addressed to it any more (no short
            // address, no key). Revoke the device locally, as after a
            // submitted Remove-Device, rather than fail every poll (which
            // would stall the Trust Center's deadlines and retries behind
            // this removal).
            if self.pending_device_replay_tombstone.is_none() {
                log::warn!("[TC] Removal without its parent: revoked locally");
                self.pending_device_replay_tombstone = Some(address);
            }
            return Ok(());
        }
        match self.delivery_progress(TrustCenterDeliveryKind::RemoveDevice, address) {
            DeliveryProgress::Busy => Ok(()),
            DeliveryProgress::Submitted => {
                // Revocation is local TC policy, not proof that the child left.
                self.pending_device_replay_tombstone = Some(address);
                Ok(())
            },
            DeliveryProgress::Ready => {
                self.send_remote_remove_device(device, stored.device.parent_address, address).await?;
                self.start_delivery(TrustCenterDeliveryKind::RemoveDevice, address);
                self.checkpoint_live_counters(device)?;
                Ok(())
            },
        }
    }

    /// Transport the staged unique Trust Center link key to `address`.
    async fn resume_trust_center_link_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let stored = *live_ref(&self.state, self.live)
            .and_then(|state| state.device(&address))
            .ok_or(trust_center::Error::DeviceNotFound)?;
        let Some(pending) = stored.pending_link_key else {
            return Ok(());
        };
        if pending.transported {
            return Ok(());
        }
        self.ensure_counter_available(device, address)?;
        let local_ieee = device.aps().nwk().nib().ieee_address;
        // Its own address (stored, or the NWK layer's for a device stored
        // without a location); the stored broadcast only when neither knows
        // one (a record restored from a backup, not heard from yet). The
        // key-load key protects the key either way.
        let destination = self.device_short(device, address).unwrap_or(stored.device.short_address);
        device
            .aps_mut()
            .send_transport_key(destination, &address, 0x04, &pending.key, 0, &local_ieee)
            .await
            .map_err(Error::Aps)?;

        let join_timeout = device.bdb().attributes().trust_center_node_join_timeout;
        self.table.install_generated_trust_center_link_key(address, pending.key, join_timeout)?;
        let state = live_mut(&mut self.state, self.live)?;
        let entry = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        entry.pending_link_key.as_mut().ok_or(trust_center::Error::DeviceNotFound)?.transported = true;
        self.commit()?;
        Ok(())
    }

    /// Advance the oldest rejection of an unadmitted device.
    async fn resume_unknown_removal<M>(&mut self, device: &mut ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let Some(pending) =
            live_ref(&self.state, self.live).and_then(|state| state.pending_unknown_removals().first()).copied()
        else {
            return Ok(());
        };
        if self.pending_device_replay_tombstone.is_some() {
            return Ok(());
        }
        let local_ieee = device.aps().nwk().nib().ieee_address;
        if pending.parent_address == local_ieee {
            if device.aps().nwk().known_child_by_ieee(&pending.device_address).is_some() {
                return Ok(());
            }
            self.pending_device_replay_tombstone = Some(pending.device_address);
            return Ok(());
        }
        if self.table.device(&pending.parent_address).is_none() {
            // A durably revoked parent has no delivery route/key left. The
            // peer stays unadmitted; retire its rejection rather than trying
            // to transmit through a nonexistent TC device record.
            self.pending_device_replay_tombstone = Some(pending.device_address);
            return Ok(());
        }
        match self.delivery_progress(TrustCenterDeliveryKind::RemoveDevice, pending.device_address) {
            DeliveryProgress::Busy => Ok(()),
            DeliveryProgress::Submitted => {
                self.pending_device_replay_tombstone = Some(pending.device_address);
                Ok(())
            },
            DeliveryProgress::Ready => {
                self.send_remote_remove_device(device, pending.parent_address, pending.device_address).await?;
                self.start_delivery(TrustCenterDeliveryKind::RemoveDevice, pending.device_address);
                self.checkpoint_live_counters(device)?;
                Ok(())
            },
        }
    }

    /// Durably forget `address`: its record, key, pending application key,
    /// allowlist entries and deliveries.
    fn revoke<M>(&mut self, device: &mut ZigbeeDevice<M>, address: IeeeAddress) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let cancel_application_delivery = match live_mut(&mut self.state, self.live) {
            Ok(state) => {
                let cancel = state.pending_application_key().is_some_and(|pending| {
                    pending.initiator_address == address || pending.responder_address == address
                });
                if cancel {
                    state.set_pending_application_key(None);
                }
                let mut changed = cancel;
                changed |= state.remove_application_key_requests_for(&address);
                changed |= state.remove(&address);
                changed |= state.remove_unknown_removal(address);
                if changed {
                    self.commit()?;
                }
                cancel
            },
            Err(_not_live) => false,
        };
        if self.pending_delivery.is_some_and(|pending| {
            pending.address == address
                || (pending.kind == TrustCenterDeliveryKind::RemoveDevice
                    && live_ref(&self.state, self.live).is_some_and(|state| {
                        state.pending_unknown_removals().iter().any(|removal| {
                            removal.parent_address == address && removal.device_address == pending.address
                        })
                    }))
                || (cancel_application_delivery
                    && matches!(
                        pending.kind,
                        TrustCenterDeliveryKind::ApplicationKeyInitiator
                            | TrustCenterDeliveryKind::ApplicationKeyResponder
                    ))
        }) {
            self.cancel_delivery();
        }
        self.table.revoke(&address);
        self.initial_key_attempts.retain(|attempt| attempt.address != address);
        device.aps_mut().security_mut().remove_key(&address, ApsKeyType::TrustCenterLinkKey);
        // Its next membership (a new join, through any parent) starts its NWK
        // frame counter again.
        device.aps_mut().nwk_mut().security_mut().clear_frame_counters_for_source(&address);
        Ok(())
    }

    /// Whether an Update-Device is dropped before the Trust Center decides
    /// on it: its parent is not registered ([`Self::accepts_parent`]), or a
    /// denied device is concerned ([`Self::refuses_denied`]). Otherwise a
    /// legacy parent proven to hold the global key keeps it
    /// ([`Self::adopt_global_key_of_legacy_parent`]).
    async fn screens_out<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        indication: &apsme::UpdateDeviceIndication,
    ) -> Result<bool, Error>
    where
        M: MacDriver,
    {
        if !self.accepts_parent(device, indication)? {
            log::warn!("[TC] Ignoring Update-Device from an unregistered parent");
            return Ok(true);
        }
        if self.refuses_denied(device, indication).await? {
            return Ok(true);
        }
        self.adopt_global_key_of_legacy_parent(device, indication)?;
        Ok(false)
    }

    /// Ask the remote parent `parent_address` to remove `device_address`.
    async fn send_remote_remove_device<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        parent_address: IeeeAddress,
        device_address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let local_ieee = device.aps().nwk().nib().ieee_address;
        if parent_address == local_ieee {
            return Err(Error::Policy(trust_center::Error::RequestNotPermitted));
        }
        self.ensure_counter_available(device, parent_address)?;
        let parent_short = self.device_short(device, parent_address)?;
        device.aps_mut().send_remove_device_to(parent_short, &parent_address, &device_address).await.map_err(Error::Aps)
    }

    /// Keep (`Some`) or forget the root key of the `EmberZNet` Trust Center
    /// whose network was restored (`stack_specific.ezsp.hashed_tclk`). It is
    /// persisted with the Trust Center table; devices registered without a
    /// key from then on get their derived key.
    ///
    /// # Errors
    ///
    /// [`Error::NotJoined`] or
    /// [`Error::NotCoordinator`] before initialization, or a
    /// failed journal commit.
    #[cfg(feature = "ncp-capacity")]
    #[inline]
    pub fn set_ezsp_hashed_link_key_root<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        root: Option<AesKey>,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        self.require_initialized_network(device)?;
        let state = live_mut(&mut self.state, self.live)?;
        if state.ezsp_hashed_link_key_root() == root {
            device.aps_mut().security_mut().set_ezsp_hashed_link_key_root(root);
            return Ok(());
        }
        state.set_ezsp_hashed_link_key_root(root);
        self.commit()?;
        device.aps_mut().security_mut().set_ezsp_hashed_link_key_root(root);
        Ok(())
    }

    /// Open or close the host's join window. While it is open, a new device
    /// (an Update-Device "unsecured join") is admitted through any parent,
    /// whether this coordinator permits joining itself or not: an NCP host
    /// (`EmberZNet`'s model) opens joining with a transient link key for the
    /// joiners and asks one router to permit joining ("add devices via this
    /// device"), not necessarily the coordinator. Closed by default: only the
    /// coordinator's own permit opens admission.
    #[inline]
    pub const fn set_join_window(&mut self, open: bool) { self.host_admission.join_window = open; }

    /// Durably move the open rotation to `phase`.
    fn set_network_key_rotation_phase(&mut self, phase: NetworkKeyRotationPhase) -> Result<(), Error> {
        let state = live_mut(&mut self.state, self.live)?;
        let rotation = state.rotation().ok_or(Error::NetworkKeyRotationNotPrepared)?;
        state.set_rotation(Some(NetworkKeyRotation { phase, ..rotation }));
        self.commit()?;
        Ok(())
    }

    /// Let Trust Center (unsecured) rejoins in (`EmberZNet`'s
    /// `ALLOW_UNSECURED_REJOINS`). With an `EmberZNet` hashed link-key root
    /// (`ncp-capacity`), a device this Trust Center never admitted (one of
    /// the restored network) then gets the network key under the link key
    /// that root derives for it, which it holds, through any parent; without
    /// a root such a device is refused as before. A device whose key is known
    /// rejoins under that key either way. Off by default.
    #[inline]
    pub const fn set_unsecured_rejoins(&mut self, allowed: bool) { self.host_admission.unsecured_rejoins = allowed; }

    /// Commit after a counter sync when `changed` (other state changed too)
    /// or a reservation limit moved; otherwise remember that the counters
    /// moved, and commit once they waited
    /// [`COUNTER_CHECKPOINT_INTERVAL_SECS`] (counted by `poll`).
    fn settle_counter_sync(&mut self, sync: CounterSync, changed: bool) -> Result<(), Error> {
        if changed || sync.limits_moved {
            return self.commit();
        }
        if sync.counters_moved {
            let _: &mut u64 = self.counters_dirty_secs.get_or_insert(0);
        }
        if self.counters_dirty_secs.is_some_and(|dirty| dirty >= COUNTER_CHECKPOINT_INTERVAL_SECS) {
            return self.commit();
        }
        Ok(())
    }

    /// Forget the departed devices the table no longer keeps as such (each
    /// commit): one that rejoined (it has a location again), was revoked or
    /// holds another key. The store's marker goes at the owner's next
    /// retirement ([`Self::departed_keys_to_retire`]).
    #[cfg(feature = "ncp-capacity")]
    fn settle_departed_keys(&mut self) {
        let before = self.departed_keys.kept.len();
        let mut kept = mem::take(&mut self.departed_keys.kept);
        kept.retain(|departed| self.holds_departed(departed));
        let gone = kept.len() != before;
        self.departed_keys.kept = kept;
        if gone {
            let departed_keys = &mut self.departed_keys;
            departed_keys.to_commit.retain(|pending| departed_keys.kept.contains(pending));
            departed_keys.retire = true;
        }
    }

    /// A link key [`Self::prepare_rejoin_key`] installed (`installed`) for a
    /// decision that did not admit the device with it leaves the table as the
    /// journal has it.
    #[cfg(feature = "ncp-capacity")]
    fn settle_rejoin_key(
        &mut self,
        installed: bool,
        address: IeeeAddress,
        decided: Result<trust_center::Action, trust_center::Error>,
    ) -> Result<(), Error> {
        let admitted = matches!(
            decided,
            Ok(trust_center::Action::TransportNetworkKey {
                device_address:          _,
                device_short_address:    _,
                link_key:                _,
                parent_address:          _,
                require_link_key_update: _,
            })
        );
        if installed && !admitted {
            self.restore_policy_device_from_state(address)?;
        }
        Ok(())
    }

    /// Durably stage a fresh application link key for the pair.
    fn stage_application_link_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        initiator_address: IeeeAddress,
        responder_address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        if let Some(pending) = state.pending_application_key() {
            if pending.initiator_address != initiator_address || pending.responder_address != responder_address {
                return Err(Error::Policy(trust_center::Error::RequestNotPermitted));
            }
            return Ok(());
        }
        let mut key = [0_u8; 16];
        device.mac_mut().fill_random(&mut key).map_err(|_entropy| Error::EntropyUnavailable)?;
        state.set_pending_application_key(Some(PendingApplicationLinkKey {
            initiator_address,
            responder_address,
            key,
            delivered_to_initiator: false,
            delivered_to_responder: false,
        }));
        self.commit()?;
        self.application_key_since = Some(device.mac().monotonic_micros());
        Ok(())
    }

    /// The entry that refuses `address` as `kind` from now on, for the owner
    /// to commit to the security store
    /// ([`SecurityStateStore::commit_denied_device`]) before
    /// [`Self::complete_denied_device`], and the tombstone it evicts (the
    /// oldest one, when the list is full), which the owner drops from the
    /// store first. Nothing changes here.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for an address that names no single device or this
    /// Trust Center itself; [`Error::DenyListFull`] when every entry is a
    /// blocked device.
    #[inline]
    pub fn stage_denied_device<M>(
        &self,
        device: &ZigbeeDevice<M>,
        address: IeeeAddress,
        kind: DenyKind,
    ) -> Result<(DeniedDevice, Option<IeeeAddress>), Error>
    where
        M: MacDriver,
    {
        if address == [0; 8] || address == [0xFF; 8] || address == device.aps().nwk().nib().ieee_address {
            return Err(Error::Policy(trust_center::Error::InvalidAddress));
        }
        let entries = &self.deny_list.entries;
        let evicted = if entries.iter().any(|entry| entry.address == address) || !entries.is_full() {
            None
        } else {
            let oldest = entries
                .iter()
                .filter(|entry| entry.kind == DenyKind::Removed)
                .min_by_key(|entry| entry.sequence)
                .ok_or(Error::DenyListFull)?;
            Some(oldest.address)
        };
        Ok((DeniedDevice::new(address, kind, self.deny_list.next_sequence), evicted))
    }

    /// Durably mark `address` for removal through `parent_address`,
    /// dropping its other transactions.
    fn stage_removal<M>(
        &mut self,
        _device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        parent_address: IeeeAddress,
        short_address: ShortAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        let pending_application_key = state.pending_application_key();
        let stored = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        stored.device.parent_address = parent_address;
        stored.device.short_address = short_address;
        stored.network_key_pending = false;
        stored.pending_link_key = None;
        stored.confirm_key_pending = None;
        stored.removal_pending = true;
        if state
            .pending_application_key()
            .is_some_and(|pending| pending.initiator_address == address || pending.responder_address == address)
        {
            state.set_pending_application_key(None);
        }
        state.remove_application_key_requests_for(&address);
        self.commit()?;
        let cancel_delivery = self.pending_delivery.is_some_and(|pending| {
            pending.kind != TrustCenterDeliveryKind::RemoveDevice
                && (pending.address == address
                    || pending_application_key.is_some_and(|application| {
                        (application.initiator_address == address || application.responder_address == address)
                            && matches!(
                                pending.kind,
                                TrustCenterDeliveryKind::ApplicationKeyInitiator
                                    | TrustCenterDeliveryKind::ApplicationKeyResponder
                            )
                    }))
        });
        if cancel_delivery {
            self.cancel_delivery();
        }
        Ok(())
    }

    /// Durably stage the unique Trust Center link key `address` asked for
    /// (or re-send the staged one): the key a verified device already holds
    /// (it asked again, e.g. after a lost Confirm-Key: answered with its
    /// current key, never a new one), else the key the `EmberZNet` hashed
    /// link-key root derives for it when the network has one (what an
    /// `EmberZNet` Trust Center in hashed mode hands out: deterministic, so a
    /// backup of the root restores it on any Trust Center), else a random
    /// key.
    fn stage_trust_center_link_key<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let chosen = self.hand_out_link_key(device, address);
        let state = live_mut(&mut self.state, self.live)?;
        let stored = state.device_mut(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        if let Some(pending) = stored.pending_link_key.as_mut() {
            pending.transported = false;
        } else {
            let key = if let Some(key) = chosen {
                key
            } else {
                let mut key = [0_u8; 16];
                device.mac_mut().fill_random(&mut key).map_err(|_entropy| Error::EntropyUnavailable)?;
                key
            };
            let start = stored.outgoing_frame_counter_limit;
            let end = reserve_end(start)?;
            stored.pending_link_key = Some(PendingTrustCenterLinkKey {
                key,
                outgoing_frame_counter: start,
                outgoing_frame_counter_limit: end,
                transported: false,
            });
        }
        self.commit()?;
        Ok(())
    }

    /// Durably record the rejection of an unadmitted `device_address`
    /// through `parent_address`.
    fn stage_unknown_removal<M>(
        &mut self,
        _device: &mut ZigbeeDevice<M>,
        parent_address: IeeeAddress,
        device_address: IeeeAddress,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let state = live_mut(&mut self.state, self.live)?;
        let pending = PendingUnknownRemoval { device_address, parent_address };
        if state.pending_unknown_removals().contains(&pending) {
            return Ok(());
        }
        // Refusals happen before any change. Publish only after the journal
        // commits: a failed commit reloads the durable state, so a later
        // poll never transmits a rejection whose write was lost.
        state.stage_unknown_removal(pending)?;
        self.commit()?;
        if self.pending_delivery.is_some_and(|delivery| {
            delivery.kind == TrustCenterDeliveryKind::RemoveDevice && delivery.address == device_address
        }) {
            // Submission to the old parent cannot complete the new send intent.
            self.cancel_delivery();
        }
        Ok(())
    }

    /// Record the local submission of a delivery.
    const fn start_delivery(&mut self, kind: TrustCenterDeliveryKind, address: IeeeAddress) {
        // R22 security commands use AR=0. This records only local NLDE
        // acceptance, including indirect enqueue, never peer installation.
        // Keep the marker until the journal commits so a failed write does
        // not cause another Confirm-Key request and reset replay state again.
        self.pending_delivery = Some(PendingTrustCenterDelivery { address, kind });
    }

    /// The device store.
    #[inline]
    pub const fn store(&self) -> &S { &self.store }

    /// The device store, mutably.
    #[inline]
    pub const fn store_mut(&mut self) -> &mut S { &mut self.store }

    /// Whether `indication` reports the departure of a device from a parent
    /// or address the device no longer has (a delayed report).
    fn superseded_departure(&self, indication: &apsme::UpdateDeviceIndication) -> bool {
        indication.status == ApsUpdateDeviceStatus::DeviceLeft
            && self.table.device(&indication.device_address).is_some_and(|stored| {
                stored.parent_address != [0; 8]
                    && (stored.parent_address != indication.source_address
                        || stored.short_address != indication.device_short_address)
            })
    }

    /// The Trust Center policy table.
    #[inline]
    pub const fn table(&self) -> &trust_center::Table { &self.table }

    /// Durably store the policy table entry of `address` and install its
    /// key.
    fn upsert_table_device<M>(
        &mut self,
        device: &mut ZigbeeDevice<M>,
        address: IeeeAddress,
        network_key_pending: bool,
    ) -> Result<(), Error>
    where
        M: MacDriver,
    {
        if self.table.device(&address).is_some_and(needs_private_key) {
            // Every path draws the private key before registering; a zero
            // key here would be a known one: drop the entry rather than keep
            // it (fail closed).
            match private_unknown_key(device) {
                Ok(key) => {
                    if let Some(entry) = self.table.device_mut(&address) {
                        entry.link_key = key;
                    }
                },
                Err(error) => {
                    self.table.revoke(&address);
                    return Err(error);
                },
            }
        }
        let table_device = *self.table.device(&address).ok_or(trust_center::Error::DeviceNotFound)?;
        let state = live_mut(&mut self.state, self.live)?;
        if let Some(stored) = state.device_mut(&address) {
            if stored.device.link_key != table_device.link_key {
                // Fallible part first: nothing is changed on an error.
                let start = stored.outgoing_frame_counter_limit;
                let limit = reserve_end(start)?;
                stored.outgoing_frame_counter = start;
                stored.outgoing_frame_counter_limit = limit;
                stored.incoming_frame_counter = 0;
                stored.incoming_frame_counter_valid = false;
                stored.pending_link_key = None;
                stored.confirm_key_pending = None;
            }
            stored.device = table_device;
            stored.network_key_pending |= network_key_pending;
            if network_key_pending {
                stored.is_router = None;
            }
        } else {
            let upserted = state.upsert(PersistentTrustCenterDevice {
                device: table_device,
                outgoing_frame_counter: 0,
                outgoing_frame_counter_limit: APS_COUNTER_RESERVATION,
                incoming_frame_counter: 0,
                incoming_frame_counter_valid: false,
                network_key_pending,
                confirm_key_pending: None,
                removal_pending: false,
                new_network_key_delivered: false,
                is_router: None,
                pending_link_key: None,
            });
            if let Err(error) = upserted {
                // The device is pushed before validation: drop it on a refusal.
                self.discard();
                return Err(error.into());
            }
        }
        if let Err(error) = self.commit() {
            // `commit` reloaded the durable state; realign the policy table
            // (a closed runtime rebuilds it on re-initialization).
            if self.live {
                self.restore_policy_device_from_state(address)?;
            }
            return Err(error);
        }
        if network_key_pending {
            self.initial_key_attempts.retain(|attempt| attempt.address != address);
        }
        self.install_live_key(device, address)
    }

    /// Verify the derived keys registered provisional (a secured or Trust
    /// Center rejoin of a device of a restored network,
    /// [`Self::derive_unknown_ezsp_key`]) that an APS frame from the device
    /// has authenticated since: the live key has a valid incoming counter
    /// only after one did (a new key starts without one). Commits once.
    #[cfg(feature = "ncp-capacity")]
    fn verify_proven_derived_keys<M>(&mut self, device: &ZigbeeDevice<M>) -> Result<(), Error>
    where
        M: MacDriver,
    {
        let security = device.aps().security();
        let mut proven = Vec::<IeeeAddress, MAX_TRUST_CENTER_DEVICES>::new();
        for entry in self.table.devices().filter(|entry| {
            entry.key_origin == trust_center::KeyOrigin::EzspHashed
                && entry.key_attributes == trust_center::KeyAttributes::Provisional
        }) {
            let authenticated = security
                .find_key(&entry.ieee_address, ApsKeyType::TrustCenterLinkKey)
                .is_some_and(|live| live.key == entry.link_key && live.incoming_frame_counter_valid);
            if authenticated && proven.push(entry.ieee_address).is_err() {
                break;
            }
        }
        if proven.is_empty() {
            return Ok(());
        }
        let state = live_mut(&mut self.state, self.live)?;
        for address in &proven {
            if let Some(entry) = self.table.device_mut(address) {
                entry.key_attributes = trust_center::KeyAttributes::Verified;
            }
            if let Some(stored) = state.device_mut(address) {
                stored.device.key_attributes = trust_center::KeyAttributes::Verified;
            }
        }
        self.commit()
    }

    /// [`Self::new`] directly into caller-provided (normally static)
    /// storage: the device table and the persisted state (about 40 KiB
    /// together with `ncp-capacity`) are initialized in place instead of
    /// being built on the stack and moved.
    ///
    /// # Safety
    /// `slot` must point to valid, properly aligned, uninitialized storage for
    /// `Self`.
    #[inline]
    pub unsafe fn write_into(slot: *mut Self, store: S) {
        // Every field is written below; a new field must be added there (the
        // test `write_into_constructs_the_new_runtime_in_place` names them
        // all).
        macro_rules! write_field {
            ($field:ident, $value:expr) => {{
                // SAFETY: the caller guarantees that `slot` is valid and
                // aligned, so is the place of each of its fields.
                let field = unsafe { &raw mut (*slot).$field };
                // SAFETY: `field` is valid and aligned for a write of its type.
                unsafe { field.write($value) }
            }};
        }
        // SAFETY: the caller guarantees that `slot` is valid and aligned, so
        // is the place of its table.
        let table = unsafe { &raw mut (*slot).table };
        // SAFETY: `table` is valid and aligned storage for a table.
        unsafe { trust_center::Table::write_into(table) }
        // SAFETY: the caller guarantees that `slot` is valid and aligned, so
        // is the place of its state.
        let state = unsafe { &raw mut (*slot).state };
        // SAFETY: `state` is valid and aligned storage for a state.
        unsafe { PersistentTrustCenterState::write_into(state, [0; 8]) }
        write_field!(application_key_since, None);
        write_field!(initial_key_attempts, Vec::new());
        write_field!(initialization_pending, false);
        write_field!(last_poll_us, 0);
        write_field!(last_transport_error, None);
        write_field!(counters_dirty_secs, None);
        write_field!(deny_list, DenyList::new());
        #[cfg(feature = "ncp-capacity")]
        write_field!(departed_keys, DepartedKeys::new());
        write_field!(global_key_admissions, Vec::new());
        write_field!(host_admission, HostAdmission { join_window: false, unsecured_rejoins: false });
        write_field!(live, false);
        write_field!(network_key_cooldown_started, None);
        write_field!(network_key_propagation_started, None);
        write_field!(network_key_update_elapsed_secs, 0);
        write_field!(pending_delivery, None);
        write_field!(pending_device_replay_tombstone, None);
        write_field!(residual_us, 0);
        write_field!(store, store);
        #[cfg(feature = "global-aps-counter")]
        write_field!(global_aps_commits, 0);
        #[cfg(feature = "host-passthrough")]
        write_field!(host_events, HostEvents::new());
    }
}

/// Whether `entry` holds the key the restored root derives for it, not yet
/// proven by a frame under it: the APS layer then still tries the default
/// global key for the device.
const fn has_unproven_derived_key(entry: &trust_center::Device) -> bool {
    matches!(entry.key_origin, trust_center::KeyOrigin::EzspHashed)
        && matches!(entry.key_attributes, trust_center::KeyAttributes::Provisional)
}

/// The live state, if any (a field-level borrow, so the other runtime
/// fields stay usable).
const fn live_ref(state: &PersistentTrustCenterState, live: bool) -> Option<&PersistentTrustCenterState> {
    if live { Some(state) } else { None }
}

/// The live state for an in-place mutation, which must end in
/// `TrustCenterRuntime::commit`, or in `TrustCenterRuntime::discard` when
/// an error follows the first change.
const fn live_mut(
    state: &mut PersistentTrustCenterState,
    live: bool,
) -> Result<&mut PersistentTrustCenterState, Error> {
    if live { Ok(state) } else { Err(Error::NotJoined) }
}

/// Copy the live APS counters of every stored device into `state`; what
/// changed.
fn sync_live_counters<M>(state: &mut PersistentTrustCenterState, device: &ZigbeeDevice<M>) -> CounterSync
where
    M: MacDriver,
{
    let mut sync = CounterSync::default();
    for stored in state.devices_mut() {
        let Some(entry) = device.aps().security().find_key(&stored.device.ieee_address, ApsKeyType::TrustCenterLinkKey)
        else {
            continue;
        };
        let outgoing_frame_counter =
            entry.outgoing_frame_counter.min(entry.outgoing_frame_counter_limit.saturating_sub(1));
        if stored.outgoing_frame_counter != outgoing_frame_counter {
            stored.outgoing_frame_counter = outgoing_frame_counter;
            sync.counters_moved = true;
        }
        if stored.outgoing_frame_counter_limit != entry.outgoing_frame_counter_limit {
            stored.outgoing_frame_counter_limit = entry.outgoing_frame_counter_limit;
            sync.limits_moved = true;
        }
        if stored.incoming_frame_counter != entry.incoming_frame_counter {
            stored.incoming_frame_counter = entry.incoming_frame_counter;
            sync.counters_moved = true;
        }
        if stored.incoming_frame_counter_valid != entry.incoming_frame_counter_valid {
            stored.incoming_frame_counter_valid = entry.incoming_frame_counter_valid;
            sync.counters_moved = true;
        }
    }
    sync
}

/// The extended PAN ID of the coordinator's network; an error when
/// `device` is not a joined coordinator.
const fn validate_coordinator<M>(device: &ZigbeeDevice<M>) -> Result<IeeeAddress, Error>
where
    M: MacDriver,
{
    if device.device_type() != DeviceType::Coordinator {
        return Err(Error::NotCoordinator);
    }
    if !device.is_joined() {
        return Err(Error::NotJoined);
    }
    let extended_pan_id = device.aps().nwk().nib().extended_pan_id;
    if extended_pan_id == [0_u8; 8] || extended_pan_id == [0xFF_u8; 8] {
        return Err(Error::NotJoined);
    }
    Ok(extended_pan_id)
}

/// Move every restored per-key counter to a fresh reservation above
/// the durable one.
fn reserve_restored_ranges(state: &mut PersistentTrustCenterState) -> Result<(), Error> {
    for stored in state.devices_mut() {
        let start = stored.outgoing_frame_counter_limit;
        stored.outgoing_frame_counter = start;
        stored.outgoing_frame_counter_limit = reserve_end(start)?;
        if let Some(pending) = stored.pending_link_key.as_mut() {
            let pending_start = pending.outgoing_frame_counter_limit;
            pending.outgoing_frame_counter = pending_start;
            pending.outgoing_frame_counter_limit = reserve_end(pending_start)?;
        }
    }
    Ok(())
}

/// Lowest safe value of the global APS counter: at or above every value any
/// key could have used — the durable global limit, every per-key
/// reservation in the journal and in the live APS key table (the per-key
/// counters before migration), the live global counter, and the NWK limit
/// (the preconfigured global keys used the NWK counter before migration).
#[cfg(feature = "global-aps-counter")]
fn global_aps_start<M>(state: &PersistentTrustCenterState, device: &ZigbeeDevice<M>) -> u32
where
    M: MacDriver,
{
    let mut start = state.global_aps_limit();
    for stored in state.devices() {
        start = start.max(stored.outgoing_frame_counter_limit);
        if let Some(pending) = stored.pending_link_key {
            start = start.max(pending.outgoing_frame_counter_limit);
        }
    }
    for entry in device.aps().security().key_table() {
        start = start.max(entry.outgoing_frame_counter_limit);
    }
    if let Some(live) = device.aps().security().global_outgoing_counter() {
        start = start.max(live.current);
    }
    start.max(device.aps().nwk().nib().outgoing_frame_counter_limit)
}

/// The end of a fresh reservation starting at `start`.
const fn reserve_end(start: u32) -> Result<u32, Error> {
    start.checked_add(APS_COUNTER_RESERVATION).ok_or(Error::CounterExhausted)
}

/// A device that joins or rejoins without the network key (Update-Device
/// "unsecured join" or "Trust Center rejoin") starts its NWK frame counter
/// again (a factory-new or reset device): the floor of its earlier
/// membership would drop its frames as replays, whichever parent it is heard
/// through now, so it goes.
fn forget_earlier_nwk_floor<M>(device: &mut ZigbeeDevice<M>, indication: &apsme::UpdateDeviceIndication)
where
    M: MacDriver,
{
    if matches!(
        indication.status,
        ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin | ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
    ) {
        device.aps_mut().nwk_mut().security_mut().clear_frame_counters_for_source(&indication.device_address);
    }
}

/// Whether `address` sent an NWK frame this coordinator authenticated under
/// the active network key since its admission dropped its replay floors
/// ([`forget_earlier_nwk_floor`]): it holds the network key, even if its
/// announcement was lost. Only a frame heard from the device itself leaves
/// one: NWK security is hop by hop, so one a router relayed carries the
/// router's address and counter, not the device's (such a frame proves the
/// key through its NWK source instead,
/// [`TrustCenterRuntime::note_secured_origin`]).
fn used_network_key<M>(device: &ZigbeeDevice<M>, address: IeeeAddress) -> bool
where
    M: MacDriver,
{
    let security = device.aps().nwk().security();
    security.active_key().is_some_and(|key| security.has_frame_counter_for_key(&address, key.seq_number))
}

/// The verified unique key `address` holds in `table` (a device that asks
/// again for its key gets it again, never a new one).
fn held_link_key(table: &trust_center::Table, address: IeeeAddress) -> Option<[u8; 16]> {
    table
        .device(&address)
        .filter(|entry| {
            entry.link_key_known()
                && entry.key_attributes == trust_center::KeyAttributes::Verified
                && entry.link_key != DEFAULT_TC_LINK_KEY
        })
        .map(|entry| entry.link_key)
}

/// A device with an unknown key still gets an APS entry, under its private
/// key: without one, APS would fall back to the default global key for it
/// in both directions.
const fn needs_private_key(entry: &trust_center::Device) -> bool {
    !entry.link_key_known() && (entry.link_key == [0; 16] || entry.link_key == DEFAULT_TC_LINK_KEY)
}

/// `EVT_DEVICE_AUTHORIZED.link_key_type`: the device was admitted under a
/// key of its own (install code, provisioned, generated, derived), not the
/// default global key.
#[cfg(feature = "host-passthrough")]
const fn holds_unique_link_key(entry: &trust_center::Device) -> bool {
    entry.key_origin != trust_center::KeyOrigin::DefaultGlobal
}

/// A key for a device whose real key is unknown: random, held by nobody
/// else, never exported or transported (`trust_center::KeyOrigin::Unknown`).
fn private_unknown_key<M>(device: &mut ZigbeeDevice<M>) -> Result<[u8; 16], Error>
where
    M: MacDriver,
{
    let mut key = [0_u8; 16];
    device.mac_mut().fill_random(&mut key).map_err(|_entropy| Error::EntropyUnavailable)?;
    if key == [0; 16] || key == DEFAULT_TC_LINK_KEY {
        return Err(Error::EntropyUnavailable);
    }
    Ok(key)
}

/// Whether `entry` holds a key nobody can derive again: generated by this
/// Trust Center, from an install code, or provisioned (never the default
/// global key).
const fn holds_secret_key(entry: &trust_center::Device) -> bool {
    matches!(
        entry.key_origin,
        trust_center::KeyOrigin::GeneratedUnique
            | trust_center::KeyOrigin::InstallCode
            | trust_center::KeyOrigin::ApplicationProvisioned
    ) && entry.link_key != DEFAULT_TC_LINK_KEY
}

/// Install the stored key of a device in the APS key table.
fn install_key<M>(device: &mut ZigbeeDevice<M>, stored: &PersistentTrustCenterDevice) -> Result<(), Error>
where
    M: MacDriver,
{
    let key = if needs_private_key(&stored.device) {
        // A journal entry without its private key (never written by this
        // runtime): a fresh one, for this boot only.
        private_unknown_key(device)?
    } else {
        stored.device.link_key
    };
    let reservation =
        ApsFrameCounterReservation::new(stored.outgoing_frame_counter, stored.outgoing_frame_counter_limit)
            .ok_or(Error::CounterExhausted)?;
    // A live floor of the same key is never lowered: the stored copy may lag
    // behind it (counters are stored coalesced, and a failed commit reloads
    // the journal's older copy).
    let (incoming_frame_counter, incoming_frame_counter_valid) =
        match device.aps().security().find_key(&stored.device.ieee_address, ApsKeyType::TrustCenterLinkKey) {
            Some(live)
                if live.key == key
                    && live.incoming_frame_counter_valid
                    && (!stored.incoming_frame_counter_valid
                        || live.incoming_frame_counter > stored.incoming_frame_counter) =>
            {
                (live.incoming_frame_counter, true)
            },
            _ => (stored.incoming_frame_counter, stored.incoming_frame_counter_valid),
        };
    let entry = ApsLinkKeyEntry::new(
        incoming_frame_counter,
        incoming_frame_counter_valid,
        key,
        ApsKeyType::TrustCenterLinkKey,
        reservation.current(),
        reservation.limit(),
        stored.device.ieee_address,
    )
    .with_global_key_fallback(has_unproven_derived_key(&stored.device));
    device.aps_mut().security_mut().add_key(entry).map_err(|_full| Error::KeyTableFull)
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "global-aps-counter")]
    mod global_aps {
        use super::*;
        use crate::trust_center_store::PersistentTrustCenterDevice;

        fn initialized<S>(store: S, device: &mut ZigbeeDevice<mock::Mac>) -> TrustCenterRuntime<S>
        where
            S: TrustCenterDeviceStore,
        {
            let mut runtime = TrustCenterRuntime::new(store);
            assert_eq!(block_on(runtime.initialize(device)), Ok(()));
            runtime
        }

        fn take(device: &mut ZigbeeDevice<mock::Mac>, count: u32) -> Option<u32> {
            let mut last = 0;
            for _ in 0..count {
                last = device.aps_mut().security_mut().next_global_frame_counter()?;
            }
            Some(last)
        }

        #[test]
        fn fresh_coordinator_reserves_above_the_nwk_limit_before_any_aps_send() {
            let mut device = coordinator();
            let nwk_limit = device.aps().nwk().nib().outgoing_frame_counter_limit;
            // Composed but not initialized: every APS-secured send is refused.
            assert_eq!(device.aps().security().global_outgoing_counter(), None);
            let mut runtime = initialized(RamTrustCenterDeviceStore::new(), &mut device);
            let checkpoint = assert_some!(runtime.global_aps_counter(&device));
            assert_eq!(checkpoint.current, nwk_limit);
            assert_eq!(checkpoint.durable_limit, nwk_limit + APS_COUNTER_RESERVATION);
            assert_eq!(
                assert_some!(assert_ok!(runtime.store_mut().load())).global_aps_limit(),
                checkpoint.durable_limit
            );
        }

        #[test]
        fn restart_resumes_at_the_durable_limit_and_never_reuses_a_value() {
            let (mut device, mut security_store) = coordinator_with_security_store();
            let mut runtime = initialized(RamTrustCenterDeviceStore::new(), &mut device);
            let used = assert_some!(take(&mut device, 10));
            let limit = assert_some!(runtime.global_aps_counter(&device)).durable_limit;
            let saved = assert_some!(assert_ok!(runtime.store_mut().load()));
            drop(runtime);
            let mut store = RamTrustCenterDeviceStore::new();
            assert_ok!(store.store(&saved));

            let mut rebooted = restored_coordinator(&mut security_store);
            runtime = initialized(store, &mut rebooted);
            let checkpoint = assert_some!(runtime.global_aps_counter(&rebooted));
            assert!(checkpoint.current >= limit && checkpoint.current > used);
            assert_eq!(checkpoint.durable_limit, checkpoint.current + APS_COUNTER_RESERVATION);
        }

        #[test]
        fn version_4_state_migrates_above_every_per_key_reservation() {
            let mut device = coordinator();
            let extended_pan_id = device.aps().nwk().nib().extended_pan_id;
            let mut state = PersistentTrustCenterState::new(extended_pan_id);
            assert_ok!(
                state.upsert(PersistentTrustCenterDevice {
                    device: trust_center::Device::new(CHILD_A, [0x5A; 16], trust_center::KeyOrigin::GeneratedUnique)
                        .with_parent_address(TC)
                        .with_short_address(ShortAddress::new(0x1234))
                        .with_key_attributes(trust_center::KeyAttributes::Verified)
                        .with_join_timeout_remaining_secs(0)
                        .with_active(true),
                    outgoing_frame_counter: 0x7_0000,
                    outgoing_frame_counter_limit: 0x7_0400,
                    incoming_frame_counter: 3,
                    incoming_frame_counter_valid: true,
                    pending_link_key: None,
                    network_key_pending: false,
                    confirm_key_pending: None,
                    removal_pending: false,
                    new_network_key_delivered: false,
                    is_router: Some(false),
                })
            );
            assert_eq!(state.global_aps_limit(), 0);
            let mut store = RamTrustCenterDeviceStore::new();
            assert_ok!(store.store(&state));

            let runtime = initialized(store, &mut device);
            let checkpoint = assert_some!(runtime.global_aps_counter(&device));
            // The restore reserved a fresh per-key range above 0x70400; the
            // global counter starts above that too.
            assert!(checkpoint.current >= 0x7_0400 + APS_COUNTER_RESERVATION);
            let next = assert_some!(
                device.aps_mut().security_mut().next_frame_counter(&CHILD_A, ApsKeyType::TrustCenterLinkKey)
            );
            assert_eq!(next, checkpoint.current);
        }

        #[test]
        fn a_failed_reservation_commit_leaves_aps_sends_refused() {
            let mut device = coordinator();
            let mut runtime =
                TrustCenterRuntime::new(FailingStore { fail_next_store: true, ..FailingStore::default() });
            assert!(block_on(runtime.initialize(&mut device)).is_err());
            assert_eq!(device.aps().security().global_outgoing_counter(), None);
            assert_eq!(device.aps_mut().security_mut().next_global_frame_counter(), None);
        }

        #[test]
        fn poll_extends_the_reservation_before_it_runs_out() {
            let mut device = coordinator();
            let mut runtime = initialized(RamTrustCenterDeviceStore::new(), &mut device);
            let first = assert_some!(runtime.global_aps_counter(&device));
            assert_some!(take(&mut device, APS_COUNTER_RESERVATION - GLOBAL_APS_LOW_WATER));
            assert_ok!(block_on(runtime.poll(&mut device)));
            let second = assert_some!(runtime.global_aps_counter(&device));
            assert!(second.durable_limit > first.durable_limit);
            assert_eq!(second.commits, first.commits + 1);
            assert_eq!(second.durable_limit, second.current + APS_COUNTER_RESERVATION);
            // A dropped reservation (leave/clear of the key table) is
            // re-installed from the durable limit, never below it.
            device.aps_mut().security_mut().clear_global_outgoing_counter();
            assert_ok!(block_on(runtime.poll(&mut device)));
            let third = assert_some!(runtime.global_aps_counter(&device));
            assert!(third.current >= second.durable_limit);
        }

        #[test]
        fn host_floors_only_raise_the_counter() {
            let mut device = coordinator();
            let mut runtime = initialized(RamTrustCenterDeviceStore::new(), &mut device);
            let before = assert_some!(runtime.global_aps_counter(&device));
            assert_ok!(runtime.raise_global_aps_floor(&mut device, 5));
            assert_eq!(assert_some!(runtime.global_aps_counter(&device)), before);
            assert_ok!(runtime.raise_global_aps_floor(&mut device, 0x0100_0000));
            let raised = assert_some!(runtime.global_aps_counter(&device));
            assert_eq!(raised.current, 0x0100_0000);
            assert_eq!(raised.durable_limit, 0x0100_0000 + APS_COUNTER_RESERVATION);
        }
    }

    use super::*;
    use crate::{
        security_store::{RamSecurityStateStore, ReplayCounterTombstone},
        trust_center_store::{RamTrustCenterDeviceStore, TrustCenterDeviceStore},
    };
    #[cfg(feature = "ncp-capacity")] use core::array;
    use core::{
        future::Future,
        mem::{self, MaybeUninit},
        pin::pin,
        task::{Context, Poll, Waker},
    };
    use std::thread;
    use zigbee_aps::{
        apsme::{self, ApsRequestKeyType, ApsUpdateDeviceStatus},
        security::{ApsKeyType, DEFAULT_TC_LINK_KEY, derive_verify_key_hash},
    };
    use zigbee_bdb::trust_center;
    use zigbee_mac::{CapabilityInfo, EdValue, PlatformServices as _, mock};
    use zigbee_nwk::frames::ED_TIMEOUT_ENUM_DEFAULT;
    use zigbee_types::ChannelMask;

    const TC: IeeeAddress = [0x10; 8];
    const CHILD_A: IeeeAddress = [0x21; 8];
    const CHILD_B: IeeeAddress = [0x22; 8];

    #[derive(Debug, Default)]
    struct CountingStore {
        inner:  RamTrustCenterDeviceStore,
        stores: usize,
    }

    impl TrustCenterDeviceStore for CountingStore {
        fn clear(&mut self) -> Result<(), trust_center_store::Error> { self.inner.clear() }

        fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
            self.store(state)
        }

        fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
            let mut state = PersistentTrustCenterState::new([0; 8]);
            Ok(self.load_into(&mut state)?.then_some(state))
        }

        fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
            self.inner.load_into(state)
        }

        fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> { Ok(false) }

        fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
            self.stores = self.stores.saturating_add(1);
            self.inner.store(state)
        }

        fn wants_compaction(&self) -> bool { false }
    }

    /// A RAM store whose next store or every load can be made to fail.
    #[derive(Debug, Default)]
    struct FailingStore {
        /// Fail every load, garbling the state.
        fail_loads:      bool,
        /// Fail the next store.
        fail_next_store: bool,
        /// The backing store.
        inner:           RamTrustCenterDeviceStore,
    }

    impl TrustCenterDeviceStore for FailingStore {
        fn clear(&mut self) -> Result<(), trust_center_store::Error> { self.inner.clear() }

        fn compact(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
            self.store(state)
        }

        fn load(&mut self) -> Result<Option<PersistentTrustCenterState>, trust_center_store::Error> {
            let mut state = PersistentTrustCenterState::new([0; 8]);
            Ok(self.load_into(&mut state)?.then_some(state))
        }

        fn load_into(&mut self, state: &mut PersistentTrustCenterState) -> Result<bool, trust_center_store::Error> {
            if self.fail_loads {
                // A reload that fails half way leaves `state` garbled.
                state.reset([0x5A; 8]);
                return Err(trust_center_store::Error::Hardware);
            }
            self.inner.load_into(state)
        }

        fn pre_erase_step(&mut self) -> Result<bool, trust_center_store::Error> { Ok(false) }

        fn store(&mut self, state: &PersistentTrustCenterState) -> Result<(), trust_center_store::Error> {
            if self.fail_next_store {
                self.fail_next_store = false;
                return Err(trust_center_store::Error::Hardware);
            }
            self.inner.store(state)
        }

        fn wants_compaction(&self) -> bool { false }
    }

    fn block_on<F>(future: F) -> F::Output
    where
        F: Future,
    {
        let mut context = Context::from_waker(Waker::noop());
        let mut pinned = pin!(future);
        loop {
            if let Poll::Ready(output) = pinned.as_mut().poll(&mut context) {
                return output;
            }
            thread::yield_now();
        }
    }

    fn coordinator_with_security_store() -> (ZigbeeDevice<mock::Mac>, RamSecurityStateStore) {
        let mut mac = mock::Mac::new(TC);
        mac.add_energy(EdValue::new(11, 80));
        mac.add_energy(EdValue::new(15, 10));
        let mut device = crate::ZigbeeDevice::builder(mac)
            .channels(ChannelMask::new((1_u32 << 11) | (1_u32 << 15)))
            .build_coordinator();
        let mut security_store = RamSecurityStateStore::new();
        assert_eq!(block_on(device.start_or_resume_coordinator_with_security_store(&mut security_store)).err(), None);
        device.bdb_mut().attributes_mut().trust_center_allow_joins = true;
        device.aps_mut().nwk_mut().nib_mut().permit_joining = true;
        device.mac_mut().clear_tx_history();
        (device, security_store)
    }

    fn coordinator() -> ZigbeeDevice<mock::Mac> { coordinator_with_security_store().0 }

    fn restored_coordinator(security_store: &mut RamSecurityStateStore) -> ZigbeeDevice<mock::Mac> {
        let mut device = crate::ZigbeeDevice::builder(mock::Mac::new(TC)).build_coordinator();
        assert_eq!(block_on(device.start_or_resume_coordinator_with_security_store(security_store)).err(), None);
        device.bdb_mut().attributes_mut().trust_center_allow_joins = true;
        device.aps_mut().nwk_mut().nib_mut().permit_joining = true;
        device.mac_mut().clear_tx_history();
        device
    }

    fn begin_rotation<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        security_store: &mut RamSecurityStateStore,
        method: NetworkKeyUpdateMethod,
    ) -> Option<u8>
    where
        S: TrustCenterDeviceStore,
    {
        let target = runtime.prepare_network_key_rotation(device).ok()?;
        assert_eq!(device.refresh_security_state(security_store), Ok(true));
        assert_eq!(runtime.commit_network_key_rotation(device, target, method), Ok(()));
        Some(target)
    }

    fn add_child(device: &mut ZigbeeDevice<mock::Mac>, address: IeeeAddress) -> Option<ShortAddress> {
        device
            .aps_mut()
            .nwk_mut()
            .handle_child_association(
                address,
                CapabilityInfo::new()
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
            .ok()
    }

    /// Re-installs a child at the short address it held before a reboot,
    /// as a restored child table would. Child addresses are stochastic, so a
    /// fresh association after a reboot is not expected to reproduce them.
    fn restore_child_at(device: &mut ZigbeeDevice<mock::Mac>, address: IeeeAddress, short: ShortAddress) {
        assert!(device.aps_mut().nwk_mut().restore_child(address, short, true, true, false, ED_TIMEOUT_ENUM_DEFAULT,));
    }

    fn begin_join<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        address: IeeeAddress,
        short: ShortAddress,
    ) where
        S: TrustCenterDeviceStore,
    {
        assert_ok!(block_on(runtime.handle_indication(
            device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                address,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
            )),
        )));
    }

    fn join<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        address: IeeeAddress,
        short: ShortAddress,
    ) where
        S: TrustCenterDeviceStore,
    {
        begin_join(runtime, device, address, short);
        assert!(device.aps_mut().nwk_mut().authorize_child(short));
        assert_ok!(runtime.handle_device_announce(device, address, short, 0x8C));
        assert_ok!(block_on(runtime.poll(device)));
    }

    /// The durably stored record of `address`.
    fn stored_device<S>(store: &mut S, address: IeeeAddress) -> Option<PersistentTrustCenterDevice>
    where
        S: TrustCenterDeviceStore,
    {
        store.load().ok()??.device(&address).copied()
    }

    fn sleepy_capability() -> u8 {
        CapabilityInfo::new().with_security_capable(true).with_allocate_address(true).to_byte()
    }

    fn add_sleepy_child(device: &mut ZigbeeDevice<mock::Mac>, address: IeeeAddress) -> Option<ShortAddress> {
        device.aps_mut().nwk_mut().handle_child_association(address, sleepy_capability()).ok()
    }

    fn poll_child(device: &mut ZigbeeDevice<mock::Mac>, short: ShortAddress) {
        let pan = device.aps().nwk().nib().pan_id;
        device.mac_mut().enqueue_command_event(zigbee_mac::MacCommandEvent::DataRequest(
            zigbee_mac::MlmeDataRequestIndication::new(
                None,
                false,
                zigbee_types::MacAddress::Short(pan, ShortAddress::COORDINATOR),
                200,
                false,
                zigbee_types::MacAddress::Short(pan, short),
            ),
        ));
        block_on(device.service_parent_commands());
    }

    #[test]
    fn initial_sleepy_key_intent_survives_queue_loss_and_mac_delivery() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        assert!(device.mac().tx_history().is_empty());
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
        assert_ok!(block_on(runtime.poll(&mut device)));
        let saved = assert_some!(assert_ok!(runtime.store_mut().load()));
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&saved));
        let mut rebooted = restored_coordinator(&mut security_store);
        // The child never received the key, so it returns by an unsecured
        // rejoin that keeps its address (child addresses are stochastic).
        assert_eq!(
            rebooted.aps_mut().nwk_mut().handle_child_rejoin(short, CHILD_A, sleepy_capability(), false),
            Ok(short)
        );
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert!(rebooted.mac().tx_history().is_empty());

        poll_child(&mut rebooted, short);
        assert_eq!(rebooted.mac().tx_history().len(), 1);
        assert!(assert_some!(rebooted.mac().tx_history().first()).indirect);
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert!(
            assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending,
            "even MAC delivery is not proof of key installation"
        );
        poll_child(&mut rebooted, short);
        assert_eq!(rebooted.mac().tx_history().len(), 1, "ordinary polls do not multiply retries");
        block_on(rebooted.mac_mut().delay_micros(INITIAL_NETWORK_KEY_RETRY_US));
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        poll_child(&mut rebooted, short);
        assert_eq!(rebooted.mac().tx_history().len(), 2, "lost delivery is retried after a bounded interval");

        assert!(rebooted.aps_mut().nwk_mut().authorize_child(short));
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).network_key_pending);
        assert_ok!(runtime.handle_device_announce(&rebooted, CHILD_A, short, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
    }

    #[test]
    fn initial_key_intent_creation_failure_never_sends_or_admits() {
        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_A,
                    short,
                    TC,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
                )),
            )),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        block_on(device.mac_mut().delay_micros(1_000_000));
        assert_ok!(block_on(runtime.poll(&mut device)));
        poll_child(&mut device, short);
        assert!(device.mac().tx_history().is_empty());
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(assert_some!(runtime.live_state()).device(&CHILD_A).is_none());
        assert!(assert_some!(assert_ok!(runtime.store_mut().load())).device(&CHILD_A).is_none());
        assert!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey).is_none());
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        poll_child(&mut device, short);
        assert_eq!(device.mac().tx_history().len(), 1);
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
    }

    #[test]
    fn a_failed_commit_whose_reload_fails_closes_until_reinitialized() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        poll_child(&mut device, short);
        assert!(device.aps_mut().nwk_mut().authorize_child(short));
        runtime.store_mut().fail_next_store = true;
        runtime.store_mut().fail_loads = true;
        assert_eq!(
            runtime.handle_device_announce(&device, CHILD_A, short, 0x80),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        // The mutated live state could not be re-synchronised: the runtime
        // refuses everything instead of running ahead of flash.
        assert!(!runtime.is_initialized());
        assert!(runtime.live_state().is_none());
        assert_eq!(runtime.handle_device_announce(&device, CHILD_A, short, 0x80), Err(Error::NotJoined));
        // Re-initialization restores the durable (pre-failure) intent.
        runtime.store_mut().fail_loads = false;
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        assert!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).network_key_pending);
    }

    #[test]
    fn write_into_constructs_the_new_runtime_in_place() {
        let mut storage = MaybeUninit::<TrustCenterRuntime<RamTrustCenterDeviceStore>>::uninit();
        let slot = storage.as_mut_ptr();
        // Poison: nothing may be read before it is written.
        // SAFETY: `slot` is valid for writes of one runtime.
        unsafe { slot.write_bytes(0xA5, 1) }
        // SAFETY: `slot` is valid, aligned storage for one runtime.
        unsafe { TrustCenterRuntime::write_into(slot, RamTrustCenterDeviceStore::new()) }
        // SAFETY: `write_into` initialized every field.
        let runtime = unsafe { storage.assume_init_mut() };
        // `write_into` writes every field: a new one must be written there too.
        let &mut TrustCenterRuntime {
            application_key_since: _,
            counters_dirty_secs: _,
            deny_list: _,
            #[cfg(feature = "ncp-capacity")]
                departed_keys: _,
            #[cfg(feature = "global-aps-counter")]
                global_aps_commits: _,
            global_key_admissions: _,
            host_admission: _,
            #[cfg(feature = "host-passthrough")]
                host_events: _,
            initial_key_attempts: _,
            initialization_pending: _,
            last_poll_us: _,
            last_transport_error: _,
            live: _,
            network_key_cooldown_started: _,
            network_key_propagation_started: _,
            network_key_update_elapsed_secs: _,
            pending_delivery: _,
            pending_device_replay_tombstone: _,
            residual_us: _,
            state: _,
            store: _,
            table: _,
        } = runtime;
        assert!(!runtime.is_initialized());
        assert!(runtime.live_state().is_none());
        assert_eq!(runtime.table().devices().count(), 0);
        assert!(!runtime.has_pending_transactions());
        assert_eq!(runtime.last_transport_error(), None);
        assert_eq!(runtime.pending_device_replay_tombstone(), None);
        assert_eq!(runtime.state, PersistentTrustCenterState::new([0; 8]));
        let mut device = coordinator();
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert!(runtime.is_initialized());
        // SAFETY: `storage` is initialized and `runtime` is not used again.
        unsafe { storage.assume_init_drop() }
    }

    #[test]
    fn initial_key_completion_failure_keeps_live_and_durable_intent() {
        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        poll_child(&mut device, short);
        assert!(device.aps_mut().nwk_mut().authorize_child(short));
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            runtime.handle_device_announce(&device, CHILD_A, short, 0x80),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).network_key_pending);
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
        assert_ok!(runtime.handle_device_announce(&device, CHILD_A, short, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
    }

    #[test]
    fn new_initial_key_intent_does_not_complete_from_restored_authorization() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short);
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        assert!(device.aps().nwk().child_is_authorized(&CHILD_A));
        assert!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).network_key_pending);
        let store = mem::take(runtime.store_mut());

        let mut rebooted = restored_coordinator(&mut security_store);
        assert!(rebooted.aps_mut().nwk_mut().restore_child(CHILD_A, short, true, true, false, 8));
        runtime = TrustCenterRuntime::new(store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
        assert_ok!(runtime.handle_device_announce(&rebooted, CHILD_A, short, 0x8C));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);
    }

    #[test]
    fn device_announce_completion_is_atomic_and_does_not_admit_unknown_peers() {
        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        runtime.store_mut().fail_next_store = true;
        assert_ok!(runtime.handle_device_announce(&device, CHILD_B, ShortAddress::new(0x1234), 0x8E));
        assert!(runtime.store().fail_next_store);
        assert!(assert_some!(runtime.live_state()).device(&CHILD_B).is_none());
        assert_eq!(
            runtime.handle_device_announce(&device, CHILD_A, short, 0x8E),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        let live = assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A));
        assert!(live.network_key_pending);
        assert_eq!(live.is_router, None);
        let durable = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(assert_some!(durable.device(&CHILD_A)).network_key_pending);
        assert_eq!(assert_some!(durable.device(&CHILD_A)).is_router, None);
        assert_ok!(runtime.handle_device_announce(&device, CHILD_A, short, 0x8E));
        let announced = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(!assert_some!(announced.device(&CHILD_A)).network_key_pending);
        assert_eq!(assert_some!(announced.device(&CHILD_A)).is_router, Some(true));
    }

    #[test]
    fn remote_initial_key_waits_for_child_evidence_not_tunnel_delivery() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let child = ShortAddress::new(0x3344);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_B,
                child,
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
            )),
        )));
        assert_eq!(device.mac().tx_history().len(), 1);
        let snapshot = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(assert_some!(snapshot.device(&CHILD_B)).network_key_pending);

        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&snapshot));
        let mut rebooted = restored_coordinator(&mut security_store);
        restore_child_at(&mut rebooted, CHILD_A, parent);
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert_eq!(rebooted.mac().tx_history().len(), 1, "reboot resends the tunnel");
        assert_ok!(runtime.handle_device_announce(&rebooted, CHILD_B, parent, 0x80));
        assert!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_B)).network_key_pending);
        assert_ok!(runtime.handle_device_announce(&rebooted, CHILD_B, child, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending);
    }

    fn complete_pending_submission<S>(runtime: &mut TrustCenterRuntime<S>, device: &mut ZigbeeDevice<mock::Mac>)
    where
        S: TrustCenterDeviceStore,
    {
        assert!(runtime.pending_delivery.is_some());
        assert_ok!(block_on(runtime.poll(device)));
        assert_security_commands_do_not_request_ack(device);
    }

    /// Run the Trust Center for `secs` seconds of radio time, one poll per
    /// second.
    fn run_seconds<S>(runtime: &mut TrustCenterRuntime<S>, device: &mut ZigbeeDevice<mock::Mac>, secs: u32)
    where
        S: TrustCenterDeviceStore,
    {
        for _ in 0..secs {
            block_on(device.mac_mut().delay_micros(1_000_000));
            assert_ok!(block_on(runtime.poll(device)));
        }
    }

    fn lenient(device: &mut ZigbeeDevice<mock::Mac>) {
        device.bdb_mut().attributes_mut().trust_center_require_key_exchange = false;
    }

    /// `CHILD_B` joins through the router `CHILD_A` (Update-Device, then
    /// the tunnelled network key) and announces itself; returns its
    /// address. `CHILD_A` must already be admitted.
    fn join_through_router<S>(runtime: &mut TrustCenterRuntime<S>, device: &mut ZigbeeDevice<mock::Mac>) -> ShortAddress
    where
        S: TrustCenterDeviceStore,
    {
        let child = ShortAddress::new(0x23D9);
        device.mac_mut().clear_tx_history();
        assert_eq!(
            block_on(runtime.handle_indication(
                device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_B,
                    child,
                    CHILD_A,
                    ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
                )),
            )),
            Ok(())
        );
        assert_eq!(device.mac().tx_history().len(), 1, "the tunnelled key");
        assert_eq!(runtime.handle_device_announce(device, CHILD_B, child, 0x80), Ok(()));
        device.mac_mut().clear_tx_history();
        child
    }

    /// `address` is admitted at `(parent, short)` on the default global key,
    /// with no exchange running, in the table, the APS key table and the
    /// journal alike.
    fn assert_admitted_on_the_global_key<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &ZigbeeDevice<mock::Mac>,
        address: IeeeAddress,
        (parent, short): (IeeeAddress, ShortAddress),
    ) where
        S: TrustCenterDeviceStore,
    {
        let entry = *assert_some!(runtime.table().device(&address), "still admitted");
        assert_eq!(
            (
                entry.parent_address,
                entry.short_address,
                entry.link_key,
                entry.key_origin,
                entry.key_attributes,
                entry.join_timeout_remaining_secs,
            ),
            (
                parent,
                short,
                DEFAULT_TC_LINK_KEY,
                trust_center::KeyOrigin::DefaultGlobal,
                trust_center::KeyAttributes::Provisional,
                0,
            )
        );
        assert!(!runtime.table().has_pending_link_key_for(&address));
        // APS secures what it sends to the device (a Transport-Key on a
        // Trust Center rejoin) with the global key the device holds.
        assert_eq!(
            assert_some!(device.aps().security().find_key(&address, ApsKeyType::TrustCenterLinkKey)).key,
            DEFAULT_TC_LINK_KEY
        );
        let persisted = assert_some!(assert_ok!(runtime.store_mut().load()));
        let stored = assert_some!(persisted.device(&address), "journaled");
        assert_eq!(stored.device, entry);
        assert!(stored.pending_link_key.is_none());
        assert!(!stored.network_key_pending);
        assert!(!stored.removal_pending);
    }

    /// The field failure (a SONOFF SNZB-01 on Z-Stack HA 1.2 behind a Tuya
    /// router): a legacy device never requests a key. With
    /// `bdbTrustCenterRequireKeyExchange` FALSE it stays admitted on the
    /// global key past `bdbTrustCenterNodeJoinTimeout`, no Remove-Device
    /// goes to its parent, and it survives a coordinator reboot.
    #[test]
    fn a_legacy_device_behind_a_router_stays_admitted_without_a_key_exchange() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        let child = join_through_router(&mut runtime, &mut device);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}

        run_seconds(&mut runtime, &mut device, 40);
        assert!(device.mac().tx_history().is_empty(), "no Remove-Device to the parent");
        #[cfg(feature = "host-passthrough")]
        assert_eq!(runtime.take_host_event(), None, "not removed");
        assert_admitted_on_the_global_key(&mut runtime, &device, CHILD_B, (CHILD_A, child));

        // A coordinator reboot restores it as it was.
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&assert_some!(assert_ok!(runtime.store_mut().load()))));
        let mut rebooted = restored_coordinator(&mut security_store);
        lenient(&mut rebooted);
        restore_child_at(&mut rebooted, CHILD_A, parent);
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut rebooted, &mut security_store)));
        run_seconds(&mut runtime, &mut rebooted, 40);
        assert!(rebooted.mac().tx_history().is_empty());
        assert_admitted_on_the_global_key(&mut runtime, &rebooted, CHILD_B, (CHILD_A, child));

        // Having missed a network-key switch it Trust-Center-rejoins: it is
        // admitted again and gets the network key (under the global key).
        assert_ok!(block_on(runtime.handle_indication(
            &mut rebooted,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_B,
                child,
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
            )),
        )));
        assert_eq!(rebooted.mac().tx_history().len(), 1, "the tunnelled key");
        assert_ok!(runtime.handle_device_announce(&rebooted, CHILD_B, child, 0x80));
        rebooted.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut rebooted, 20);
        assert!(rebooted.mac().tx_history().is_empty());
        assert_admitted_on_the_global_key(&mut runtime, &rebooted, CHILD_B, (CHILD_A, child));
    }

    /// `CHILD_B` reports itself through the router `CHILD_A` (`status`) at
    /// `child` without announcing itself afterwards.
    fn report_through_router<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        child: ShortAddress,
        status: ApsUpdateDeviceStatus,
    ) where
        S: TrustCenterDeviceStore,
    {
        assert_ok!(block_on(runtime.handle_indication(
            device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_B, child, CHILD_A, status
            )),
        )));
    }

    /// A new admission that never uses the network key (a wrong
    /// install-code key, a device that went away) gets three transports (0,
    /// 5 and 10 s), then the Trust Center removes it (Remove-Device to its
    /// parent, the host told) instead of tunnelling the key every 5 s for
    /// good, also without a required link-key exchange.
    #[test]
    fn an_unproven_new_admission_is_removed_after_three_key_transports() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        let child = ShortAddress::new(0x23D9);
        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        assert_eq!(device.mac().tx_history().len(), 1, "the first tunnelled key");
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}

        run_seconds(&mut runtime, &mut device, 14);
        assert_eq!(device.mac().tx_history().len(), 3, "retried at 5 and 10 s");
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending);
        #[cfg(feature = "host-passthrough")]
        assert_eq!(runtime.take_host_event(), None, "not removed yet");

        run_seconds(&mut runtime, &mut device, 1);
        assert_eq!(device.mac().tx_history().len(), 4, "the Remove-Device to the parent");
        #[cfg(feature = "host-passthrough")]
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Removed {
                device_address: CHILD_B,
                short_address:  child,
                parent_address: CHILD_A,
            })
        );
        run_seconds(&mut runtime, &mut device, 30);
        assert_eq!(device.mac().tx_history().len(), 4, "no key is sent any more");
        assert!(
            stored_device(runtime.store_mut(), CHILD_B).is_none_or(|stored| !stored.network_key_pending),
            "the delivery ended"
        );
    }

    /// A new admission that joins again while it has not used the key
    /// (it gave up waiting and retries) keeps its count: the re-join gets
    /// the key at once while transports remain, and is removed once the
    /// three are spent, rather than starting over.
    #[test]
    fn a_rejoin_of_an_unproven_admission_keeps_its_count() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        device.mac_mut().clear_tx_history();
        let child = ShortAddress::new(0x23D9);
        let unsecured = ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin;
        report_through_router(&mut runtime, &mut device, child, unsecured);
        run_seconds(&mut runtime, &mut device, 2);
        report_through_router(&mut runtime, &mut device, child, unsecured);
        assert_eq!(device.mac().tx_history().len(), 2, "the re-join gets the key at once");
        run_seconds(&mut runtime, &mut device, 6);
        assert_eq!(device.mac().tx_history().len(), 3, "the third transport, 5 s after the second");
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        report_through_router(&mut runtime, &mut device, child, unsecured);
        assert_eq!(device.mac().tx_history().len(), 4, "spent: the Remove-Device, not a fourth key");
        #[cfg(feature = "host-passthrough")]
        {
            let removed = TrustCenterHostEvent::Removed {
                device_address: CHILD_B,
                short_address:  child,
                parent_address: CHILD_A,
            };
            let mut told = false;
            while let Some(event) = runtime.take_host_event() {
                told |= event == removed;
            }
            assert!(told, "the host is told");
        };
        run_seconds(&mut runtime, &mut device, 20);
        assert_eq!(device.mac().tx_history().len(), 4);
    }

    /// A device the Trust Center already knew is never removed for an
    /// unproven network key: a member's Trust Center rejoin keeps being sent
    /// the key (5 s apart) and stays admitted.
    #[test]
    fn a_known_device_is_never_removed_for_an_unproven_network_key() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        let child = join_through_router(&mut runtime, &mut device);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}

        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin);
        assert_sent_the_key_for_good(&mut runtime, &mut device);
    }

    /// `CHILD_B`, just reported through `CHILD_A` and sent the key once,
    /// keeps being sent it 5 s apart for 40 s, is not removed (no
    /// Remove-Device, the host is not told) and stays admitted.
    fn assert_sent_the_key_for_good<S>(runtime: &mut TrustCenterRuntime<S>, device: &mut ZigbeeDevice<mock::Mac>)
    where
        S: TrustCenterDeviceStore,
    {
        assert_eq!(device.mac().tx_history().len(), 1, "the tunnelled key");
        run_seconds(runtime, device, 40);
        assert_eq!(device.mac().tx_history().len(), 9, "the key at 0, 5, ..., 40 s: no Remove-Device");
        #[cfg(feature = "host-passthrough")]
        assert_no_removal_told(runtime);
        let stored = assert_some!(stored_device(runtime.store_mut(), CHILD_B));
        assert!(stored.network_key_pending && !stored.removal_pending);
        assert!(runtime.table().device(&CHILD_B).is_some());
    }

    /// A Trust Center rejoin of a device without a record (a legacy device
    /// on the global key, admitted by the rejoin policy) is no new
    /// association: its key is not bounded, it is never removed.
    #[test]
    fn a_trust_center_rejoin_without_a_record_is_never_removed() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        device.bdb_mut().attributes_mut().trust_center_allow_rejoins = true;
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        let child = ShortAddress::new(0x23D9);
        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin);
        assert_sent_the_key_for_good(&mut runtime, &mut device);
    }

    /// The review's case: a device of a network restored from an
    /// `EmberZNet` stick (hashed link-key root, no record of its own)
    /// Trust-Center-rejoins through a router with joining closed and the
    /// host's consent; its announcement does not arrive. It gets the key
    /// under the key the root derives for it, again and again, and is never
    /// removed: it is a member, not a new association.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_restored_devices_trust_center_rejoin_is_never_removed() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some([0x3C; 16])));
        runtime.set_unsecured_rejoins(true);
        device.bdb_mut().attributes_mut().trust_center_allow_joins = false;
        device.aps_mut().nwk_mut().nib_mut().permit_joining = false;
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        let child = ShortAddress::new(0x23D9);
        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin);
        assert_eq!(
            assert_some!(runtime.table().device(&CHILD_B)).key_origin,
            trust_center::KeyOrigin::EzspHashed,
            "admitted under the derived key"
        );
        assert_sent_the_key_for_good(&mut runtime, &mut device);
    }

    /// A new admission whose announcement was lost but which sent a frame
    /// the coordinator authenticated under the network key (a replay floor
    /// of its own: it holds the key) is not removed once its three
    /// transports are spent, nor sent the key again.
    #[test]
    fn a_new_admission_that_used_the_network_key_is_not_removed() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        let child = ShortAddress::new(0x23D9);
        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        run_seconds(&mut runtime, &mut device, 7);
        assert!(device.aps_mut().nwk_mut().security_mut().commit_frame_counter(&CHILD_B, 1), "an authenticated frame");
        device.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut device, 3);
        assert_eq!(device.mac().tx_history().len(), 1, "the third transport, at 10 s");
        device.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut device, 30);
        assert!(device.mac().tx_history().is_empty(), "spent at 15 s: neither a key nor a Remove-Device");
        #[cfg(feature = "host-passthrough")]
        assert_no_removal_told(&mut runtime);
        let stored = assert_some!(stored_device(runtime.store_mut(), CHILD_B));
        assert!(stored.network_key_pending && !stored.removal_pending);
        assert_ok!(runtime.handle_device_announce(&device, CHILD_B, child, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending, "announced");
    }

    /// `CHILD_B`, a new admission behind the router `CHILD_A` at `child`,
    /// reported and sent the key once; the transmissions are cleared.
    fn admit_behind_router<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        child: ShortAddress,
    ) where
        S: TrustCenterDeviceStore,
    {
        let parent = assert_some!(add_child(device, CHILD_A));
        assert_ok!(block_on(runtime.initialize(device)));
        join(runtime, device, CHILD_A, parent);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        report_through_router(runtime, device, child, ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        assert_eq!(device.mac().tx_history().len(), 1, "the first tunnelled key");
        device.mac_mut().clear_tx_history();
    }

    /// `CHILD_B`'s new admission, unproven, is removed at 15 s: the
    /// transports at 5 and 10 s, then the Remove-Device to its parent.
    fn assert_removed_at_15_s<S>(runtime: &mut TrustCenterRuntime<S>, device: &mut ZigbeeDevice<mock::Mac>, from: u32)
    where
        S: TrustCenterDeviceStore,
    {
        run_seconds(runtime, device, 15_u32.saturating_sub(from));
        assert_eq!(device.mac().tx_history().len(), 3, "the keys at 5 and 10 s, the Remove-Device at 15 s");
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).removal_pending, "removed");
    }

    /// The owner's case: a new admission behind a router whose
    /// announcement was lost and which the coordinator hears only through
    /// that router (NWK security is hop by hop: no replay floor of its own).
    /// Its application traffic, NWK-secured under the network key, arrives
    /// relayed with its short address as the NWK source (as a Route Record
    /// or a Request-Key would): it holds the key. It is sent the key no more
    /// and is not removed; its announcement closes the intent later.
    #[test]
    fn a_new_admission_whose_relayed_frames_arrive_is_kept() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        let child = ShortAddress::new(0x23D9);
        admit_behind_router(&mut runtime, &mut device, child);
        run_seconds(&mut runtime, &mut device, 7);
        assert_eq!(device.mac().tx_history().len(), 1, "the second transport, at 5 s");
        assert!(!used_network_key(&device, CHILD_B), "no frame heard from the device itself");

        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        device.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut device, 40);
        assert!(device.mac().tx_history().is_empty(), "neither a key nor a Remove-Device");
        #[cfg(feature = "host-passthrough")]
        assert_no_removal_told(&mut runtime);
        let stored = assert_some!(stored_device(runtime.store_mut(), CHILD_B));
        assert!(stored.network_key_pending && !stored.removal_pending, "admitted, the intent open");
        assert!(runtime.table().device(&CHILD_B).is_some());

        assert_ok!(runtime.handle_device_announce(&device, CHILD_B, child, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending, "announced");
    }

    /// A relayed frame proves the key of the device it names, and only
    /// that: one from another short address, one whose extended source names
    /// another device, one sent before the admission and one from a short
    /// address the coordinator maps to another device leave the new admission
    /// unproven, and it is removed at 15 s.
    #[test]
    fn relayed_frames_of_another_source_do_not_prove_a_new_admission() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        let child = ShortAddress::new(0x23D9);
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        admit_behind_router(&mut runtime, &mut device, child);
        runtime.note_secured_origin(&device, SecuredOrigin::new(ShortAddress::new(0x23DA), None, true));
        runtime.note_secured_origin(&device, SecuredOrigin::new(ShortAddress::new(0x23DA), Some(CHILD_B), true));
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, Some([0x99; 8]), true));
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, Some(CHILD_A), false));
        assert_removed_at_15_s(&mut runtime, &mut device, 0);
    }

    /// The extended source of a relayed frame names its originator: the
    /// device's own proves its key; a short address the coordinator now maps
    /// to another device (a conflict) proves nothing without one.
    #[test]
    fn an_extended_source_names_the_device_a_relayed_frame_proves() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        let child = ShortAddress::new(0x23D9);
        admit_behind_router(&mut runtime, &mut device, child);
        let parent = assert_some!(device.aps().nwk().find_short_by_ieee(&CHILD_A));
        device.aps_mut().nwk_mut().note_device_joined_through(child, [0x99; 8], parent);
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        run_seconds(&mut runtime, &mut device, 6);
        assert_eq!(device.mac().tx_history().len(), 1, "unproven: the second transport, at 5 s");

        runtime.note_secured_origin(&device, SecuredOrigin::new(child, Some(CHILD_B), true));
        device.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut device, 30);
        assert!(device.mac().tx_history().is_empty(), "proved by its extended source: no key, no removal");
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_B)).removal_pending);
    }

    /// A proved new admission that associates again (a factory reset: it
    /// lost the key) starts over: the key at once, three transports, and
    /// removed at 15 s if it does not prove the key again.
    #[test]
    fn a_proved_admission_that_associates_again_starts_over() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        let child = ShortAddress::new(0x23D9);
        admit_behind_router(&mut runtime, &mut device, child);
        run_seconds(&mut runtime, &mut device, 12);
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        run_seconds(&mut runtime, &mut device, 10);
        device.mac_mut().clear_tx_history();

        report_through_router(&mut runtime, &mut device, child, ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin);
        assert_eq!(device.mac().tx_history().len(), 1, "the key at once");
        device.mac_mut().clear_tx_history();
        assert_removed_at_15_s(&mut runtime, &mut device, 0);
    }

    /// A proved device whose intent stays open (it never announced
    /// itself) is sent the key again after a reboot, without a bound: the
    /// proof was in RAM. Its next relayed frame proves the key again, and
    /// the transports stop, as they did before the reboot.
    #[test]
    fn a_relayed_frame_after_a_reboot_stops_the_resumed_transports() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        let child = ShortAddress::new(0x23D9);
        admit_behind_router(&mut runtime, &mut device, child);
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        run_seconds(&mut runtime, &mut device, 20);
        assert!(device.mac().tx_history().is_empty(), "proved: no transport");

        let store = mem::take(runtime.store_mut());
        runtime = TrustCenterRuntime::new(store);
        assert_ok!(block_on(runtime.initialize(&mut device)));
        run_seconds(&mut runtime, &mut device, 1);
        assert_eq!(device.mac().tx_history().len(), 1, "the open intent resumes: the key once");
        runtime.note_secured_origin(&device, SecuredOrigin::new(child, None, true));
        device.mac_mut().clear_tx_history();
        run_seconds(&mut runtime, &mut device, 60);
        assert!(device.mac().tx_history().is_empty(), "proved again: no more transports");
        let stored = assert_some!(stored_device(runtime.store_mut(), CHILD_B));
        assert!(stored.network_key_pending && !stored.removal_pending, "the intent stays open");
        assert_ok!(runtime.handle_device_announce(&device, CHILD_B, child, 0x80));
        assert!(!assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending, "announced");
    }

    /// The host was told of no removal.
    #[cfg(feature = "host-passthrough")]
    fn assert_no_removal_told<S>(runtime: &mut TrustCenterRuntime<S>) {
        while let Some(event) = runtime.take_host_event() {
            assert!(
                !matches!(event, TrustCenterHostEvent::Removed {
                    device_address: _,
                    short_address:  _,
                    parent_address: _,
                }),
                "{event:?}"
            );
        }
    }

    /// The field capture: the host's first unicast to a device that just
    /// joined behind a router went out as a Route Request, which the parent
    /// may not answer while its child is unauthenticated (R22 §4.6.3.2.1).
    /// The parent's Update-Device now routes the device through that parent
    /// (where the network key was tunnelled), with its identity recorded;
    /// the parent's "device left" drops the route.
    #[test]
    fn a_device_behind_a_router_is_routed_through_the_reporting_parent() {
        let (mut device, _) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_ok!(
            device.aps_mut().nwk_mut().handle_child_association(
                CHILD_A,
                CapabilityInfo::new()
                    .with_device_type_ffd(true)
                    .with_mains_powered(true)
                    .with_rx_on_when_idle(true)
                    .with_security_capable(true)
                    .with_allocate_address(true)
                    .to_byte(),
            )
        );
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        let next_hop = |node: &ZigbeeDevice<mock::Mac>, short| node.aps().nwk().routing_table().next_hop(short);

        let child = join_through_router(&mut runtime, &mut device);
        assert_eq!(next_hop(&device, child), Some(parent));
        assert_eq!(device.aps().nwk().find_ieee_by_short(child), Some(CHILD_B));

        let report = |status| {
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(CHILD_B, child, CHILD_A, status))
        };
        assert_ok!(block_on(runtime.handle_indication(&mut device, report(ApsUpdateDeviceStatus::DeviceLeft))));
        assert_eq!(next_hop(&device, child), None, "gone: no route");

        // Its secured rejoin through the same parent routes it again.
        assert_ok!(block_on(
            runtime.handle_indication(&mut device, report(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))
        ));
        assert_eq!(next_hop(&device, child), Some(parent));
    }

    /// The BDB default (`bdbTrustCenterRequireKeyExchange` TRUE) is
    /// unchanged: the same device is removed through its parent.
    #[test]
    fn the_bdb_default_still_removes_a_device_that_skips_the_exchange() {
        let (mut device, _) = coordinator_with_security_store();
        assert!(device.bdb().attributes().trust_center_require_key_exchange);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        // The parent completes its own exchange.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let key = assert_some!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).pending_link_key).key;
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&key),
                0x04,
                CHILD_A
            )),
        )));
        assert_ok!(block_on(runtime.poll(&mut device)));
        complete_pending_submission(&mut runtime, &mut device);
        join_through_router(&mut runtime, &mut device);
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}

        run_seconds(&mut runtime, &mut device, 20);
        assert_eq!(device.mac().tx_history().len(), 1, "Remove-Device");
        assert!(runtime.table().device(&CHILD_B).is_none());
        #[cfg(feature = "host-passthrough")]
        assert!(matches!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Removed { device_address: CHILD_B, parent_address: CHILD_A, short_address: _ })
        ));
    }

    /// Without a required exchange an R21 device still gets and verifies a
    /// unique key, exactly as before.
    #[test]
    fn an_r21_device_still_completes_the_exchange_when_it_is_optional() {
        let mut device = coordinator();
        lenient(&mut device);
        let short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short);
        #[cfg(feature = "host-passthrough")]
        assert!(matches!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Joined {
                admitted:       true,
                device_address: _,
                parent_address: _,
                short_address:  _,
                status:         _,
            })
        ));
        // Its announcement proves it holds the network key.
        #[cfg(feature = "host-passthrough")]
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Authorized {
                device_address:  CHILD_A,
                short_address:   short,
                result:          0,
                unique_link_key: false,
            })
        );
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let pending = assert_some!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).pending_link_key);
        assert!(pending.transported);
        assert_ne!(pending.key, DEFAULT_TC_LINK_KEY);
        // The exchange has its deadline.
        assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).join_timeout_remaining_secs, 15);
        run_seconds(&mut runtime, &mut device, 5);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&pending.key),
                0x04,
                CHILD_A
            )),
        )));
        assert_ok!(block_on(runtime.poll(&mut device)));
        complete_pending_submission(&mut runtime, &mut device);
        let entry = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(
            (entry.link_key, entry.key_origin, entry.key_attributes, entry.join_timeout_remaining_secs),
            (pending.key, trust_center::KeyOrigin::GeneratedUnique, trust_center::KeyAttributes::Verified, 0)
        );
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey)).key,
            pending.key
        );
        #[cfg(feature = "host-passthrough")]
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Authorized {
                device_address:  CHILD_A,
                short_address:   short,
                result:          1,
                unique_link_key: true,
            })
        );
        run_seconds(&mut runtime, &mut device, 30);
        assert_eq!(runtime.table().device(&CHILD_A), Some(&entry));
    }

    /// A device that starts the exchange (Request-Key, the key goes out)
    /// and never verifies it keeps the key it was admitted with: the
    /// replacement is dropped (in the journal too), the device is not
    /// removed, and a later exchange starts afresh.
    #[test]
    fn an_abandoned_exchange_keeps_the_device_on_its_admission_key() {
        let mut device = coordinator();
        lenient(&mut device);
        let short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short);
        let request_key = apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
            ApsRequestKeyType::TrustCenterLink,
            None,
            CHILD_A,
        ));
        assert_ok!(block_on(runtime.handle_indication(&mut device, request_key)));
        let abandoned = assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key);
        assert!(abandoned.transported);
        assert!(runtime.table().has_pending_link_key_for(&CHILD_A));
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();

        run_seconds(&mut runtime, &mut device, 30);
        assert!(device.mac().tx_history().is_empty(), "no Remove-Device");
        #[cfg(feature = "host-passthrough")]
        assert_eq!(runtime.take_host_event(), None, "not removed");
        assert_admitted_on_the_global_key(&mut runtime, &device, CHILD_A, (TC, short));
        // Its Verify-Key for the abandoned key proves nothing now.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&abandoned.key),
                0x04,
                CHILD_A
            )),
        )));
        assert_admitted_on_the_global_key(&mut runtime, &device, CHILD_A, (TC, short));

        // A later Request-Key gets a fresh key, not the abandoned one.
        assert_ok!(block_on(runtime.handle_indication(&mut device, request_key)));
        let fresh = assert_some!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).pending_link_key);
        assert!(fresh.transported);
        assert_ne!(fresh.key, abandoned.key);
    }

    /// A durable removal whose parent was revoked first (power lost between
    /// the two, or the parent's revocation completing while the
    /// Remove-Device could not be sent) is completed locally. It used to
    /// fail the Trust Center's start and every later poll.
    #[test]
    fn a_removal_whose_parent_is_gone_completes_locally() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        join_through_router(&mut runtime, &mut device);
        let mut snapshot = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_some!(snapshot.device_mut(&CHILD_B)).removal_pending = true;
        assert!(snapshot.remove(&CHILD_A));
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&snapshot));

        let mut rebooted = restored_coordinator(&mut security_store);
        lenient(&mut rebooted);
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut rebooted, &mut security_store)));
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(CHILD_B));
        assert_ok!(runtime.complete_pending_device_revocation(&mut rebooted, CHILD_B));
        assert!(runtime.table().device(&CHILD_B).is_none());
        assert!(assert_some!(assert_ok!(runtime.store_mut().load())).device(&CHILD_B).is_none());
        assert!(rebooted.mac().tx_history().is_empty());
        run_seconds(&mut runtime, &mut rebooted, 5);
    }

    fn assert_security_commands_do_not_request_ack(device: &ZigbeeDevice<mock::Mac>) {
        use zigbee_aps::frames::{ApsFrameType, ApsHeader};
        use zigbee_nwk::{
            frames::{NwkFrameType, NwkHeader},
            security::{self, NwkSecurityHeader},
        };

        for record in device.mac().tx_history() {
            let bytes = record.payload.as_slice();
            let (nwk, header_len) = assert_some!(NwkHeader::parse(bytes));
            if nwk.frame_control.frame_type() != u8::from(NwkFrameType::Data) {
                continue;
            }
            let plaintext;
            let payload = if nwk.frame_control.security() {
                let (security, security_len) =
                    assert_some!(NwkSecurityHeader::parse(assert_some!(bytes.get(header_len..))));
                let aad_len = assert_some!(header_len.checked_add(security_len));
                let mut aad = assert_some!(bytes.get(..aad_len)).to_vec();
                let control = assert_some!(aad.get_mut(header_len));
                *control = (*control & !0x07) | 0x05;
                let key = assert_some!(device.aps().nwk().security().key_by_seq(security.key_seq_number));
                let ciphertext = assert_some!(bytes.get(aad_len..));
                plaintext = assert_some!(security::Context::new().decrypt(&aad, ciphertext, &key.key, &security));
                plaintext.as_slice()
            } else {
                assert_some!(bytes.get(header_len..))
            };
            let (aps, _) = assert_some!(ApsHeader::parse(payload));
            if aps.frame_control.frame_type() == u8::from(ApsFrameType::Command) {
                assert!(!aps.frame_control.ack_request(), "R22 4.4.10 requires AR=0");
            }
        }
    }

    #[test]
    fn unique_tclk_keeps_the_old_key_until_verify_and_survives_a_runtime_restart() {
        let mut device = coordinator();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        device.mac_mut().clear_tx_history();

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let pending = assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key);
        assert!(pending.transported);
        assert_ne!(pending.key, DEFAULT_TC_LINK_KEY);
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey)).key,
            DEFAULT_TC_LINK_KEY,
            "the old key remains usable until Verify-Key succeeds"
        );

        let persisted = assert_some!(assert_ok!(runtime.store_mut().load()));
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&persisted));
        device.aps_mut().security_mut().clear_keys();
        device.mac_mut().clear_tx_history();
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert!(device.mac().tx_history().is_empty());
        assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey)).key,
            DEFAULT_TC_LINK_KEY
        );

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let resent = assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key);
        assert_eq!(resent.key, pending.key);
        assert!(resent.transported);
        device.mac_mut().clear_tx_history();

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&pending.key),
                0x04,
                CHILD_A
            )),
        )));
        assert_eq!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).confirm_key_pending, Some(0));
        assert_ok!(block_on(runtime.poll(&mut device)));
        let committed_state = assert_some!(assert_ok!(runtime.store_mut().load()));
        let committed = assert_some!(committed_state.device(&CHILD_A));
        assert!(committed.pending_link_key.is_none());
        assert_eq!(committed.confirm_key_pending, Some(0));
        assert_eq!(committed.device.link_key, pending.key);
        assert_eq!(committed.device.key_origin, trust_center::KeyOrigin::GeneratedUnique);
        assert_eq!(committed.device.key_attributes, trust_center::KeyAttributes::Verified);
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey)).key,
            pending.key
        );
        complete_pending_submission(&mut runtime, &mut device);
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).confirm_key_pending.is_none());

        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&pending.key),
                0x04,
                CHILD_A
            )),
        )));
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_eq!(device.mac().tx_history().len(), 1, "a repeated Verify-Key restages and resends Confirm-Key");
        assert_eq!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).confirm_key_pending, Some(0));
        complete_pending_submission(&mut runtime, &mut device);
        let repeated_state = assert_some!(assert_ok!(runtime.store_mut().load()));
        let repeated = assert_some!(repeated_state.device(&CHILD_A));
        assert!(repeated.pending_link_key.is_none());
        assert!(repeated.confirm_key_pending.is_none());
    }

    #[test]
    // Asserts a per-key reservation commit before Confirm-Key; with
    // `global-aps-counter` the global reservation covers it.
    #[cfg(not(feature = "global-aps-counter"))]
    fn confirm_key_send_intent_survives_reboot_and_completes_without_aps_ack() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let key = assert_some!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).pending_link_key).key;
        device.mac_mut().clear_tx_history();

        let verification = apsme::VerifyKeyIndication::new(derive_verify_key_hash(&key), 0x04, CHILD_A);
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            block_on(runtime.handle_verify_key(&mut device, verification)),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
        let unchanged = assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A));
        assert_eq!(unchanged.device.link_key, DEFAULT_TC_LINK_KEY);
        assert!(unchanged.pending_link_key.is_some());
        assert!(unchanged.confirm_key_pending.is_none());
        assert!(device.mac().tx_history().is_empty());
        assert_eq!(assert_ok!(runtime.store_mut().load()).as_ref(), runtime.live_state());

        assert_ok!(block_on(
            runtime.handle_indication(&mut device, apsme::SecurityIndication::VerifyKey(verification))
        ));
        assert_eq!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).confirm_key_pending, Some(0));
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            block_on(runtime.resume_confirm_key(&mut device, CHILD_A)),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert!(runtime.pending_delivery.is_some());
        assert_eq!(
            device.mac().tx_history().len(),
            1,
            "Confirm-Key submission precedes the failed counter checkpoint: {:?}, pending {:?}",
            runtime.last_transport_error(),
            runtime.pending_delivery
        );
        let live = assert_some!(device.aps_mut().security_mut().find_key_mut(&CHILD_A, ApsKeyType::TrustCenterLinkKey));
        live.incoming_frame_counter = 23;
        live.incoming_frame_counter_valid = true;
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            block_on(runtime.resume_confirm_key(&mut device, CHILD_A)),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert!(runtime.pending_delivery.is_some());
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey))
                .incoming_frame_counter,
            23,
            "bookkeeping retries must not repeat Confirm-Key's incoming-counter reset"
        );
        assert_eq!(device.mac().tx_history().len(), 1, "failed send bookkeeping must not resend");
        assert_security_commands_do_not_request_ack(&device);
        let durable = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_eq!(assert_some!(durable.device(&CHILD_A)).confirm_key_pending, Some(0));

        let mut trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&durable));
        let mut rebooted = restored_coordinator(&mut security_store);
        restore_child_at(&mut rebooted, CHILD_A, child_short);
        rebooted.mac_mut().clear_tx_history();
        let mut restarted = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(restarted.initialize(&mut rebooted)));
        assert_ok!(block_on(restarted.poll(&mut rebooted)));
        assert_eq!(
            rebooted.mac().tx_history().len(),
            1,
            "restart resends the durable Confirm-Key obligation: {:?}",
            restarted.last_transport_error()
        );
        assert_eq!(assert_some!(stored_device(restarted.store_mut(), CHILD_A)).confirm_key_pending, Some(0));

        complete_pending_submission(&mut restarted, &mut rebooted);
        assert!(assert_some!(stored_device(restarted.store_mut(), CHILD_A)).confirm_key_pending.is_none());
    }

    #[test]
    fn remote_remove_device_revokes_after_local_submission_and_replay_tombstone() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let parent_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent_short);
        let child_short = ShortAddress::new(0x3344);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_B,
                child_short,
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
            )),
        )));
        device.mac_mut().clear_tx_history();

        assert_ok!(runtime.stage_removal(&mut device, CHILD_B, CHILD_A, child_short));
        assert_ok!(block_on(runtime.resume_removal(&mut device, CHILD_B)));
        assert_eq!(device.mac().tx_history().len(), 1);
        let durable = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(assert_some!(durable.device(&CHILD_B)).removal_pending);

        let mut trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&durable));
        let mut rebooted = restored_coordinator(&mut security_store);
        restore_child_at(&mut rebooted, CHILD_A, parent_short);
        rebooted.mac_mut().clear_tx_history();
        runtime = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert_eq!(
            rebooted.mac().tx_history().len(),
            1,
            "restart resends the uncommitted Remove-Device send intent: {:?}",
            runtime.last_transport_error()
        );
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).removal_pending);

        complete_pending_submission(&mut runtime, &mut rebooted);
        let address = assert_some!(runtime.pending_device_replay_tombstone());
        assert_ok!(security_store.tombstone_replay_counters(ReplayCounterTombstone::Device(address)));
        assert_ok!(runtime.complete_pending_device_revocation(&mut rebooted, address));
        let completed = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(completed.device(&CHILD_B).is_none());
        assert!(completed.device(&CHILD_A).is_some());
    }

    #[test]
    fn application_key_broker_delivers_one_key_without_installing_it_at_the_tc() {
        let mut device = coordinator();
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let short_b = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short_a);
        join(&mut runtime, &mut device, CHILD_B, short_b);
        device.mac_mut().clear_tx_history();

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::ApplicationLink,
                Some(CHILD_B),
                CHILD_A
            )),
        )));

        assert!(runtime.has_pending_transactions());
        assert_eq!(device.mac().tx_history().len(), 1);
        complete_pending_submission(&mut runtime, &mut device);
        assert_eq!(device.mac().tx_history().len(), 2);
        complete_pending_submission(&mut runtime, &mut device);
        assert!(!runtime.has_pending_transactions());
        assert!(device.aps().security().find_key(&CHILD_A, ApsKeyType::ApplicationLinkKey).is_none());
        assert!(device.aps().security().find_key(&CHILD_B, ApsKeyType::ApplicationLinkKey).is_none());
    }

    #[test]
    fn application_key_submission_failure_preserves_the_generation_and_progress() {
        let mut device = coordinator();
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let short_b = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short_a);
        join(&mut runtime, &mut device, CHILD_B, short_b);
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::ApplicationLink,
                Some(CHILD_B),
                CHILD_A
            )),
        )));
        let generation = assert_some!(assert_some!(runtime.live_state()).pending_application_key()).key;

        for submitted in 1..=2 {
            assert_eq!(device.mac().tx_history().len(), submitted);
            runtime.store_mut().fail_next_store = true;
            assert_eq!(
                block_on(runtime.resume_application_link_key(&mut device)),
                Err(Error::Store(trust_center_store::Error::Hardware))
            );
            assert_eq!(device.mac().tx_history().len(), submitted);
            let durable = assert_some!(assert_ok!(runtime.store_mut().load()));
            assert_eq!(runtime.live_state(), Some(&durable));
            assert_eq!(assert_some!(durable.pending_application_key()).key, generation);
            assert!(runtime.pending_delivery.is_some());
            assert_ok!(block_on(runtime.resume_application_link_key(&mut device)));
        }
        assert!(assert_some!(runtime.live_state()).pending_application_key().is_none());
        assert_eq!(device.mac().tx_history().len(), 2);
        assert_security_commands_do_not_request_ack(&device);
    }

    #[test]
    fn application_key_allowlist_is_directional_and_durable() {
        let mut device = coordinator();
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let short_b = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short_a);
        join(&mut runtime, &mut device, CHILD_B, short_b);
        device.bdb_mut().attributes_mut().trust_center_application_key_request_policy =
            attributes::ApplicationLinkKeyRequestPolicy::AllowListOnly;
        device.mac_mut().clear_tx_history();

        let request = apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
            ApsRequestKeyType::ApplicationLink,
            Some(CHILD_B),
            CHILD_A,
        ));
        assert_ok!(block_on(runtime.handle_indication(&mut device, request)));
        assert!(device.mac().tx_history().is_empty());

        assert_ok!(runtime.allow_application_key_request(&device, CHILD_A, CHILD_B));
        assert_ok!(block_on(runtime.handle_indication(&mut device, request)));
        assert_eq!(device.mac().tx_history().len(), 1);
        complete_pending_submission(&mut runtime, &mut device);
        assert_eq!(device.mac().tx_history().len(), 2);
        complete_pending_submission(&mut runtime, &mut device);
        assert!(
            assert_some!(assert_ok!(runtime.store_mut().load())).application_key_request_allowed(&CHILD_A, &CHILD_B)
        );

        device.mac_mut().clear_tx_history();
        let reverse = apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
            ApsRequestKeyType::ApplicationLink,
            Some(CHILD_A),
            CHILD_B,
        ));
        assert_ok!(block_on(runtime.handle_indication(&mut device, reverse)));
        assert!(device.mac().tx_history().is_empty());
    }

    #[test]
    fn idle_poll_does_not_rewrite_the_trust_center_journal() {
        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let stores_after_initialize = runtime.store().stores;

        block_on(device.mac_mut().delay_micros(1_000_000));
        assert_ok!(block_on(runtime.poll(&mut device)));

        assert_eq!(runtime.store().stores, stores_after_initialize);
    }

    #[test]
    fn poll_clock_handles_u32_monotonic_wrap() {
        let mut device = coordinator();
        block_on(device.mac_mut().delay_micros(u32::MAX.saturating_sub(500_000)));
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));

        block_on(device.mac_mut().delay_micros(1_000_000));
        assert_ok!(block_on(runtime.poll(&mut device)));

        assert_eq!(runtime.residual_us, 0);
        assert_eq!(runtime.last_poll_us, u32::MAX.saturating_sub(500_000).wrapping_add(1_000_000));
    }

    #[test]
    fn broadcast_network_key_rotation_switches_only_after_distribution_is_durable() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let old_sequence = assert_some!(device.aps().nwk().security().active_key()).seq_number;
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let target = assert_some!(begin_rotation(
            &mut runtime,
            &mut device,
            &mut security_store,
            NetworkKeyUpdateMethod::Broadcast
        ));
        assert_eq!(runtime.prepare_network_key_rotation(&mut device), Err(Error::NetworkKeyRotationInProgress));

        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_eq!(device.mac().tx_history().len(), 2);
        let history = device.mac().tx_history();
        let first = assert_some!(history.first()).payload.as_slice();
        let second = assert_some!(history.get(1)).payload.as_slice();
        assert_eq!(assert_some!(first.get(2..4)), 0xFFFF_u16.to_le_bytes());
        assert_eq!(assert_some!(second.get(2..4)), 0xFFFD_u16.to_le_bytes());
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::Activating);
        assert_eq!(
            assert_some!(device.aps().nwk().security().active_key()).seq_number,
            old_sequence,
            "the coordinator remains on the old key until Switch-Key is sent"
        );

        assert!(assert_ok!(runtime.activate_pending_network_key(&mut device)));
        assert!(assert_ok!(device.refresh_security_state(&mut security_store)));
        assert_ok!(runtime.complete_network_key_rotation(&mut device, &mut security_store));
        assert!(runtime.network_key_rotation().is_none());
        assert_eq!(device.aps().nwk().nib().active_key_seq_number, target);
        let persisted = assert_some!(assert_ok!(security_store.load()));
        assert_eq!(persisted.key_sequence, target);
        assert!(persisted.staged_network_key_present);
        assert_eq!(persisted.staged_key_sequence, old_sequence);
        assert!(persisted.secondary_network_key_is_previous);
    }

    #[test]
    fn populated_network_restarts_propagation_wait_after_reboot() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        device.bdb_mut().attributes_mut().trust_center_require_key_exchange = false;
        let short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short);
        assert_some!(begin_rotation(&mut runtime, &mut device, &mut security_store, NetworkKeyUpdateMethod::Broadcast));
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);
        assert_eq!(device.mac().tx_history().len(), 1, "no immediate Switch-Key");
        block_on(device.mac_mut().delay_micros(NETWORK_KEY_PROPAGATION_DELAY_US - 1));
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);

        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&assert_some!(assert_ok!(runtime.store_mut().load()))));
        let mut rebooted = restored_coordinator(&mut security_store);
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut rebooted, &mut security_store)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);
        assert!(rebooted.mac().tx_history().is_empty());
        block_on(rebooted.mac_mut().delay_micros(NETWORK_KEY_PROPAGATION_DELAY_US));
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::Activating);
        assert_eq!(rebooted.mac().tx_history().len(), 1);
    }

    #[test]
    fn unicast_rotation_requires_known_roles_and_skips_end_devices() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        device.bdb_mut().attributes_mut().trust_center_require_key_exchange = false;
        let short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        let target = assert_ok!(runtime.prepare_network_key_rotation(&mut device));
        assert_ok!(device.refresh_security_state(&mut security_store));
        assert_eq!(
            runtime.commit_network_key_rotation(&device, target, NetworkKeyUpdateMethod::Unicast),
            Err(Error::RouterListIncomplete)
        );
        assert!(runtime.network_key_rotation().is_none());
        assert_ok!(runtime.handle_device_announce(&device, CHILD_A, short, 0x80));
        assert_ok!(runtime.commit_network_key_rotation(&device, target, NetworkKeyUpdateMethod::Unicast));
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(device.mac().tx_history().is_empty(), "R22 unicast policy targets routers only");
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);
    }

    #[test]
    fn switching_phase_reboots_before_local_activation_and_resends_switch_key() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let old_sequence = assert_some!(device.aps().nwk().security().active_key()).seq_number;
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let target = assert_some!(begin_rotation(
            &mut runtime,
            &mut device,
            &mut security_store,
            NetworkKeyUpdateMethod::Broadcast
        ));
        let mut switching = assert_some!(assert_ok!(runtime.store_mut().load()));
        switching.set_rotation(Some(NetworkKeyRotation {
            target_sequence: target,
            phase:           NetworkKeyRotationPhase::Switching,
            method:          NetworkKeyUpdateMethod::Broadcast,
        }));
        let mut trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&switching));

        let mut rebooted = restored_coordinator(&mut security_store);
        runtime = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut rebooted, &mut security_store)));
        assert_eq!(rebooted.mac().tx_history().len(), 1);
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::Activating);
        assert_eq!(assert_some!(rebooted.aps().nwk().security().active_key()).seq_number, old_sequence);
    }

    #[test]
    fn unicast_rotation_resumes_per_device_progress_after_transport_failure_and_reboot() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        device.bdb_mut().attributes_mut().trust_center_require_key_exchange = false;
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let short_b = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short_a);
        join(&mut runtime, &mut device, CHILD_B, short_b);
        assert_ok!(runtime.handle_device_announce(&device, CHILD_A, short_a, 0x8E));
        assert_ok!(runtime.handle_device_announce(&device, CHILD_B, short_b, 0x8E));
        let target = assert_some!(begin_rotation(
            &mut runtime,
            &mut device,
            &mut security_store,
            NetworkKeyUpdateMethod::Unicast
        ));

        device.mac_mut().clear_tx_history();
        device.mac_mut().set_tx_failures(1);
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(matches!(runtime.last_transport_error(), Some(Error::Aps(_))));
        assert!(
            assert_some!(assert_ok!(runtime.store_mut().load()))
                .devices()
                .iter()
                .all(|stored| !stored.new_network_key_delivered)
        );

        assert_ok!(block_on(runtime.poll(&mut device)));
        let after_first = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert!(runtime.pending_delivery.is_none(), "R22 Transport-Key does not request APS ACK");
        assert_eq!(after_first.devices().iter().filter(|stored| stored.new_network_key_delivered).count(), 1);

        let mut trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&after_first));
        let mut rebooted = restored_coordinator(&mut security_store);
        restore_child_at(&mut rebooted, CHILD_A, short_a);
        restore_child_at(&mut rebooted, CHILD_B, short_b);
        runtime = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert_eq!(
            assert_some!(assert_ok!(runtime.store_mut().load()))
                .devices()
                .iter()
                .filter(|stored| stored.new_network_key_delivered)
                .count(),
            2
        );
        let after_second = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_eq!(after_second.devices().iter().filter(|stored| stored.new_network_key_delivered).count(), 2);

        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);
        block_on(rebooted.mac_mut().delay_micros(NETWORK_KEY_PROPAGATION_DELAY_US));
        assert_ok!(block_on(runtime.poll(&mut rebooted)));
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::Activating);
        assert_ok!(runtime.activate_pending_network_key(&mut rebooted));
        assert_ok!(rebooted.refresh_security_state(&mut security_store));
        assert_ok!(runtime.complete_network_key_rotation(&mut rebooted, &mut security_store));
        assert_eq!(assert_some!(rebooted.aps().nwk().security().active_key()).seq_number, target);
    }

    #[test]
    fn activating_phase_survives_reboot_before_and_after_the_security_checkpoint() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let target = assert_some!(begin_rotation(
            &mut runtime,
            &mut device,
            &mut security_store,
            NetworkKeyUpdateMethod::Broadcast
        ));
        assert_ok!(block_on(runtime.poll(&mut device)));
        let activating = assert_some!(assert_ok!(runtime.store_mut().load()));

        let mut trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&activating));
        let mut rebooted = restored_coordinator(&mut security_store);
        runtime = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(runtime.initialize(&mut rebooted)));
        assert!(assert_ok!(runtime.activate_pending_network_key(&mut rebooted)));
        assert!(assert_ok!(rebooted.refresh_security_state(&mut security_store)));

        trust_center_store = RamTrustCenterDeviceStore::new();
        assert_ok!(trust_center_store.store(&activating));
        let mut checkpointed_reboot = restored_coordinator(&mut security_store);
        runtime = TrustCenterRuntime::new(trust_center_store);
        assert_ok!(block_on(runtime.initialize(&mut checkpointed_reboot)));
        assert!(!assert_ok!(runtime.activate_pending_network_key(&mut checkpointed_reboot)));
        assert_ok!(runtime.complete_network_key_rotation(&mut checkpointed_reboot, &mut security_store));
        assert_eq!(assert_some!(checkpointed_reboot.aps().nwk().security().active_key()).seq_number, target);
    }

    #[test]
    fn rotation_cooldown_uses_completion_time_across_clock_wrap() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let advance = u32::MAX - device.mac().monotonic_micros() - 4_000_000;
        block_on(device.mac_mut().delay_micros(advance));
        assert_some!(begin_rotation(&mut runtime, &mut device, &mut security_store, NetworkKeyUpdateMethod::Broadcast));
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_ok!(runtime.activate_pending_network_key(&mut device));
        assert_ok!(device.refresh_security_state(&mut security_store));
        assert_ok!(runtime.complete_network_key_rotation(&mut device, &mut security_store));
        runtime.residual_us = 999_999;

        let cooldown_us = u32::from(device.aps().nwk().nib().broadcast_delivery_time) * 1_000_000;
        block_on(device.mac_mut().delay_micros(cooldown_us - 1));
        assert_eq!(runtime.prepare_network_key_rotation(&mut device), Err(Error::NetworkKeyRotationCooldown));
        block_on(device.mac_mut().delay_micros(1));
        assert_ok!(runtime.prepare_network_key_rotation(&mut device));
    }

    #[test]
    fn rotation_sequence_wraps_from_255_to_zero() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let nwk = device.aps_mut().nwk_mut();
        nwk.security_mut().set_network_key([0xA5; 16], 0xFF);
        nwk.nib_mut().active_key_seq_number = 0xFF;
        assert!(assert_ok!(device.refresh_security_state(&mut security_store)));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));

        let cooldown_us = u32::from(device.aps().nwk().nib().broadcast_delivery_time) * 1_000_000;
        block_on(device.mac_mut().delay_micros(cooldown_us));
        assert_eq!(assert_ok!(runtime.prepare_network_key_rotation(&mut device)), 0);
    }

    #[test]
    fn failed_intent_commit_leaves_a_recoverable_orphaned_staged_key() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let target = assert_ok!(runtime.prepare_network_key_rotation(&mut device));
        assert!(assert_ok!(device.refresh_security_state(&mut security_store)));
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            runtime.commit_network_key_rotation(&device, target, NetworkKeyUpdateMethod::Broadcast),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        let durable = assert_some!(assert_ok!(runtime.store_mut().inner.load()));
        assert!(durable.rotation().is_none());

        let mut store = RamTrustCenterDeviceStore::new();
        assert_ok!(store.store(&durable));
        let mut rebooted = restored_coordinator(&mut security_store);
        let mut restarted = TrustCenterRuntime::new(store);
        assert_ok!(block_on(restarted.initialize(&mut rebooted)));
        assert!(restarted.has_orphaned_network_key_preparation(&rebooted));
        assert_eq!(assert_ok!(restarted.prepare_network_key_rotation(&mut rebooted)), target);
    }

    #[test]
    fn configured_period_marks_rotation_due_without_rewriting_the_store() {
        let mut device = coordinator();
        device.bdb_mut().attributes_mut().trust_center_network_key_update_period = 1;
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let stores = runtime.store().stores;
        block_on(device.mac_mut().delay_micros(60_000_000));
        assert_ok!(block_on(runtime.poll(&mut device)));

        assert!(runtime.network_key_rotation_due(&device));
        assert_eq!(runtime.store().stores, stores);
    }

    #[test]
    fn authenticated_policy_denials_do_not_stop_the_trust_center() {
        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let unknown = [0x99; 8];

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                unknown
            )),
        )));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new([0; 16], 0x04, unknown)),
        )));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RemoveDevice(apsme::RemoveDeviceIndication::new(CHILD_A, unknown)),
        )));

        assert!(!runtime.has_pending_transactions());
    }

    #[test]
    fn restore_barrier_blocks_pending_delivery_and_indications() {
        let mut device = coordinator();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        begin_join(&mut runtime, &mut device, CHILD_A, child_short);
        let mut snapshot = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_some!(snapshot.device_mut(&CHILD_A)).network_key_pending = true;
        assert_ok!(runtime.store_mut().store(&snapshot));
        device.mac_mut().clear_tx_history();

        assert_ok!(runtime.restore_before_replay(&mut device));
        assert!(!runtime.is_initialized());
        assert_eq!(block_on(runtime.poll(&mut device)), Err(Error::NotJoined));
        assert_eq!(
            block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_A,
                    child_short,
                    TC,
                    ApsUpdateDeviceStatus::DeviceLeft
                )),
            )),
            Err(Error::NotJoined)
        );
        assert!(device.mac().tx_history().is_empty());
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).network_key_pending);

        assert_ok!(device.restore_incoming_replay_state(&mut RamSecurityStateStore::new()));
        assert_ok!(block_on(runtime.resume_after_replay_restore(&mut device)));
        assert!(runtime.is_initialized());
        assert!(!device.mac().tx_history().is_empty());
    }

    #[test]
    fn failed_restore_of_a_live_runtime_closes_the_barrier() {
        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        runtime.store_mut().fail_next_store = true;
        device.mac_mut().clear_tx_history();
        assert_eq!(runtime.restore_before_replay(&mut device), Err(Error::Store(trust_center_store::Error::Hardware)));
        assert!(!runtime.is_initialized());
        assert_eq!(block_on(runtime.poll(&mut device)), Err(Error::NotJoined));
        assert_eq!(block_on(runtime.resume_after_replay_restore(&mut device)), Err(Error::NotJoined));
        assert!(device.mac().tx_history().is_empty());
        assert_ok!(runtime.restore_before_replay(&mut device));
        assert_ok!(block_on(runtime.resume_after_replay_restore(&mut device)));
        assert!(runtime.is_initialized());
    }

    #[test]
    fn duplicate_device_left_for_unknown_device_is_idempotent() {
        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let unknown = [0x99; 8];

        for _ in 0_u8..2 {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    unknown,
                    ShortAddress::new(0x4455),
                    TC,
                    ApsUpdateDeviceStatus::DeviceLeft
                )),
            )));
            assert_eq!(runtime.pending_device_replay_tombstone(), Some(unknown));
            assert_ok!(runtime.complete_pending_device_revocation(&mut device, unknown));
        }

        assert!(!runtime.has_pending_transactions());
    }

    /// A restored child without a link key (an EZSP backup lists only its
    /// address) rejoins its parent, the NCP, with a network-secured Rejoin
    /// Request: the Trust Center admits it, keeps it, and installs no key.
    #[test]
    fn a_secured_rejoin_of_a_restored_child_without_a_key_is_admitted_and_kept() {
        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        #[cfg(feature = "host-passthrough")]
        assert!(matches!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Joined {
                device_address: CHILD_A,
                admitted:       true,
                parent_address: _,
                short_address:  _,
                status:         _,
            })
        ));
        let entry = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(entry.key_origin, trust_center::KeyOrigin::Unknown);
        assert_eq!((entry.parent_address, entry.short_address), (TC, short));
        // Durable, without a removal or a key transport on the air.
        let stored = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_eq!(assert_some!(stored.device(&CHILD_A)).device.key_origin, trust_center::KeyOrigin::Unknown);
        assert!(!runtime.has_pending_transactions());
        assert!(runtime.pending_delivery.is_none());
        assert!(device.mac().tx_history().is_empty());
        // No APS standing: a private key nobody else holds is installed, so
        // APS never falls back to the default global key for the device.
        let private =
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey), "a private key")
                .key;
        assert_ne!(private, DEFAULT_TC_LINK_KEY);
        assert_ne!(private, [0; 16]);
        assert_eq!(private, entry.link_key);
        assert_eq!(assert_some!(stored.device(&CHILD_A)).device.link_key, private);
        // The child stays where it was, past any join deadline.
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(device.aps().nwk().neighbor_table().children().any(|child| child.ieee_address == CHILD_A));
        assert!(runtime.table().device(&CHILD_A).is_some());
    }

    /// A device registered with an unknown key (anyone holding the network
    /// key can get there with a secured rejoin) is no parent: its
    /// Update-Devices neither move a known device nor report it gone.
    #[test]
    fn an_unknown_key_device_is_not_an_update_device_parent() {
        let mut device = coordinator();
        let victim_short = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_B, victim_short);
        let victim = *assert_some!(runtime.table().device(&CHILD_B));
        let rogue_short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                rogue_short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert!(!assert_some!(runtime.table().device(&CHILD_A)).link_key_known());
        #[cfg(feature = "host-passthrough")]
        while runtime.take_host_event().is_some() {}
        device.mac_mut().clear_tx_history();
        for (short, status) in [
            (0x5A5A, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin),
            (0x5A5A, ApsUpdateDeviceStatus::DeviceLeft),
            (victim_short.get(), ApsUpdateDeviceStatus::DeviceLeft),
        ] {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_B,
                    ShortAddress::new(short),
                    CHILD_A,
                    status
                )),
            )));
        }
        assert_eq!(runtime.table().device(&CHILD_B), Some(&victim));
        assert_eq!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).device, victim);
        #[cfg(feature = "host-passthrough")]
        assert_eq!(runtime.take_host_event(), None);
        assert!(device.mac().tx_history().is_empty());
    }

    /// Unicast network-key distribution needs a key shared with each
    /// router: an unknown-key device is skipped (never sent the key under
    /// its private or the global key) and does not block the router list.
    #[test]
    fn unicast_rotation_skips_unknown_key_devices() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        let target = assert_ok!(runtime.prepare_network_key_rotation(&mut device));
        assert_ok!(device.refresh_security_state(&mut security_store));
        // Its role is unknown, yet it does not hold up the router list.
        assert_ok!(runtime.commit_network_key_rotation(&device, target, NetworkKeyUpdateMethod::Unicast));
        // Even announced as a router, it is not a target.
        assert_ok!(runtime.handle_device_announce(&device, CHILD_A, short, 0x8E));
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(device.mac().tx_history().is_empty());
        assert_eq!(assert_some!(runtime.network_key_rotation()).phase, NetworkKeyRotationPhase::WaitingForPropagation);
    }

    /// An application key with an unknown-key partner could never reach it:
    /// the request is refused and nothing is staged.
    #[test]
    fn an_application_key_with_an_unknown_key_partner_is_refused() {
        let mut device = coordinator();
        let known = assert_some!(add_child(&mut device, CHILD_B));
        let unknown = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_B, known);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                unknown,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        device.mac_mut().clear_tx_history();
        for (source, partner) in [(CHILD_B, CHILD_A), (CHILD_A, CHILD_B)] {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                    ApsRequestKeyType::ApplicationLink,
                    Some(partner),
                    source
                )),
            )));
        }
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        let live = assert_some!(runtime.live_state());
        assert!(live.pending_application_key().is_none());
        assert!(assert_some!(live.device(&CHILD_A)).pending_link_key.is_none());
        assert!(device.mac().tx_history().is_empty());
    }

    /// The single pending application key cannot hold every other pair off
    /// forever: undelivered after its timeout (counted again from the first
    /// poll after a reboot), it is dropped and another pair may ask.
    #[test]
    fn an_undeliverable_application_key_expires_even_across_a_reboot() {
        let mut device = coordinator();
        // No initial key exchange: the partners stay for the whole wait.
        device.bdb_mut().attributes_mut().trust_center_require_key_exchange = false;
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let short_b = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, short_a);
        join(&mut runtime, &mut device, CHILD_B, short_b);
        device.mac_mut().set_tx_failures(u32::MAX);
        let request = |source, partner| {
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::ApplicationLink,
                Some(partner),
                source,
            ))
        };
        assert_ok!(block_on(runtime.handle_indication(&mut device, request(CHILD_A, CHILD_B))));
        assert!(assert_some!(runtime.live_state()).pending_application_key().is_some());
        // Reboot: the pending key is durable, its age is not.
        let durable = assert_some!(assert_ok!(runtime.store_mut().load()));
        let mut store = RamTrustCenterDeviceStore::new();
        assert_ok!(store.store(&durable));
        runtime = TrustCenterRuntime::new(store);
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(block_on(runtime.poll(&mut device)));
        for _ in 0..APPLICATION_LINK_KEY_TIMEOUT_SECS - 1 {
            block_on(device.mac_mut().delay_micros(1_000_000));
            assert_ok!(block_on(runtime.poll(&mut device)));
        }
        assert!(assert_some!(runtime.live_state()).pending_application_key().is_some(), "still within its timeout");
        block_on(device.mac_mut().delay_micros(2_000_000));
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(assert_some!(runtime.live_state()).pending_application_key().is_none());
        assert!(assert_some!(assert_ok!(runtime.store_mut().load())).pending_application_key().is_none());
        // Another pair is served again.
        assert_ok!(block_on(runtime.handle_indication(&mut device, request(CHILD_B, CHILD_A))));
        assert_eq!(
            assert_some!(runtime.live_state()).pending_application_key().map(|pending| pending.initiator_address),
            Some(CHILD_B)
        );
    }

    /// A Trust Center rejoin would need the unknown key for the network key:
    /// refused without a command, and the restored child entry stays.
    #[test]
    fn a_refused_trust_center_rejoin_keeps_the_restored_child() {
        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(runtime.restore_link_key(
            &mut device,
            CHILD_A,
            [0; 16],
            trust_center::KeyOrigin::Unknown,
            trust_center::KeyAttributes::Verified,
            Some((TC, short)),
        ));
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
            )),
        )));
        #[cfg(feature = "host-passthrough")]
        assert!(matches!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Joined {
                device_address: CHILD_A,
                admitted:       false,
                parent_address: _,
                short_address:  _,
                status:         _,
            })
        ));
        assert!(runtime.pending_delivery.is_none());
        assert!(device.mac().tx_history().is_empty());
        assert!(runtime.table().device(&CHILD_A).is_some());
        assert!(assert_some!(assert_ok!(runtime.store_mut().load())).device(&CHILD_A).is_some());
        assert!(device.aps().nwk().neighbor_table().children().any(|child| child.ieee_address == CHILD_A));
    }

    /// With the root of a restored `EmberZNet` network, a device admitted by a
    /// secured rejoin gets the key that Trust Center gave it, installed for
    /// APS, and the root survives a reboot with the table. The key is a
    /// guess until the device proves it (it may hold a random key an earlier
    /// image generated): provisional until an APS frame under it
    /// authenticates, then verified, in the table and the journal.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn an_admitted_device_gets_its_ezsp_hashed_key_from_the_restored_root() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        let short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        let expected = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        // The key EmberZNet 8.2.2's own stack library derives for this root
        // and device (zigbee-aps `EMBERZNET_HASHED_TCLK`).
        assert_eq!(expected, [
            0xD4, 0x77, 0x17, 0x7C, 0x1E, 0x27, 0xFA, 0x01, 0x93, 0xBF, 0x03, 0xB7, 0xFC, 0x68, 0x13, 0xAE
        ]);
        let entry = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(entry.key_origin, trust_center::KeyOrigin::EzspHashed);
        assert_eq!(entry.key_attributes, trust_center::KeyAttributes::Provisional);
        assert_eq!(entry.link_key, expected);
        assert_eq!((entry.parent_address, entry.short_address), (TC, short));
        assert_eq!(entry.join_timeout_remaining_secs, 0);
        assert_eq!(
            device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey).map(|key| key.key),
            Some(expected)
        );
        let stored = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_eq!(stored.ezsp_hashed_link_key_root(), Some(root));
        assert_eq!(assert_some!(stored.device(&CHILD_A)).device.link_key, expected);
        assert_eq!(runtime.derive_ezsp_link_key(&mut device, &CHILD_A), Some(expected));

        // Nothing authenticated under it yet: a poll leaves it provisional.
        run_seconds(&mut runtime, &mut device, 1);
        assert_eq!(
            assert_some!(runtime.table().device(&CHILD_A)).key_attributes,
            trust_center::KeyAttributes::Provisional
        );
        // An APS frame of the device under the key authenticated (the APS
        // layer commits its counter): verified at the next poll, durably.
        device.aps_mut().security_mut().commit_frame_counter(&CHILD_A, ApsKeyType::TrustCenterLinkKey, 5);
        run_seconds(&mut runtime, &mut device, 1);
        assert_eq!(
            assert_some!(runtime.table().device(&CHILD_A)).key_attributes,
            trust_center::KeyAttributes::Verified
        );
        let verified = assert_some!(assert_ok!(runtime.store_mut().load()));
        assert_eq!(
            assert_some!(verified.device(&CHILD_A)).device.key_attributes,
            trust_center::KeyAttributes::Verified
        );
    }

    #[test]
    fn rejected_unknown_secured_rejoin_is_removed_without_a_device_record() {
        let mut device = coordinator();
        // The strict policy: no secured rejoin of a device not admitted.
        device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
        let parent_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent_short);
        device.mac_mut().clear_tx_history();

        let unknown = [0x99; 8];
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                unknown,
                ShortAddress::new(0x4455),
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));

        assert!(runtime.table().device(&unknown).is_none());
        assert!(assert_some!(assert_ok!(runtime.store_mut().load())).device(&unknown).is_none());
        complete_pending_submission(&mut runtime, &mut device);
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(unknown));
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, unknown));
        assert!(!runtime.has_pending_transactions());
    }

    #[test]
    fn delayed_device_left_does_not_revoke_a_new_parent_or_address() {
        let mut device = coordinator();
        device.bdb_mut().attributes_mut().trust_center_allow_rejoins = true;
        let old_short = assert_some!(add_child(&mut device, CHILD_A));
        let parent_short = assert_some!(add_child(&mut device, CHILD_B));
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, old_short);
        join(&mut runtime, &mut device, CHILD_B, parent_short);
        device.aps_mut().nwk_mut().remove_neighbor(old_short);
        let new_short = ShortAddress::new(0x4455);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                new_short,
                CHILD_B,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).parent_address, CHILD_B);
        let stores = runtime.store().stores;
        for (parent, short) in [(TC, old_short), (CHILD_B, old_short)] {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_A,
                    short,
                    parent,
                    ApsUpdateDeviceStatus::DeviceLeft
                )),
            )));
            assert_eq!(runtime.pending_device_replay_tombstone(), None);
            assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).short_address, new_short);
        }
        assert_eq!(runtime.store().stores, stores);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                new_short,
                CHILD_B,
                ApsUpdateDeviceStatus::DeviceLeft
            )),
        )));
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(CHILD_A));
    }

    #[test]
    fn device_left_after_completed_revocation_does_not_rewrite_the_tc_store() {
        let mut device = coordinator();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        let left = apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
            CHILD_A,
            child_short,
            TC,
            ApsUpdateDeviceStatus::DeviceLeft,
        ));
        assert_ok!(block_on(runtime.handle_indication(&mut device, left)));
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, CHILD_A));
        let stores = runtime.store().stores;
        for _ in 0_u8..2 {
            assert_ok!(block_on(runtime.handle_indication(&mut device, left)));
            assert_ok!(runtime.complete_pending_device_revocation(&mut device, CHILD_A));
        }
        assert_eq!(runtime.store().stores, stores);
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey).is_none());
    }

    #[test]
    fn rejected_unknown_rejoin_propagates_store_failure_before_transmit() {
        let mut device = coordinator();
        // The strict policy: no secured rejoin of a device not admitted.
        device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
        let parent_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(FailingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent_short);
        let unknown = [0x99; 8];
        let indication = apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
            unknown,
            ShortAddress::new(0x4455),
            CHILD_A,
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
        ));
        runtime.store_mut().fail_next_store = true;
        device.mac_mut().clear_tx_history();
        assert_eq!(
            block_on(runtime.handle_indication(&mut device, indication)),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert!(device.mac().tx_history().is_empty());
        assert!(!runtime.has_pending_transactions());
        assert_eq!(assert_some!(assert_ok!(runtime.store_mut().load())).pending_unknown_removals(), []);

        assert_ok!(block_on(runtime.handle_indication(&mut device, indication)));
        assert!(!device.mac().tx_history().is_empty());
        complete_pending_submission(&mut runtime, &mut device);
        runtime.store_mut().fail_next_store = true;
        assert_eq!(
            runtime.complete_pending_device_revocation(&mut device, unknown),
            Err(Error::Store(trust_center_store::Error::Hardware))
        );
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(unknown));
        assert_eq!(assert_some!(assert_ok!(runtime.store_mut().load())).pending_unknown_removals().len(), 1);
        // Retrying completion must retry the failed write, not silently clear
        // the in-memory transaction and claim success.
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, unknown));
        assert!(!runtime.has_pending_transactions());
    }

    #[test]
    fn unknown_rejection_finishes_if_its_parent_is_revoked_before_send_commit() {
        let mut device = coordinator();
        // The strict policy: no secured rejoin of a device not admitted.
        device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
        let parent_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent_short);
        let unknown = [0x99; 8];
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                unknown,
                ShortAddress::new(0x4455),
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert!(runtime.pending_delivery.is_some());
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                parent_short,
                TC,
                ApsUpdateDeviceStatus::DeviceLeft
            )),
        )));
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, CHILD_A));
        assert!(runtime.pending_delivery.is_none(), "do not retransmit to a revoked parent");
        assert_ok!(block_on(runtime.poll(&mut device)));
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(unknown));
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, unknown));
        assert!(!runtime.has_pending_transactions());
        assert!(device.mac().tx_history().is_empty());
    }

    #[test]
    fn unregistered_forwarder_cannot_admit_or_remove_devices() {
        let mut device = coordinator();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        let before = assert_ok!(runtime.store_mut().load());
        for status in [ApsUpdateDeviceStatus::DeviceLeft, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin] {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_A,
                    child_short,
                    [0x99; 8],
                    status
                )),
            )));
        }
        assert_eq!(assert_ok!(runtime.store_mut().load()), before);
        assert!(runtime.pending_device_replay_tombstone().is_none());
        assert!(!runtime.has_pending_transactions());
    }

    #[test]
    fn rejected_unknown_rejoin_survives_reboot_without_becoming_admitted() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        // The strict policy: no secured rejoin of a device not admitted.
        device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
        let parent_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent_short);
        let unknown = [0x99; 8];
        let update = apsme::UpdateDeviceIndication::new(
            unknown,
            ShortAddress::new(0x4455),
            CHILD_A,
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
        );
        assert_ok!(block_on(runtime.handle_indication(&mut device, apsme::SecurityIndication::UpdateDevice(update))));
        assert!(runtime.pending_delivery.is_some());
        let store = mem::take(runtime.store_mut());
        drop(runtime);
        drop(device); // Lose the volatile local-submission state.

        device = restored_coordinator(&mut security_store);
        assert!(device.aps_mut().nwk_mut().restore_child(CHILD_A, parent_short, true, true, true, 8));
        let mut rebooted = TrustCenterRuntime::new(store);
        assert_ok!(rebooted.restore_before_replay(&mut device));
        assert_ok!(device.restore_incoming_replay_state(&mut security_store));
        assert!(device.mac().tx_history().is_empty());
        assert_ok!(block_on(rebooted.resume_after_replay_restore(&mut device)));
        assert!(rebooted.pending_delivery.is_some(), "removal is resent after the restore barrier");
        assert!(rebooted.table().device(&unknown).is_none());
        assert!(assert_some!(assert_ok!(rebooted.store_mut().load())).device(&unknown).is_none());

        // Even an otherwise-permitted new join cannot overtake removal at the
        // old parent and create an admitted entry while that command is live.
        assert_ok!(block_on(rebooted.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                update.device_address,
                update.device_short_address,
                update.source_address,
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin
            )),
        )));
        assert!(rebooted.table().device(&unknown).is_none());
        complete_pending_submission(&mut rebooted, &mut device);
        assert_ok!(rebooted.complete_pending_device_revocation(&mut device, unknown));
        assert_eq!(assert_some!(assert_ok!(rebooted.store_mut().load())).pending_unknown_removals(), []);
    }

    /// The device and the admission decision of a `Joined` host event.
    #[cfg(feature = "host-passthrough")]
    fn joined(event: Option<TrustCenterHostEvent>) -> Option<(IeeeAddress, bool)> {
        if let TrustCenterHostEvent::Joined {
            admitted,
            device_address,
            parent_address: _,
            short_address: _,
            status: _,
        } = event?
        {
            Some((device_address, admitted))
        } else {
            None
        }
    }

    /// `host-passthrough`: join decisions, departure reports and removals
    /// are queued for the network co-processor host.
    #[test]
    #[cfg(feature = "host-passthrough")]
    fn trust_center_decisions_are_reported_to_the_host() {
        let mut device = coordinator();
        // The strict policy: no secured rejoin of a device not admitted.
        device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = false;
        let short_a = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_eq!(runtime.take_host_event(), None);

        join(&mut runtime, &mut device, CHILD_A, short_a);
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Joined {
                device_address: CHILD_A,
                short_address:  short_a,
                parent_address: TC,
                status:         ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                admitted:       true,
            })
        );
        // Its authenticated announcement: it holds the network key.
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Authorized {
                device_address:  CHILD_A,
                short_address:   short_a,
                result:          0,
                unique_link_key: false,
            })
        );
        assert_eq!(runtime.take_host_event(), None);

        // An unknown device's secured rejoin through CHILD_A is refused.
        let unknown = [0x99; 8];
        let rejoin = apsme::UpdateDeviceIndication::new(
            unknown,
            ShortAddress::new(0x4455),
            CHILD_A,
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
        );
        assert_ok!(block_on(runtime.handle_indication(&mut device, apsme::SecurityIndication::UpdateDevice(rejoin))));
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Joined {
                device_address: unknown,
                short_address:  ShortAddress::new(0x4455),
                parent_address: CHILD_A,
                status:         ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
                admitted:       false,
            })
        );
        complete_pending_submission(&mut runtime, &mut device);
        assert_ok!(runtime.complete_pending_device_revocation(&mut device, unknown));

        // A device that has not completed its admission and rejoins without
        // `allow_rejoins` is removed by the Trust Center.
        let short_b = ShortAddress::new(0x5566);
        begin_join(&mut runtime, &mut device, CHILD_B, short_b);
        assert_eq!(joined(runtime.take_host_event()), Some((CHILD_B, true)));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_B,
                short_b,
                CHILD_A,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert_eq!(joined(runtime.take_host_event()), Some((CHILD_B, false)));
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Removed {
                device_address: CHILD_B,
                short_address:  short_b,
                parent_address: CHILD_A,
            })
        );

        // The coordinator reports its own child's departure.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short_a,
                TC,
                ApsUpdateDeviceStatus::DeviceLeft
            )),
        )));
        assert_eq!(
            runtime.take_host_event(),
            Some(TrustCenterHostEvent::Left { device_address: CHILD_A, short_address: short_a, parent_address: TC })
        );
        assert_eq!(runtime.take_host_event(), None);
        assert_eq!(runtime.take_host_events_dropped(), 0);
    }

    /// An Update-Device of `CHILD_B` joining through the router `router`
    /// (`CHILD_A`) at `router_short`, authenticated as `security`.
    fn update_through(
        status: ApsUpdateDeviceStatus,
        security: apsme::UpdateDeviceSecurity,
        router_short: ShortAddress,
    ) -> apsme::SecurityIndication {
        apsme::SecurityIndication::UpdateDevice(
            apsme::UpdateDeviceIndication::new(CHILD_B, ShortAddress::new(0x23D9), CHILD_A, status)
                .with_source(security, router_short),
        )
    }

    /// A router of a network restored from an `EmberZNet` Trust Center in
    /// hashed link-key mode is in no table here. Its Update-Device, which the
    /// APS layer verified under the key the root derives for it, registers it
    /// (that key, verified, its network address) and admits the joiner
    /// through it; the floor of the frame that proved the key stays.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_router_of_the_restored_network_forwards_joins_under_its_hashed_key() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        assert_eq!(device.aps().security().ezsp_hashed_link_key_root(), Some(&root));
        let router_key = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        let router_short = ShortAddress::new(0x4C21);
        device.aps_mut().nwk_mut().update_neighbor_address(router_short, CHILD_A);
        // What the APS layer installed when the key verified the command.
        let proven = ApsLinkKeyEntry::new(7, true, router_key, ApsKeyType::TrustCenterLinkKey, 0, 0, CHILD_A);
        assert_ok!(device.aps_mut().security_mut().add_key(proven));
        device.mac_mut().clear_tx_history();

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::LinkKey,
                router_short
            ),
        )));
        let router = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(router.key_origin, trust_center::KeyOrigin::EzspHashed);
        assert_eq!(router.key_attributes, trust_center::KeyAttributes::Verified);
        assert_eq!(router.link_key, router_key);
        assert_eq!(device.aps().nwk().find_short_by_ieee(&CHILD_A), Some(router_short));
        let entry = assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey));
        assert!(entry.incoming_frame_counter_valid && entry.incoming_frame_counter == 7, "the floor stays");
        let joiner = *assert_some!(runtime.table().device(&CHILD_B));
        assert_eq!(joiner.parent_address, CHILD_A);
        assert!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).network_key_pending);
        assert_eq!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).device.link_key, router_key);
        assert!(!device.mac().tx_history().is_empty(), "the network key goes out through the router");
    }

    /// A legacy router of the restored network (it holds only the global
    /// link key) that secured-rejoined gets the key the root derives for it,
    /// provisional: the APS layer keeps trying the global key for it. Its
    /// next Update-Device under the global key keeps it on the global key
    /// (no key derived for it again, stored once) and admits the joiner
    /// through it. A verified derived key never changes that way.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_restored_legacy_router_keeps_the_global_key_its_reports_prove() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        lenient(&mut device);
        let router_short = assert_some!(add_sleepy_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                router_short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        let derived = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        let entry = assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(entry.key, derived);
        assert!(entry.global_key_fallback, "an unproven derived key keeps the global key open");
        assert!(device.aps().security().global_key_fallback_open(&CHILD_A));

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey,
                router_short
            ),
        )));
        let router = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(router.key_origin, trust_center::KeyOrigin::DefaultGlobal);
        assert_eq!(router.link_key, DEFAULT_TC_LINK_KEY);
        assert_eq!((router.parent_address, router.short_address), (TC, router_short), "its location stays");
        let stored = assert_some!(stored_device(runtime.store_mut(), CHILD_A));
        assert_eq!(stored.device.key_origin, trust_center::KeyOrigin::DefaultGlobal);
        let replaced = assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey));
        assert_eq!(replaced.key, DEFAULT_TC_LINK_KEY);
        assert!(!replaced.global_key_fallback);
        assert_eq!(assert_some!(runtime.table().device(&CHILD_B)).parent_address, CHILD_A, "the joiner is admitted");
        // A later secured rejoin derives nothing for it again.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                router_short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);

        // A proven (verified) derived key stays whatever the global key says.
        let mut proven_device = coordinator();
        lenient(&mut proven_device);
        let proven_short = assert_some!(add_sleepy_child(&mut proven_device, CHILD_A));
        let mut proven_runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(proven_runtime.initialize(&mut proven_device)));
        assert_ok!(proven_runtime.set_ezsp_hashed_link_key_root(&mut proven_device, Some(root)));
        assert_ok!(block_on(proven_runtime.handle_indication(
            &mut proven_device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                proven_short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        proven_device.aps_mut().security_mut().commit_frame_counter(&CHILD_A, ApsKeyType::TrustCenterLinkKey, 5);
        run_seconds(&mut proven_runtime, &mut proven_device, 1);
        assert_ok!(block_on(proven_runtime.handle_indication(
            &mut proven_device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey,
                proven_short
            ),
        )));
        let proven_router = *assert_some!(proven_runtime.table().device(&CHILD_A));
        assert_eq!(proven_router.key_origin, trust_center::KeyOrigin::EzspHashed);
        assert_eq!(proven_router.key_attributes, trust_center::KeyAttributes::Verified);
        assert_eq!(proven_router.link_key, derived);
    }

    /// A sleepy child of the coordinator looks for a new parent without a
    /// Leave (an Aqara-class sensor after a coordinator reset) and
    /// secured-rejoins through a router, keeping its address: the router's
    /// admitted Update-Device evicts the stale child entry (the child-table
    /// snapshot changes), so unicasts to it no longer wait in the
    /// coordinator's indirect queue. A refused rejoin evicts nothing.
    #[test]
    fn a_child_that_rejoined_through_a_router_is_no_longer_held_as_a_child() {
        let router_short = ShortAddress::new(0x4C21);
        let moved = ShortAddress::new(0x23D9);
        let setup = |admit: bool| {
            let mut device = coordinator();
            lenient(&mut device);
            device.bdb_mut().attributes_mut().trust_center_admit_secured_rejoins = admit;
            device.bdb_mut().attributes_mut().trust_center_allow_rejoins = admit;
            let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
            let initialized = block_on(runtime.initialize(&mut device));
            assert!(initialized.is_ok(), "{initialized:?}");
            device.aps_mut().nwk_mut().update_neighbor_address(router_short, CHILD_A);
            let capability = sleepy_capability();
            assert_eq!(device.aps_mut().nwk_mut().handle_child_rejoin(moved, CHILD_B, capability, true), Ok(moved));
            (device, runtime)
        };
        let held = |device: &ZigbeeDevice<mock::Mac>| {
            device.aps().nwk().neighbor_table().children().any(|child| child.ieee_address == CHILD_B)
        };
        let rejoin = update_through(
            ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
            apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey,
            router_short,
        );

        // Refused (an unknown device, secured rejoins off): kept.
        let (mut refusing, mut refusing_runtime) = setup(false);
        assert_ok!(block_on(refusing_runtime.handle_indication(&mut refusing, rejoin)));
        assert!(held(&refusing), "a refused rejoin does not move the child");

        let (mut device, mut runtime) = setup(true);
        assert!(held(&device));
        let snapshot = device.aps().nwk().child_table_fingerprint();
        assert_ok!(block_on(runtime.handle_indication(&mut device, rejoin)));
        assert!(!held(&device), "the moved child is evicted");
        assert_ne!(device.aps().nwk().child_table_fingerprint(), snapshot, "the child-table snapshot changes");
        assert_eq!(assert_some!(runtime.table().device(&CHILD_B)).parent_address, CHILD_A);
    }

    /// Make `address` refused as `kind`, durably first (as the router app
    /// does).
    #[cfg(feature = "ncp-capacity")]
    fn deny<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &ZigbeeDevice<mock::Mac>,
        security_store: &mut RamSecurityStateStore,
        address: IeeeAddress,
        kind: DenyKind,
    ) -> Option<IeeeAddress>
    where
        S: TrustCenterDeviceStore,
    {
        let (entry, evicted) = runtime.stage_denied_device(device, address, kind).ok()?;
        if let Some(gone) = evicted {
            security_store.retain_denied_devices(&|kept| kept.address != gone).ok()?;
            let _: bool = runtime.forget_denied_device(&gone);
        }
        security_store.commit_denied_device(entry).ok()?;
        runtime.complete_denied_device(entry, evicted);
        evicted
    }

    /// A blocked device is refused whatever it tries: a join (even while the
    /// host has joining open), a Trust Center rejoin, a Request-Key and a
    /// Verify-Key; a secured rejoin gets it removed through its parent. The
    /// entry survives a restart (the security store holds it). A device that
    /// is not on the list joins as before.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_blocked_device_is_refused_and_stays_refused_after_a_restart() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        runtime.set_join_window(true);
        assert_eq!(deny(&mut runtime, &device, &mut security_store, CHILD_A, DenyKind::Blocked), None);
        assert_eq!(
            runtime.stage_denied_device(&device, TC, DenyKind::Blocked).err(),
            Some(Error::Policy(trust_center::Error::InvalidAddress)),
            "the Trust Center itself is never refused"
        );

        let short = ShortAddress::new(0x2345);
        device.mac_mut().clear_tx_history();
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        assert!(runtime.table().device(&CHILD_A).is_none(), "a blocked join is refused");
        assert!(device.mac().tx_history().is_empty(), "no network key goes out");
        assert_eq!(joined(runtime.take_host_event()), Some((CHILD_A, false)));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
            )),
        )));
        assert!(runtime.table().device(&CHILD_A).is_none(), "a Trust Center rejoin is refused");
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        assert!(device.mac().tx_history().is_empty(), "no key for a blocked device");
        // It holds the network key and secured-rejoins: removed through its
        // parent.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                CHILD_A,
                short,
                TC,
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin
            )),
        )));
        assert!(runtime.table().device(&CHILD_A).is_none(), "a secured rejoin admits nothing");
        assert!(
            assert_some!(runtime.live_state())
                .pending_unknown_removals()
                .iter()
                .any(|pending| pending.device_address == CHILD_A),
            "the removal through its parent is staged"
        );

        // Another device joins as before.
        begin_join(&mut runtime, &mut device, CHILD_B, ShortAddress::new(0x3456));
        assert!(runtime.table().device(&CHILD_B).is_some());

        let mut restarted = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(restarted.initialize_with_security_store(&mut device, &mut security_store)));
        assert_eq!(restarted.denied_devices().len(), 1);
        assert_eq!(assert_some!(restarted.denied_devices().first()).kind, DenyKind::Blocked);
        restarted.set_join_window(true);
        begin_join(&mut restarted, &mut device, CHILD_A, short);
        assert!(restarted.table().device(&CHILD_A).is_none(), "still refused after a restart");
    }

    /// The tombstone of a removed device refuses it until it associates
    /// afresh while the host has joining open: that join clears the tombstone
    /// (the owner then drops it from the store) and is admitted. A full list
    /// makes room by its oldest tombstone, never by a blocked device.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_removal_tombstone_yields_to_a_fresh_association_in_a_join_window() {
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        assert_eq!(deny(&mut runtime, &device, &mut security_store, CHILD_A, DenyKind::Removed), None);
        let short = ShortAddress::new(0x2345);

        // Joining open on the coordinator alone (not the host's window).
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        assert!(runtime.table().device(&CHILD_A).is_none(), "refused outside the host's join window");
        assert_eq!(runtime.pending_denied_clearance(), None);

        runtime.set_join_window(true);
        begin_join(&mut runtime, &mut device, CHILD_A, short);
        assert!(runtime.table().device(&CHILD_A).is_some(), "a fresh association in the window is admitted");
        assert_eq!(runtime.denied_devices(), []);
        assert_eq!(runtime.pending_denied_clearance(), Some(CHILD_A));
        assert_ok!(security_store.retain_denied_devices(&|entry| entry.address != CHILD_A));
        runtime.complete_denied_clearance(&CHILD_A);
        assert_eq!(runtime.pending_denied_clearance(), None);

        // Full: the oldest tombstone goes, blocked devices never do.
        let addresses: Vec<IeeeAddress, MAX_PERSISTENT_DENIED_DEVICES> =
            (0_u8..).take(MAX_PERSISTENT_DENIED_DEVICES).map(|index| [0x50 | index; 8]).collect();
        for (index, address) in addresses.iter().enumerate() {
            let kind = if index == 1 { DenyKind::Removed } else { DenyKind::Blocked };
            assert_eq!(deny(&mut runtime, &device, &mut security_store, *address, kind), None);
        }
        let oldest_tombstone = *assert_some!(addresses.get(1));
        assert_eq!(
            deny(&mut runtime, &device, &mut security_store, CHILD_B, DenyKind::Removed),
            Some(oldest_tombstone)
        );
        assert!(!runtime.denied_devices().iter().any(|entry| entry.address == oldest_tombstone));
        // Every entry blocked: nothing makes room.
        assert_eq!(deny(&mut runtime, &device, &mut security_store, CHILD_B, DenyKind::Blocked), None);
        assert_eq!(runtime.stage_denied_device(&device, [0x7E; 8], DenyKind::Blocked).err(), Some(Error::DenyListFull));
    }

    /// A key-pair entry that is not the derived key (anyone holding the
    /// network key can get a private one) does not register a router.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_router_whose_entry_is_not_its_hashed_key_is_not_registered() {
        let mut device = coordinator();
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some([0x3C; 16])));
        let other = ApsLinkKeyEntry::new(7, true, [0x77; 16], ApsKeyType::TrustCenterLinkKey, 0, 0, CHILD_A);
        assert_ok!(device.aps_mut().security_mut().add_key(other));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::LinkKey,
                ShortAddress::new(0x4C21)
            ),
        )));
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(runtime.table().device(&CHILD_B).is_none());
    }

    /// A legacy router (it holds the network key and only the global link
    /// key) forwards joins with a global-key Update-Device, as `EmberZNet`
    /// accepts: honoured, the network key goes out through it, but it is not
    /// registered (no record, no APS key pair: the global key proves nothing
    /// beyond the network key). Its next Update-Device is honoured the same
    /// way. A NWK-only Update-Device of an unregistered router stays ignored.
    #[test]
    fn a_legacy_router_on_the_global_key_forwards_joins_and_a_nwk_only_one_does_not() {
        let mut device = coordinator();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let router_short = ShortAddress::new(0x4C21);
        device.aps_mut().nwk_mut().update_neighbor_address(router_short, CHILD_A);

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::NetworkOnly,
                router_short
            ),
        )));
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(runtime.table().device(&CHILD_B).is_none());

        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey,
                router_short
            ),
        )));
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(stored_device(runtime.store_mut(), CHILD_A).is_none());
        assert!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey).is_none());
        assert_eq!(device.aps().nwk().find_short_by_ieee(&CHILD_A), Some(router_short));
        assert_eq!(assert_some!(runtime.table().device(&CHILD_B)).parent_address, CHILD_A);
        let tunnel = assert_some!(device.mac().tx_history().first());
        assert!(
            matches!(tunnel.dst, zigbee_types::MacAddress::Short(_, short) if short == router_short),
            "the network key goes out through the router"
        );

        // Its report of the joiner's departure is honoured as well.
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::DeviceLeft,
                apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey,
                router_short
            ),
        )));
        assert_eq!(runtime.pending_device_replay_tombstone(), Some(CHILD_B));
        assert!(runtime.table().device(&CHILD_A).is_none());
    }

    /// Anyone holding the network key can secure an APS command with the
    /// default global key in a router's name. Such an Update-Device naming a
    /// router of the restored network (one that holds its `EmberZNet` hashed
    /// key) registers nothing and stores nothing, however often it comes; a
    /// Request-Key in that router's name then stages and sends nothing (no
    /// key under a key-load key derived from the global key), while the
    /// router's own Update-Device under its hashed key still authenticates
    /// and registers it. No join window is open and joining is not permitted.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_forged_global_key_router_gets_no_record_and_no_key() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        lenient(&mut device);
        device.bdb_mut().attributes_mut().trust_center_link_key_request_policy =
            attributes::TrustCenterLinkKeyRequestPolicy::AnyDevice;
        device.aps_mut().nwk_mut().nib_mut().permit_joining = false;
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        let router_short = ShortAddress::new(0x4C21);
        let journal = assert_ok!(runtime.store_mut().load());
        device.mac_mut().clear_tx_history();

        let statuses = [ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin, ApsUpdateDeviceStatus::DeviceLeft];
        for status in statuses.into_iter().cycle().take(20) {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                update_through(status, apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey, router_short),
            )));
        }
        assert!(runtime.table().device(&CHILD_A).is_none());
        assert!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey).is_none());
        assert_eq!(assert_ok!(runtime.store_mut().load()), journal, "nothing was stored");

        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        assert!(stored_device(runtime.store_mut(), CHILD_A).is_none());
        assert!(device.mac().tx_history().is_empty(), "no Transport-Key");

        // The real router, under the key the root derives for it.
        let router_key = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        let proven = ApsLinkKeyEntry::new(9, true, router_key, ApsKeyType::TrustCenterLinkKey, 0, 0, CHILD_A);
        assert_ok!(device.aps_mut().security_mut().add_key(proven));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
                apsme::UpdateDeviceSecurity::LinkKey,
                router_short
            ),
        )));
        let router = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!((router.link_key, router.key_origin), (router_key, trust_center::KeyOrigin::EzspHashed));
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey)).key,
            router_key
        );
    }

    /// A device admitted on the default global key may ask for a Trust
    /// Center link key during its join, and is answered; once the window
    /// has passed, a Request-Key in its name (secured with the global key,
    /// which anyone holding the network key can do) stages and sends
    /// nothing, and the device stays on the global key.
    #[test]
    fn a_request_key_under_the_global_key_is_answered_only_during_the_join() {
        for late in [false, true] {
            let mut device = coordinator();
            lenient(&mut device);
            device.bdb_mut().attributes_mut().trust_center_link_key_request_policy =
                attributes::TrustCenterLinkKeyRequestPolicy::AnyDevice;
            let parent = assert_some!(add_child(&mut device, CHILD_A));
            let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
            assert_ok!(block_on(runtime.initialize(&mut device)));
            join(&mut runtime, &mut device, CHILD_A, parent);
            assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
            if late {
                run_seconds(&mut runtime, &mut device, 61);
            }
            device.mac_mut().clear_tx_history();
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                    ApsRequestKeyType::TrustCenterLink,
                    None,
                    CHILD_A
                )),
            )));
            let staged = assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key;
            assert_eq!(staged.is_some(), !late, "late: {late}");
            assert_eq!(device.mac().tx_history().is_empty(), late, "late: {late}");
            assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
        }
    }

    /// A device on the default global key (a legacy device that never asked
    /// for a key of its own) that Trust-Center-rejoins would get the network
    /// key under a key everyone knows, so anyone claiming its address would:
    /// refused while joining is closed, whatever the host's rejoin policy
    /// (`EmberZNet` refuses such rejoins unless its time-limited well-known-key
    /// policy is on); admitted while the host's join window is open. The
    /// device keeps its entry either way.
    #[test]
    fn a_trust_center_rejoin_on_the_global_key_needs_joining_open() {
        for (unsecured_rejoins, window) in [(false, false), (true, false), (true, true)] {
            let mut device = coordinator();
            lenient(&mut device);
            let parent = assert_some!(add_child(&mut device, CHILD_A));
            let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
            assert_ok!(block_on(runtime.initialize(&mut device)));
            join(&mut runtime, &mut device, CHILD_A, parent);
            assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
            device.aps_mut().nwk_mut().nib_mut().permit_joining = false;
            runtime.set_unsecured_rejoins(unsecured_rejoins);
            runtime.set_join_window(window);
            device.mac_mut().clear_tx_history();
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(
                    CHILD_A,
                    parent,
                    TC,
                    ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin
                )),
            )));
            assert_eq!(device.mac().tx_history().is_empty(), !window, "rejoins {unsecured_rejoins}, window {window}");
            assert_eq!(assert_some!(runtime.table().device(&CHILD_A)).link_key, DEFAULT_TC_LINK_KEY);
        }
    }

    /// A Trust Center link key for a router stored without a location (it
    /// proved its hashed key when it forwarded a join) is unicast to the
    /// address the NWK layer knows it by, not broadcast.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_link_key_for_a_router_without_a_location_is_unicast() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        device.bdb_mut().attributes_mut().trust_center_link_key_request_policy =
            attributes::TrustCenterLinkKeyRequestPolicy::AnyDevice;
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        let router_key = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        let router_short = ShortAddress::new(0x4C21);
        device.aps_mut().nwk_mut().update_neighbor_address(router_short, CHILD_A);
        let proven = ApsLinkKeyEntry::new(7, true, router_key, ApsKeyType::TrustCenterLinkKey, 0, 0, CHILD_A);
        assert_ok!(device.aps_mut().security_mut().add_key(proven));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin,
                apsme::UpdateDeviceSecurity::LinkKey,
                router_short
            ),
        )));
        assert_eq!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).device.short_address.get(), 0xFFFF);
        device.mac_mut().clear_tx_history();
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A
            )),
        )));
        assert_eq!(
            assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key).key,
            router_key
        );
        let sent = assert_some!(device.mac().tx_history().first());
        assert!(
            matches!(sent.dst, zigbee_types::MacAddress::Short(_, short) if short == router_short),
            "unicast to the router, not {:?}",
            sent.dst
        );
    }

    /// "Add devices via this device": the host opens its join window and
    /// asks one router to permit joining, not the coordinator. The Trust
    /// Center admits a join through that router while the window is open,
    /// and refuses it once it is closed and the coordinator does not permit
    /// joining either.
    #[test]
    fn the_host_join_window_admits_joins_while_the_coordinator_does_not_permit() {
        let mut device = coordinator();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        device.aps_mut().nwk_mut().nib_mut().permit_joining = false;
        let through_router = || {
            update_through(
                ApsUpdateDeviceStatus::StandardDeviceUnsecuredJoin,
                apsme::UpdateDeviceSecurity::LinkKey,
                parent,
            )
        };

        assert!(!runtime.join_window());
        assert_ok!(block_on(runtime.handle_indication(&mut device, through_router())));
        assert!(runtime.table().device(&CHILD_B).is_none(), "joining is closed");

        runtime.set_join_window(true);
        assert_ok!(block_on(runtime.handle_indication(&mut device, through_router())));
        assert_eq!(assert_some!(runtime.table().device(&CHILD_B)).parent_address, CHILD_A);
    }

    /// With the hashed link-key root, a Request-Key is answered with the key
    /// the root derives (`EmberZNet`'s key for the device, deterministic):
    /// verified, it is the device's `EmberZNet` key, kept out of the backed-up
    /// key table. A verified device that asks again gets its current key.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_request_key_in_hashed_mode_hands_out_the_derived_key() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let mut device = coordinator();
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        let root = [0x3C; 16];
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        let request = || {
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_A,
            ))
        };
        let derived = derive_ezsp_hashed_link_key(&root, &CHILD_A);
        assert_ok!(block_on(runtime.handle_indication(&mut device, request())));
        let pending = assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key);
        assert_eq!(pending.key, derived);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::VerifyKey(apsme::VerifyKeyIndication::new(
                derive_verify_key_hash(&derived),
                0x04,
                CHILD_A
            )),
        )));
        let verified = *assert_some!(runtime.table().device(&CHILD_A));
        assert_eq!(verified.link_key, derived);
        assert_eq!(verified.key_origin, trust_center::KeyOrigin::EzspHashed);
        assert_eq!(verified.key_attributes, trust_center::KeyAttributes::Verified);
        assert_ok!(block_on(runtime.poll(&mut device)));

        // Asked again (`AnyDevice`, as the coordinator NCP sets it): the
        // current key, not a new one.
        device.bdb_mut().attributes_mut().trust_center_link_key_request_policy =
            attributes::TrustCenterLinkKeyRequestPolicy::AnyDevice;
        assert_ok!(block_on(runtime.handle_indication(&mut device, request())));
        let again = assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_A)).pending_link_key);
        assert_eq!(again.key, derived);
    }

    /// A device paired under this Trust Center with a random key keeps that
    /// key: it stays authoritative when the network later has a root, a new
    /// Request-Key stages it again (verifying it keeps its origin, see
    /// `zigbee_bdb`), and a device a parent reported gone that
    /// comes back with a secured rejoin gets it back, not a derived one.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_random_key_paired_device_keeps_its_key_in_hashed_mode() {
        let mut device = coordinator();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        let child = join_through_router(&mut runtime, &mut device);
        let random = [0x6D; 16];
        assert_ok!(runtime.restore_link_key(
            &mut device,
            CHILD_B,
            random,
            trust_center::KeyOrigin::GeneratedUnique,
            trust_center::KeyAttributes::Verified,
            Some((CHILD_A, child))
        ));
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some([0x3C; 16])));

        device.bdb_mut().attributes_mut().trust_center_link_key_request_policy =
            attributes::TrustCenterLinkKeyRequestPolicy::AnyDevice;
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            apsme::SecurityIndication::RequestKey(apsme::RequestKeyIndication::new(
                ApsRequestKeyType::TrustCenterLink,
                None,
                CHILD_B
            )),
        )));
        assert_eq!(
            assert_some!(assert_some!(stored_device(runtime.store_mut(), CHILD_B)).pending_link_key).key,
            random
        );
        let kept = *assert_some!(runtime.table().device(&CHILD_B));
        assert_eq!((kept.link_key, kept.key_origin), (random, trust_center::KeyOrigin::GeneratedUnique));

        // Reported gone, then back with a secured rejoin.
        let report = |status| {
            apsme::SecurityIndication::UpdateDevice(apsme::UpdateDeviceIndication::new(CHILD_B, child, CHILD_A, status))
        };
        assert_ok!(block_on(runtime.handle_indication(&mut device, report(ApsUpdateDeviceStatus::DeviceLeft))));
        // Kept with its key (not revoked), its location forgotten, marked
        // departed for the owner to make durable.
        assert_eq!(runtime.pending_device_replay_tombstone(), None);
        let gone = *assert_some!(runtime.table().device(&CHILD_B));
        assert_eq!((gone.parent_address, gone.short_address.get(), gone.link_key), ([0; 8], 0xFFFF, random));
        let marker = assert_some!(runtime.pending_departed_key());
        assert_eq!(marker.address, CHILD_B);
        assert!(runtime.keeps_departed_key(marker));
        assert_ok!(block_on(
            runtime.handle_indication(&mut device, report(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))
        ));
        let back = *assert_some!(runtime.table().device(&CHILD_B));
        assert_eq!(back.link_key, random);
        assert_eq!(back.key_origin, trust_center::KeyOrigin::GeneratedUnique);
        assert_eq!((back.parent_address, back.short_address), (CHILD_A, child));
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_B, ApsKeyType::TrustCenterLinkKey)).key,
            random
        );
        // Back on the network: no longer departed, its marker to retire.
        assert!(!runtime.keeps_departed_key(marker));
        assert_eq!(runtime.pending_departed_key(), None);
        assert!(runtime.departed_keys_to_retire());
    }

    /// What the router app does with the Trust Center's durable work after
    /// each indication and poll: tombstone and finish revocations, commit
    /// departure markers, drop stale ones.
    #[cfg(feature = "ncp-capacity")]
    fn service_departed<S>(
        runtime: &mut TrustCenterRuntime<S>,
        device: &mut ZigbeeDevice<mock::Mac>,
        security_store: &mut RamSecurityStateStore,
    ) where
        S: TrustCenterDeviceStore,
    {
        while let Some(address) = runtime.pending_device_replay_tombstone() {
            assert_ok!(security_store.tombstone_replay_counters(ReplayCounterTombstone::Device(address)));
            assert_ok!(runtime.complete_pending_device_revocation(device, address));
        }
        while let Some(departed) = runtime.pending_departed_key() {
            assert_ok!(security_store.commit_departed_key(departed));
            runtime.complete_departed_key(departed);
        }
        if runtime.departed_keys_to_retire() {
            let kept = &*runtime;
            let _: usize =
                assert_ok!(security_store.retain_departed_keys(&|departed| kept.keeps_departed_key(departed)));
            runtime.complete_departed_key_retirement();
        }
    }

    /// The departure markers `security_store` holds.
    #[cfg(feature = "ncp-capacity")]
    fn stored_markers(security_store: &mut RamSecurityStateStore) -> Vec<DepartedKey, DEPARTED_KEYS> {
        let mut markers = Vec::new();
        let mut room = true;
        assert_eq!(security_store.visit_departed_keys(&mut |departed| room &= markers.push(departed).is_ok()), Ok(()));
        assert!(room, "more markers than the bound");
        markers
    }

    /// The Update-Device of `status` for `address` (at `short`) from the
    /// router `CHILD_A` (at `router_short`) under the router's own key.
    #[cfg(feature = "ncp-capacity")]
    fn router_reports(
        address: IeeeAddress,
        short: ShortAddress,
        status: ApsUpdateDeviceStatus,
        router_short: ShortAddress,
    ) -> apsme::SecurityIndication {
        apsme::SecurityIndication::UpdateDevice(
            apsme::UpdateDeviceIndication::new(address, short, CHILD_A, status)
                .with_source(apsme::UpdateDeviceSecurity::LinkKey, router_short),
        )
    }

    /// A coordinator restart on the journals: the Trust Center journal of
    /// `runtime`, the security journal `security_store` and the router
    /// `CHILD_A` back in the child table at `router_short`.
    #[cfg(feature = "ncp-capacity")]
    fn restart(
        runtime: &mut TrustCenterRuntime<RamTrustCenterDeviceStore>,
        device: &mut ZigbeeDevice<mock::Mac>,
        security_store: &mut RamSecurityStateStore,
        router_short: ShortAddress,
    ) {
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&assert_some!(assert_ok!(runtime.store_mut().load()))));
        *device = restored_coordinator(security_store);
        lenient(device);
        restore_child_at(device, CHILD_A, router_short);
        *runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize_with_security_store(device, security_store)));
    }

    /// A device paired with a random key (an earlier image's, in a network
    /// that has a hashed-TCLK root since) that its parent reported gone under
    /// the parent's own key stays in the journal with its key, marked
    /// departed in the security journal. After a coordinator restart it comes
    /// back with a secured rejoin, or with a Trust Center rejoin the host lets
    /// in, under its own key: no derived (provisional) key, no re-pairing.
    /// Without the host's consent its Trust Center rejoin stays refused, with
    /// joining closed and also while joining is open: its admission is not
    /// complete, so only the rejoin policy admits it.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn after_a_restart_a_departed_random_key_device_rejoins_under_its_own_key() {
        let root = [0x3C; 16];
        let random = [0x6D; 16];
        for rejoin in
            [ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin]
        {
            let (mut device, mut security_store) = coordinator_with_security_store();
            lenient(&mut device);
            let router_short = assert_some!(add_child(&mut device, CHILD_A));
            let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
            assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
            join(&mut runtime, &mut device, CHILD_A, router_short);
            let child = ShortAddress::new(0x23D9);
            assert_ok!(runtime.restore_link_key(
                &mut device,
                CHILD_B,
                random,
                trust_center::KeyOrigin::GeneratedUnique,
                trust_center::KeyAttributes::Verified,
                Some((CHILD_A, child))
            ));
            assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                router_reports(CHILD_B, child, ApsUpdateDeviceStatus::DeviceLeft, router_short)
            )));
            assert_eq!(runtime.pending_device_replay_tombstone(), None, "not revoked");
            service_departed(&mut runtime, &mut device, &mut security_store);
            let markers = stored_markers(&mut security_store);
            let marker = *assert_some!(markers.first());
            assert_eq!((marker.address, marker.key_fingerprint), (CHILD_B, key_fingerprint(&random)));

            restart(&mut runtime, &mut device, &mut security_store, router_short);
            let rebooted = &mut device;
            assert!(runtime.keeps_departed_key(marker), "the marker is restored");
            assert_eq!(
                assert_some!(rebooted.aps().security().find_key(&CHILD_B, ApsKeyType::TrustCenterLinkKey)).key,
                random,
                "its key is installed from the journal"
            );
            if rejoin == ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin {
                // Joining closed, no consent: refused, nothing sent.
                rebooted.bdb_mut().attributes_mut().trust_center_allow_joins = false;
                rebooted.aps_mut().nwk_mut().nib_mut().permit_joining = false;
                rebooted.mac_mut().clear_tx_history();
                assert_ok!(block_on(
                    runtime.handle_indication(rebooted, router_reports(CHILD_B, child, rejoin, router_short))
                ));
                assert!(rebooted.mac().tx_history().is_empty(), "no network key without the host's consent");
                assert!(runtime.keeps_departed_key(marker), "still departed");
                // Joining open, still no consent: open joining admits new
                // devices, not this rejoin.
                rebooted.bdb_mut().attributes_mut().trust_center_allow_joins = true;
                rebooted.aps_mut().nwk_mut().nib_mut().permit_joining = true;
                assert_ok!(block_on(
                    runtime.handle_indication(rebooted, router_reports(CHILD_B, child, rejoin, router_short))
                ));
                assert!(rebooted.mac().tx_history().is_empty(), "no network key while joining is open");
                assert!(runtime.keeps_departed_key(marker), "still departed while joining is open");
                assert_eq!(
                    assert_some!(runtime.table().device(&CHILD_B)).link_key,
                    random,
                    "kept with its key while joining is open"
                );
                rebooted.bdb_mut().attributes_mut().trust_center_allow_joins = false;
                rebooted.aps_mut().nwk_mut().nib_mut().permit_joining = false;
                runtime.set_unsecured_rejoins(true);
            }
            rebooted.mac_mut().clear_tx_history();
            assert_ok!(block_on(
                runtime.handle_indication(rebooted, router_reports(CHILD_B, child, rejoin, router_short))
            ));
            if rejoin == ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin {
                assert!(!rebooted.mac().tx_history().is_empty(), "the network key, tunnelled through the router");
            }
            let back = *assert_some!(runtime.table().device(&CHILD_B));
            assert_eq!(
                (back.link_key, back.key_origin, back.key_attributes),
                (random, trust_center::KeyOrigin::GeneratedUnique, trust_center::KeyAttributes::Verified),
                "{rejoin:?}"
            );
            assert_eq!((back.parent_address, back.short_address), (CHILD_A, child));
            assert_eq!(
                assert_some!(rebooted.aps().security().find_key(&CHILD_B, ApsKeyType::TrustCenterLinkKey)).key,
                random
            );
            service_departed(&mut runtime, rebooted, &mut security_store);
            assert!(stored_markers(&mut security_store).is_empty(), "back on the network: marker retired");
        }
    }

    /// At most `DEPARTED_KEYS` devices stay departed with their key: the
    /// trusted departure after them revokes the one that departed longest
    /// ago (its record, key, replay floors and marker), never a device kept
    /// after a departure reported under the global key. After a restart that
    /// evicted device's secured rejoin gets the key the root derives, which it
    /// may not hold: registered provisional (not verified, as the derivation
    /// is a guess), and it stays so while no APS frame under it
    /// authenticates; the others still get their own keys.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn the_departure_longest_ago_is_evicted_and_gets_a_provisional_derived_key_after_a_restart() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let root = [0x3C; 16];
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let router_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        join(&mut runtime, &mut device, CHILD_A, router_short);
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
        let departing: [(IeeeAddress, ShortAddress, [u8; 16]); DEPARTED_KEYS + 1] = array::from_fn(|slot| {
            let index = u8::try_from(slot).unwrap_or(u8::MAX);
            ([0x40 | index; 8], ShortAddress::new(0x3000 | u16::from(index)), [0x80 | index; 16])
        });
        let untrusted = ([0x5F; 8], ShortAddress::new(0x3FFF), [0x5F; 16]);
        for &(address, short, key) in departing.iter().chain([&untrusted]) {
            assert_ok!(runtime.restore_link_key(
                &mut device,
                address,
                key,
                trust_center::KeyOrigin::GeneratedUnique,
                trust_center::KeyAttributes::Verified,
                Some((CHILD_A, short))
            ));
        }
        // A departure reported under the global key: kept, never marked.
        assert_ok!(block_on(
            runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::UpdateDevice(
                    apsme::UpdateDeviceIndication::new(
                        untrusted.0,
                        untrusted.1,
                        CHILD_A,
                        ApsUpdateDeviceStatus::DeviceLeft
                    )
                    .with_source(apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey, router_short)
                )
            )
        ));
        assert_eq!(runtime.pending_departed_key(), None);

        for &(address, short, _) in &departing {
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                router_reports(address, short, ApsUpdateDeviceStatus::DeviceLeft, router_short)
            )));
            service_departed(&mut runtime, &mut device, &mut security_store);
        }
        let &(evicted, evicted_short, evicted_key) = assert_some!(departing.first());
        assert!(runtime.table().device(&evicted).is_none(), "the departure longest ago is revoked");
        assert!(device.aps().security().find_key(&evicted, ApsKeyType::TrustCenterLinkKey).is_none());
        let markers = stored_markers(&mut security_store);
        assert_eq!(markers.len(), DEPARTED_KEYS);
        assert!(
            departing.iter().skip(1).all(|&(address, _, _)| markers.iter().any(|marker| marker.address == address))
        );
        let kept = *assert_some!(runtime.table().device(&untrusted.0));
        assert_eq!((kept.link_key, kept.parent_address), (untrusted.2, [0; 8]), "the untrusted departure stays");

        restart(&mut runtime, &mut device, &mut security_store, router_short);
        let rebooted = &mut device;
        assert_ok!(block_on(runtime.handle_indication(
            rebooted,
            router_reports(evicted, evicted_short, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, router_short)
        )));
        let back = *assert_some!(runtime.table().device(&evicted));
        assert_ne!(back.link_key, evicted_key);
        assert_eq!(back.link_key, derive_ezsp_hashed_link_key(&root, &evicted));
        assert_eq!(back.key_origin, trust_center::KeyOrigin::EzspHashed);
        assert_eq!(back.key_attributes, trust_center::KeyAttributes::Provisional);
        run_seconds(&mut runtime, rebooted, 2);
        assert_eq!(
            assert_some!(runtime.table().device(&evicted)).key_attributes,
            trust_center::KeyAttributes::Provisional
        );
        for &(address, short, key) in departing.iter().skip(1) {
            assert_ok!(block_on(runtime.handle_indication(
                rebooted,
                router_reports(address, short, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, router_short)
            )));
            assert_eq!(assert_some!(runtime.table().device(&address)).link_key, key);
        }
    }

    /// A marker the owner did not retire before a restart (the device had
    /// rejoined) is dropped at start: that device is not departed, so a later
    /// departure reported under the global key cannot make it one that a
    /// trusted departure would evict.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_stale_departure_marker_is_dropped_at_start() {
        let random = [0x6D; 16];
        let (mut device, mut security_store) = coordinator_with_security_store();
        lenient(&mut device);
        let router_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize_with_security_store(&mut device, &mut security_store)));
        join(&mut runtime, &mut device, CHILD_A, router_short);
        let child = ShortAddress::new(0x23D9);
        assert_ok!(runtime.restore_link_key(
            &mut device,
            CHILD_B,
            random,
            trust_center::KeyOrigin::GeneratedUnique,
            trust_center::KeyAttributes::Verified,
            Some((CHILD_A, child))
        ));
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            router_reports(CHILD_B, child, ApsUpdateDeviceStatus::DeviceLeft, router_short)
        )));
        service_departed(&mut runtime, &mut device, &mut security_store);
        assert_ok!(block_on(runtime.handle_indication(
            &mut device,
            router_reports(CHILD_B, child, ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin, router_short)
        )));
        assert!(runtime.departed_keys_to_retire());
        assert_eq!(stored_markers(&mut security_store).len(), 1, "not retired before the restart");

        restart(&mut runtime, &mut device, &mut security_store, router_short);
        let rebooted = &mut device;
        assert!(stored_markers(&mut security_store).is_empty(), "dropped at start");
        assert_ok!(block_on(
            runtime.handle_indication(
                rebooted,
                apsme::SecurityIndication::UpdateDevice(
                    apsme::UpdateDeviceIndication::new(CHILD_B, child, CHILD_A, ApsUpdateDeviceStatus::DeviceLeft)
                        .with_source(apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey, router_short)
                )
            )
        ));
        assert_eq!(runtime.pending_departed_key(), None);
        let marker = DepartedKey::new(CHILD_B, key_fingerprint(&random), 0);
        assert!(!runtime.keeps_departed_key(marker));
    }

    /// A departure reported by a router that authenticated only with the
    /// default global key (anyone holding the network key can send that, in
    /// a legacy router's name) revokes nothing secret: a device with a random
    /// key stays in the journal with it, its location forgotten, its key
    /// installed; after a restart its secured rejoin finds its own key. A
    /// device on the global key is revoked as before.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_departure_reported_under_the_global_key_keeps_a_secret_key() {
        let mut device = coordinator();
        lenient(&mut device);
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some([0x3C; 16])));
        let router_short = ShortAddress::new(0x4C21);
        let child = ShortAddress::new(0x23D9);
        device.aps_mut().nwk_mut().update_neighbor_address(router_short, CHILD_A);
        let random = [0x6D; 16];
        assert_ok!(runtime.restore_link_key(
            &mut device,
            CHILD_B,
            random,
            trust_center::KeyOrigin::GeneratedUnique,
            trust_center::KeyAttributes::Verified,
            Some((CHILD_A, child))
        ));
        let forged = |status| {
            apsme::SecurityIndication::UpdateDevice(
                apsme::UpdateDeviceIndication::new(CHILD_B, child, CHILD_A, status)
                    .with_source(apsme::UpdateDeviceSecurity::DefaultGlobalLinkKey, router_short),
            )
        };
        assert_ok!(block_on(runtime.handle_indication(&mut device, forged(ApsUpdateDeviceStatus::DeviceLeft))));
        assert_eq!(runtime.pending_device_replay_tombstone(), None);
        let kept = assert_some!(stored_device(runtime.store_mut(), CHILD_B));
        assert_eq!((kept.device.link_key, kept.device.key_origin), (random, trust_center::KeyOrigin::GeneratedUnique));
        assert_eq!((kept.device.parent_address, kept.device.short_address.get()), ([0; 8], 0xFFFF));
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_B, ApsKeyType::TrustCenterLinkKey)).key,
            random
        );

        // A restart, then the device's secured rejoin: its own key.
        let saved = assert_some!(assert_ok!(runtime.store_mut().load()));
        let mut reboot_store = RamTrustCenterDeviceStore::new();
        assert_ok!(reboot_store.store(&saved));
        runtime = TrustCenterRuntime::new(reboot_store);
        assert_ok!(block_on(runtime.initialize(&mut device)));
        assert_ok!(block_on(
            runtime.handle_indication(&mut device, forged(ApsUpdateDeviceStatus::StandardDeviceSecuredRejoin))
        ));
        let back = *assert_some!(runtime.table().device(&CHILD_B));
        assert_eq!(
            (back.link_key, back.key_origin, back.key_attributes),
            (random, trust_center::KeyOrigin::GeneratedUnique, trust_center::KeyAttributes::Verified)
        );
        assert_eq!((back.parent_address, back.short_address), (CHILD_A, child));
    }

    /// `ALLOW_UNSECURED_REJOINS` with a root: a device of the restored
    /// network this Trust Center never admitted Trust-Center-rejoins and
    /// gets the network key under its derived key. Refused without the
    /// host's consent and without a root, as before.
    #[cfg(feature = "ncp-capacity")]
    #[test]
    fn a_trust_center_rejoin_of_an_unknown_device_uses_its_hashed_key() {
        use zigbee_aps::security::derive_ezsp_hashed_link_key;

        let root = [0x3C; 16];
        for (allowed, with_root) in [(false, true), (true, false), (true, true)] {
            let mut device = coordinator();
            lenient(&mut device);
            let parent = assert_some!(add_child(&mut device, CHILD_A));
            let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
            assert_ok!(block_on(runtime.initialize(&mut device)));
            join(&mut runtime, &mut device, CHILD_A, parent);
            if with_root {
                assert_ok!(runtime.set_ezsp_hashed_link_key_root(&mut device, Some(root)));
            }
            runtime.set_unsecured_rejoins(allowed);
            device.mac_mut().clear_tx_history();
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                update_through(
                    ApsUpdateDeviceStatus::StandardDeviceTrustCenterRejoin,
                    apsme::UpdateDeviceSecurity::LinkKey,
                    parent
                ),
            )));
            let admitted = allowed && with_root;
            assert_eq!(runtime.table().device(&CHILD_B).is_some(), admitted, "allowed {allowed}, root {with_root}");
            assert_eq!(stored_device(runtime.store_mut(), CHILD_B).is_some(), admitted);
            if admitted {
                let entry = *assert_some!(runtime.table().device(&CHILD_B));
                assert_eq!(entry.link_key, derive_ezsp_hashed_link_key(&root, &CHILD_B));
                assert_eq!(entry.key_origin, trust_center::KeyOrigin::EzspHashed);
                assert_eq!(entry.parent_address, CHILD_A);
                assert!(!device.mac().tx_history().is_empty(), "the network key goes out");
            }
        }
    }

    /// A device that joins again (MAC association or Trust Center rejoin)
    /// starts its NWK frame counter again: the NWK floor of its earlier
    /// membership goes, whichever parent reports it; so does a revoked
    /// device's.
    #[test]
    fn a_new_join_and_a_revocation_drop_the_devices_nwk_floor() {
        let mut device = coordinator();
        lenient(&mut device);
        let parent = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(RamTrustCenterDeviceStore::new());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, parent);
        let sequence = device.aps().nwk().nib().active_key_seq_number;
        let floor_of = |node: &ZigbeeDevice<mock::Mac>, address: IeeeAddress| {
            !node.aps().nwk().security().check_frame_counter_for_key(&address, sequence, 1)
        };
        assert!(device.aps_mut().nwk_mut().security_mut().commit_frame_counter_for_key(&CHILD_B, sequence, 5000));
        assert!(floor_of(&device, CHILD_B));
        let _: ShortAddress = join_through_router(&mut runtime, &mut device);
        assert!(!floor_of(&device, CHILD_B), "the join through the router dropped it");

        assert!(device.aps_mut().nwk_mut().security_mut().commit_frame_counter_for_key(&CHILD_B, sequence, 5000));
        assert_ok!(runtime.forget_device(&mut device, CHILD_B));
        assert!(!floor_of(&device, CHILD_B), "the revocation dropped it");
    }

    /// APS counters that moved are not stored at every frame: the security
    /// journal keeps the incoming floors and the reservations cover the
    /// outgoing values. They are stored with the next store, or after
    /// [`COUNTER_CHECKPOINT_INTERVAL_SECS`]; a key installed again never
    /// lowers the live floor.
    #[test]
    fn moved_counters_are_stored_coalesced() {
        let mut device = coordinator();
        // No key-exchange deadline ticking in the table (its countdown is
        // stored).
        lenient(&mut device);
        let child_short = assert_some!(add_child(&mut device, CHILD_A));
        let mut runtime = TrustCenterRuntime::new(CountingStore::default());
        assert_ok!(block_on(runtime.initialize(&mut device)));
        join(&mut runtime, &mut device, CHILD_A, child_short);
        assert_ok!(block_on(runtime.poll(&mut device)));
        let stores = runtime.store().stores;
        for counter in 1..=50_u32 {
            device.aps_mut().security_mut().commit_frame_counter(&CHILD_A, ApsKeyType::TrustCenterLinkKey, counter);
            assert_ok!(block_on(runtime.handle_indication(
                &mut device,
                apsme::SecurityIndication::RemoveDevice(apsme::RemoveDeviceIndication::new(CHILD_B, CHILD_A)),
            )));
            block_on(device.mac_mut().delay_micros(1_000_000));
            assert_ok!(block_on(runtime.poll(&mut device)));
        }
        assert_eq!(runtime.store().stores, stores, "no store for moved counters");
        assert_eq!(assert_some!(assert_some!(runtime.live_state()).device(&CHILD_A)).incoming_frame_counter, 50);
        assert_ok!(runtime.install_live_key(&mut device, CHILD_A));
        assert_eq!(
            assert_some!(device.aps().security().find_key(&CHILD_A, ApsKeyType::TrustCenterLinkKey))
                .incoming_frame_counter,
            50
        );

        for _ in 0..COUNTER_CHECKPOINT_INTERVAL_SECS.div_ceil(3_600) {
            block_on(device.mac_mut().delay_micros(3_600_000_000));
            assert_ok!(block_on(runtime.poll(&mut device)));
        }
        assert_eq!(runtime.store().stores, stores + 1, "stored once the interval passed");
        assert_eq!(assert_some!(stored_device(&mut runtime.store_mut().inner, CHILD_A)).incoming_frame_counter, 50);
    }
}
