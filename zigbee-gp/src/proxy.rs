//! Green Power proxy (GP spec A.3.5.2, A.3.6.3, A.3.9.1) – sans-IO core.
//!
//! [`Proxy`] owns the Proxy Table, the duplicate filter, the commissioning
//! mode state and a small queue of scheduled transmissions. The caller
//! (normally `zigbee-runtime`) feeds:
//!
//! * received GPDFs ([`Proxy::on_gpdf`]),
//! * received Green Power cluster commands addressed to the GP client
//!   ([`Proxy::on_client_command`]) and overheard proxy → sink commands
//!   ([`Proxy::on_server_command`]),
//! * `Device_annce` frames ([`Proxy::on_device_annce`]),
//!
//! and drains [`GpTx`] transmissions with [`Proxy::poll`]. Group membership
//! changes for the GP endpoint and persistence are reported back to the
//! caller; this module never touches the radio, flash or a clock.

use crate::{
    Error,
    Result,
    cluster::{
        CommissioningNotification,
        GP_CLUSTER_REVISION,
        GppGpdLink,
        Notification,
        NotificationResponse,
        Pairing,
        PairingSink,
        ProxyCommissioningMode,
        ProxyInfo,
        ProxyTableRequest,
        Response,
        attr,
        client_cmd,
        exit_mode,
        functionality,
        server_cmd,
        status,
    },
    codec::{Reader, Writer},
    counter::{self, DEFAULT_EXACT_COUNTER_BURST, DEFAULT_EXACT_COUNTER_REFILL_MS, ExactBudget},
    dup::{DUPLICATE_TIMEOUT_MS, DuplicateFilter},
    frame::{self, Gpdf},
    security::{self, Direction, GpdPayload},
    types::{
        ApplicationId,
        CommunicationMode,
        GpdId,
        IeeeAddress,
        KeyType,
        SecurityLevel,
        alias_seq,
        cmd,
        derive_alias,
    },
};
use core::{mem, ops::Range, slice};
use zigbee_crypto::{AesKey, ForwardAesProvider};

/// Maximum unicast sinks per Proxy Table entry.
pub const MAX_UNICAST_SINKS: usize = 2;
/// Maximum commissioned groups per Proxy Table entry.
pub const MAX_SINK_GROUPS: usize = 2;
/// Maximum destinations of one scheduled transmission.
pub const MAX_DESTINATIONS: usize = MAX_UNICAST_SINKS + MAX_SINK_GROUPS + 1;
/// Maximum Green Power cluster command payload produced by the proxy.
pub const MAX_GP_COMMAND_LEN: usize = 128;
/// Largest Green Power cluster command payload that fits one unfragmented,
/// NWK-secured APS frame.
///
/// 127-byte PSDU − 9 MAC header − 2 FCS − 8 NWK header − 14 NWK auxiliary
/// header − 4 MIC − 8 APS header − 3 ZCL header.
pub const MAX_TX_PAYLOAD: usize = 79;
/// Maximum encoded length of one Proxy Table entry.
pub const MAX_ENTRY_ENCODED_LEN: usize = 2
    + 9
    + 2
    + 1
    + 16
    + 4
    + 1
    + MAX_UNICAST_SINKS * 10
    + 1
    + MAX_SINK_GROUPS * 4
    + 1
    + 1
    + 1
    + 1
    + MAX_UNICAST_SINKS * 10;
/// `Dmin_u` of the tunnelling delay for a GPDF with `RxAfterTx` cleared
/// (GP 1.1.1 A.3.6.3.1), ms.
pub const D_MIN_U_MS: u32 = 5;
/// `Dmin_b` of the tunnelling delay for a GPDF with `RxAfterTx` set (GP 1.1.1
/// A.3.6.3.1), ms. It keeps every proxy's forward out of the GPD's receive
/// window, which opens `gpTxOffset` (20 ms) after the GPDF.
pub const D_MIN_B_MS: u32 = 32;
/// `QualityBasedDelay` per Link quality step below Excellent (A.3.6.3.1), ms.
pub const QUALITY_STEP_MS: u32 = 32;
/// Dmax of the tunnelling delay (A.3.6.3.1), ms.
pub const D_MAX_MS: u32 = 100;
/// Default commissioning window, s (`gpsCommissioningWindow` default).
pub const DEFAULT_COMMISSIONING_WINDOW_S: u16 = 180;
/// NWK broadcast address for all `RxOnWhenIdle` devices.
pub const BROADCAST_RX_ON_WHEN_IDLE: u16 = 0xFFFD;
/// Default gpTxQueueEntryLifetime, ms.
pub const DEFAULT_TX_QUEUE_LIFETIME_MS: u32 = 10_000;
/// gpTxQueue length: the GP 1.0a A.1.5.2.1.1 minimum.
#[cfg(feature = "proxy-bidirectional")]
pub const GP_TX_QUEUE_LEN: usize = 5;
/// Largest GPD command payload a GP Response can queue for a GPD: a
/// Commissioning Reply with PAN ID, protected key, key MIC and frame counter
/// is 27 bytes.
#[cfg(feature = "proxy-bidirectional")]
pub const MAX_DOWNLINK_PAYLOAD: usize = 32;
/// Largest GPDF the `TempMaster` sends to a GPD: the 7-byte MAC header, the
/// NWK header with `SrcID` and frame counter (10), the command ID, its
/// payload and the MIC (4).
#[cfg(feature = "proxy-bidirectional")]
pub const MAX_DOWNLINK_FRAME_LEN: usize = 7 + 10 + 1 + MAX_DOWNLINK_PAYLOAD + 4;
/// gpTxOffset: a queued GPDF starts (first preamble symbol) this long after
/// the *end* of the triggering GPDF, in µs.
///
/// GP 1.1.1 measures gpTxOffset (20 ms) from the *start* of the triggering
/// GPDF and allows gpMaxTxOffsetVariation (5 ms) on top (A.1.5.2.1.2/3);
/// counting from the end adds the GPDF duration (at most 4.3 ms for a
/// 127-byte PSDU), so the reply starts 20.2 to 24.3 ms after the start,
/// inside that window, and a GPD that listens for gpdMinRxWindow (5 ms + the
/// GPDF duration, A.1.6.3.2) from 20 ms after the start receives it.
/// Reference stacks agree: ZBOSS `ZB_GPD_RX_OFFSET_MS` 20, `EmberZNet`
/// `GP_RX_OFFSET_USEC` 20500 from the RX time stamp.
pub const GP_TX_OFFSET_US: u32 = 20_000;

/// Default [`Config::counter_persist_stride`].
pub const DEFAULT_COUNTER_PERSIST_STRIDE: u32 = 64;

/// Options of a Proxy Table entry (GP 1.1 Table 39): `EntryActive`.
const OPT_ACTIVE: u16 = 0x0008;
/// Options: `EntryValid`.
const OPT_VALID: u16 = 0x0010;
/// Options: `SequenceNumberCapabilities`.
const OPT_MAC_SEQ_CAP: u16 = 0x0020;
/// Options: `LightweightUnicastGPS`.
const OPT_LIGHTWEIGHT_UNICAST: u16 = 0x0040;
/// Options: `DerivedGroupGPS`.
const OPT_DERIVED_GROUP: u16 = 0x0080;
/// Options: `CommissionedGroupGPS`.
const OPT_COMMISSIONED_GROUP: u16 = 0x0100;
/// Options: `FirstToForward`.
const OPT_FIRST_TO_FORWARD: u16 = 0x0200;
/// Options: `InRange`.
const OPT_IN_RANGE: u16 = 0x0400;
/// Options: `GPDfixed`.
const OPT_GPD_FIXED: u16 = 0x0800;
/// Options: `HasAllUnicastRoutes`.
const OPT_HAS_ALL_UNICAST_ROUTES: u16 = 0x1000;
/// Options: `AssignedAlias`.
const OPT_ASSIGNED_ALIAS: u16 = 0x2000;
/// Options: `SecurityUse`.
const OPT_SECURITY_USE: u16 = 0x4000;
/// Options: `OptionsExtension`.
const OPT_EXTENSION: u16 = 0x8000;
/// Extended options: Full unicast GPS.
const EXT_OPT_FULL_UNICAST: u8 = 0x01;
/// Position of the key type in the Security Options field.
const KEY_TYPE_SHIFT: u8 = 2;
/// Length of the Options field.
const OPTIONS_LEN: usize = 2;
/// Length of the Security Options field and the GPD key.
const SECURITY_LEN: usize = 1 + 16;
/// Length of the GPD frame counter.
const FRAME_COUNTER_LEN: usize = 4;
/// Group alias that stands for "no alias" on the wire.
const NO_ALIAS: u16 = 0xFFFF;
/// Wrap-around half range: a deadline at most this far behind is due.
const HALF_RANGE: u32 = 0x8000_0000;
/// Room for entries in a Proxy Table Response: status, total, start index
/// and entry count precede them.
const PROXY_TABLE_ENTRIES_BUDGET: usize = MAX_TX_PAYLOAD - 4;
/// Spread of the alias `Device_annce` defence delay above [`D_MIN_U_MS`]:
/// up to [`D_MAX_MS`] in total.
const ALIAS_DEFENCE_SPREAD_MS: u32 = D_MAX_MS - D_MIN_U_MS + 1;
/// Milliseconds per second.
const MS_PER_S: u32 = 1_000;
/// The best Link quality of a GPP-GPD link (Excellent).
const EXCELLENT: u32 = 3;

/// Proxy configuration selected by the product.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// Persist a protected GPD's frame counter only after it advanced by
    /// this many values since the last persisted value, and on
    /// [`Proxy::restore`] skip it ahead by `stride - 1`: every counter
    /// accepted before a reboot was below `persisted + stride`, so none is
    /// accepted again after it. 1 persists every update and skips nothing.
    ///
    /// The trade-off is flash wear against frames lost after a reboot: up to
    /// `stride - 1` genuinely new frames per GPD are rejected as stale until
    /// its counter passes the skipped-ahead floor. The default 64 keeps one
    /// GPD reporting every 60 s near ten years of a 10k-cycle, 4 KiB-sector
    /// two-sector journal (one write per ~64 min; see the GP design doc).
    ///
    /// This batched mode applies to reports; event commands (switches) are
    /// written exactly while [`exact_counter_burst`](Self::exact_counter_burst)
    /// allows it (see [`crate::counter`]).
    pub counter_persist_stride:         u32,
    /// Commissioning window used when a Proxy Commissioning Mode command
    /// requests neither a window nor an exit mode.
    pub default_commissioning_window_s: u16,
    /// Exact counter writes allowed in a burst ([`crate::counter`]); 0 keeps
    /// every entry batched.
    pub exact_counter_burst:            u8,
    /// One exact counter write is refilled per this many milliseconds.
    pub exact_counter_refill_ms:        u32,
    /// gpTxQueueEntryLifetime of a GPDF queued by a GP Response, ms
    /// (bidirectional proxies only).
    pub tx_queue_lifetime_ms:           u32,
}

impl Default for Config {
    #[inline]
    fn default() -> Self { Self::DEFAULT }
}

impl Config {
    /// The defaults, usable in constants.
    pub const DEFAULT: Self = Self {
        counter_persist_stride:         DEFAULT_COUNTER_PERSIST_STRIDE,
        default_commissioning_window_s: DEFAULT_COMMISSIONING_WINDOW_S,
        exact_counter_burst:            DEFAULT_EXACT_COUNTER_BURST,
        exact_counter_refill_ms:        DEFAULT_EXACT_COUNTER_REFILL_MS,
        tx_queue_lifetime_ms:           DEFAULT_TX_QUEUE_LIFETIME_MS,
    };

    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(
        counter_persist_stride: u32,
        default_commissioning_window_s: u16,
        exact_counter_burst: u8,
        exact_counter_refill_ms: u32,
        tx_queue_lifetime_ms: u32,
    ) -> Self {
        Self {
            counter_persist_stride,
            default_commissioning_window_s,
            exact_counter_burst,
            exact_counter_refill_ms,
            tx_queue_lifetime_ms,
        }
    }

    /// It with `counter_persist_stride` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_counter_persist_stride(mut self, value: u32) -> Self {
        self.counter_persist_stride = value;
        self
    }

    /// It with `default_commissioning_window_s` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_default_commissioning_window_s(mut self, value: u16) -> Self {
        self.default_commissioning_window_s = value;
        self
    }

    /// It with `exact_counter_burst` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_exact_counter_burst(mut self, value: u8) -> Self {
        self.exact_counter_burst = value;
        self
    }

    /// It with `exact_counter_refill_ms` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_exact_counter_refill_ms(mut self, value: u32) -> Self {
        self.exact_counter_refill_ms = value;
        self
    }

    /// It with `tx_queue_lifetime_ms` set to `value`.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn with_tx_queue_lifetime_ms(mut self, value: u32) -> Self {
        self.tx_queue_lifetime_ms = value;
        self
    }
}

/// A unicast sink of a Proxy Table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnicastSink {
    /// Full unicast (with GP Notification Response) instead of lightweight.
    pub full: bool,
    /// Sink IEEE address.
    pub ieee: IeeeAddress,
    /// Sink NWK address.
    pub nwk:  u16,
}

/// A commissioned group of a Proxy Table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SinkGroup {
    /// Group-specific alias (`None` = use the entry / derived alias).
    pub alias: Option<u16>,
    /// Group address.
    pub group: u16,
}

impl SinkGroup {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(alias: Option<u16>, group: u16) -> Self { Self { alias, group } }
}

/// One Proxy Table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::partial_pub_fields,
    clippy::struct_excessive_bools,
    reason = "one public field per one-bit Proxy Table option (GP 1.1 Table 39), read and written by name in \
              zigbee-runtime (gp_store, green_power) and kufuchs1/pmg24_rust (ncp-core GP port); the counter \
              persistence state stays private"
)]
pub struct Entry {
    /// `EntryActive`.
    pub active:                 bool,
    /// Assigned alias.
    pub assigned_alias:         Option<u16>,
    /// The last write stored the counter exactly ([`crate::counter`]).
    counter_exact:              bool,
    /// Derived groupcast sink present.
    pub derived_group:          bool,
    /// `FirstToForward`.
    pub first_to_forward:       bool,
    /// Last accepted security frame counter (or MAC sequence number).
    pub frame_counter:          u32,
    /// `GPDfixed`.
    pub gpd_fixed:              bool,
    /// GPD identity.
    pub gpd_id:                 GpdId,
    /// Groupcast radius (0 = stack default).
    pub groupcast_radius:       u8,
    /// Commissioned groups.
    pub groups:                 heapless::Vec<SinkGroup, MAX_SINK_GROUPS>,
    /// `HasAllUnicastRoutes`.
    pub has_all_unicast_routes: bool,
    /// `InRange`.
    pub in_range:               bool,
    /// GPD key (`None` for key types the proxy has no key material for).
    pub key:                    Option<AesKey>,
    /// Key type.
    pub key_type:               KeyType,
    /// GPD MAC sequence number is incremental.
    pub mac_seq_cap:            bool,
    /// The frame counter of the last write ([`crate::counter`]).
    persisted_counter:          u32,
    /// Search counter (inactive / invalid entries).
    pub search_counter:         u8,
    /// Security level.
    pub security_level:         SecurityLevel,
    /// Unicast sinks.
    pub unicast_sinks:          heapless::Vec<UnicastSink, MAX_UNICAST_SINKS>,
    /// `EntryValid`.
    pub valid:                  bool,
}

impl Entry {
    /// The alias used for groupcast forwarding of this GPD.
    #[inline]
    #[must_use = "the alias is only computed"]
    pub const fn alias(&self) -> u16 { self.assigned_alias.unwrap_or_else(const || derive_alias(&self.gpd_id)) }

    /// Whether the frame counter is stored exactly (written on every
    /// accepted frame) rather than batched; persistence stores this with
    /// the counter ([`crate::counter`]).
    #[inline]
    #[must_use = "the counter mode is only read"]
    pub const fn counter_exact(&self) -> bool { self.counter_exact }

    /// Decode one entry from the Proxy Table attribute format, returning
    /// the entry and the consumed length.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` ends early, [`Error::Unsupported`] for an
    /// LPED or reserved `ApplicationID`, an unprotected security level with
    /// `SecurityUse` or a reserved key type, and [`Error::BufferFull`] for
    /// more sinks or groups than an entry holds.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let gpd_id = match ApplicationId::from_bits(options.truncate())? {
            ApplicationId::SrcId => GpdId::SrcId(reader.u32()?),
            ApplicationId::Ieee => {
                let ieee = reader.array::<8>()?;
                GpdId::Ieee { ieee, endpoint: reader.u8()? }
            },
            ApplicationId::Lped => return Err(Error::Unsupported),
        };
        let has = |bit: u16| options & bit != 0;
        let mut entry = Self::new(gpd_id);
        entry.active = has(OPT_ACTIVE);
        entry.valid = has(OPT_VALID);
        entry.mac_seq_cap = has(OPT_MAC_SEQ_CAP);
        entry.derived_group = has(OPT_DERIVED_GROUP);
        entry.first_to_forward = has(OPT_FIRST_TO_FORWARD);
        entry.in_range = has(OPT_IN_RANGE);
        entry.gpd_fixed = has(OPT_GPD_FIXED);
        entry.has_all_unicast_routes = has(OPT_HAS_ALL_UNICAST_ROUTES);
        if has(OPT_ASSIGNED_ALIAS) {
            entry.assigned_alias = Some(reader.u16()?);
        }
        let security_use = has(OPT_SECURITY_USE);
        if security_use {
            let security_options = reader.u8()?;
            entry.security_level = SecurityLevel::from_bits(security_options);
            if !entry.security_level.is_protected() {
                return Err(Error::Unsupported);
            }
            entry.key_type = KeyType::from_bits(security_options >> KEY_TYPE_SHIFT)?;
            entry.key = Some(reader.array::<16>()?);
        }
        if security_use || entry.mac_seq_cap {
            entry.frame_counter = reader.u32()?;
            entry.persisted_counter = entry.frame_counter;
        }
        if has(OPT_LIGHTWEIGHT_UNICAST) {
            entry.read_sinks(&mut reader, false)?;
        }
        if has(OPT_COMMISSIONED_GROUP) {
            for _ in 0..reader.u8()? {
                let group = reader.u16()?;
                let alias = reader.u16()?;
                entry
                    .groups
                    .push(SinkGroup { alias: (alias != NO_ALIAS).then_some(alias), group })
                    .or(Err(Error::BufferFull))?;
            }
        }
        entry.groupcast_radius = reader.u8()?;
        if !entry.active || !entry.valid {
            entry.search_counter = reader.u8()?;
        }
        if has(OPT_EXTENSION) && reader.u8()? & EXT_OPT_FULL_UNICAST != 0 {
            entry.read_sinks(&mut reader, true)?;
        }
        Ok((entry, buf.len().saturating_sub(reader.remaining())))
    }

    /// Encode in the Proxy Table attribute format (GP 1.1 Table 39).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] if `out` is too short.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let lightweight = self.unicast_sinks.iter().any(|sink| !sink.full);
        let full = self.unicast_sinks.iter().any(|sink| sink.full);
        let security_use = self.security_level != SecurityLevel::None;
        let options = u16::from(application_id_bits(self.gpd_id.application_id()))
            | flag(self.active, OPT_ACTIVE)
            | flag(self.valid, OPT_VALID)
            | flag(self.mac_seq_cap, OPT_MAC_SEQ_CAP)
            | flag(lightweight, OPT_LIGHTWEIGHT_UNICAST)
            | flag(self.derived_group, OPT_DERIVED_GROUP)
            | flag(!self.groups.is_empty(), OPT_COMMISSIONED_GROUP)
            | flag(self.first_to_forward, OPT_FIRST_TO_FORWARD)
            | flag(self.in_range, OPT_IN_RANGE)
            | flag(self.gpd_fixed, OPT_GPD_FIXED)
            | flag(self.has_all_unicast_routes, OPT_HAS_ALL_UNICAST_ROUTES)
            | flag(self.assigned_alias.is_some(), OPT_ASSIGNED_ALIAS)
            | flag(security_use, OPT_SECURITY_USE)
            | flag(full, OPT_EXTENSION);
        let mut writer = Writer::new(out);
        writer.u16(options)?;
        match self.gpd_id {
            GpdId::SrcId(src_id) => writer.u32(src_id)?,
            GpdId::Ieee { ieee, endpoint } => {
                writer.bytes(&ieee)?;
                writer.u8(endpoint)?;
            },
        }
        if let Some(alias) = self.assigned_alias {
            writer.u16(alias)?;
        }
        if security_use {
            writer.u8(
                frame::security_level_bits(self.security_level) | (key_type_bits(self.key_type) << KEY_TYPE_SHIFT)
            )?;
            writer.bytes(&self.key.unwrap_or([0; 16]))?;
        }
        if security_use || self.mac_seq_cap {
            writer.u32(self.frame_counter)?;
        }
        if lightweight {
            self.write_sinks(&mut writer, false)?;
        }
        if !self.groups.is_empty() {
            writer.u8(u8::try_from(self.groups.len())?)?;
            for group in &self.groups {
                writer.u16(group.group)?;
                writer.u16(group.alias.unwrap_or(NO_ALIAS))?;
            }
        }
        writer.u8(self.groupcast_radius)?;
        if !self.active || !self.valid {
            writer.u8(self.search_counter)?;
        }
        if full {
            writer.u8(EXT_OPT_FULL_UNICAST)?;
            self.write_sinks(&mut writer, true)?;
        }
        Ok(writer.len())
    }

    /// Locate the GPD ID bytes and the 4-byte frame counter (when present)
    /// in an entry produced by [`encode`](Self::encode), without decoding
    /// the rest, so storage can update a counter in place.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] if `buf` ends before the frame counter and
    /// [`Error::Unsupported`] for an LPED or reserved `ApplicationID`.
    #[inline]
    pub fn encoded_layout(buf: &[u8]) -> Result<(Range<usize>, Option<usize>)> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let id_len: usize = match ApplicationId::from_bits(options.truncate())? {
            ApplicationId::SrcId => 4,
            ApplicationId::Ieee => 9,
            ApplicationId::Lped => return Err(Error::Unsupported),
        };
        let id = OPTIONS_LEN..OPTIONS_LEN.saturating_add(id_len);
        let security_use = options & OPT_SECURITY_USE != 0;
        let alias_len = if options & OPT_ASSIGNED_ALIAS != 0 { 2 } else { 0 };
        let security_len = if security_use { SECURITY_LEN } else { 0 };
        let at = id.end.saturating_add(alias_len).saturating_add(security_len);
        let counter = (security_use || options & OPT_MAC_SEQ_CAP != 0).then_some(at);
        if buf.len() < counter.map_or(at, |start| start.saturating_add(FRAME_COUNTER_LEN)) {
            return Err(Error::Truncated);
        }
        Ok((id, counter))
    }

    /// Whether any sink communication mode remains.
    #[inline]
    #[must_use = "the entry is only queried"]
    pub const fn has_sinks(&self) -> bool {
        self.derived_group || !self.unicast_sinks.is_empty() || !self.groups.is_empty()
    }

    /// A new, empty, active and valid entry.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn new(gpd_id: GpdId) -> Self {
        Self {
            active: true,
            assigned_alias: None,
            counter_exact: false,
            derived_group: false,
            first_to_forward: false,
            frame_counter: 0,
            gpd_fixed: false,
            gpd_id,
            groupcast_radius: 0,
            groups: heapless::Vec::new(),
            has_all_unicast_routes: false,
            in_range: false,
            key: None,
            key_type: KeyType::NoKey,
            mac_seq_cap: false,
            persisted_counter: 0,
            search_counter: 0,
            security_level: SecurityLevel::None,
            unicast_sinks: heapless::Vec::new(),
            valid: true,
        }
    }

    /// Read a sink list of the given kind into the entry.
    fn read_sinks(&mut self, reader: &mut Reader<'_>, full: bool) -> Result<()> {
        for _ in 0..reader.u8()? {
            let ieee = reader.array::<8>()?;
            let nwk = reader.u16()?;
            self.unicast_sinks.push(UnicastSink { full, ieee, nwk }).or(Err(Error::BufferFull))?;
        }
        Ok(())
    }

    /// Whether `self` and `other` differ at most in the frame counter.
    fn same_except_counter(&mut self, other: &Self) -> bool {
        let counters = (self.frame_counter, self.persisted_counter, self.counter_exact);
        self.frame_counter = other.frame_counter;
        self.persisted_counter = other.persisted_counter;
        self.counter_exact = other.counter_exact;
        let same = *self == *other;
        (self.frame_counter, self.persisted_counter, self.counter_exact) = counters;
        same
    }

    /// Whether the entry forwards to `group` (derived or commissioned).
    fn uses_group(&self, group: u16) -> bool {
        (self.derived_group && derive_alias(&self.gpd_id) == group)
            || self.groups.iter().any(|sink_group| sink_group.group == group)
    }

    /// The entry as restored from storage that recorded the counter mode
    /// `exact` (storage without the mode restores batched: `false`).
    #[inline]
    #[must_use = "the entry is returned, not changed in place"]
    pub const fn with_counter_exact(mut self, exact: bool) -> Self {
        self.counter_exact = exact;
        self
    }

    /// Write the count and the sinks of one kind.
    fn write_sinks(&self, writer: &mut Writer<'_>, full: bool) -> Result<()> {
        let count = self.unicast_sinks.iter().filter(|sink| sink.full == full).count();
        writer.u8(u8::try_from(count)?)?;
        for sink in self.unicast_sinks.iter().filter(|sink| sink.full == full) {
            writer.bytes(&sink.ieee)?;
            writer.u16(sink.nwk)?;
        }
        Ok(())
    }
}

/// Destination address of a proxy transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DestAddr {
    /// NWK broadcast with APS unicast delivery to the GP endpoint.
    Broadcast(u16),
    /// APS group addressing (NWK broadcast 0xFFFD).
    Group(u16),
    /// APS unicast.
    Unicast {
        /// Sink IEEE address, when known.
        ieee: Option<IeeeAddress>,
        /// Sink NWK address.
        nwk:  u16,
    },
}

/// Payload of a proxy transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TxFrame {
    /// ZDO `Device_annce` for an alias (A.3.6.3.4.2): NWK address = alias,
    /// IEEE 0xFFFFFFFFFFFFFFFF, ZDO TSN 0.
    DeviceAnnce {
        /// The alias being defended.
        alias: u16,
    },
    /// Green Power cluster command from the GP client to the GP server
    /// (APS profile 0xA1E0, endpoints 242 → 242, no APS ACK).
    GpCommand {
        /// ZCL command identifier ([`server_cmd`]).
        command_id: u8,
        /// ZCL payload.
        payload:    heapless::Vec<u8, MAX_GP_COMMAND_LEN>,
    },
}

/// One transmission requested by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct GpTx {
    /// NWK alias source address and sequence number, if aliasing is used.
    pub alias:  Option<(u16, u8)>,
    /// Destination.
    pub dest:   DestAddr,
    /// Frame to send.
    pub frame:  TxFrame,
    /// NWK radius (0 = stack default).
    pub radius: u8,
}

impl GpTx {
    /// Build it from its fields.
    #[inline]
    #[must_use = "the value is only built"]
    pub const fn new(alias: Option<(u16, u8)>, dest: DestAddr, frame: TxFrame, radius: u8) -> Self {
        Self { alias, dest, frame, radius }
    }
}

/// One destination of a scheduled transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Dest {
    /// Where to send.
    addr:   DestAddr,
    /// NWK alias source address and sequence number, if aliasing is used.
    alias:  Option<(u16, u8)>,
    /// NWK radius (0 = stack default).
    radius: u8,
}

impl Dest {
    /// A destination without the full-unicast acknowledgement.
    const fn new(addr: DestAddr, alias: Option<(u16, u8)>, radius: u8) -> Self { Self { addr, alias, radius } }
}

/// `TempMaster` state of a bidirectional proxy (`proxy-bidirectional`).
#[cfg(feature = "proxy-bidirectional")]
#[derive(Debug)]
struct Bidirectional {
    /// The owner's radio transmits a GPDF at gpTxOffset after a received one.
    capable:             bool,
    /// IEEE 802.15.4 channel of the network (0 = unknown).
    operational_channel: u8,
    /// GPD this proxy was last appointed `TempMaster` for: it tunnels that
    /// GPD's commissioning GPDFs with the shortest delay (A.3.9.1 step 12).
    temp_master_for:     Option<GpdId>,
    /// The gpTxQueue.
    tx_queue:            heapless::Vec<TxQueueEntry, GP_TX_QUEUE_LEN>,
}

/// One gpTxQueue entry: a GPDF waiting for the GPD's next `rxAfterTx`
/// window (`proxy-bidirectional`).
#[cfg(feature = "proxy-bidirectional")]
#[derive(Debug, Clone, PartialEq, Eq)]
struct TxQueueEntry {
    /// The GPD command.
    command_id: u8,
    /// When the entry expires (gpTxQueueEntryLifetime).
    expires_ms: u32,
    /// The GPD the frame is for; `SrcID` 0 for a Maintenance frame (Channel
    /// Configuration).
    gpd_id:     GpdId,
    /// The GPD command payload.
    payload:    heapless::Vec<u8, MAX_DOWNLINK_PAYLOAD>,
}

/// A scheduled transmission.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    /// Destinations not served yet.
    dests:       heapless::Vec<Dest, MAX_DESTINATIONS>,
    /// When it is due.
    due_ms:      u32,
    /// What to send.
    frame:       TxFrame,
    /// The GPP-GPD link of the forwarded GPDF.
    link:        GppGpdLink,
    /// GPDF identity (GPD, counter) for cancellation by other proxies.
    origin:      Option<(GpdId, u32)>,
    /// The forwarded GPDF had `RxAfterTx` set.
    rx_after_tx: bool,
    /// At least one destination was handed out by `poll`.
    started:     bool,
}

/// Proxy commissioning mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommissioningState {
    /// When the window ends, if it has a duration.
    deadline_ms:           Option<u32>,
    /// Leave on the first GP Pairing.
    exit_on_first_pairing: bool,
    /// The sink that put the proxy in commissioning mode.
    originator:            u16,
    /// Send Commissioning Notifications unicast to the originator.
    unicast:               bool,
}

/// Why a GPDF did not produce a transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DropReason {
    /// MIC verification failed or no key is available.
    AuthFailed,
    /// Duplicate within gpDuplicateTimeout.
    Duplicate,
    /// Reserved `SrcID` or malformed payload.
    Invalid,
    /// No active and valid Proxy Table entry.
    NoEntry,
    /// Commissioning-class command outside commissioning mode.
    NotCommissioning,
    /// The proxy is temporarily on a GPD's transmit channel to deliver a
    /// Channel Configuration; only that GPD's Channel Request is served.
    OffChannel,
    /// Transmission queue full.
    QueueFull,
    /// Security level / key type do not match the entry.
    SecurityMismatch,
    /// Frame counter / sequence number is not fresh.
    Stale,
    /// Frame direction is towards a GPD.
    ToGpd,
    /// IEEE-addressed GPDs require the Full Proxy feature.
    UnsupportedApplicationId,
}

/// Result of feeding a GPDF to the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GpdfOutcome {
    /// A GP Commissioning Notification was scheduled.
    CommissioningNotification,
    /// The frame was dropped.
    Dropped(DropReason),
    /// A GP Notification was scheduled.
    Notification,
}

/// Group membership change for the GP endpoint requested by the proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupChange {
    /// Add GPEP (242) to the group.
    Join(u16),
    /// Remove GPEP (242) from the group.
    Leave(u16),
}

/// Why the proxy left commissioning mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommissioningExit {
    /// The originating sink sent Proxy Commissioning Mode (exit).
    Explicit,
    /// A GP Pairing arrived and the window requested exit on first pairing.
    FirstPairing,
    /// The commissioning window elapsed (reported by
    /// [`Proxy::take_commissioning_timeout`]).
    Timeout,
}

/// Commissioning mode transition caused by a Green Power cluster command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommissioningEvent {
    /// Commissioning mode entered. `window_s` is `None` when the window
    /// ends only on an explicit exit or the first pairing.
    Entered {
        /// The sink that put the proxy in commissioning mode.
        originator: u16,
        /// The commissioning window, s.
        window_s:   Option<u16>,
    },
    /// Commissioning mode left.
    Left(CommissioningExit),
    /// The originator sent a new enter command while the proxy was in
    /// commissioning mode; the previous window ends and this one starts.
    Replaced {
        /// The new commissioning window, s.
        window_s: Option<u16>,
    },
}

/// Effects of a received Green Power cluster command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CommandEffects {
    /// Commissioning mode transition, if any.
    pub commissioning: Option<CommissioningEvent>,
    /// GPEP group membership changes.
    pub groups:        heapless::Vec<GroupChange, 4>,
}

/// GPDF forwarding counters (wrapping), for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ForwardStats {
    /// GPDF forwards cancelled before any transmission because another
    /// proxy tunnelled the same GPDF first (A.3.5.2.1).
    pub cancelled: u32,
    /// GPDF forwards (GP Notification / Commissioning Notification) whose
    /// first transmission [`Proxy::poll`] handed out.
    pub sent:      u32,
}

/// Our pending forward of a GPDF that another proxy's GP Notification
/// cancelled (returned by [`Proxy::on_server_command`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CancelledForward {
    /// Security frame counter / sequence number of the GPDF.
    pub frame_counter: u32,
    /// GPD of the cancelled forward.
    pub gpd_id:        GpdId,
}

/// The Green Power proxy state machine with `N` Proxy Table entries and a
/// transmission queue of `Q` scheduled GPDF forwards.
pub struct Proxy<const N: usize, const Q: usize> {
    /// `TempMaster` state (`proxy-bidirectional`).
    #[cfg(feature = "proxy-bidirectional")]
    bidi:                    Bidirectional,
    /// Commissioning mode, while it lasts.
    commissioning:           Option<CommissioningState>,
    /// The commissioning window elapsed and the owner was not told yet.
    commissioning_timed_out: bool,
    /// The product's configuration.
    config:                  Config,
    /// The table changed and the owner was not told yet.
    dirty:                   bool,
    /// Received GPDFs, for the duplicate filter.
    dup:                     DuplicateFilter<8>,
    /// Bounds exact frame-counter writes ([`crate::counter`]).
    exact_budget:            ExactBudget,
    /// This node's NWK address.
    own_nwk:                 u16,
    /// Scheduled transmissions.
    pending:                 heapless::Vec<Pending, Q>,
    /// Forwarding counters.
    stats:                   ForwardStats,
    /// The Proxy Table.
    table:                   heapless::Vec<Entry, N>,
}

impl<const N: usize, const Q: usize> Proxy<N, Q> {
    /// Accept a GPDF from a paired GPD (GP spec A.3.6.1.2): entry state,
    /// security, freshness and duplicates, then the frame counter update.
    fn accept(
        &mut self,
        index: usize,
        frame: &Gpdf<'_>,
        sec_ok: bool,
        clear: &[u8],
        now_ms: u32,
    ) -> Option<DropReason> {
        let header = &frame.header;
        let protected = header.security_level.is_protected();
        let counter = if protected { header.frame_counter } else { u32::from(frame.mac_seq) };
        let policy = self.counter_policy();
        let Some(entry) = self.table.get_mut(index) else { return Some(DropReason::NoEntry) };
        if entry.active && !entry.in_range {
            entry.in_range = true;
        }
        if !entry.active || !entry.valid {
            return Some(DropReason::NoEntry);
        }
        if entry.security_level != header.security_level
            || (protected && entry.key_type.is_individual() != header.individual_key)
        {
            return Some(DropReason::SecurityMismatch);
        }
        if !sec_ok {
            return Some(DropReason::AuthFailed);
        }
        let Some(&command_id) = clear.first() else { return Some(DropReason::Invalid) };
        // Freshness (A.3.6.1.2.1).
        let fresh = if protected {
            header.frame_counter > entry.frame_counter
        } else if entry.mac_seq_cap {
            let diff = u32::from(frame.mac_seq).wrapping_sub(entry.frame_counter) & 0xFF;
            (1..128).contains(&diff)
        } else {
            true
        };
        if !fresh {
            return Some(DropReason::Stale);
        }
        if self.dup.check_and_record(&entry.gpd_id, counter, now_ms) {
            return Some(DropReason::Duplicate);
        }
        let write = if protected {
            entry.frame_counter = counter;
            counter::on_accepted(
                &mut entry.persisted_counter,
                &mut entry.counter_exact,
                counter,
                counter::is_event_command(command_id),
                &mut self.exact_budget,
                &policy,
                now_ms,
            )
        } else if entry.mac_seq_cap {
            entry.frame_counter = counter;
            let stride_reached = counter.wrapping_sub(entry.persisted_counter) >= policy.stride;
            if stride_reached {
                entry.persisted_counter = counter;
            }
            stride_reached
        } else {
            false
        };
        if write {
            self.dirty = true;
        }
        None
    }

    /// Add or update the sink of a GP Pairing with `AddSink`.
    fn add_sink(&mut self, pairing: &Pairing, found: Option<usize>, effects: &mut CommandEffects) -> Result<()> {
        // An unchanged entry is not written again; a counter-only change
        // follows the frame-counter persistence stride (as for GPDFs).
        let before = found.and_then(|index| self.table.get(index)).cloned();
        let index = if let Some(index) = found {
            index
        } else {
            let index = self.table.len();
            self.table.push(Entry::new(pairing.gpd_id)).or(Err(Error::BufferFull))?;
            index
        };
        let stride = self.config.counter_persist_stride.max(1);
        let exact_counters = self.config.exact_counter_burst != 0;
        let Some(entry) = self.table.get_mut(index) else { return Err(Error::BufferFull) };
        entry.active = true;
        entry.valid = true;
        entry.search_counter = 0;
        entry.gpd_fixed = pairing.gpd_fixed;
        entry.mac_seq_cap = pairing.mac_seq_cap;
        entry.security_level = pairing.security_level;
        if pairing.security_level.is_protected() {
            entry.key_type = pairing.key_type;
            if let Some(key) = pairing.key {
                entry.key = Some(key);
            }
        } else {
            entry.key_type = KeyType::NoKey;
            entry.key = None;
        }
        if let Some(frame_counter) = pairing.frame_counter {
            entry.frame_counter = frame_counter;
        }
        if let Some(alias) = pairing.assigned_alias {
            entry.assigned_alias = Some(alias);
        }
        if let Some(radius) = pairing.groupcast_radius {
            entry.groupcast_radius = radius;
        }
        match (pairing.communication_mode, pairing.sink) {
            (CommunicationMode::DerivedGroupcast, PairingSink::Group(_)) => {
                if !entry.derived_group {
                    entry.derived_group = true;
                    // At most four changes are reported; more are dropped.
                    effects.groups.push(GroupChange::Join(derive_alias(&entry.gpd_id))).unwrap_or_else(drop);
                }
            },
            (CommunicationMode::CommissionedGroupcast, PairingSink::Group(group)) => {
                if !entry.groups.iter().any(|sink_group| sink_group.group == group) {
                    entry.groups.push(SinkGroup { alias: None, group }).or(Err(Error::BufferFull))?;
                    effects.groups.push(GroupChange::Join(group)).unwrap_or_else(drop);
                }
            },
            (mode, PairingSink::Unicast { ieee, nwk }) => {
                let full = mode == CommunicationMode::FullUnicast;
                if let Some(sink) = entry.unicast_sinks.iter_mut().find(|sink| sink.ieee == ieee) {
                    sink.nwk = nwk;
                    sink.full = full;
                } else {
                    entry.unicast_sinks.push(UnicastSink { full, ieee, nwk }).or(Err(Error::BufferFull))?;
                }
            },
            _ => return Err(Error::Unsupported),
        }
        if before.as_ref().is_none_or(|previous| !entry.same_except_counter(previous))
            || entry.frame_counter.wrapping_sub(entry.persisted_counter) >= stride
        {
            entry.persisted_counter = entry.frame_counter;
            // A new entry has accepted nothing yet: its counter is exact.
            // An existing one keeps its mode.
            if before.is_none() && exact_counters {
                entry.counter_exact = true;
            }
            self.dirty = true;
        }
        Ok(())
    }

    /// Whether this proxy acts as `TempMaster`: built with
    /// `proxy-bidirectional`, and the owner declared that its radio transmits
    /// a GPDF at gpTxOffset after a received one
    /// ([`Self::set_bidirectional_capable`]).
    #[cfg(feature = "proxy-bidirectional")]
    #[inline]
    #[must_use = "the capability is only read"]
    pub const fn bidirectional(&self) -> bool { self.bidi.capable }

    /// Whether this proxy acts as `TempMaster`: never (built without
    /// `proxy-bidirectional`, it has no gpTxQueue).
    #[cfg(not(feature = "proxy-bidirectional"))]
    #[inline]
    #[must_use = "the capability is only read"]
    pub const fn bidirectional(&self) -> bool { false }

    /// Drop pending forwards of GPDF (`gpd`, `counter`) for which `drop`
    /// holds; counts those not yet transmitted as cancelled.
    fn cancel_where<F>(&mut self, gpd: &GpdId, counter: u32, mut drop: F) -> Option<CancelledForward>
    where
        F: FnMut(&Pending) -> bool,
    {
        let mut cancelled = None;
        let stats = &mut self.stats;
        self.pending.retain(|pending| {
            let same =
                pending.origin.is_some_and(|(origin, origin_counter)| origin.matches(gpd) && origin_counter == counter);
            if !same || !drop(pending) {
                return true;
            }
            if !pending.started {
                stats.cancelled = stats.cancelled.wrapping_add(1);
                cancelled = Some(CancelledForward { frame_counter: counter, gpd_id: *gpd });
            }
            false
        });
        cancelled
    }

    /// Drop the Proxy Table and all volatile state (leave / factory reset).
    /// The emptied table is reported by [`take_dirty`](Self::take_dirty) so
    /// the owner persists the reset.
    #[inline]
    pub fn clear(&mut self) {
        self.table.clear();
        self.pending.clear();
        self.commissioning = None;
        self.commissioning_timed_out = false;
        self.dup = DuplicateFilter::new(DUPLICATE_TIMEOUT_MS);
        self.dirty = true;
        #[cfg(feature = "proxy-bidirectional")]
        {
            self.bidi.tx_queue.clear();
            self.bidi.temp_master_for = None;
        }
    }

    /// Schedule a GP Commissioning Notification for a GPDF received in
    /// commissioning mode.
    fn commissioning_notification(
        &mut self,
        frame: &Gpdf<'_>,
        gpd: &GpdId,
        clear: Option<&[u8]>,
        link: GppGpdLink,
        now_ms: u32,
    ) -> GpdfOutcome {
        let header = &frame.header;
        let Some(commissioning) = self.commissioning else {
            return GpdfOutcome::Dropped(DropReason::NotCommissioning);
        };
        let protected = header.security_level.is_protected();
        // A GPDF that failed security processing is tunnelled as received,
        // with its MIC.
        let (command, security_failed) = clear.map_or_else(
            || (frame.payload.split_first(), Some(frame.mic.map_or(0, u32::from_le_bytes))),
            |decrypted| (decrypted.split_first(), None),
        );
        let Some((&command_id, payload)) = command else {
            return GpdfOutcome::Dropped(DropReason::Invalid);
        };
        let entry_key_type = self.entry(gpd).map(|entry| entry.key_type);
        let key_type = if !protected {
            KeyType::NoKey
        } else if let Some(key_type) = entry_key_type {
            key_type
        } else if header.individual_key {
            KeyType::IndividualKey
        } else {
            KeyType::GpdGroupKey
        };
        let notification = CommissioningNotification {
            gpd_id: *gpd,
            rx_after_tx: header.rx_after_tx,
            security_level: header.security_level,
            key_type,
            security_failed,
            bidirectional_cap: self.bidirectional(),
            frame_counter: if protected { header.frame_counter } else { u32::from(frame.mac_seq) },
            command_id,
            payload: Some(payload),
            proxy_info: ProxyInfo::Link { gpp_short: self.own_nwk, link },
        };
        let Ok(buf) = command_payload(|out| notification.encode(out)) else {
            return GpdfOutcome::Dropped(DropReason::Invalid);
        };
        let (dest_addr, alias) = if commissioning.unicast {
            (DestAddr::Unicast { ieee: None, nwk: commissioning.originator }, None)
        } else if header.rx_after_tx {
            (DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE), None)
        } else {
            let alias = self.entry(gpd).map_or_else(|| derive_alias(gpd), Entry::alias);
            (
                DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE),
                Some((alias, alias_seq::derive(frame.mac_seq, alias_seq::COMMISSIONING_NOTIFICATION))),
            )
        };
        let delay = if header.rx_after_tx {
            // The shortest delay for the GPD's current TempMaster (A.3.9.1
            // step 12).
            tunneling_delay_ms(true, self.is_temp_master_for(gpd), false, link)
        } else {
            D_MIN_U_MS
        };
        let scheduled = self.schedule(Pending {
            dests: heapless::Vec::from_array([Dest::new(dest_addr, alias, 0)]),
            due_ms: now_ms.wrapping_add(delay),
            frame: TxFrame::GpCommand { command_id: server_cmd::COMMISSIONING_NOTIFICATION, payload: buf },
            link,
            origin: Some((*gpd, notification.frame_counter)),
            rx_after_tx: header.rx_after_tx,
            started: false,
        });
        if scheduled.is_ok() {
            GpdfOutcome::CommissioningNotification
        } else {
            GpdfOutcome::Dropped(DropReason::QueueFull)
        }
    }

    /// Active configuration.
    #[inline]
    #[must_use = "the configuration is only read"]
    pub const fn config(&self) -> &Config { &self.config }

    /// The frame counter persistence policy of the configuration.
    const fn counter_policy(&self) -> counter::Policy {
        counter::Policy {
            exact_burst:     self.config.exact_counter_burst,
            exact_refill_ms: self.config.exact_counter_refill_ms,
            stride:          if self.config.counter_persist_stride == 0 {
                1
            } else {
                self.config.counter_persist_stride
            },
        }
    }

    /// The clear GPD command of `frame` (GP-SEC, A.3.7.3), or `None` when
    /// security processing fails. An unprotected payload is in the clear (and
    /// empty when it does not fit).
    fn decrypt<P>(&self, aes: &mut P, frame: &Gpdf<'_>, found: Option<usize>) -> Option<GpdPayload>
    where
        P: ForwardAesProvider,
    {
        let header = &frame.header;
        if !header.security_level.is_protected() {
            return Some(GpdPayload::from_slice(frame.payload).unwrap_or_default());
        }
        let entry = self.table.get(found?)?;
        let key_ok =
            entry.security_level == header.security_level && entry.key_type.is_individual() == header.individual_key;
        let key = key_ok.then_some(entry.key).flatten()?;
        security::open(aes, &key, frame, Direction::FromGpd).ok()
    }

    /// Proxy Table entries.
    #[inline]
    #[must_use = "the table is only read"]
    pub fn entries(&self) -> &[Entry] { &self.table }

    /// The Proxy Table entry of `gpd`.
    fn entry(&self, gpd: &GpdId) -> Option<&Entry> { self.table.iter().find(|entry| entry.gpd_id.matches(gpd)) }

    /// The Proxy Table entry of `gpd`, to change it.
    fn entry_mut(&mut self, gpd: &GpdId) -> Option<&mut Entry> {
        self.table.iter_mut().find(|entry| entry.gpd_id.matches(gpd))
    }

    /// Close the commissioning window once its deadline passed.
    fn expire_commissioning(&mut self, now_ms: u32) {
        if let Some(commissioning) = self.commissioning
            && commissioning.deadline_ms.is_some_and(|deadline| due(now_ms, deadline))
        {
            self.commissioning = None;
            self.commissioning_timed_out = true;
        }
    }

    /// The index of the Proxy Table entry of `gpd`.
    fn find(&self, gpd: &GpdId) -> Option<usize> { self.table.iter().position(|entry| entry.gpd_id.matches(gpd)) }

    /// GPDF forwarding counters since start-up.
    #[inline]
    #[must_use = "the counters are only read"]
    pub const fn forward_stats(&self) -> ForwardStats { self.stats }

    /// Whether the proxy is in commissioning mode.
    #[inline]
    #[must_use = "the mode is only read"]
    pub const fn in_commissioning_mode(&self) -> bool { self.commissioning.is_some() }

    /// Whether this proxy is the GPD's current `TempMaster`.
    #[cfg(feature = "proxy-bidirectional")]
    fn is_temp_master_for(&self, gpd: &GpdId) -> bool {
        self.bidi.temp_master_for.is_some_and(|master_for| master_for.matches(gpd))
    }

    /// Whether this proxy is the GPD's current `TempMaster`: never without a
    /// gpTxQueue.
    #[cfg(not(feature = "proxy-bidirectional"))]
    const fn is_temp_master_for(&self, gpd: &GpdId) -> bool {
        let _: (&Self, &GpdId) = (self, gpd);
        false
    }

    /// Set the "table changed, persist it" flag again, e.g. after the owner
    /// failed to persist a snapshot.
    #[inline]
    pub const fn mark_dirty(&mut self) { self.dirty = true; }

    /// Whether this build serves a communication mode.
    const fn mode_supported(mode: CommunicationMode) -> bool { !matches!(mode, CommunicationMode::FullUnicast) }

    /// Create an empty proxy.
    #[inline]
    #[must_use = "the proxy is only built"]
    pub const fn new(config: Config) -> Self {
        Self {
            #[cfg(feature = "proxy-bidirectional")]
            bidi: Bidirectional {
                capable:             false,
                operational_channel: 0,
                temp_master_for:     None,
                tx_queue:            heapless::Vec::new(),
            },
            commissioning: None,
            commissioning_timed_out: false,
            config,
            dirty: false,
            dup: DuplicateFilter::new(DUPLICATE_TIMEOUT_MS),
            exact_budget: ExactBudget::new(),
            own_nwk: 0xFFFE,
            pending: heapless::Vec::new(),
            stats: ForwardStats { cancelled: 0, sent: 0 },
            table: heapless::Vec::new(),
        }
    }

    /// Next time `poll` has work, if any.
    #[inline]
    #[must_use = "the deadline is only read"]
    pub fn next_deadline(&self) -> Option<u32> {
        // Network transmissions wait until the radio is back on the
        // operational channel.
        let mut best: Option<u32> = self.commissioning.and_then(|commissioning| commissioning.deadline_ms);
        for pending in &self.pending {
            best = Some(match best {
                Some(earliest) if due(pending.due_ms, earliest) => earliest,
                _ => pending.due_ms,
            });
        }
        best
    }

    /// Schedule the GP Notification of an accepted GPDF to every sink of its
    /// entry.
    fn notification(
        &mut self,
        index: usize,
        frame: &Gpdf<'_>,
        clear: &[u8],
        link: GppGpdLink,
        now_ms: u32,
    ) -> Result<()> {
        let header = &frame.header;
        let entry = self.table.get(index).ok_or(Error::Unsupported)?;
        let (&command_id, command_payload_bytes) = clear.split_first().ok_or(Error::Truncated)?;
        let light_unicast = entry.unicast_sinks.iter().any(|sink| !sink.full);
        let full_unicast = entry.unicast_sinks.iter().any(|sink| sink.full);
        let notification = Notification {
            gpd_id: entry.gpd_id,
            also_unicast: light_unicast || full_unicast,
            also_derived_group: entry.derived_group,
            also_commissioned_group: !entry.groups.is_empty(),
            security_level: header.security_level,
            key_type: if header.security_level.is_protected() { entry.key_type } else { KeyType::NoKey },
            rx_after_tx: header.rx_after_tx,
            // gppTxQueueFull (A.3.5.2.1): no gpTxQueue room for the GPD
            // (none at all without a gpTxQueue).
            tx_queue_full: header.rx_after_tx && self.tx_queue_full_for(&entry.gpd_id, now_ms),
            bidirectional_cap: self.bidirectional(),
            frame_counter: if header.security_level.is_protected() {
                header.frame_counter
            } else {
                u32::from(frame.mac_seq)
            },
            command_id,
            payload: Some(command_payload_bytes),
            proxy_info: if header.rx_after_tx {
                ProxyInfo::Link { gpp_short: self.own_nwk, link }
            } else {
                ProxyInfo::None
            },
        };
        let encoded = command_payload(|out| notification.encode(out))?;

        // The capacity covers every sink of an entry: the unicast sinks, the
        // derived group and the commissioned groups.
        let mut dests = heapless::Vec::<Dest, MAX_DESTINATIONS>::new();
        for sink in &entry.unicast_sinks {
            dests
                .push(Dest {
                    addr:   DestAddr::Unicast { ieee: Some(sink.ieee), nwk: sink.nwk },
                    alias:  None,
                    radius: 0,
                })
                .unwrap_or_else(drop);
        }
        if entry.derived_group {
            let alias = (entry.alias(), alias_seq::derive(frame.mac_seq, alias_seq::DERIVED_GROUPCAST));
            let group = DestAddr::Group(derive_alias(&entry.gpd_id));
            dests.push(Dest::new(group, Some(alias), entry.groupcast_radius)).unwrap_or_else(drop);
        }
        for sink_group in &entry.groups {
            let alias = (
                sink_group.alias.unwrap_or_else(|| entry.alias()),
                alias_seq::derive(frame.mac_seq, alias_seq::COMMISSIONED_GROUPCAST),
            );
            let group = DestAddr::Group(sink_group.group);
            dests.push(Dest::new(group, Some(alias), entry.groupcast_radius)).unwrap_or_else(drop);
        }
        if dests.is_empty() {
            return Ok(());
        }
        // FirstToForward only counts for full unicast (A.3.6.3.1); a
        // TempMaster would always use the shortest delay (A.3.9.1 step 12),
        // but this proxy is never one.
        let delay = if full_unicast || header.rx_after_tx {
            let shortest = full_unicast && entry.first_to_forward;
            tunneling_delay_ms(header.rx_after_tx, shortest, false, link)
        } else {
            D_MIN_U_MS
        };
        let origin = Some((entry.gpd_id, notification.frame_counter));
        self.schedule(Pending {
            dests,
            due_ms: now_ms.wrapping_add(delay),
            frame: TxFrame::GpCommand { command_id: server_cmd::NOTIFICATION, payload: encoded },
            link,
            origin,
            rx_after_tx: header.rx_after_tx,
            started: false,
        })
    }

    /// An identical alias `Device_annce` was overheard: drop our pending one.
    #[inline]
    pub fn on_alias_device_annce(&mut self, alias: u16) {
        self.pending.retain(|pending| pending.frame != TxFrame::DeviceAnnce { alias });
    }

    /// Process a Green Power cluster command sent to the GP client
    /// (server → client direction) from `src_nwk`.
    ///
    /// Commands that need a reply (Proxy Table Request) return it through
    /// `reply`.
    ///
    /// # Errors
    ///
    /// The decoding errors of the command, [`Error::Unsupported`] for an
    /// unknown command, a communication mode this build does not serve or a
    /// GP Response this proxy cannot act on, and [`Error::BufferFull`] when
    /// the Proxy Table, an entry or the gpTxQueue is full.
    #[inline]
    pub fn on_client_command(
        &mut self,
        src_nwk: u16,
        command_id: u8,
        payload: &[u8],
        now_ms: u32,
        reply: &mut Option<GpTx>,
    ) -> Result<CommandEffects> {
        let mut effects = CommandEffects::default();
        match command_id {
            client_cmd::PROXY_COMMISSIONING_MODE => {
                let mode = ProxyCommissioningMode::decode(payload)?;
                self.on_proxy_commissioning_mode(src_nwk, &mode, now_ms, &mut effects);
            },
            client_cmd::PAIRING => {
                let pairing = Pairing::decode(payload)?;
                self.on_pairing(&pairing, now_ms, &mut effects)?;
            },
            client_cmd::RESPONSE => {
                let response = Response::decode(payload)?;
                self.on_response(&response, now_ms)?;
            },
            client_cmd::NOTIFICATION_RESPONSE => {
                let response = NotificationResponse::decode(payload)?;
                if let Some(entry) = self.entry_mut(&response.gpd_id) {
                    entry.first_to_forward |= response.first_to_forward;
                    if response.no_pairing {
                        entry.unicast_sinks.retain(|sink| sink.nwk != src_nwk);
                        self.dirty = true;
                    }
                }
            },
            client_cmd::PROXY_TABLE_REQUEST => {
                let request = ProxyTableRequest::decode(payload)?;
                *reply = Some(self.proxy_table_response(src_nwk, &request)?);
            },
            _ => return Err(Error::Unsupported),
        }
        Ok(effects)
    }

    /// Process a received `Device_annce` / Update Device: refresh unicast
    /// sink addresses and defend aliases (A.3.5.2.1). `random` selects the
    /// Dmin..Dmax defence delay.
    #[inline]
    pub fn on_device_annce(&mut self, nwk: u16, ieee: IeeeAddress, now_ms: u32, random: u32) {
        if ieee == [0xFF; 8] {
            return;
        }
        let mut changed = false;
        let mut conflict = false;
        for entry in &mut self.table {
            for sink in &mut entry.unicast_sinks {
                if sink.ieee == ieee && sink.nwk != nwk {
                    sink.nwk = nwk;
                    changed = true;
                }
            }
            if entry.alias() == nwk
                || (entry.derived_group && derive_alias(&entry.gpd_id) == nwk)
                || entry.groups.iter().any(|sink_group| sink_group.alias == Some(nwk))
            {
                conflict = true;
            }
        }
        if changed {
            self.dirty = true;
        }
        let already = self.pending.iter().any(|pending| pending.frame == TxFrame::DeviceAnnce { alias: nwk });
        if conflict && !already {
            let delay = D_MIN_U_MS.saturating_add(random.rem_euclid(ALIAS_DEFENCE_SPREAD_MS));
            // A full queue drops the defence; the conflict is defended again
            // on the next `Device_annce`.
            self.schedule(Pending {
                dests:       heapless::Vec::from_array([Dest::new(
                    DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE),
                    Some((nwk, 0)),
                    0,
                )]),
                due_ms:      now_ms.wrapping_add(delay),
                frame:       TxFrame::DeviceAnnce { alias: nwk },
                link:        GppGpdLink(0),
                origin:      None,
                rx_after_tx: false,
                started:     false,
            })
            .unwrap_or_else(drop);
        }
    }

    /// Process a received GPDF.
    ///
    /// `link` is the GPP-GPD link computed from the received RSSI/LQI.
    #[inline]
    pub fn on_gpdf<P>(&mut self, aes: &mut P, frame: &Gpdf<'_>, link: GppGpdLink, now_ms: u32) -> GpdfOutcome
    where
        P: ForwardAesProvider,
    {
        let header = &frame.header;
        if header.to_gpd {
            return GpdfOutcome::Dropped(DropReason::ToGpd);
        }
        if header.app_id == ApplicationId::Ieee {
            return GpdfOutcome::Dropped(DropReason::UnsupportedApplicationId);
        }
        let gpd = header.gpd_id.unwrap_or(GpdId::SrcId(0));
        let found = self.find(&gpd);
        // Security processing (GP-SEC, A.3.7.3); `None` when it failed.
        let clear = self.decrypt(aes, frame, found);
        let command_id = clear.as_ref().and_then(|payload| payload.first().copied());
        let commissioning_cmd =
            command_id.is_some_and(cmd::is_commissioning) || header.frame_type == frame::Kind::Maintenance;

        if self.commissioning.is_some() && (clear.is_none() || commissioning_cmd || header.auto_commissioning) {
            if gpd.is_reserved() && command_id != Some(cmd::CHANNEL_REQUEST) {
                return GpdfOutcome::Dropped(DropReason::Invalid);
            }
            let counter =
                if header.security_level.is_protected() { header.frame_counter } else { u32::from(frame.mac_seq) };
            if self.dup.check_and_record(&gpd, counter, now_ms) {
                return GpdfOutcome::Dropped(DropReason::Duplicate);
            }
            return self.commissioning_notification(frame, &gpd, clear.as_deref(), link, now_ms);
        }

        if commissioning_cmd {
            return GpdfOutcome::Dropped(DropReason::NotCommissioning);
        }
        let Some(index) = found else {
            return GpdfOutcome::Dropped(DropReason::NoEntry);
        };
        let sec_ok = clear.is_some();
        let decrypted = clear.unwrap_or_default();
        if let Some(reason) = self.accept(index, frame, sec_ok, &decrypted, now_ms) {
            return GpdfOutcome::Dropped(reason);
        }
        if self.notification(index, frame, &decrypted, link, now_ms).is_ok() {
            GpdfOutcome::Notification
        } else {
            GpdfOutcome::Dropped(DropReason::QueueFull)
        }
    }

    /// Process a GP Pairing.
    fn on_pairing(&mut self, pairing: &Pairing, now_ms: u32, effects: &mut CommandEffects) -> Result<()> {
        self.expire_commissioning(now_ms);
        if let Some(commissioning) = self.commissioning
            && commissioning.exit_on_first_pairing
        {
            self.commissioning = None;
            effects.commissioning = Some(CommissioningEvent::Left(CommissioningExit::FirstPairing));
        }
        let found = self.find(&pairing.gpd_id);
        if pairing.remove_gpd {
            self.remove_gpd(found, effects);
            return Ok(());
        }
        if !Self::mode_supported(pairing.communication_mode) {
            return Err(Error::Unsupported);
        }
        if !pairing.add_sink {
            self.remove_sink(pairing, found, effects);
            return Ok(());
        }
        self.add_sink(pairing, found, effects)
    }

    /// Process a GP Proxy Commissioning Mode from `src_nwk`.
    fn on_proxy_commissioning_mode(
        &mut self,
        src_nwk: u16,
        mode: &ProxyCommissioningMode,
        now_ms: u32,
        effects: &mut CommandEffects,
    ) {
        self.expire_commissioning(now_ms);
        if let Some(commissioning) = self.commissioning
            && commissioning.originator != src_nwk
        {
            // Only the sink that put us in commissioning mode controls it.
            return;
        }
        if !mode.enter {
            if self.commissioning.take().is_some() {
                effects.commissioning = Some(CommissioningEvent::Left(CommissioningExit::Explicit));
            }
            return;
        }
        let window = match (mode.window_s, mode.exit_mode) {
            (Some(window_s), _) => Some(window_s),
            (None, 0) => Some(self.config.default_commissioning_window_s),
            (None, _) => None,
        };
        let replaced = self
            .commissioning
            .replace(CommissioningState {
                deadline_ms:           window
                    .map(|window_s| now_ms.wrapping_add(u32::from(window_s).saturating_mul(MS_PER_S))),
                exit_on_first_pairing: mode.exit_mode & exit_mode::ON_FIRST_PAIRING != 0,
                originator:            src_nwk,
                unicast:               mode.unicast,
            })
            .is_some();
        effects.commissioning = Some(if replaced {
            CommissioningEvent::Replaced { window_s: window }
        } else {
            CommissioningEvent::Entered { originator: src_nwk, window_s: window }
        });
    }

    /// GP Response (A.3.5.2.1 / A.3.9.1 steps 8 and 14).
    ///
    /// A Response appointing this proxy `TempMaster` queues the GPDF for the
    /// GPD's next `rxAfterTx` window ([`Self::take_downlink`]) and sets
    /// `FirstToForward`; it fails with [`Error::Unsupported`] when this
    /// proxy cannot act as `TempMaster` (built without
    /// `proxy-bidirectional`, a radio without timed transmission, an IEEE
    /// GPD or another channel than the operational one) and with
    /// [`Error::BufferFull`] for a full gpTxQueue or a payload longer than
    /// [`MAX_DOWNLINK_PAYLOAD`] (`proxy-bidirectional`). A Response
    /// appointing another proxy drops our queued GPDF for that GPD and clears
    /// `FirstToForward`.
    fn on_response(&mut self, response: &Response<'_>, now_ms: u32) -> Result<()> {
        if response.temp_master_short == self.own_nwk {
            #[cfg(feature = "proxy-bidirectional")]
            return self.queue_response(response, now_ms);
            #[cfg(not(feature = "proxy-bidirectional"))]
            return Err(Error::Unsupported);
        }
        #[cfg(feature = "proxy-bidirectional")]
        {
            self.bidi.tx_queue.retain(|queued| !queued.gpd_id.matches(&response.gpd_id));
            if self.is_temp_master_for(&response.gpd_id) {
                self.bidi.temp_master_for = None;
            }
        }
        #[cfg(not(feature = "proxy-bidirectional"))]
        let _: u32 = now_ms;
        if let Some(entry) = self.entry_mut(&response.gpd_id) {
            entry.first_to_forward = false;
        }
        Ok(())
    }

    /// Process an overheard client → server command (GP Notification,
    /// GP Commissioning Notification, GP Tunneling Stop) sent by another
    /// proxy, cancelling our own pending forward of the same GPDF
    /// (A.3.5.2.1). Returns the cancelled forward, if one had not been
    /// transmitted yet.
    #[inline]
    pub fn on_server_command(&mut self, src_nwk: u16, command_id: u8, payload: &[u8]) -> Option<CancelledForward> {
        if src_nwk == self.own_nwk {
            return None;
        }
        let (gpd, counter, rx_after_tx, other_usable, other) = match command_id {
            server_cmd::NOTIFICATION => {
                let notification = Notification::decode(payload).ok()?;
                (
                    notification.gpd_id,
                    notification.frame_counter,
                    notification.rx_after_tx,
                    notification.bidirectional_cap && !notification.tx_queue_full,
                    notification.proxy_info,
                )
            },
            server_cmd::COMMISSIONING_NOTIFICATION => {
                let notification = CommissioningNotification::decode(payload).ok()?;
                (
                    notification.gpd_id,
                    notification.frame_counter,
                    notification.rx_after_tx,
                    notification.bidirectional_cap,
                    notification.proxy_info,
                )
            },
            _ => return None,
        };
        if !rx_after_tx {
            return self.cancel_where(&gpd, counter, |_| true);
        }
        let own = self.own_nwk;
        self.cancel_where(&gpd, counter, |pending| {
            if !pending.rx_after_tx {
                return true;
            }
            // A forwarder unable to queue the reply must not pre-empt us.
            if !other_usable {
                return false;
            }
            let (other_short, other_link) = match other {
                ProxyInfo::Link { gpp_short, link } => (gpp_short, link),
                ProxyInfo::Distance { gpp_short, distance } => (gpp_short, GppGpdLink(distance)),
                ProxyInfo::None => return false,
            };
            let ours = (pending.link.link_quality(), pending.link.0 & 0x3F);
            let theirs = (other_link.link_quality(), other_link.0 & 0x3F);
            theirs > ours || (theirs == ours && other_short <= own)
        })
    }

    /// Process timers and return the next due transmission, if any. Call
    /// repeatedly until it returns `None`.
    #[inline]
    pub fn poll(&mut self, now_ms: u32) -> Option<GpTx> {
        self.expire_commissioning(now_ms);
        let index = self.pending.iter().position(|pending| due(now_ms, pending.due_ms))?;
        let pending = self.pending.get_mut(index)?;
        if pending.origin.is_some() && !pending.started {
            self.stats.sent = self.stats.sent.wrapping_add(1);
        }
        pending.started = true;
        // A pending transmission keeps at least one destination.
        let dest = pending.dests.remove(0);
        let tx = GpTx { alias: dest.alias, dest: dest.addr, frame: pending.frame.clone(), radius: dest.radius };
        let forwarded_group = matches!(dest.addr, DestAddr::Group(_));
        let origin = pending.origin;
        if pending.dests.is_empty() {
            self.pending.swap_remove(index);
        }
        if forwarded_group
            && let Some((gpd, _)) = origin
            && let Some(entry) = self.entry_mut(&gpd)
        {
            entry.first_to_forward = true;
        }
        Some(tx)
    }

    /// The GP Proxy Table Response to a GP Proxy Table Request from `dst`.
    fn proxy_table_response(&self, dst: u16, request: &ProxyTableRequest) -> Result<GpTx> {
        let total = u8::try_from(self.table.len()).unwrap_or(u8::MAX);
        let (response_status, start, listed): (u8, u8, &[Entry]) = match *request {
            ProxyTableRequest::ByGpdId(id) => self
                .entry(&id)
                .map_or((status::NOT_FOUND, 0xFF, &[]), |entry| (status::SUCCESS, 0xFF, slice::from_ref(entry))),
            ProxyTableRequest::ByIndex(index) => self
                .table
                .get(usize::from(index)..)
                .filter(|rest| !rest.is_empty())
                .map_or((status::NOT_FOUND, index, &[]), |rest| (status::SUCCESS, index, rest)),
        };
        // As many whole entries as fit one unfragmented frame.
        let mut entries = [0_u8; MAX_GP_COMMAND_LEN];
        let mut entries_writer = Writer::new(&mut entries);
        let mut count = 0_u8;
        for entry in listed {
            let mut encoded = [0_u8; MAX_ENTRY_ENCODED_LEN];
            let len = entry.encode(&mut encoded)?;
            if entries_writer.len().saturating_add(len) > PROXY_TABLE_ENTRIES_BUDGET {
                break;
            }
            entries_writer.bytes(encoded.get(..len).ok_or(Error::BufferFull)?)?;
            count = count.saturating_add(1);
        }
        let used = entries_writer.len();
        let payload = command_payload(|out| {
            let mut writer = Writer::new(out);
            writer.u8(response_status)?;
            writer.u8(total)?;
            writer.u8(start)?;
            writer.u8(count)?;
            writer.bytes(entries.get(..used).ok_or(Error::BufferFull)?)?;
            Ok(writer.len())
        })?;
        Ok(GpTx {
            alias:  None,
            dest:   DestAddr::Unicast { ieee: None, nwk: dst },
            frame:  TxFrame::GpCommand { command_id: server_cmd::PROXY_TABLE_RESPONSE, payload },
            radius: 0,
        })
    }

    /// Queue the GPDF of a GP Response appointing this proxy `TempMaster`
    /// (A.3.5.2.1): replaces a queued GPDF for the same GPD, starts its
    /// gpTxQueueEntryLifetime and sets `FirstToForward`.
    #[cfg(feature = "proxy-bidirectional")]
    fn queue_response(&mut self, response: &Response<'_>, now_ms: u32) -> Result<()> {
        // A.3.9.1 step 8: only a Maintenance Channel Configuration is sent
        // off the operational channel, which this proxy does not do; an IEEE
        // GPD is not served by the TempMaster.
        if !self.bidi.capable
            || response.transmit_on_endpoint_match
            || self.bidi.operational_channel == 0
            || response.tx_channel() != self.bidi.operational_channel
            || !matches!(response.gpd_id, GpdId::SrcId(_))
        {
            return Err(Error::Unsupported);
        }
        let payload = heapless::Vec::from_slice(response.payload).or(Err(Error::BufferFull))?;
        let entry = TxQueueEntry {
            command_id: response.command_id,
            expires_ms: now_ms.wrapping_add(self.config.tx_queue_lifetime_ms),
            gpd_id: response.gpd_id,
            payload,
        };
        let queue = &mut self.bidi.tx_queue;
        queue.retain(|queued| !due(now_ms, queued.expires_ms));
        if let Some(queued) = queue.iter_mut().find(|queued| queued.gpd_id.matches(&response.gpd_id)) {
            *queued = entry;
        } else {
            queue.push(entry).or(Err(Error::BufferFull))?;
        }
        self.bidi.temp_master_for = Some(response.gpd_id);
        if let Some(found) = self.entry_mut(&response.gpd_id) {
            found.first_to_forward = true;
        }
        Ok(())
    }

    /// Encode a GP *client* cluster attribute served by this proxy (GP 1.1
    /// A.3.4.2) into `out` as ZCL data. Returns the ZCL data type and the
    /// encoded length, or `None` for an unsupported attribute.
    ///
    /// The Proxy Table attribute is a long octet string of the encoded
    /// entries; when it does not fit `out` the result is
    /// [`Error::BufferFull`] and sinks use Proxy Table Request instead.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] if the value does not fit `out`.
    #[inline]
    pub fn read_attribute(&self, id: u16, out: &mut [u8]) -> Result<Option<(u8, usize)>> {
        const UINT8: u8 = 0x20;
        const UINT16: u8 = 0x21;
        const BITMAP24: u8 = 0x1A;
        const LONG_OCTET_STRING: u8 = 0x43;
        let mut writer = Writer::new(out);
        let data_type = match id {
            attr::GPP_MAX_PROXY_TABLE_ENTRIES => {
                writer.u8(u8::try_from(N).unwrap_or(u8::MAX))?;
                UINT8
            },
            attr::PROXY_TABLE => {
                let mut total = 0_usize;
                let mut encoded = [0_u8; MAX_ENTRY_ENCODED_LEN];
                for entry in &self.table {
                    total = total.saturating_add(entry.encode(&mut encoded)?);
                }
                writer.u16(u16::try_from(total)?)?;
                for entry in &self.table {
                    let len = entry.encode(&mut encoded)?;
                    writer.bytes(encoded.get(..len).ok_or(Error::BufferFull)?)?;
                }
                LONG_OCTET_STRING
            },
            attr::GPP_FUNCTIONALITY => {
                let bidirectional = if self.bidirectional() { functionality::BIDIRECTIONAL } else { 0 };
                writer.u24(functionality::BASIC_PROXY | bidirectional)?;
                BITMAP24
            },
            attr::GPP_ACTIVE_FUNCTIONALITY => {
                // A.3.4.2.8: GP feature set, remaining sub-fields reserved 1.
                writer.u24(0x00FF_FFFF)?;
                BITMAP24
            },
            attr::CLUSTER_REVISION => {
                writer.u16(GP_CLUSTER_REVISION)?;
                UINT16
            },
            _ => return Ok(None),
        };
        Ok(Some((data_type, writer.len())))
    }

    /// Report a GPEP group that no Proxy Table entry uses any more.
    fn release_groups<I>(&self, groups: I, effects: &mut CommandEffects)
    where
        I: IntoIterator<Item = u16>,
    {
        for group in groups {
            if !self.table.iter().any(|entry| entry.uses_group(group)) {
                // At most four changes are reported; more are dropped.
                effects.groups.push(GroupChange::Leave(group)).unwrap_or_else(drop);
            }
        }
    }

    /// Remove the entry of a GP Pairing with `RemoveGPD`.
    fn remove_gpd(&mut self, found: Option<usize>, effects: &mut CommandEffects) {
        let Some(index) = found else { return };
        let entry = self.table.swap_remove(index);
        self.dup.forget(&entry.gpd_id);
        let derived = entry.derived_group.then(|| derive_alias(&entry.gpd_id));
        self.release_groups(derived.into_iter().chain(entry.groups.iter().map(|sink_group| sink_group.group)), effects);
        self.dirty = true;
    }

    /// Remove the sink of a GP Pairing without `AddSink`, and the entry with
    /// its last sink.
    fn remove_sink(&mut self, pairing: &Pairing, found: Option<usize>, effects: &mut CommandEffects) {
        let Some(index) = found else { return };
        let Some(entry) = self.table.get_mut(index) else { return };
        let released = match (pairing.communication_mode, pairing.sink) {
            (CommunicationMode::DerivedGroupcast, _) => {
                entry.derived_group = false;
                Some(derive_alias(&entry.gpd_id))
            },
            (CommunicationMode::CommissionedGroupcast, PairingSink::Group(group)) => {
                entry.groups.retain(|sink_group| sink_group.group != group);
                Some(group)
            },
            (_, PairingSink::Unicast { ieee, nwk: _ }) => {
                entry.unicast_sinks.retain(|sink| sink.ieee != ieee);
                None
            },
            _ => None,
        };
        if !entry.has_sinks() {
            let removed = self.table.swap_remove(index);
            self.dup.forget(&removed.gpd_id);
        }
        self.release_groups(released, effects);
        self.dirty = true;
    }

    /// GPEP groups required by the current table (for restoring group
    /// membership after reboot).
    #[inline]
    pub fn required_groups(&self) -> impl Iterator<Item = u16> + '_ {
        self.table.iter().flat_map(|entry| {
            let derived = entry.derived_group.then(|| derive_alias(&entry.gpd_id));
            derived.into_iter().chain(entry.groups.iter().map(|sink_group| sink_group.group))
        })
    }

    /// Restore an entry from persistent storage.
    ///
    /// A protected entry's frame counter is moved to the highest value the
    /// proxy may have accepted before the reboot: the stored counter when it
    /// was written exactly, otherwise `stored + counter_persist_stride - 1`
    /// ([`crate::counter`]), so no frame it saw is accepted again. The
    /// persisted value stays the stored one.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the Proxy Table is full.
    #[inline]
    pub fn restore(&mut self, mut entry: Entry) -> Result<()> {
        if entry.security_level.is_protected() {
            entry.frame_counter = self.counter_policy().restore_floor(entry.persisted_counter, entry.counter_exact);
        }
        if let Some(slot) = self.entry_mut(&entry.gpd_id) {
            *slot = entry;
            return Ok(());
        }
        self.table.push(entry).or(Err(Error::BufferFull))
    }

    /// Schedule a transmission.
    fn schedule(&mut self, pending: Pending) -> Result<()> { self.pending.push(pending).or(Err(Error::BufferFull)) }

    /// Declare whether the owner's radio transmits a queued GPDF
    /// [`GP_TX_OFFSET_US`] after the end of a received GPDF, without CSMA-CA
    /// (`zigbee_mac` `timed-tx`). Without it the proxy stays unidirectional:
    /// it advertises no bidirectional capability and refuses GP Responses
    /// that appoint it `TempMaster`.
    #[cfg(feature = "proxy-bidirectional")]
    #[inline]
    pub fn set_bidirectional_capable(&mut self, capable: bool) {
        self.bidi.capable = capable;
        if !capable {
            self.bidi.tx_queue.clear();
            self.bidi.temp_master_for = None;
        }
    }

    /// Replace the configuration (product policy).
    #[inline]
    pub const fn set_config(&mut self, config: Config) { self.config = config; }

    /// Update the network's IEEE 802.15.4 channel (11..=26): a channel
    /// change drops the gpTxQueue.
    #[cfg(feature = "proxy-bidirectional")]
    #[inline]
    pub fn set_operational_channel(&mut self, channel: u8) {
        if self.bidi.operational_channel != channel {
            self.bidi.operational_channel = channel;
            self.bidi.tx_queue.clear();
        }
    }

    /// Update this node's NWK address (after join / rejoin / conflict).
    #[inline]
    pub const fn set_own_nwk(&mut self, nwk: u16) { self.own_nwk = nwk; }

    /// Returns and clears the "commissioning window elapsed" event. The
    /// window is closed by [`poll`](Self::poll) or by the next Green Power
    /// cluster command once its deadline passed; check this after both.
    #[inline]
    pub const fn take_commissioning_timeout(&mut self) -> bool {
        mem::replace(&mut self.commissioning_timed_out, false)
    }

    /// Returns and clears the "table changed, persist it" flag.
    #[inline]
    pub const fn take_dirty(&mut self) -> bool { mem::replace(&mut self.dirty, false) }

    /// `TempMaster` transmission (GP 1.1 A.1.5.2.1, A.3.9.1 steps 8 and 14).
    ///
    /// Call for every received GPDF *before* [`Self::on_gpdf`], which
    /// advances the GPD's frame counter. When the GPDF opens a receive
    /// window (`rxAfterTx`, or a Channel Request) and the gpTxQueue holds a
    /// GPDF for its GPD, the queued GPDF is built into `out` (a MAC frame
    /// without FCS, MAC sequence number `mac_seq`) and leaves the queue; the
    /// owner starts it [`GP_TX_OFFSET_US`] after the end of the received
    /// GPDF, without CSMA-CA and without an ACK request.
    ///
    /// The reply takes the security of the triggering GPDF: a protected
    /// trigger must pass the Proxy Table entry's MIC and freshness checks,
    /// and the reply is protected with the same key and frame counter
    /// (direction GPP → GPD). A GPDF queued for `SrcID` 0 goes out as an
    /// unprotected Maintenance frame after a Channel Request.
    #[cfg(feature = "proxy-bidirectional")]
    #[inline]
    pub fn take_downlink<P>(
        &mut self,
        aes: &mut P,
        frame: &Gpdf<'_>,
        now_ms: u32,
        mac_seq: u8,
        out: &mut [u8],
    ) -> Option<usize>
    where
        P: ForwardAesProvider,
    {
        let header = &frame.header;
        let channel_request = frame.clear_command_id() == Some(cmd::CHANNEL_REQUEST);
        if !self.bidi.capable || header.to_gpd || (!header.rx_after_tx && !channel_request) {
            return None;
        }
        self.bidi.tx_queue.retain(|queued| !due(now_ms, queued.expires_ms));
        let gpd = header.gpd_id.unwrap_or(GpdId::SrcId(0));
        let queue = &self.bidi.tx_queue;
        let index = queue.iter().position(|queued| queued.gpd_id.matches(&gpd)).or_else(|| {
            channel_request.then(|| queue.iter().position(|queued| queued.gpd_id == GpdId::SrcId(0))).flatten()
        })?;
        let queued = queue.get(index)?;
        let maintenance = queued.gpd_id == GpdId::SrcId(0);
        let GpdId::SrcId(src_id) = gpd else {
            return None;
        };
        let key = if header.security_level.is_protected() && !maintenance {
            let entry = self.entry(&gpd)?;
            if !entry.active
                || !entry.valid
                || entry.security_level != header.security_level
                || entry.key_type.is_individual() != header.individual_key
                || header.frame_counter <= entry.frame_counter
            {
                return None;
            }
            let key = entry.key?;
            security::open(aes, &key, frame, Direction::FromGpd).ok()?;
            Some(key)
        } else {
            None
        };
        let params = if maintenance {
            frame::GpdfParams {
                auto_commissioning: false,
                frame_counter:      0,
                frame_type:         frame::Kind::Maintenance,
                individual_key:     false,
                rx_after_tx:        false,
                security_level:     SecurityLevel::None,
                src_id:             None,
                to_gpd:             false,
            }
        } else {
            frame::GpdfParams {
                auto_commissioning: false,
                frame_counter:      if key.is_some() { header.frame_counter } else { 0 },
                frame_type:         frame::Kind::Data,
                individual_key:     key.is_some() && header.individual_key,
                rx_after_tx:        false,
                security_level:     if key.is_some() { header.security_level } else { SecurityLevel::None },
                src_id:             Some(src_id),
                to_gpd:             true,
            }
        };
        let len =
            security::build_gpdf(aes, key.as_ref(), &params, mac_seq, queued.command_id, &queued.payload, out).ok()?;
        self.bidi.tx_queue.swap_remove(index);
        Some(len)
    }

    /// Whether this proxy has no gpTxQueue room for `gpd` (Notification
    /// option gppTxQueueFull, A.3.5.2.1).
    #[cfg(feature = "proxy-bidirectional")]
    fn tx_queue_full_for(&self, gpd: &GpdId, now_ms: u32) -> bool {
        let queue = &self.bidi.tx_queue;
        !self.bidi.capable
            || (!queue.iter().any(|queued| queued.gpd_id.matches(gpd))
                && queue.iter().filter(|queued| !due(now_ms, queued.expires_ms)).count() >= GP_TX_QUEUE_LEN)
    }

    /// Whether this proxy has no gpTxQueue room for `gpd`: without a
    /// gpTxQueue there is room for no GPD.
    #[cfg(not(feature = "proxy-bidirectional"))]
    const fn tx_queue_full_for(&self, gpd: &GpdId, now_ms: u32) -> bool {
        let _: (&Self, &GpdId, u32) = (self, gpd, now_ms);
        true
    }
}

/// The three-bit wire code of an `ApplicationID` (Extended NWK FC bits 0-2,
/// and the Options of the GP tables).
const fn application_id_bits(app_id: ApplicationId) -> u8 {
    match app_id {
        ApplicationId::SrcId => 0b000,
        ApplicationId::Lped => 0b001,
        ApplicationId::Ieee => 0b010,
    }
}

/// A Green Power cluster command payload written by `encode`.
fn command_payload<F>(encode: F) -> Result<heapless::Vec<u8, MAX_GP_COMMAND_LEN>>
where
    F: FnOnce(&mut [u8]) -> Result<usize>,
{
    let mut payload = heapless::Vec::new();
    payload.resize_default(MAX_GP_COMMAND_LEN)?;
    let len = encode(&mut payload)?;
    payload.truncate(len);
    Ok(payload)
}

/// Whether the wrapping millisecond time `now` reached `deadline`.
const fn due(now: u32, deadline: u32) -> bool { now.wrapping_sub(deadline) < HALF_RANGE }

/// `bit` when `set`, else 0.
const fn flag(set: bool, bit: u16) -> u16 { if set { bit } else { 0 } }

/// The three-bit wire code of a key type.
const fn key_type_bits(key_type: KeyType) -> u8 {
    match key_type {
        KeyType::NoKey => 0b000,
        KeyType::NwkKey => 0b001,
        KeyType::GpdGroupKey => 0b010,
        KeyType::NwkKeyDerivedGroupKey => 0b011,
        KeyType::IndividualKey => 0b100,
        KeyType::DerivedIndividualKey => 0b111,
    }
}

/// gppTunnelingDelay (GP 1.1.1 A.3.6.3.1) for a GPDF received with `link`.
///
/// `Dmin` is [`D_MIN_B_MS`] when the GPDF had `RxAfterTx` set, otherwise
/// [`D_MIN_U_MS`]. `shortest` (`FirstToForward` of a full unicast entry, or
/// the `TempMaster`) gives `Dmin`; `no_route` gives `Dmin + Dmax`; otherwise
/// `Dmin` plus [`QUALITY_STEP_MS`] per Link quality step below Excellent
/// (0, 32, 64 or 96 ms).
#[inline]
#[must_use = "the delay is only computed"]
pub const fn tunneling_delay_ms(rx_after_tx: bool, shortest: bool, no_route: bool, link: GppGpdLink) -> u32 {
    let d_min = if rx_after_tx { D_MIN_B_MS } else { D_MIN_U_MS };
    if no_route {
        return d_min.saturating_add(D_MAX_MS);
    }
    if shortest {
        return d_min;
    }
    let steps_below_excellent = EXCELLENT.saturating_sub(u32::from(link.link_quality()));
    d_min.saturating_add(steps_below_excellent.saturating_mul(QUALITY_STEP_MS))
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::frame::{GpdfParams, parse, parse_mac};
    use zigbee_crypto::SoftwareAesProvider;

    const KEY_C0: AesKey =
        [0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE, 0xCF];
    const SRC: u32 = 0x8765_4321;
    // A.1.5.5.4 L3 shared-key frame, FC 2, OFF.
    const L3_SHARED: [u8; 15] =
        [0x8C, 0x18, 0x21, 0x43, 0x65, 0x87, 0x02, 0x00, 0x00, 0x00, 0x83, 0xCA, 0x43, 0x24, 0xDD];
    /// Batched counter persistence only (the original behaviour).
    const BATCHED: Config = Config { exact_counter_burst: 0, ..Config::DEFAULT };
    /// The counter persistence stride of the default configuration.
    const STRIDE: u32 = DEFAULT_COUNTER_PERSIST_STRIDE;

    type TestProxy = Proxy<4, 4>;

    /// The Proxy Table snapshot the runtime journals when the proxy
    /// reports it dirty.
    /// Each entry's encoding and its stored counter mode.
    type Flash = heapless::Vec<(heapless::Vec<u8, MAX_ENTRY_ENCODED_LEN>, bool), 4>;

    /// The bytes `encode` writes into an `N`-byte buffer.
    fn encoded<const N: usize, F>(encode: F) -> Result<heapless::Vec<u8, N>>
    where
        F: FnOnce(&mut [u8]) -> Result<usize>,
    {
        let mut buf = [0_u8; N];
        let len = encode(&mut buf)?;
        heapless::Vec::from_slice(buf.get(..len).ok_or(Error::Truncated)?).map_err(Error::from)
    }

    /// The command and payload of a GP command transmission.
    fn gp_command(frame: TxFrame) -> Option<(u8, heapless::Vec<u8, MAX_GP_COMMAND_LEN>)> {
        match frame {
            TxFrame::GpCommand { command_id, payload } => Some((command_id, payload)),
            TxFrame::DeviceAnnce { alias: _ } => None,
        }
    }

    /// A GP Proxy Commissioning Mode.
    fn pcm(enter: bool, exit: u8, window_s: Option<u16>) -> Result<heapless::Vec<u8, 8>> {
        let command = ProxyCommissioningMode { enter, exit_mode: exit, window_s, channel: None, unicast: false };
        encoded(|out| command.encode(out))
    }

    /// The GP Proxy Commissioning Mode ZHA sends: a 180 s window closed
    /// explicitly.
    fn zha_pcm(enter: bool) -> Result<heapless::Vec<u8, 8>> {
        pcm(enter, exit_mode::ON_EXPLICIT_EXIT, enter.then_some(180))
    }

    /// The GP Pairing ZHA sends for `SRC` at frame counter `counter`.
    fn zha_pairing(counter: u32) -> Result<heapless::Vec<u8, 64>> {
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
            frame_counter:      Some(counter),
            key:                Some(KEY_C0),
            assigned_alias:     None,
            groupcast_radius:   None,
        };
        encoded(|out| pairing.encode(out))
    }

    /// A GP Pairing that removes `SRC`.
    fn removal() -> Result<heapless::Vec<u8, 16>> {
        let pairing = Pairing {
            gpd_id:             GpdId::SrcId(SRC),
            add_sink:           false,
            remove_gpd:         true,
            communication_mode: CommunicationMode::CommissionedGroupcast,
            gpd_fixed:          false,
            mac_seq_cap:        false,
            security_level:     SecurityLevel::None,
            key_type:           KeyType::NoKey,
            sink:               PairingSink::None,
            device_id:          None,
            frame_counter:      None,
            key:                None,
            assigned_alias:     None,
            groupcast_radius:   None,
        };
        encoded(|out| pairing.encode(out))
    }

    /// A proxy paired by ZHA with `SRC` at frame counter `counter`.
    fn paired_proxy(counter: u32) -> Option<TestProxy> { paired_proxy_with(Config::default(), counter) }

    /// A paired proxy with batched counter persistence only.
    fn batched_proxy(counter: u32) -> Option<TestProxy> { paired_proxy_with(BATCHED, counter) }

    /// A proxy with `config`, paired by ZHA with `SRC` at frame counter
    /// `counter`.
    fn paired_proxy_with(config: Config, counter: u32) -> Option<TestProxy> {
        let mut proxy = TestProxy::new(config);
        proxy.set_own_nwk(0x1234);
        let mut reply = None;
        let pairing = zha_pairing(counter).ok()?;
        let effects = proxy.on_client_command(0x0000, client_cmd::PAIRING, &pairing, 0, &mut reply).ok()?;
        assert_eq!(effects.groups.as_slice(), &[GroupChange::Join(0x0B84)]);
        assert!(proxy.take_dirty());
        Some(proxy)
    }

    /// Hand the proxy a GP Pairing.
    fn pair(proxy: &mut TestProxy, pairing: &[u8]) -> Result<CommandEffects> {
        let mut reply = None;
        proxy.on_client_command(0, client_cmd::PAIRING, pairing, 0, &mut reply)
    }

    /// Encrypted OFF GPDF of `SRC` with `KEY_C0`, NWK part (no MAC header).
    fn secure_off(counter: u32, rx_after_tx: bool) -> Result<heapless::Vec<u8, 64>> {
        secure_command(counter, rx_after_tx, cmd::OFF, &[])
    }

    /// Encrypted GPDF of `SRC` with `KEY_C0`, NWK part (no MAC header).
    fn secure_command(counter: u32, rx_after_tx: bool, command: u8, payload: &[u8]) -> Result<heapless::Vec<u8, 64>> {
        let params = GpdfParams {
            frame_type: frame::Kind::Data,
            auto_commissioning: false,
            src_id: Some(SRC),
            security_level: SecurityLevel::Encrypted,
            individual_key: false,
            rx_after_tx,
            to_gpd: false,
            frame_counter: counter,
        };
        let mut out = [0_u8; 64];
        let len = security::build_gpdf(
            &mut SoftwareAesProvider::new(),
            Some(&KEY_C0),
            &params,
            counter.truncate(),
            command,
            payload,
            &mut out,
        )?;
        let frame = out.get(..len).ok_or(Error::Truncated)?;
        let mac = parse_mac(frame)?;
        heapless::Vec::from_slice(frame.get(mac.payload_offset..).ok_or(Error::Truncated)?).map_err(Error::from)
    }

    /// Another proxy's GP Notification of `SRC`'s frame `counter`.
    fn others_notification(counter: u32, rx_after_tx: bool, info: ProxyInfo) -> Result<heapless::Vec<u8, 48>> {
        others_notification_bidi(counter, rx_after_tx, rx_after_tx, false, info)
    }

    /// Another proxy's GP Notification of `SRC`'s frame `counter`, with its
    /// bidirectional capability and gpTxQueue state.
    fn others_notification_bidi(
        counter: u32,
        rx_after_tx: bool,
        bidi: bool,
        queue_full: bool,
        info: ProxyInfo,
    ) -> Result<heapless::Vec<u8, 48>> {
        let notification = Notification {
            gpd_id: GpdId::SrcId(SRC),
            also_unicast: false,
            also_derived_group: false,
            also_commissioned_group: true,
            security_level: SecurityLevel::Encrypted,
            key_type: KeyType::GpdGroupKey,
            rx_after_tx,
            tx_queue_full: queue_full,
            bidirectional_cap: bidi,
            frame_counter: counter,
            command_id: cmd::OFF,
            payload: Some(&[]),
            proxy_info: info,
        };
        encoded(|out| notification.encode(out))
    }

    /// The Proxy Table as the runtime would journal it.
    fn journal(proxy: &TestProxy) -> Result<Flash> {
        let mut flash = Flash::new();
        for entry in proxy.entries() {
            let bytes = encoded(|out| entry.encode(out))?;
            flash.push((bytes, entry.counter_exact())).or(Err(Error::BufferFull))?;
        }
        Ok(flash)
    }

    /// A fresh (rebooted) proxy restored from `flash`.
    fn reboot(config: Config, flash: &Flash) -> Option<TestProxy> {
        let mut rebooted = TestProxy::new(config);
        rebooted.set_own_nwk(0x1234);
        for (bytes, exact) in flash.iter().map(|record| (record.0.as_slice(), record.1)) {
            let (entry, used) = Entry::decode(bytes).ok()?;
            assert_eq!(used, bytes.len());
            rebooted.restore(entry.with_counter_exact(exact)).ok()?;
        }
        Some(rebooted)
    }

    /// Hand the proxy `SRC`'s encrypted OFF with frame counter `counter`.
    fn gpdf(proxy: &mut TestProxy, counter: u32, now_ms: u32) -> Result<GpdfOutcome> {
        let raw = secure_off(counter, false)?;
        let frame = parse(&raw, counter.truncate(), None)?;
        Ok(proxy.on_gpdf(&mut SoftwareAesProvider::new(), &frame, GppGpdLink(0), now_ms))
    }

    /// Send every due notification (keeps the forward queue empty).
    fn drain(proxy: &mut TestProxy, now_ms: u32) { while proxy.poll(now_ms.wrapping_add(1_000)).is_some() {} }

    /// An attribute report (0xA0, batched persistence) with counter
    /// `counter`.
    fn report(proxy: &mut TestProxy, counter: u32, now_ms: u32) -> Result<GpdfOutcome> {
        let raw = secure_command(counter, false, 0xA0, &[0x02, 0x04, 0x00, 0x00, 0x29, 0x10, 0x09])?;
        let frame = parse(&raw, counter.truncate(), None)?;
        Ok(proxy.on_gpdf(&mut SoftwareAesProvider::new(), &frame, GppGpdLink(0), now_ms))
    }

    #[test]
    fn serves_mandatory_client_attributes() {
        let proxy = assert_some!(paired_proxy(1));
        let mut out = [0_u8; 128];
        assert_eq!(proxy.read_attribute(attr::GPP_MAX_PROXY_TABLE_ENTRIES, &mut out), Ok(Some((0x20, 1))));
        assert_eq!(out.first(), Some(&4));
        assert_eq!(proxy.read_attribute(attr::GPP_FUNCTIONALITY, &mut out), Ok(Some((0x1A, 3))));
        let [low, middle, high] = *assert_some!(out.first_chunk::<3>());
        assert_eq!(u32::from_le_bytes([low, middle, high, 0]), functionality::BASIC_PROXY);
        assert_eq!(proxy.read_attribute(attr::GPP_ACTIVE_FUNCTIONALITY, &mut out), Ok(Some((0x1A, 3))));
        assert_eq!(out.get(..3), Some(&[0xFF, 0xFF, 0xFF][..]));
        let (attr_type, len) = assert_some!(assert_ok!(proxy.read_attribute(attr::PROXY_TABLE, &mut out)));
        assert_eq!(attr_type, 0x43);
        let body = usize::from(u16::from_le_bytes(*assert_some!(out.first_chunk::<2>())));
        assert_eq!(len, body.strict_add(2));
        let (entry, used) = assert_ok!(Entry::decode(assert_some!(out.get(2..len))));
        assert_eq!(used, body);
        assert_eq!(entry.gpd_id, GpdId::SrcId(SRC));
        assert_eq!(proxy.read_attribute(attr::GP_LINK_KEY, &mut out), Ok(None));
        let mut tiny = [0_u8; 4];
        assert_eq!(proxy.read_attribute(attr::PROXY_TABLE, &mut tiny), Err(Error::BufferFull));
    }

    #[test]
    fn proxy_table_response_fits_one_unfragmented_frame() {
        let mut proxy = TestProxy::new(Config::default());
        for src in 0x1000_u32..0x1004 {
            let mut entry = Entry::new(GpdId::SrcId(src));
            entry.security_level = SecurityLevel::Encrypted;
            entry.key_type = KeyType::IndividualKey;
            entry.key = Some(KEY_C0);
            assert_ok!(entry.groups.push(SinkGroup { alias: None, group: 0x0B84 }));
            assert_ok!(proxy.restore(entry));
        }
        let mut reply = None;
        assert_ok!(proxy.on_client_command(0x0000, client_cmd::PROXY_TABLE_REQUEST, &[0x08, 0x00], 0, &mut reply));
        let (_, payload) = assert_some!(gp_command(assert_some!(reply).frame));
        assert!(payload.len() <= MAX_TX_PAYLOAD);
        // Status, total entries, start index, then at least one entry.
        assert_eq!(payload.get(..3), Some(&[0x00, 4, 0][..]));
        assert!((1..4).contains(assert_some!(payload.get(3))));
    }

    #[test]
    fn forwards_secured_gpdf_as_commissioned_groupcast_notification() {
        let mut proxy = assert_some!(paired_proxy(1));
        let mut aes = SoftwareAesProvider::new();
        let frame = assert_ok!(parse(&L3_SHARED, 0x20, None));
        let outcome = proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0xC0 | 0x28), 1000);
        assert_eq!(outcome, GpdfOutcome::Notification);
        assert!(proxy.poll(1000 + D_MIN_U_MS - 1).is_none());
        let tx = assert_some!(proxy.poll(1000 + D_MIN_U_MS));
        assert_eq!(tx.dest, DestAddr::Group(0x0B84));
        assert_eq!(tx.alias, Some((0x4321, 0x20_u8.wrapping_sub(9))));
        let (command_id, payload) = assert_some!(gp_command(tx.frame));
        assert_eq!(command_id, server_cmd::NOTIFICATION);
        let notification = assert_ok!(Notification::decode(&payload));
        assert_eq!(notification.command_id, cmd::OFF);
        assert_eq!(notification.frame_counter, 2);
        assert_eq!(notification.security_level, SecurityLevel::Encrypted);
        assert_eq!(notification.key_type, KeyType::GpdGroupKey);
        assert!(notification.also_commissioned_group);
        assert!(proxy.poll(5000).is_none());

        // Replay is rejected (stale), even after the duplicate timeout.
        assert_eq!(proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 10_000), GpdfOutcome::Dropped(DropReason::Stale));
    }

    #[test]
    fn rejects_frame_counter_not_above_paired_value() {
        let mut proxy = assert_some!(paired_proxy(2));
        let mut aes = SoftwareAesProvider::new();
        let frame = assert_ok!(parse(&L3_SHARED, 0x20, None));
        assert_eq!(proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0), GpdfOutcome::Dropped(DropReason::Stale));
    }

    #[test]
    fn wrong_key_and_unpaired_are_dropped() {
        let mut aes = SoftwareAesProvider::new();
        let frame = assert_ok!(parse(&L3_SHARED, 0x20, None));
        let mut unpaired = TestProxy::new(Config::default());
        assert_eq!(unpaired.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0), GpdfOutcome::Dropped(DropReason::NoEntry));
        let mut wrong_key = assert_some!(paired_proxy(0));
        assert_some!(wrong_key.table.first_mut()).key = Some([0; 16]);
        assert_eq!(wrong_key.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0), GpdfOutcome::Dropped(DropReason::AuthFailed));
        let mut wrong_type = assert_some!(paired_proxy(0));
        assert_some!(wrong_type.table.first_mut()).key_type = KeyType::IndividualKey;
        assert_eq!(
            wrong_type.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0),
            GpdfOutcome::Dropped(DropReason::SecurityMismatch)
        );
    }

    #[test]
    fn commissioning_gpdf_needs_commissioning_mode() {
        let mut aes = SoftwareAesProvider::new();
        // Unprotected Commissioning GPDF: FC 0x0C, SrcID, 0xE0, dev 0x02, opts
        // 0x00.
        let msdu = [0x0C, 0x78, 0x56, 0x34, 0x12, 0xE0, 0x02, 0x00];
        let frame = assert_ok!(parse(&msdu, 7, None));
        let mut proxy = TestProxy::new(Config::default());
        proxy.set_own_nwk(0x1234);
        assert_eq!(
            proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0),
            GpdfOutcome::Dropped(DropReason::NotCommissioning)
        );
        let mut reply = None;
        let enter = assert_ok!(zha_pcm(true));
        let entered =
            assert_ok!(proxy.on_client_command(0, client_cmd::PROXY_COMMISSIONING_MODE, &enter, 0, &mut reply));
        assert_eq!(entered.commissioning, Some(CommissioningEvent::Entered { originator: 0, window_s: Some(180) }));
        assert_eq!(
            proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0xC0 | 0x1E), 10),
            GpdfOutcome::CommissioningNotification
        );
        let tx = assert_some!(proxy.poll(10 + D_MIN_U_MS));
        assert_eq!(tx.dest, DestAddr::Broadcast(0xFFFD));
        assert_eq!(tx.alias, Some((0x5678, 7_u8.wrapping_sub(12))));
        let (_, payload) = assert_some!(gp_command(tx.frame));
        let notification = assert_ok!(CommissioningNotification::decode(&payload));
        assert_eq!(notification.gpd_id, GpdId::SrcId(0x1234_5678));
        assert_eq!(notification.command_id, cmd::COMMISSIONING);
        assert_eq!(notification.payload, Some(&[0x02, 0x00][..]));
        assert_eq!(notification.frame_counter, 7);
        // Duplicate suppressed.
        assert_eq!(proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 20), GpdfOutcome::Dropped(DropReason::Duplicate));
        // Another sink cannot close the window; the originator can.
        let leave = assert_ok!(zha_pcm(false));
        let foreign =
            assert_ok!(proxy.on_client_command(9, client_cmd::PROXY_COMMISSIONING_MODE, &leave, 30, &mut reply));
        assert_eq!(foreign.commissioning, None);
        assert!(proxy.in_commissioning_mode());
        let left = assert_ok!(proxy.on_client_command(0, client_cmd::PROXY_COMMISSIONING_MODE, &leave, 30, &mut reply));
        assert_eq!(left.commissioning, Some(CommissioningEvent::Left(CommissioningExit::Explicit)));
        assert!(!proxy.take_commissioning_timeout());
    }

    #[test]
    fn commissioning_window_expires() {
        let mut proxy = TestProxy::new(Config::default());
        let mut reply = None;
        let enter = assert_ok!(zha_pcm(true));
        assert_ok!(proxy.on_client_command(0, client_cmd::PROXY_COMMISSIONING_MODE, &enter, 100, &mut reply));
        assert_eq!(proxy.next_deadline(), Some(100 + 180_000));
        proxy.poll(100 + 179_999);
        assert!(proxy.in_commissioning_mode());
        assert!(!proxy.take_commissioning_timeout());
        proxy.poll(100 + 180_000);
        assert!(!proxy.in_commissioning_mode());
        // Reported exactly once.
        assert!(proxy.take_commissioning_timeout());
        proxy.poll(100 + 180_001);
        assert!(!proxy.take_commissioning_timeout());
    }

    #[test]
    fn commissioning_window_replaced_then_left_on_first_pairing() {
        let mut proxy = TestProxy::new(Config::default());
        proxy.set_own_nwk(0x1234);
        let mut reply = None;
        let pcm_cmd = client_cmd::PROXY_COMMISSIONING_MODE;
        let entered = assert_ok!(proxy.on_client_command(0, pcm_cmd, &assert_ok!(zha_pcm(true)), 0, &mut reply));
        assert!(matches!(entered.commissioning, Some(CommissioningEvent::Entered { originator: _, window_s: _ })));
        // ZHA re-opening permit-join replaces the running window.
        let first_pairing = assert_ok!(pcm(true, exit_mode::ON_FIRST_PAIRING, None));
        let replaced = assert_ok!(proxy.on_client_command(0, pcm_cmd, &first_pairing, 1_000, &mut reply));
        assert_eq!(replaced.commissioning, Some(CommissioningEvent::Replaced { window_s: None }));
        // The replacement has no deadline: the old 180 s one is gone.
        assert_eq!(proxy.next_deadline(), None);
        proxy.poll(1_000 + 180_000);
        assert!(proxy.in_commissioning_mode());
        assert!(!proxy.take_commissioning_timeout());
        let pairing = assert_ok!(zha_pairing(1));
        let paired = assert_ok!(proxy.on_client_command(0, client_cmd::PAIRING, &pairing, 2_000, &mut reply));
        assert_eq!(paired.commissioning, Some(CommissioningEvent::Left(CommissioningExit::FirstPairing)));
        assert!(!proxy.in_commissioning_mode());
        // Leaving twice reports nothing.
        let left = assert_ok!(proxy.on_client_command(0, pcm_cmd, &assert_ok!(zha_pcm(false)), 3_000, &mut reply));
        assert_eq!(left.commissioning, None);
    }

    #[test]
    fn elapsed_window_is_a_timeout_not_a_replacement() {
        let mut proxy = TestProxy::new(Config::default());
        let mut reply = None;
        let pcm_cmd = client_cmd::PROXY_COMMISSIONING_MODE;
        let ten_seconds = assert_ok!(pcm(true, 0, Some(10)));
        assert_ok!(proxy.on_client_command(0, pcm_cmd, &ten_seconds, 0, &mut reply));
        // No poll ran since the deadline; the next enter starts a new window.
        let entered = assert_ok!(proxy.on_client_command(0, pcm_cmd, &assert_ok!(zha_pcm(true)), 10_000, &mut reply));
        assert!(proxy.take_commissioning_timeout());
        assert_eq!(entered.commissioning, Some(CommissioningEvent::Entered { originator: 0, window_s: Some(180) }));
        // An explicit exit after expiry is not reported twice.
        assert_ok!(proxy.on_client_command(0, pcm_cmd, &ten_seconds, 20_000, &mut reply));
        assert!(!proxy.take_commissioning_timeout());
        let left = assert_ok!(proxy.on_client_command(0, pcm_cmd, &assert_ok!(zha_pcm(false)), 30_000, &mut reply));
        assert!(proxy.take_commissioning_timeout());
        assert_eq!(left.commissioning, None);
        // Leave / factory reset drops a pending report.
        assert_ok!(proxy.on_client_command(0, pcm_cmd, &assert_ok!(pcm(true, 0, Some(1))), 40_000, &mut reply));
        proxy.poll(41_000);
        proxy.clear();
        assert!(!proxy.take_commissioning_timeout());
    }

    #[test]
    fn other_proxy_notification_cancels_pending() {
        let mut proxy = assert_some!(paired_proxy(1));
        let mut aes = SoftwareAesProvider::new();
        let frame = assert_ok!(parse(&L3_SHARED, 0x20, None));
        proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0);
        let notification = Notification {
            gpd_id:                  GpdId::SrcId(SRC),
            also_unicast:            false,
            also_derived_group:      false,
            also_commissioned_group: true,
            security_level:          SecurityLevel::Encrypted,
            key_type:                KeyType::GpdGroupKey,
            rx_after_tx:             false,
            tx_queue_full:           false,
            bidirectional_cap:       false,
            frame_counter:           2,
            command_id:              cmd::OFF,
            payload:                 Some(&[]),
            proxy_info:              ProxyInfo::None,
        };
        let encoded_notification = assert_ok!(encoded::<32, _>(|out| notification.encode(out)));
        proxy.on_server_command(0x4321, server_cmd::NOTIFICATION, &encoded_notification);
        assert!(proxy.poll(1000).is_none());
    }

    #[test]
    fn forward_stats_count_sent_and_cancelled_forwards() {
        let mut proxy = assert_some!(paired_proxy(1));
        let mut aes = SoftwareAesProvider::new();
        let notify = server_cmd::NOTIFICATION;
        assert_eq!(proxy.forward_stats(), ForwardStats::default());

        // fc 2: we tunnel first.
        let raw_2 = assert_ok!(secure_off(2, false));
        let frame_2 = assert_ok!(parse(&raw_2, 2, None));
        assert_eq!(proxy.on_gpdf(&mut aes, &frame_2, GppGpdLink(0), 0), GpdfOutcome::Notification);
        assert!(proxy.poll(1_000).is_some());
        assert!(proxy.poll(1_000).is_none());
        // A late duplicate from another proxy cancels nothing.
        let late = assert_ok!(others_notification(2, false, ProxyInfo::None));
        assert_eq!(proxy.on_server_command(0x4321, notify, &late), None);

        // fc 3: another proxy tunnels first; ours is cancelled.
        let raw_3 = assert_ok!(secure_off(3, false));
        let frame_3 = assert_ok!(parse(&raw_3, 3, None));
        proxy.on_gpdf(&mut aes, &frame_3, GppGpdLink(0), 2_000);
        // Our own Notification (heard back) cancels nothing.
        let own = assert_ok!(others_notification(3, false, ProxyInfo::None));
        assert_eq!(proxy.on_server_command(0x1234, notify, &own), None);
        // Another GPDF's Notification cancels nothing.
        let other_counter = assert_ok!(others_notification(4, false, ProxyInfo::None));
        assert_eq!(proxy.on_server_command(0x4321, notify, &other_counter), None);
        assert_eq!(
            proxy.on_server_command(0x4321, notify, &own),
            Some(CancelledForward { frame_counter: 3, gpd_id: GpdId::SrcId(SRC) })
        );
        assert!(proxy.poll(3_000).is_none());
        assert_eq!(proxy.forward_stats(), ForwardStats { cancelled: 1, sent: 1 });
    }

    #[test]
    fn rx_after_tx_forward_cancelled_only_by_a_better_proxy() {
        let mut proxy = assert_some!(paired_proxy(1));
        let mut aes = SoftwareAesProvider::new();
        let notify = server_cmd::NOTIFICATION;
        let link = GppGpdLink(0x80 | 0x1E);
        let raw = assert_ok!(secure_off(2, true));
        let frame = assert_ok!(parse(&raw, 2, None));
        assert_eq!(proxy.on_gpdf(&mut aes, &frame, link, 0), GpdfOutcome::Notification);
        // A worse proxy does not cancel ours.
        let worse = ProxyInfo::Link { gpp_short: 0x0001, link: GppGpdLink(0x80 | 0x0A) };
        assert_eq!(proxy.on_server_command(0x0001, notify, &assert_ok!(others_notification(2, true, worse))), None);
        // Nor does a better one that cannot act as TempMaster (GP 1.1.1
        // A.3.5.2.1).
        let better = ProxyInfo::Link { gpp_short: 0x4321, link: GppGpdLink(0xC0 | 0x28) };
        let unidirectional = assert_ok!(others_notification_bidi(2, true, false, false, better));
        assert_eq!(proxy.on_server_command(0x4321, notify, &unidirectional), None);
        // A proxy with a full queue cannot accept the sink's response.
        let queue_full = assert_ok!(others_notification_bidi(2, true, true, true, better));
        assert_eq!(proxy.on_server_command(0x4321, notify, &queue_full), None);
        // A better bidirectional one does.
        assert!(proxy.on_server_command(0x4321, notify, &assert_ok!(others_notification(2, true, better))).is_some());
        assert!(proxy.poll(1_000).is_none());
        assert_eq!(proxy.forward_stats(), ForwardStats { cancelled: 1, sent: 0 });
    }

    #[test]
    fn rx_after_tx_equal_link_prefers_lower_short_address() {
        for (other_short, cancelled) in [(0x0001, true), (0x4321, false)] {
            let mut proxy = assert_some!(paired_proxy(1));
            let raw = assert_ok!(secure_off(2, true));
            let frame = assert_ok!(parse(&raw, 2, None));
            let link = GppGpdLink(0x80 | 0x1E);
            proxy.on_gpdf(&mut SoftwareAesProvider::new(), &frame, link, 0);
            let info = ProxyInfo::Link { gpp_short: other_short, link };
            let notification = assert_ok!(others_notification(2, true, info));
            assert_eq!(
                proxy.on_server_command(other_short, server_cmd::NOTIFICATION, &notification).is_some(),
                cancelled
            );
        }
    }

    #[test]
    fn repeated_pairing_does_not_rewrite_the_table() {
        // ZHA sends the same GP Pairing for every commissioning GPDF.
        let mut proxy = assert_some!(batched_proxy(1000));
        let effects = assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000))));
        assert!(effects.groups.is_empty());
        assert!(!proxy.take_dirty(), "identical pairing");
        // Counter-only changes follow the persistence stride.
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1001))));
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1002))));
        assert!(!proxy.take_dirty(), "counter +2");
        assert_eq!(assert_some!(proxy.entries().first()).frame_counter, 1002);
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000 + STRIDE - 1))));
        assert!(!proxy.take_dirty(), "counter +stride-1");
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000 + STRIDE))));
        assert!(proxy.take_dirty(), "counter +stride since the last write");
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000 + STRIDE + 1))));
        assert!(!proxy.take_dirty(), "stride restarts at the written value");
        // GPDFs and Pairings share the stride.
        let mut aes = SoftwareAesProvider::new();
        let raw = assert_ok!(secure_off(1000 + 2 * STRIDE - 1, false));
        let frame = assert_ok!(parse(&raw, 0, None));
        proxy.on_gpdf(&mut aes, &frame, GppGpdLink(0), 0);
        assert!(!proxy.take_dirty(), "GPDF +stride-1");
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000 + 2 * STRIDE))));
        assert!(proxy.take_dirty(), "pairing completes the stride");
    }

    #[test]
    fn reboot_skips_the_counter_ahead_by_the_stride() {
        let mut proxy = assert_some!(batched_proxy(1000));
        let flash = assert_ok!(journal(&proxy));
        // Accept frames up to the last one before the next write.
        let mut now = 0_u32;
        for counter in [1001, 1000 + STRIDE.div_euclid(2), 1000 + STRIDE - 1] {
            now = now.strict_add(1_000);
            assert_eq!(gpdf(&mut proxy, counter, now), Ok(GpdfOutcome::Notification));
            assert!(!proxy.take_dirty(), "fc {counter} is inside the stride");
        }
        // Power loss: the flash still holds 1000.
        let mut rebooted = assert_some!(reboot(proxy.config, &flash));
        let floor = 1000 + STRIDE - 1;
        assert_eq!(assert_some!(rebooted.entries().first()).frame_counter, floor);
        // Replays of everything accepted before the reboot are stale.
        for counter in [1000, 1001, 1000 + STRIDE.div_euclid(2), floor] {
            now = now.strict_add(1_000);
            assert_eq!(
                gpdf(&mut rebooted, counter, now),
                Ok(GpdfOutcome::Dropped(DropReason::Stale)),
                "replayed fc {counter}"
            );
        }
        assert!(!rebooted.take_dirty());
        // The first frame above the floor is forwarded and persisted.
        now = now.strict_add(1_000);
        assert_eq!(gpdf(&mut rebooted, floor + 1, now), Ok(GpdfOutcome::Notification));
        assert!(rebooted.take_dirty(), "first frame after the reboot is written");
        // ...after which the stride batches again.
        now = now.strict_add(1_000);
        assert_eq!(gpdf(&mut rebooted, floor + STRIDE, now), Ok(GpdfOutcome::Notification));
        assert!(!rebooted.take_dirty());
        now = now.strict_add(1_000);
        assert_eq!(gpdf(&mut rebooted, floor + STRIDE + 1, now), Ok(GpdfOutcome::Notification));
        assert!(rebooted.take_dirty());
    }

    #[test]
    fn reboot_after_a_write_rejects_replays_below_the_new_floor() {
        let mut proxy = assert_some!(batched_proxy(1000));
        assert_eq!(gpdf(&mut proxy, 1000 + STRIDE, 1_000), Ok(GpdfOutcome::Notification));
        assert!(proxy.take_dirty(), "written at 1000+stride");
        let flash = assert_ok!(journal(&proxy));
        assert_eq!(gpdf(&mut proxy, 1000 + 2 * STRIDE - 1, 2_000), Ok(GpdfOutcome::Notification));
        assert!(!proxy.take_dirty());
        let mut rebooted = assert_some!(reboot(proxy.config, &flash));
        // The snapshot written at 1000+stride bounds every accepted counter.
        assert_eq!(assert_some!(rebooted.entries().first()).frame_counter, 1000 + 2 * STRIDE - 1);
        assert_eq!(gpdf(&mut rebooted, 1000 + 2 * STRIDE - 1, 3_000), Ok(GpdfOutcome::Dropped(DropReason::Stale)));
        assert_eq!(gpdf(&mut rebooted, 1000 + 2 * STRIDE, 4_000), Ok(GpdfOutcome::Notification));
    }

    #[test]
    fn stride_one_restores_the_exact_counter() {
        let mut proxy = TestProxy::new(Config { counter_persist_stride: 1, ..Config::default() });
        proxy.set_own_nwk(0x1234);
        assert_ok!(pair(&mut proxy, &assert_ok!(zha_pairing(1000))));
        assert!(proxy.take_dirty());
        assert_eq!(gpdf(&mut proxy, 1001, 1_000), Ok(GpdfOutcome::Notification));
        assert!(proxy.take_dirty(), "stride 1 writes every frame");
        let mut rebooted = assert_some!(reboot(proxy.config, &assert_ok!(journal(&proxy))));
        assert_eq!(assert_some!(rebooted.entries().first()).frame_counter, 1001);
        assert_eq!(gpdf(&mut rebooted, 1001, 2_000), Ok(GpdfOutcome::Dropped(DropReason::Stale)));
        assert_eq!(gpdf(&mut rebooted, 1002, 3_000), Ok(GpdfOutcome::Notification));
    }

    /// Reboot after `frames` frames of a switch (exact) or a sensor
    /// (batched): nothing accepted before is accepted again, and a switch's
    /// next press is accepted at once.
    #[test]
    fn reboot_after_1_2_64_65_frames_in_both_modes() {
        for frames in [1_u32, 2, 64, 65] {
            let last = frames.strict_add(1000);
            for switch in [true, false] {
                let mut proxy = assert_some!(paired_proxy(1000));
                let mut flash = assert_ok!(journal(&proxy));
                let mut now = 0_u32;
                for counter in 1001..=last {
                    // A press or report a minute apart (inside the budget).
                    now = now.strict_add(60_000);
                    let outcome =
                        if switch { gpdf(&mut proxy, counter, now) } else { report(&mut proxy, counter, now) };
                    assert_eq!(outcome, Ok(GpdfOutcome::Notification), "frames {frames} fc {counter}");
                    drain(&mut proxy, now);
                    if proxy.take_dirty() {
                        flash = assert_ok!(journal(&proxy));
                    }
                }
                let mut rebooted = assert_some!(reboot(proxy.config, &flash));
                for counter in 1000..=last {
                    now = now.strict_add(1_000);
                    let outcome =
                        if switch { gpdf(&mut rebooted, counter, now) } else { report(&mut rebooted, counter, now) };
                    assert_eq!(
                        outcome,
                        Ok(GpdfOutcome::Dropped(DropReason::Stale)),
                        "frames {frames} switch {switch}: replayed {counter}"
                    );
                }
                now = now.strict_add(60_000);
                if switch {
                    assert!(assert_some!(proxy.entries().first()).counter_exact());
                    assert_eq!(
                        gpdf(&mut rebooted, last.strict_add(1), now),
                        Ok(GpdfOutcome::Notification),
                        "frames {frames}: the first press after the reboot"
                    );
                } else {
                    let floor = assert_some!(rebooted.entries().first()).frame_counter;
                    assert!((last..last.strict_add(STRIDE)).contains(&floor), "frames {frames}: {floor}");
                    assert!(!assert_some!(proxy.entries().first()).counter_exact());
                }
            }
        }
    }

    #[test]
    fn presses_beyond_the_budget_fall_back_to_batched_safely() {
        let mut proxy = assert_some!(paired_proxy(0));
        let mut flash = assert_ok!(journal(&proxy));
        let mut writes = 0_u32;
        // 40 presses inside one second: the burst of 16 is written exactly,
        // then one batched write, then nothing until the stride.
        for counter in 1_u32..=40 {
            let now = counter.strict_mul(10);
            assert_eq!(gpdf(&mut proxy, counter, now), Ok(GpdfOutcome::Notification));
            drain(&mut proxy, now);
            if proxy.take_dirty() {
                writes = writes.strict_add(1);
                flash = assert_ok!(journal(&proxy));
            }
        }
        assert_eq!(writes, 17);
        assert!(!assert_some!(proxy.entries().first()).counter_exact());
        let mut rebooted = assert_some!(reboot(proxy.config, &flash));
        for counter in 1..=40 {
            assert_eq!(
                gpdf(&mut rebooted, counter, 1_000),
                Ok(GpdfOutcome::Dropped(DropReason::Stale)),
                "replayed {counter}"
            );
        }
        // A minute later the budget allows exact writes again.
        assert_eq!(gpdf(&mut proxy, 41, 70_000), Ok(GpdfOutcome::Notification));
        assert!(proxy.take_dirty());
        assert!(assert_some!(proxy.entries().first()).counter_exact());
        let mut exact = assert_some!(reboot(proxy.config, &assert_ok!(journal(&proxy))));
        assert_eq!(gpdf(&mut exact, 42, 71_000), Ok(GpdfOutcome::Notification));
    }

    #[test]
    fn skip_ahead_saturates_and_leaves_unprotected_entries_alone() {
        let mut proxy = assert_some!(batched_proxy(u32::MAX - 3));
        let exhausted = assert_some!(reboot(proxy.config, &assert_ok!(journal(&proxy))));
        assert_eq!(assert_some!(exhausted.entries().first()).frame_counter, u32::MAX, "exhausted");
        // An unsecured MAC-sequence entry keeps its 8-bit window.
        let secured = assert_ok!(zha_pairing(7));
        let mut pairing = assert_ok!(Pairing::decode(&secured));
        pairing.security_level = SecurityLevel::None;
        pairing.key_type = KeyType::NoKey;
        pairing.key = None;
        let unsecured = assert_ok!(encoded::<64, _>(|out| pairing.encode(out)));
        assert_ok!(pair(&mut proxy, &unsecured));
        let unprotected = assert_some!(reboot(proxy.config, &assert_ok!(journal(&proxy))));
        assert_eq!(assert_some!(unprotected.entries().first()).frame_counter, 7);
    }

    #[test]
    fn pairing_counter_decrease_is_persisted() {
        let mut proxy = assert_some!(paired_proxy(1000));
        // A re-commissioned GPD restarted its counter: a stale persisted
        // value above it would reject its frames after a reboot.
        let restarted = assert_ok!(zha_pairing(5));
        assert_ok!(pair(&mut proxy, &restarted));
        assert!(proxy.take_dirty());
        assert_eq!(assert_some!(proxy.entries().first()).frame_counter, 5);
        assert_ok!(pair(&mut proxy, &restarted));
        assert!(!proxy.take_dirty());
    }

    #[test]
    fn pairing_changing_the_entry_is_persisted() {
        let mut proxy = assert_some!(paired_proxy(1));
        // New key.
        let original = assert_ok!(zha_pairing(1));
        let mut pairing = assert_ok!(Pairing::decode(&original));
        pairing.key = Some([0x11; 16]);
        let new_key = assert_ok!(encoded::<64, _>(|out| pairing.encode(out)));
        assert_ok!(pair(&mut proxy, &new_key));
        assert!(proxy.take_dirty(), "key");
        // Another sink group.
        pairing.sink = PairingSink::Group(0x1234);
        let new_group = assert_ok!(encoded::<64, _>(|out| pairing.encode(out)));
        let effects = assert_ok!(pair(&mut proxy, &new_group));
        assert_eq!(effects.groups.as_slice(), &[GroupChange::Join(0x1234)]);
        assert!(proxy.take_dirty(), "group");
        // Inactive entry re-activated.
        assert_some!(proxy.table.first_mut()).active = false;
        assert_ok!(pair(&mut proxy, &new_group));
        assert!(proxy.take_dirty(), "activation");
        // Removal is always written.
        assert_ok!(pair(&mut proxy, &assert_ok!(removal())));
        assert!(proxy.take_dirty(), "removal");
        assert_eq!(proxy.entries(), []);
    }

    #[test]
    fn encoded_layout_locates_id_and_counter() {
        let mut buf = [0_u8; MAX_ENTRY_ENCODED_LEN];
        let mut entry = Entry::new(GpdId::Ieee { endpoint: 9, ieee: [1, 2, 3, 4, 5, 6, 7, 8] });
        entry.assigned_alias = Some(0x1234);
        entry.security_level = SecurityLevel::Encrypted;
        entry.key_type = KeyType::IndividualKey;
        entry.key = Some([0xA5; 16]);
        entry.frame_counter = 0xDEAD_BEEF;
        entry.derived_group = true;
        let entry_len = assert_ok!(entry.encode(&mut buf));
        let (entry_id, entry_counter) = assert_ok!(Entry::encoded_layout(assert_some!(buf.get(..entry_len))));
        assert_eq!(buf.get(entry_id), Some(&[1, 2, 3, 4, 5, 6, 7, 8, 9][..]));
        let counter_at = assert_some!(entry_counter);
        let counter_end = counter_at.strict_add(4);
        assert_eq!(buf.get(counter_at..counter_end), Some(0xDEAD_BEEF_u32.to_le_bytes().as_slice()));
        let short = assert_some!(buf.get(..counter_end.strict_sub(1)));
        assert_eq!(Entry::encoded_layout(short), Err(Error::Truncated));

        // Unsecured, no MAC sequence capability: no counter.
        let mut plain = Entry::new(GpdId::SrcId(0x0102_0304));
        plain.derived_group = true;
        let plain_len = assert_ok!(plain.encode(&mut buf));
        let (plain_id, plain_counter) = assert_ok!(Entry::encoded_layout(assert_some!(buf.get(..plain_len))));
        assert_eq!(buf.get(plain_id), Some(0x0102_0304_u32.to_le_bytes().as_slice()));
        assert_eq!(plain_counter, None);

        // Unsecured with incremental MAC sequence: counter present.
        plain.mac_seq_cap = true;
        plain.frame_counter = 77;
        let sequenced_len = assert_ok!(plain.encode(&mut buf));
        let (_, sequenced_counter) = assert_ok!(Entry::encoded_layout(assert_some!(buf.get(..sequenced_len))));
        let sequenced_at = assert_some!(sequenced_counter);
        assert_eq!(buf.get(sequenced_at..sequenced_at.strict_add(4)), Some(77_u32.to_le_bytes().as_slice()));
    }

    #[test]
    fn remove_gpd_leaves_group_and_entry_round_trips() {
        let mut proxy = assert_some!(paired_proxy(5));
        let mut buf = [0_u8; MAX_ENTRY_ENCODED_LEN];
        let len = assert_ok!(assert_some!(proxy.entries().first()).encode(&mut buf));
        let (entry, used) = assert_ok!(Entry::decode(assert_some!(buf.get(..len))));
        assert_eq!(used, len);
        // The counter mode is stored next to the entry, not in it.
        assert!(!entry.counter_exact());
        assert_eq!(Some(&entry.with_counter_exact(true)), proxy.entries().first());

        let mut reply = None;
        let removed = assert_ok!(removal());
        let effects = assert_ok!(proxy.on_client_command(0, client_cmd::PAIRING, &removed, 0, &mut reply));
        assert_eq!(effects.groups.as_slice(), &[GroupChange::Leave(0x0B84)]);
        assert_eq!(proxy.entries(), []);
    }

    #[test]
    fn alias_conflict_triggers_device_annce() {
        let mut proxy = assert_some!(paired_proxy(0));
        proxy.on_device_annce(0x4321, [1, 2, 3, 4, 5, 6, 7, 8], 0, 1000);
        let deadline = assert_some!(proxy.next_deadline());
        assert!((D_MIN_U_MS..=D_MAX_MS).contains(&deadline));
        let tx = assert_some!(proxy.poll(deadline));
        assert_eq!(tx.frame, TxFrame::DeviceAnnce { alias: 0x4321 });
        assert_eq!(tx.alias, Some((0x4321, 0)));
    }

    #[test]
    fn proxy_table_request_by_index() {
        let mut proxy = assert_some!(paired_proxy(0));
        let mut reply = None;
        assert_ok!(proxy.on_client_command(0x0000, client_cmd::PROXY_TABLE_REQUEST, &[0x08, 0x00], 0, &mut reply));
        let (command_id, payload) = assert_some!(gp_command(assert_some!(reply).frame));
        assert_eq!(command_id, server_cmd::PROXY_TABLE_RESPONSE);
        assert_eq!(payload.get(..4), Some(&[0x00, 1, 0, 1][..]));
        let (entry, _) = assert_ok!(Entry::decode(assert_some!(payload.get(4..))));
        assert_eq!(entry.gpd_id, GpdId::SrcId(SRC));
    }

    #[test]
    fn tunneling_delay_follows_gp_1_1_1() {
        // A.3.6.3.1: Dmin_u / Dmin_b by RxAfterTx, 32 ms per Link quality
        // step below Excellent; RSSI does not enter the delay.
        for rssi in [0_u8, 40, 59] {
            assert_eq!(tunneling_delay_ms(false, false, false, GppGpdLink(0xC0 | rssi)), 5);
            assert_eq!(tunneling_delay_ms(false, false, false, GppGpdLink(0x80 | rssi)), 37);
            assert_eq!(tunneling_delay_ms(false, false, false, GppGpdLink(0x40 | rssi)), 69);
            assert_eq!(tunneling_delay_ms(false, false, false, GppGpdLink(rssi)), 101);
            assert_eq!(tunneling_delay_ms(true, false, false, GppGpdLink(0xC0 | rssi)), 32);
            assert_eq!(tunneling_delay_ms(true, false, false, GppGpdLink(rssi)), 128);
        }
        assert_eq!(tunneling_delay_ms(false, true, false, GppGpdLink(0)), D_MIN_U_MS);
        assert_eq!(tunneling_delay_ms(true, true, false, GppGpdLink(0)), D_MIN_B_MS);
        assert_eq!(tunneling_delay_ms(true, false, true, GppGpdLink(0xC0)), D_MIN_B_MS + D_MAX_MS);
        // Every rxAfterTx forward starts after the GPD's receive window
        // opens at gpTxOffset.
        const { assert!(D_MIN_B_MS > GP_TX_OFFSET_US.div_euclid(1000)) };
    }

    #[test]
    fn basic_proxy_rejects_ieee_addressed_gpdfs() {
        let ieee = [0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE];
        let frame = assert_ok!(parse(&[0x8C, 0x02, 0x0B, cmd::TOGGLE], 7, Some(ieee)));
        let mut proxy = TestProxy::new(Config::default());
        assert_eq!(
            proxy.on_gpdf(&mut SoftwareAesProvider::new(), &frame, GppGpdLink(0xC0), 0),
            GpdfOutcome::Dropped(DropReason::UnsupportedApplicationId)
        );
    }

    /// An unprotected Commissioning GPDF of `SRC` with `rxAfterTx`, NWK part.
    #[cfg(feature = "proxy-bidirectional")]
    fn commissioning_gpdf(seq: u8) -> Result<heapless::Vec<u8, 64>> {
        let params = GpdfParams {
            frame_type:         frame::Kind::Data,
            auto_commissioning: false,
            src_id:             Some(SRC),
            security_level:     SecurityLevel::None,
            individual_key:     false,
            rx_after_tx:        true,
            to_gpd:             false,
            frame_counter:      0,
        };
        let mut out = [0_u8; 64];
        // Device ID 0x02 (on/off switch), options: MAC sequence number
        // capability, RxOnCapability.
        let payload = [0x02, 0x81, 0x00];
        let len = security::build_gpdf(
            &mut SoftwareAesProvider::new(),
            None,
            &params,
            seq,
            cmd::COMMISSIONING,
            &payload,
            &mut out,
        )?;
        let built = out.get(..len).ok_or(Error::Truncated)?;
        let mac = parse_mac(built)?;
        heapless::Vec::from_slice(built.get(mac.payload_offset..).ok_or(Error::Truncated)?).map_err(Error::from)
    }

    /// A GP Response (sink to proxies) appointing `temp_master` on `channel`
    /// to send `SRC` a Commissioning Reply.
    #[cfg(feature = "proxy-bidirectional")]
    fn commissioning_reply_response(temp_master: u16, channel: u8) -> Result<heapless::Vec<u8, 32>> {
        let response = Response {
            command_id:                 cmd::COMMISSIONING_REPLY,
            gpd_id:                     GpdId::SrcId(SRC),
            payload:                    &[0x00],
            temp_master_short:          temp_master,
            temp_master_tx_channel:     channel.saturating_sub(11),
            transmit_on_endpoint_match: false,
        };
        encoded(|out| response.encode(out))
    }

    /// A proxy at 0x0000 on channel 15, in commissioning mode, whose radio
    /// transmits at an instant when `capable`.
    #[cfg(feature = "proxy-bidirectional")]
    fn commissioning_proxy(capable: bool) -> Option<TestProxy> {
        let mut proxy = TestProxy::new(Config::default());
        proxy.set_own_nwk(0x0000);
        proxy.set_operational_channel(15);
        proxy.set_bidirectional_capable(capable);
        let mut reply = None;
        let mode = zha_pcm(true).ok()?;
        proxy.on_client_command(0x0000, client_cmd::PROXY_COMMISSIONING_MODE, &mode, 0, &mut reply).ok()?;
        assert!(proxy.in_commissioning_mode());
        Some(proxy)
    }

    /// The Commissioning Notification the proxy tunnels for a Commissioning
    /// GPDF.
    #[cfg(feature = "proxy-bidirectional")]
    fn tunnelled(proxy: &mut TestProxy, seq: u8, now_ms: u32) -> Option<(bool, u16)> {
        let gpdf = commissioning_gpdf(seq).ok()?;
        let frame = parse(&gpdf, seq, None).ok()?;
        let outcome = proxy.on_gpdf(&mut SoftwareAesProvider::new(), &frame, GppGpdLink(0xC0 | 0x14), now_ms);
        assert_eq!(outcome, GpdfOutcome::CommissioningNotification);
        let tx = proxy.poll(now_ms.wrapping_add(D_MAX_MS + 200))?;
        let (command, payload) = gp_command(tx.frame)?;
        assert_eq!(command, server_cmd::COMMISSIONING_NOTIFICATION);
        let notification = CommissioningNotification::decode(&payload).ok()?;
        let ProxyInfo::Link { gpp_short, link: _ } = notification.proxy_info else { return None };
        Some((notification.bidirectional_cap, gpp_short))
    }

    /// Without a radio that transmits at an instant the proxy stays
    /// unidirectional: no capability on the air, and a GP Response that
    /// appoints it is refused (the sink elects another `TempMaster`).
    #[cfg(feature = "proxy-bidirectional")]
    #[test]
    fn without_timed_transmission_the_proxy_refuses_to_be_temp_master() {
        let mut proxy = assert_some!(commissioning_proxy(false));
        assert_eq!(tunnelled(&mut proxy, 1, 1_000), Some((false, 0x0000)));
        let response = assert_ok!(commissioning_reply_response(0x0000, 15));
        let mut reply = None;
        assert_eq!(
            proxy.on_client_command(0x0000, client_cmd::RESPONSE, &response, 1_100, &mut reply).err(),
            Some(Error::Unsupported)
        );
        let mut out = [0_u8; MAX_DOWNLINK_FRAME_LEN];
        let gpdf = assert_ok!(commissioning_gpdf(2));
        let frame = assert_ok!(parse(&gpdf, 2, None));
        assert_eq!(proxy.take_downlink(&mut SoftwareAesProvider::new(), &frame, 1_200, 9, &mut out), None);
    }

    /// GP 1.1 A.3.9.1 steps 8-14 through this proxy as `TempMaster`: it
    /// advertises the capability, queues the Commissioning Reply a GP
    /// Response appoints it for, and builds it (to the GPD, unprotected) when
    /// the GPD's next `rxAfterTx` GPDF arrives, once.
    #[cfg(feature = "proxy-bidirectional")]
    #[test]
    fn a_temp_master_queues_the_reply_and_sends_it_after_the_next_rx_after_tx_gpdf() {
        let mut proxy = assert_some!(commissioning_proxy(true));
        assert_eq!(tunnelled(&mut proxy, 1, 1_000), Some((true, 0x0000)));
        let response = assert_ok!(commissioning_reply_response(0x0000, 15));
        let mut reply = None;
        assert_ok!(proxy.on_client_command(0x0000, client_cmd::RESPONSE, &response, 1_100, &mut reply));

        let mut out = [0_u8; MAX_DOWNLINK_FRAME_LEN];
        let gpdf = assert_ok!(commissioning_gpdf(2));
        let frame = assert_ok!(parse(&gpdf, 2, None));
        let len = assert_some!(proxy.take_downlink(&mut SoftwareAesProvider::new(), &frame, 1_200, 9, &mut out));
        let sent = assert_some!(out.get(..len));
        assert_eq!(sent.get(..7), Some([0x01, 0x08, 9, 0xFF, 0xFF, 0xFF, 0xFF].as_slice()), "GPDF MAC header");
        let mac = assert_ok!(parse_mac(sent));
        let downlink = assert_ok!(parse(assert_some!(sent.get(mac.payload_offset..)), 9, None));
        assert!(downlink.header.to_gpd, "direction GPP to GPD");
        assert_eq!(downlink.header.gpd_id, Some(GpdId::SrcId(SRC)));
        assert_eq!(downlink.header.security_level, SecurityLevel::None);
        assert_eq!(downlink.payload, [cmd::COMMISSIONING_REPLY, 0x00].as_slice());
        // Sent once: the queue is empty again.
        assert_eq!(proxy.take_downlink(&mut SoftwareAesProvider::new(), &frame, 1_300, 10, &mut out), None);
    }

    /// The gpTxQueue entry lives gpTxQueueEntryLifetime; a Response that
    /// appoints another proxy, or names another channel, leaves nothing
    /// queued here.
    #[cfg(feature = "proxy-bidirectional")]
    #[test]
    fn queued_replies_expire_and_yield_to_another_temp_master() {
        let mut out = [0_u8; MAX_DOWNLINK_FRAME_LEN];
        let gpdf = assert_ok!(commissioning_gpdf(2));
        let frame = assert_ok!(parse(&gpdf, 2, None));
        let mut reply = None;

        let mut expiring = assert_some!(commissioning_proxy(true));
        let ours = assert_ok!(commissioning_reply_response(0x0000, 15));
        assert_ok!(expiring.on_client_command(0x0000, client_cmd::RESPONSE, &ours, 1_000, &mut reply));
        let late = 1_000 + DEFAULT_TX_QUEUE_LIFETIME_MS + 1;
        assert_eq!(expiring.take_downlink(&mut SoftwareAesProvider::new(), &frame, late, 3, &mut out), None);

        let mut replaced = assert_some!(commissioning_proxy(true));
        assert_ok!(replaced.on_client_command(0x0000, client_cmd::RESPONSE, &ours, 1_000, &mut reply));
        let other = assert_ok!(commissioning_reply_response(0x4321, 15));
        assert_ok!(replaced.on_client_command(0x0000, client_cmd::RESPONSE, &other, 1_050, &mut reply));
        assert_eq!(replaced.take_downlink(&mut SoftwareAesProvider::new(), &frame, 1_100, 3, &mut out), None);

        let mut off_channel = assert_some!(commissioning_proxy(true));
        let elsewhere = assert_ok!(commissioning_reply_response(0x0000, 20));
        assert_eq!(
            off_channel.on_client_command(0x0000, client_cmd::RESPONSE, &elsewhere, 1_000, &mut reply).err(),
            Some(Error::Unsupported)
        );
    }
}
