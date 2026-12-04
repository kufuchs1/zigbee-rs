//! Green Power sink (GP server, combo device) – sans-IO core.
//!
//! [`Sink`] owns the Sink Table, the sink commissioning mode and the
//! commissioning of GPDs, and translates GPD commands for one local
//! application endpoint ([`crate::translation`]). The caller (normally
//! `zigbee-runtime`) feeds:
//!
//! * GPDFs it received directly ([`Sink::on_gpdf`]) – a combo device processes
//!   them locally instead of tunnelling them to itself;
//! * Green Power cluster commands addressed to the GP server
//!   ([`Sink::on_server_command`]): GP Notification and GP Commissioning
//!   Notification from proxies, GP Sink Commissioning Mode and GP Sink Table
//!   Request;
//! * GP server attribute reads and writes ([`Sink::read_attribute`],
//!   [`Sink::write_attribute`]);
//! * the product's local commissioning button ([`Sink::enter_commissioning`]).
//!
//! and drains the network frames ([`Sink::poll`]: GP Pairing, GP Proxy
//! Commissioning Mode, GP Response, GP Notification Response, GP Sink Table
//! Response, alias `Device_annce`), the translated ZCL commands for the
//! application endpoint ([`Sink::take_command`]), GPEP group membership
//! changes ([`Sink::take_group_change`]) and application events
//! ([`Sink::take_event`]).
//!
//! No GP specification text is available to this project. Formats and
//! behaviour follow the certified Silicon Labs GP 1.1 sink (`gecko_sdk`
//! `app/zcl/green-power.xml`, `protocol/zigbee/app/framework/plugin/
//! green-power-server/green-power-server.c`, `green-power-security.c` and
//! `green-power-server-gpd-cmd-maps.c`) and the zigpy sink used by Home
//! Assistant; the functions below name the Silicon Labs routine they mirror.
//!
//! With the `channel-request` feature the sink answers a GPD's Channel
//! Request during commissioning with a Channel Configuration
//! (`maintenance`).
//!
//! Not implemented (rejected explicitly, not silently accepted): GP
//! Translation Table Update/Request and GP Pairing Configuration (there is
//! no per-GPD Translation Table), Application Description (multi-sensor report
//! descriptors) without `app-description`, GPD Channel Request handling
//! without `channel-request`, key provisioning to a GPD without
//! `key-provisioning` (shared-key attributes, key in the Commissioning
//! Reply, out-of-band keys: `keys`), GP Pairing Search without
//! `pairing-search`, and commissioning through a GP Manager in security or
//! pairing (GPM). `gpsSecurityLevel` `InvolveTC` refuses commissioning; with
//! `involve-tc` it is writable, derivable from the join (`involve_tc`) and
//! does not stop a sink that is itself the Trust Center.

pub mod exit_mode_attr;
pub mod security_level_attr;
#[expect(
    clippy::module_name_repetitions,
    reason = "the GP Sink Commissioning Mode options (`GpSinkCommissioningModeOptions`); the module path \
              `sink::sink_commissioning_options` is public API of zigbee-gp"
)]
pub mod sink_commissioning_options;
pub mod zcl_status;

mod descriptions;
#[cfg(feature = "involve-tc")] mod involve_tc;
#[cfg(feature = "key-provisioning")] mod keys;
#[cfg(feature = "channel-request")]
mod maintenance;
#[cfg(feature = "pairing-search")]
mod pairing_search;

#[cfg(not(feature = "key-provisioning"))]
use crate::security::DEFAULT_TC_LINK_KEY;
use crate::{
    Error,
    Result,
    cluster::{
        CommissioningNotification,
        GP_CLUSTER_REVISION,
        Notification,
        NotificationResponse,
        Pairing,
        PairingSink,
        ProxyCommissioningMode,
        ProxyInfo,
        Response,
        attr,
        client_cmd,
        exit_mode,
        functionality,
        server_cmd,
        status,
    },
    codec::{Reader, Writer, flag},
    commissioning::{CommissioningPayload, CommissioningReply},
    counter::{self, CounterPolicy, DEFAULT_EXACT_COUNTER_BURST, DEFAULT_EXACT_COUNTER_REFILL_MS, ExactBudget},
    dup::{DUPLICATE_TIMEOUT_MS, DuplicateFilter},
    frame::{FrameType, Gpdf, GpdfHeader, GpdfParams, MAX_GPD_PAYLOAD, MIC_LEN, write_header},
    proxy::{
        BROADCAST_RX_ON_WHEN_IDLE,
        DestAddr,
        GpTx,
        GroupChange,
        MAX_GP_COMMAND_LEN,
        MAX_SINK_GROUPS,
        MAX_TX_PAYLOAD,
        SinkGroup,
        TxFrame,
    },
    security::{self, Direction, GpdPayload, WrappedKey},
    translation::{self, Translation},
    types::{ApplicationId, CommunicationMode, GpdId, IeeeAddress, KeyType, SecurityLevel, cmd, derive_alias},
};
use core::{iter, mem, ops::Range, result, slice};
#[cfg(feature = "app-description")]
pub use descriptions::{APP_DESCRIPTION_TIMEOUT_MS, ApplicationDescriptionReports, MAX_REPORTS};
#[cfg(feature = "involve-tc")]
pub use involve_tc::JoinKind;
#[cfg(feature = "key-provisioning")]
pub use keys::{MAX_OOB_KEYS, derive_shared_key};
use zigbee_crypto::{AesKey, ForwardAesProvider};

/// `gpsActiveFunctionality`: every supported function on (`gecko_sdk`
/// default 0xFFFFFF).
const ACTIVE_FUNCTIONALITY: u32 = 0x00FF_FFFF;
/// Endpoint of a GP Sink Commissioning Mode meaning every endpoint.
const ALL_ENDPOINTS: u8 = 0xFF;
/// ZCL data type `bitmap24`.
const BITMAP24: u8 = 0x1A;
/// ZCL data type `bitmap8`.
const BITMAP8: u8 = 0x18;
/// `gpsCommunicationMode` bits a write may set.
const COMMUNICATION_MODE_BITS: u8 = 0x03;
/// `gpsFunctionality` bits of the sink configuration commands: none (no
/// Translation Table).
pub const CONFIGURATION_FUNCTIONALITY: u32 = 0;
/// `gpsCommissioningWindow` default, s (`gecko_sdk` `green-power.xml`,
/// 0x00B4).
pub const DEFAULT_SINK_COMMISSIONING_WINDOW_S: u16 = 180;
/// Default [`SinkConfig::counter_persist_stride`] (as the proxy).
pub const DEFAULT_SINK_COUNTER_PERSIST_STRIDE: u32 = 64;
/// `gpsCommissioningExitMode` bits a write may set.
const EXIT_MODE_BITS: u8 = 0x07;
/// The first IEEE 802.15.4 2.4 GHz channel.
const FIRST_CHANNEL: u8 = 11;
/// The last IEEE 802.15.4 2.4 GHz channel.
const LAST_CHANNEL: u8 = 26;
/// ZCL data type `long octet string`.
const LONG_OCTET_STRING: u8 = 0x43;
/// `gpsFunctionality` bit of `channel-request`: GPD maintenance (bit 12).
#[cfg(feature = "channel-request")]
pub const MAINTENANCE_FUNCTIONALITY: u32 = functionality::GPD_MAINTENANCE;
/// `gpsFunctionality` bit of `channel-request` (none without it).
#[cfg(not(feature = "channel-request"))]
pub const MAINTENANCE_FUNCTIONALITY: u32 = 0;
/// GPDs waiting for their Success after a Commissioning Reply.
pub const MAX_PENDING_COMMISSIONING: usize = 2;
/// Commissioning Reply without a key: options and the optional PAN ID.
#[cfg(not(feature = "key-provisioning"))]
const MAX_REPLY_LEN: usize = 3;
/// Commissioning Reply: options, PAN ID, a TC-LK protected key with its
/// MIC and frame counter.
#[cfg(feature = "key-provisioning")]
const MAX_REPLY_LEN: usize = 1 + 2 + 16 + 4 + 4;
/// Maximum encoded length of one Sink Table entry (options, IEEE GPD ID,
/// `DeviceID`, two commissioned groups, alias, radius, security options,
/// counter, key).
pub const MAX_SINK_ENTRY_ENCODED_LEN: usize = 2 + 9 + 1 + 1 + MAX_SINK_GROUPS * 4 + 2 + 1 + 1 + 4 + 16;
/// Milliseconds per second.
const MS_PER_S: u32 = 1000;
/// Group list alias meaning "no group-specific alias".
const NO_ALIAS: u16 = 0xFFFF;
/// GP Sink Commissioning Mode GPM address meaning "no GP Manager".
const NO_GPM: u16 = 0xFFFF;
/// GP Sink Table Response start index of a response by GPD ID.
const NO_INDEX: u8 = 0xFF;
/// `gpsFunctionality` bit 6, proximity bidirectional operation.
pub const PROXIMITY_BIDIRECTIONAL: u32 = 1 << 6_u32;
/// `gpsFunctionality` bit 9, proximity commissioning.
pub const PROXIMITY_COMMISSIONING: u32 = 1 << 9_u32;
/// Translated commands kept until [`Sink::take_command`].
pub const SINK_COMMAND_QUEUE_LEN: usize = 2;
/// Application events kept until [`Sink::take_event`].
pub const SINK_EVENT_QUEUE_LEN: usize = 3;
/// `gpsFunctionality` of this sink (GP 1.1 bits, names from `gecko_sdk`
/// `GpGpsFunctionality`).
///
/// GP feature, direct reception, derived and pre-commissioned groupcast,
/// full and lightweight unicast, multi-hop bidirectional commissioning (GP
/// Response through a `TempMaster`), proximity and multi-hop commissioning,
/// security levels 0, 2 and 3 and IEEE-addressed GPDs. Proximity
/// bidirectional operation (bit 6) is added while the local proxy can act as
/// `TempMaster` ([`Sink::set_direct_bidirectional`]). Not advertised: Proxy
/// Table maintenance, CT-based commissioning, GPD maintenance (Channel
/// Request), sink-table-based groupcast forwarding, Translation Table
/// commands and compact attribute reporting.
pub const SINK_FUNCTIONALITY: u32 = functionality::GP_FEATURE
    | functionality::DIRECT_COMMUNICATION
    | functionality::DERIVED_GROUPCAST
    | functionality::PRECOMMISSIONED_GROUPCAST
    | functionality::FULL_UNICAST
    | functionality::LIGHTWEIGHT_UNICAST
    | functionality::BIDIRECTIONAL
    | PROXIMITY_COMMISSIONING
    | functionality::GP_COMMISSIONING
    | functionality::SECURITY_LEVEL_0
    | functionality::SECURITY_LEVEL_2
    | functionality::SECURITY_LEVEL_3
    | functionality::IEEE_ADDRESS;
/// Offset of the entry count in a GP Sink Table Response.
const SINK_TABLE_COUNT_OFFSET: usize = 3;
/// ZCL data type `uint16`.
const UINT16: u8 = 0x21;
/// ZCL data type `uint8`.
const UINT8: u8 = 0x20;
/// `gpsSecurityLevel` bits a write may set: the minimal level and the GP
/// link key protection, and `InvolveTC` with `involve-tc`.
#[cfg(feature = "involve-tc")]
const WRITABLE_SECURITY_LEVEL_BITS: u8 = 0x0F;
/// `gpsSecurityLevel` bits a write may set (`InvolveTC` needs `involve-tc`).
#[cfg(not(feature = "involve-tc"))]
const WRITABLE_SECURITY_LEVEL_BITS: u8 = 0x07;

/// Sink configuration selected by the product (initial values of the
/// writable GP server attributes and local policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(clippy::exhaustive_structs, reason = "zigbee-runtime builds it with struct literals that update the defaults")]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime and kufuchs1/pmg24_rust import it as `SinkConfig`")]
pub struct SinkConfig {
    /// Group of [`CommunicationMode::CommissionedGroupcast`] pairings. The
    /// mode cannot be used without one.
    pub commissioned_group:      Option<u16>,
    /// `gpsCommissioningWindow`, s.
    pub commissioning_window_s:  u16,
    /// `gpsCommunicationMode`: the mode new pairings use.
    pub communication_mode:      CommunicationMode,
    /// Persist a protected GPD's frame counter after it advanced by this
    /// many values; restore skips ahead by `stride - 1` (as the proxy, see
    /// [`crate::proxy::ProxyConfig::counter_persist_stride`]). Batched
    /// persistence applies to reports; event commands are written exactly
    /// within the budget below ([`crate::counter`]).
    pub counter_persist_stride:  u32,
    /// Local application endpoint that receives translated commands
    /// (`None`: GPD commands are only reported as events).
    pub endpoint:                Option<u8>,
    /// Exact counter writes allowed in a burst ([`crate::counter`]); 0 keeps
    /// every entry batched.
    pub exact_counter_burst:     u8,
    /// One exact counter write is refilled per this many milliseconds.
    pub exact_counter_refill_ms: u32,
    /// `gpsCommissioningExitMode` ([`exit_mode_attr`]).
    pub exit_mode:               u8,
    /// Groupcast radius sent in GP Pairing (`None` = not sent, stack
    /// default).
    pub groupcast_radius:        Option<u8>,
    /// `gpsSecurityLevel` ([`security_level_attr`]).
    pub security_level:          u8,
}

impl Default for SinkConfig {
    /// `gecko_sdk` `green-power.xml` attribute defaults: derived groupcast
    /// (0x01), exit on first pairing (0x02), 180 s window, minimal security
    /// level 0b01 (0x01: only levels 2 and 3 are commissioned).
    #[inline]
    fn default() -> Self {
        Self {
            commissioned_group:      None,
            commissioning_window_s:  DEFAULT_SINK_COMMISSIONING_WINDOW_S,
            communication_mode:      CommunicationMode::DerivedGroupcast,
            counter_persist_stride:  DEFAULT_SINK_COUNTER_PERSIST_STRIDE,
            endpoint:                None,
            exact_counter_burst:     DEFAULT_EXACT_COUNTER_BURST,
            exact_counter_refill_ms: DEFAULT_EXACT_COUNTER_REFILL_MS,
            exit_mode:               exit_mode_attr::ON_FIRST_PAIRING,
            groupcast_radius:        None,
            security_level:          0x01,
        }
    }
}

/// One Sink Table entry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime and kufuchs1/pmg24_rust import it as `SinkEntry`")]
#[expect(
    clippy::partial_pub_fields,
    reason = "zigbee-runtime and kufuchs1/pmg24_rust read and set the entry's public fields; the persisted counter \
              stays private to the counter persistence"
)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one public field per option bit of the entry, which zigbee-runtime and kufuchs1/pmg24_rust set by \
              name, beside the private counter mode of the counter persistence (as `proxy::ProxyEntry`)"
)]
pub struct SinkEntry {
    /// Assigned alias (`None` = derived alias).
    pub assigned_alias:     Option<u16>,
    /// Communication mode of the pairing.
    pub communication_mode: CommunicationMode,
    /// The last write stored the counter exactly ([`crate::counter`]).
    counter_exact:          bool,
    /// GPD `DeviceID`.
    pub device_id:          u8,
    /// GPD has a fixed location.
    pub fixed_location:     bool,
    /// Last accepted security frame counter.
    pub frame_counter:      u32,
    /// GPD identity.
    pub gpd_id:             GpdId,
    /// Groupcast radius (0 = stack default).
    pub groupcast_radius:   u8,
    /// Commissioned groups ([`CommunicationMode::CommissionedGroupcast`]).
    pub groups:             heapless::Vec<SinkGroup, MAX_SINK_GROUPS>,
    /// GPD key.
    pub key:                Option<AesKey>,
    /// Key type.
    pub key_type:           KeyType,
    /// GPD MAC sequence number is incremental.
    pub mac_seq_cap:        bool,
    /// The frame counter of the last write of the entry.
    persisted_counter:      u32,
    /// GPD can receive (`RxOnCapability`).
    pub rx_on_cap:          bool,
    /// Security level.
    pub security_level:     SecurityLevel,
}

impl SinkEntry {
    /// Options: assigned alias present.
    const ASSIGNED_ALIAS: u16 = 1 << 8_u32;
    /// Options: shift of the communication mode sub-field (bits 3-4).
    const COMMUNICATION_MODE_SHIFT: u32 = 3;
    /// Options: fixed location.
    const FIXED_LOCATION: u16 = 1 << 7_u32;
    /// Security options: shift of the key type sub-field (bits 2-4).
    const KEY_TYPE_SHIFT: u32 = 2;
    /// Options: MAC sequence number capability.
    const MAC_SEQ_CAP: u16 = 1 << 5_u32;
    /// Options: `RxOnCapability`.
    const RX_ON_CAP: u16 = 1 << 6_u32;
    /// Options: `SecurityUse` (security options, counter and key follow).
    const SECURITY_USE: u16 = 1 << 9_u32;

    /// NWK alias of the GPD.
    #[inline]
    #[must_use = "the alias is only derived"]
    pub fn alias(&self) -> u16 { self.assigned_alias.unwrap_or_else(|| derive_alias(&self.gpd_id)) }

    /// Security and freshness of an operational frame against this entry
    /// (`gecko_sdk` `emberAfGreenPowerClusterGpNotificationCallback`). A
    /// directly received frame was already authenticated with the entry's
    /// key; a tunnelled one by the proxy.
    fn check_operational(&self, rx: &Received<'_>) -> result::Result<(), SinkDrop> {
        if self.security_level.is_protected() {
            let key_mismatch = rx.key_type.is_some_and(|key_type| key_type != self.key_type);
            if rx.level < self.security_level || key_mismatch {
                return Err(SinkDrop::SecurityMismatch);
            }
            if rx.counter <= self.frame_counter {
                return Err(SinkDrop::Stale);
            }
            Ok(())
        } else if rx.source == Source::Direct && rx.level.is_protected() {
            Err(SinkDrop::SecurityMismatch)
        } else {
            Ok(())
        }
    }

    /// Whether the frame counter is stored exactly (see
    /// [`crate::proxy::ProxyEntry::counter_exact`]).
    #[inline]
    #[must_use = "the counter mode is only read"]
    pub const fn counter_exact(&self) -> bool { self.counter_exact }

    /// Decode one entry, returning it and the consumed length.
    ///
    /// `SecurityUse` with security level 0 (written by `gecko_sdk` for GPDs
    /// that sent extended options) is accepted: the entry is unprotected.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short,
    /// [`Error::Unsupported`] for an unsupported `ApplicationID`, key type
    /// or the reserved security level, and [`Error::BufferFull`] for more
    /// groups than an entry holds.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<(Self, usize)> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let gpd_id = reader.gpd_id(ApplicationId::from_bits(options.truncate())?)?;
        let mut entry = Self::new(gpd_id);
        entry.communication_mode = CommunicationMode::from_bits((options >> Self::COMMUNICATION_MODE_SHIFT).truncate());
        entry.mac_seq_cap = options & Self::MAC_SEQ_CAP != 0;
        entry.rx_on_cap = options & Self::RX_ON_CAP != 0;
        entry.fixed_location = options & Self::FIXED_LOCATION != 0;
        entry.device_id = reader.u8()?;
        if entry.communication_mode == CommunicationMode::CommissionedGroupcast {
            for _ in 0..reader.u8()? {
                let group = reader.u16()?;
                let alias = reader.u16()?;
                entry
                    .groups
                    .push(SinkGroup { group, alias: (alias != NO_ALIAS).then_some(alias) })
                    .ok()
                    .ok_or(Error::BufferFull)?;
            }
        }
        if options & Self::ASSIGNED_ALIAS != 0 {
            entry.assigned_alias = Some(reader.u16()?);
        }
        entry.groupcast_radius = reader.u8()?;
        let security = if options & Self::SECURITY_USE != 0 { Some(reader.u8()?) } else { None };
        let level = security.map_or(SecurityLevel::None, SecurityLevel::from_bits);
        if level == SecurityLevel::Reserved {
            return Err(Error::Unsupported);
        }
        if level.is_protected() || entry.mac_seq_cap {
            entry.frame_counter = reader.u32()?;
        }
        if let Some(security_options) = security
            && level.is_protected()
        {
            entry.security_level = level;
            entry.key_type = KeyType::from_bits(security_options >> Self::KEY_TYPE_SHIFT)?;
            entry.key = Some(reader.array::<16>()?);
        }
        entry.persisted_counter = entry.frame_counter;
        Ok((entry, buf.len().saturating_sub(reader.remaining())))
    }

    /// Encode in the Sink Table attribute / GP Sink Table Response entry
    /// format (`gecko_sdk` `storeSinkTableEntryInBuffer`): options, GPD ID,
    /// `DeviceID`, group list (commissioned groupcast), alias, groupcast
    /// radius, then security options, frame counter and key (security use),
    /// or only the frame counter (sequence number capability).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u16(self.options())?;
        writer.gpd_id(&self.gpd_id)?;
        writer.u8(self.device_id)?;
        if self.communication_mode == CommunicationMode::CommissionedGroupcast {
            writer.u8(self.groups.len().truncate())?;
            for group in &self.groups {
                writer.u16(group.group)?;
                writer.u16(group.alias.unwrap_or(NO_ALIAS))?;
            }
        }
        if let Some(alias) = self.assigned_alias {
            writer.u16(alias)?;
        }
        writer.u8(self.groupcast_radius)?;
        match (self.security_level.is_protected(), self.mac_seq_cap) {
            (true, _) => {
                writer.u8(u8::from(self.security_level) | (u8::from(self.key_type) << Self::KEY_TYPE_SHIFT))?;
                writer.u32(self.frame_counter)?;
                writer.bytes(&self.key.unwrap_or([0; 16]))?;
            },
            (false, true) => writer.u32(self.frame_counter)?,
            (false, false) => {},
        }
        Ok(writer.len())
    }

    /// Locate the GPD ID bytes and the 4-byte frame counter of a protected
    /// entry produced by [`encode`](Self::encode), so storage can journal a
    /// counter change without a new snapshot. Unprotected entries report no
    /// counter: their sequence number is not persisted.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the entry is cut short and
    /// [`Error::Unsupported`] for an unsupported `ApplicationID`.
    #[inline]
    pub fn encoded_layout(buf: &[u8]) -> Result<(Range<usize>, Option<usize>)> {
        let mut reader = Reader::new(buf);
        let options = reader.u16()?;
        let id = match ApplicationId::from_bits(options.truncate())? {
            ApplicationId::SrcId => 2..6,
            ApplicationId::Ieee => 2..11,
            ApplicationId::Lped => return Err(Error::Unsupported),
        };
        reader.bytes(id.len())?;
        // DeviceID.
        reader.u8()?;
        let mode = CommunicationMode::from_bits((options >> Self::COMMUNICATION_MODE_SHIFT).truncate());
        if mode == CommunicationMode::CommissionedGroupcast {
            for _ in 0..reader.u8()? {
                // Group and alias.
                reader.array::<4>()?;
            }
        }
        if options & Self::ASSIGNED_ALIAS != 0 {
            reader.u16()?;
        }
        // Groupcast radius.
        reader.u8()?;
        if options & Self::SECURITY_USE == 0 {
            return Ok((id, None));
        }
        let level = SecurityLevel::from_bits(reader.u8()?);
        if !level.is_protected() {
            return Ok((id, None));
        }
        let at = buf.len().saturating_sub(reader.remaining());
        reader.u32()?;
        reader.array::<16>()?;
        Ok((id, Some(at)))
    }

    /// GPEP groups this entry needs.
    fn group_ids(&self) -> heapless::Vec<u16, MAX_SINK_GROUPS> {
        match self.communication_mode {
            CommunicationMode::DerivedGroupcast => iter::once(derive_alias(&self.gpd_id)).collect(),
            CommunicationMode::CommissionedGroupcast => self.groups.iter().map(|group| group.group).collect(),
            CommunicationMode::FullUnicast | CommunicationMode::LightweightUnicast => heapless::Vec::new(),
        }
    }

    /// A new, unprotected entry for `gpd_id` in derived groupcast.
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn new(gpd_id: GpdId) -> Self {
        Self {
            assigned_alias: None,
            communication_mode: CommunicationMode::DerivedGroupcast,
            counter_exact: false,
            device_id: 0xFF,
            fixed_location: false,
            frame_counter: 0,
            gpd_id,
            groupcast_radius: 0,
            groups: heapless::Vec::new(),
            key: None,
            key_type: KeyType::NoKey,
            mac_seq_cap: false,
            persisted_counter: 0,
            rx_on_cap: false,
            security_level: SecurityLevel::None,
        }
    }

    /// Sink Table entry options (`GpSinkTableEntryOptions`).
    #[inline]
    #[must_use = "the options word is only built"]
    pub fn options(&self) -> u16 {
        u16::from(u8::from(self.gpd_id.application_id()))
            | (u16::from(u8::from(self.communication_mode)) << Self::COMMUNICATION_MODE_SHIFT)
            | flag(self.mac_seq_cap, Self::MAC_SEQ_CAP)
            | flag(self.rx_on_cap, Self::RX_ON_CAP)
            | flag(self.fixed_location, Self::FIXED_LOCATION)
            | flag(self.assigned_alias.is_some(), Self::ASSIGNED_ALIAS)
            | flag(self.security_level.is_protected(), Self::SECURITY_USE)
    }

    /// Whether the entry equals `other` apart from the frame counter and its
    /// persistence.
    fn same_except_counter(&mut self, other: &Self) -> bool {
        let counters = (self.frame_counter, self.persisted_counter, self.counter_exact);
        self.frame_counter = other.frame_counter;
        self.persisted_counter = other.persisted_counter;
        self.counter_exact = other.counter_exact;
        let same = *self == *other;
        (self.frame_counter, self.persisted_counter, self.counter_exact) = counters;
        same
    }

    /// The entry as restored from storage that recorded the counter mode
    /// `exact` (storage without the mode restores batched: `false`).
    #[inline]
    #[must_use = "the entry is only built"]
    pub const fn with_counter_exact(mut self, exact: bool) -> Self {
        self.counter_exact = exact;
        self
    }
}

/// GP Sink Commissioning Mode (client → server 0x05).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the GP command's name, GP Sink Commissioning Mode; the type name is public API of zigbee-gp"
)]
pub struct SinkCommissioningMode {
    /// GPM address for pairing (0xFFFF = none).
    pub gpm_addr_for_pairing:  u16,
    /// GPM address for security (0xFFFF = none).
    pub gpm_addr_for_security: u16,
    /// Options ([`sink_commissioning_options`]).
    pub options:               u8,
    /// Sink endpoint (0xFF = all).
    pub sink_endpoint:         u8,
}

impl SinkCommissioningMode {
    /// Strictly decode.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short and
    /// [`Error::TrailingBytes`] when bytes follow the last field.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let gpm_addr_for_security = reader.u16()?;
        let gpm_addr_for_pairing = reader.u16()?;
        let sink_endpoint = reader.u8()?;
        reader.finish()?;
        Ok(Self { gpm_addr_for_pairing, gpm_addr_for_security, options, sink_endpoint })
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        writer.u8(self.options)?;
        writer.u16(self.gpm_addr_for_security)?;
        writer.u16(self.gpm_addr_for_pairing)?;
        writer.u8(self.sink_endpoint)?;
        Ok(writer.len())
    }
}

/// GP Sink Table Request (client → server 0x0A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "the GP command's name, GP Sink Table Request; the type name is public API of zigbee-gp"
)]
pub enum SinkTableRequest {
    /// Request type 0b00: the entry of one GPD.
    ByGpdId(GpdId),
    /// Request type 0b01: entries from an index.
    ByIndex(u8),
}

impl SinkTableRequest {
    /// Request type 0b00, by GPD ID.
    const BY_GPD_ID: u8 = 0b00;
    /// Request type 0b01, by index.
    const BY_INDEX: u8 = 0b01;
    /// Options: the request type sub-field (after the shift).
    const REQUEST_TYPE_MASK: u8 = 0x03;
    /// Options: shift of the request type sub-field (bits 3-4).
    const REQUEST_TYPE_SHIFT: u32 = 3;

    /// Strictly decode (`GpSinkTableRequestOptions`: `ApplicationID` bits
    /// 0-2, request type bits 3-4).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when a field is cut short,
    /// [`Error::TrailingBytes`] when bytes follow the last field and
    /// [`Error::Unsupported`] for an unsupported request type or
    /// `ApplicationID`.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(buf);
        let options = reader.u8()?;
        let request = match (options >> Self::REQUEST_TYPE_SHIFT) & Self::REQUEST_TYPE_MASK {
            Self::BY_GPD_ID => Self::ByGpdId(reader.gpd_id(ApplicationId::from_bits(options)?)?),
            Self::BY_INDEX => Self::ByIndex(reader.u8()?),
            _ => return Err(Error::Unsupported),
        };
        reader.finish()?;
        Ok(request)
    }

    /// Encode into `out`, returning the length.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when `out` is too small.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize> {
        let mut writer = Writer::new(out);
        match *self {
            Self::ByGpdId(id) => {
                writer.u8(u8::from(id.application_id()) | (Self::BY_GPD_ID << Self::REQUEST_TYPE_SHIFT))?;
                writer.gpd_id(&id)?;
            },
            Self::ByIndex(index) => {
                writer.u8(Self::BY_INDEX << Self::REQUEST_TYPE_SHIFT)?;
                writer.u8(index)?;
            },
        }
        Ok(writer.len())
    }
}

/// A Green Power cluster command received for the GP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_structs,
    reason = "zigbee-runtime and the golden-vector tests build it with struct literals from a received ZCL frame"
)]
pub struct ServerCommand<'payload> {
    /// ZCL command identifier ([`server_cmd`]).
    pub command_id: u8,
    /// ZCL payload.
    pub payload:    &'payload [u8],
    /// NWK source.
    pub src_nwk:    u16,
    /// ZCL transaction sequence number.
    pub tsn:        u8,
    /// APS unicast to this node (not group or broadcast).
    pub unicast:    bool,
}

/// Why a frame did not change the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime maps every reason to its NCP reason code with an exhaustive match"
)]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime imports it as `SinkDrop`")]
pub enum SinkDrop {
    /// MIC verification or key unwrapping failed, or no key is known.
    AuthFailed,
    /// The Application Description did not complete in time.
    #[cfg(feature = "app-description")]
    DescriptionTimeout,
    /// Duplicate within `gpDuplicateTimeout`.
    Duplicate,
    /// Frame towards a GPD, reserved GPD ID or malformed payload.
    Invalid,
    /// `gpsSecurityLevel` asks to involve the Trust Center and this sink is
    /// not the Trust Center (`involve-tc`).
    #[cfg(feature = "involve-tc")]
    InvolveTc,
    /// No Sink Table entry for the GPD.
    NoEntry,
    /// A protected GPD sent no key (this sink provisions none).
    NoKey,
    /// Bidirectional commissioning without a usable `TempMaster`.
    NoTempMaster,
    /// Commissioning frame outside commissioning mode or in a GP Notification.
    NotCommissioning,
    /// Network transmission queue full.
    QueueFull,
    /// Security level or key type differ from the Sink Table entry.
    SecurityMismatch,
    /// Commissioning refused by `gpsSecurityLevel`.
    SecurityPolicy,
    /// Frame counter not above the last accepted one.
    Stale,
    /// Sink Table full.
    TableFull,
    /// Not implemented (see the module documentation).
    Unsupported,
}

/// Result of feeding a frame to the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::exhaustive_enums,
    reason = "zigbee-runtime maps every outcome to its NCP result code with an exhaustive match"
)]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime imports it as `SinkOutcome`")]
pub enum SinkOutcome {
    /// A GPD's Channel Request was answered with a GP Response carrying a
    /// Channel Configuration (`channel-request`).
    #[cfg(feature = "channel-request")]
    ChannelConfigurationSent,
    /// A GPD was commissioned (Sink Table entry stored, GP Pairing queued).
    Commissioned,
    /// A Commissioning Reply was sent; the pairing completes on Success.
    CommissioningReplySent,
    /// Application Description accepted; the pairing completes later.
    #[cfg(feature = "app-description")]
    CommissioningStep,
    /// A GPD was decommissioned.
    Decommissioned,
    /// The frame was dropped.
    Dropped(SinkDrop),
    /// The GPD command was queued as a [`SinkEvent::GpdCommand`].
    PassedThrough,
    /// A translated ZCL command was queued for the application endpoint.
    Translated,
}

/// Why sink commissioning mode ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "carried by `SinkEvent::CommissioningLeft`, which kufuchs1/pmg24_rust matches; the type name is public \
              API of zigbee-gp"
)]
pub enum SinkCommissioningExit {
    /// Local API or GP Sink Commissioning Mode (exit).
    Explicit,
    /// First pairing with `gpsCommissioningExitMode` "on first pairing".
    FirstPairing,
    /// The commissioning window elapsed.
    Timeout,
}

/// Event for the application.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::module_name_repetitions, reason = "zigbee-runtime and kufuchs1/pmg24_rust import it as `SinkEvent`")]
pub enum SinkEvent {
    /// Report descriptors of a GPD's Application Description.
    #[cfg(feature = "app-description")]
    ApplicationDescription(descriptions::ApplicationDescriptionReports),
    /// A GPD was commissioned.
    Commissioned {
        /// GPD `DeviceID`.
        device_id: u8,
        /// GPD identity.
        gpd_id:    GpdId,
    },
    /// Sink commissioning mode entered.
    CommissioningEntered {
        /// GP Proxy Commissioning Mode was broadcast to the proxies.
        involve_proxies: bool,
        /// Window, `None` when it ends only on pairing or explicit exit.
        window_s:        Option<u16>,
    },
    /// A GPD's commissioning failed after its frame was accepted.
    CommissioningFailed {
        /// GPD identity.
        gpd_id: GpdId,
        /// Reason.
        reason: SinkDrop,
    },
    /// Sink commissioning mode left.
    CommissioningLeft(SinkCommissioningExit),
    /// A GPD was removed from the Sink Table.
    Decommissioned {
        /// GPD identity.
        gpd_id: GpdId,
    },
    /// An authenticated, fresh GPD command without a built-in translation.
    GpdCommand {
        /// GPD `CommandID`.
        command_id: u8,
        /// GPD `DeviceID` from the Sink Table.
        device_id:  u8,
        /// GPD identity.
        gpd_id:     GpdId,
        /// GPD command payload.
        payload:    heapless::Vec<u8, MAX_GPD_PAYLOAD>,
    },
}

/// A translated command for the local application endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "returned by `Sink::take_command`; the type name is public API of zigbee-gp"
)]
pub struct SinkCommand {
    /// Local application endpoint.
    pub endpoint:    u8,
    /// GPD that sent it.
    pub gpd_id:      GpdId,
    /// ZCL command.
    pub translation: Translation,
}

/// A sink network frame; its GP cluster commands are server → client. `tsn` is
/// the ZCL transaction sequence number of the request a response answers
/// (`None`: caller picks).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::module_name_repetitions,
    reason = "returned by `Sink::poll`, beside the proxy's `GpTx`; the type name is public API of zigbee-gp"
)]
pub struct SinkTx {
    /// ZCL TSN to reuse.
    pub tsn: Option<u8>,
    /// The frame.
    pub tx:  GpTx,
}

/// Sink counters (wrapping), for diagnostics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
#[expect(clippy::module_name_repetitions, reason = "kufuchs1/pmg24_rust imports it as `SinkStats`")]
pub struct SinkStats {
    /// Events dropped because the application did not take them.
    pub events_dropped: u32,
    /// Frames that could not be queued for transmission.
    pub tx_dropped:     u32,
}

/// Why [`Sink::import`] refused an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImportError {
    /// The Sink Table already has an entry for the GPD.
    AlreadyExists,
    /// The entry cannot be used: reserved GPD ID or security level, a
    /// protected entry without a key, or commissioned groupcast without a
    /// group.
    Invalid,
    /// The Sink Table is full.
    TableFull,
}

/// The sink commissioning mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CommissioningState {
    /// When the commissioning window ends (`None`: only on pairing or
    /// explicit exit).
    deadline_ms:         Option<u32>,
    /// GP Proxy Commissioning Mode was broadcast to the proxies.
    involve_proxies:     bool,
    /// The GP Proxy Commissioning Mode (enter) carried the window.
    proxies_have_window: bool,
}

/// A queued network frame, encoded by [`Sink::poll`] (GP Pairing from the
/// current entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    /// GP Response carrying a Channel Configuration for `SrcID` 0.
    #[cfg(feature = "channel-request")]
    ChannelConfiguration {
        /// Channel Configuration payload byte.
        config:      u8,
        /// The `TempMaster` that delivers it.
        temp_master: u16,
        /// GPD receive channel - 11.
        tx_channel:  u8,
    },
    /// `Device_annce` for an alias.
    DeviceAnnce(u16),
    /// GP Notification Response to a proxy.
    NotificationResponse {
        /// The proxy.
        dst:      u16,
        /// The response.
        response: NotificationResponse,
        /// ZCL TSN of the GP Notification.
        tsn:      u8,
    },
    /// GP Pairing (`AddSink`) for the GPD's Sink Table entry.
    PairingAdd(GpdId),
    /// GP Pairing with `RemoveGPD`.
    PairingRemove {
        /// The GPD.
        gpd_id:   GpdId,
        /// Key type of the removed entry.
        key_type: KeyType,
        /// Security level of the removed entry.
        level:    SecurityLevel,
        /// Communication mode of the removed entry.
        mode:     CommunicationMode,
    },
    /// GP Pairing answering a GP Pairing Search, to the searching proxy.
    #[cfg(feature = "pairing-search")]
    PairingSearchResponse {
        /// The searching proxy.
        dst:           u16,
        /// The search asked for the frame counter.
        frame_counter: bool,
        /// The GPD searched for.
        gpd_id:        GpdId,
        /// The search asked for the key.
        key:           bool,
    },
    /// GP Proxy Commissioning Mode.
    ProxyCommissioningMode(ProxyCommissioningMode),
    /// GP Response carrying a Commissioning Reply.
    Response {
        /// The GPD.
        gpd_id:      GpdId,
        /// The encoded Commissioning Reply.
        reply:       [u8; MAX_REPLY_LEN],
        /// Length of the Commissioning Reply in `reply`.
        reply_len:   u8,
        /// The `TempMaster` that delivers it.
        temp_master: u16,
        /// `TempMaster` Tx channel (channel - 11).
        tx_channel:  u8,
    },
    /// GP Sink Table Response to a requester.
    SinkTableResponse {
        /// The requester.
        dst:     u16,
        /// The request.
        request: SinkTableRequest,
        /// ZCL TSN of the request.
        tsn:     u8,
    },
}

/// What a Commissioning Reply carries, fixed by the GPD's Commissioning
/// command; the reply may go out later, after an Application Description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ReplyParams {
    /// Key type the GPD uses.
    key_type:       KeyType,
    /// Security level the GPD uses.
    level:          SecurityLevel,
    /// The GPD asked for the PAN ID.
    pan_id_request: bool,
    /// Key handed to the GPD and whether it is protected with `gpLinkKey`.
    #[cfg(feature = "key-provisioning")]
    provided:       Option<(AesKey, bool)>,
}

/// A commissioning waiting for the GPD's Success.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pending {
    /// The Sink Table entry stored on Success.
    entry: SinkEntry,
}

/// Where a GPD command came from: this node, a GP Notification or a GP
/// Commissioning Notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A GP Commissioning Notification.
    Commissioning,
    /// A GPDF this node received.
    Direct,
    /// A GP Notification.
    Notification,
}

/// A received GPD command after security processing.
struct Received<'payload> {
    /// GPD `CommandID`.
    command_id:  u8,
    /// Security frame counter (MAC sequence number when unprotected).
    counter:     u32,
    /// The GPD.
    gpd:         GpdId,
    /// Key type a proxy reported (`None` for a direct GPDF).
    key_type:    Option<KeyType>,
    /// Security level of the frame.
    level:       SecurityLevel,
    /// Current time.
    now_ms:      u32,
    /// GPD command payload.
    payload:     &'payload [u8],
    /// The GPD receives after this frame (`RxAfterTx`).
    rx_after_tx: bool,
    /// Where the command came from.
    source:      Source,
    /// `TempMaster` for a reply to the GPD.
    temp_master: Option<u16>,
}

/// A GPD command a proxy tunnelled with "security processing failed".
struct Tunnelled<'payload> {
    /// GPD `CommandID`, encrypted at level 0b11.
    command_id:     u8,
    /// Security frame counter.
    frame_counter:  u32,
    /// The GPD uses an individual key.
    individual_key: bool,
    /// Security level of the GPDF.
    level:          SecurityLevel,
    /// MIC of the GPDF.
    mic:            u32,
    /// GPD command payload, encrypted at level 0b11.
    payload:        &'payload [u8],
    /// `RxAfterTx` of the GPDF.
    rx_after_tx:    bool,
    /// The GPD's `SrcID`.
    src_id:         u32,
}

/// The Green Power sink: `N` Sink Table entries, `Q` queued network
/// transmissions.
pub struct Sink<const N: usize, const Q: usize> {
    /// Translated commands for the application endpoint.
    commands: heapless::Deque<SinkCommand, SINK_COMMAND_QUEUE_LEN>,
    /// Sink commissioning mode, when on.
    commissioning: Option<CommissioningState>,
    /// Active configuration.
    config: SinkConfig,
    /// This node's own proxy can act as `TempMaster` for a GPD it hears.
    direct_bidirectional: bool,
    /// The Sink Table changed since it was last persisted.
    dirty: bool,
    /// The duplicate filter.
    dup: DuplicateFilter<8>,
    /// Events for the application.
    events: heapless::Deque<SinkEvent, SINK_EVENT_QUEUE_LEN>,
    /// Bounds exact frame-counter writes ([`crate::counter`]).
    exact_budget: ExactBudget,
    /// First GP Notification sender per (GPD, counter), for
    /// `FirstToForward`.
    first_forwarders: heapless::Deque<(GpdId, u32, u16), 4>,
    /// GPEP group membership changes for the application.
    group_changes: heapless::Deque<GroupChange, 4>,
    /// The keys handed to GPDs (`key-provisioning`).
    #[cfg(feature = "key-provisioning")]
    keys: keys::KeyStore,
    /// Last Channel Configuration queued: (`TempMaster`, channel byte, ms).
    #[cfg(feature = "channel-request")]
    last_channel_configuration: Option<(u16, u8, u32)>,
    /// The network channel.
    operational_channel: u8,
    /// This node's IEEE address.
    own_ieee: IeeeAddress,
    /// This node's short address.
    own_nwk: u16,
    /// The network's PAN ID.
    pan_id: u16,
    /// Commissionings waiting for the GPD's Success.
    pending: descriptions::PendingState,
    /// Diagnostic counters.
    stats: SinkStats,
    /// The Sink Table.
    table: heapless::Vec<SinkEntry, N>,
    /// This node is the network's Trust Center (`involve-tc`).
    #[cfg(feature = "involve-tc")]
    trust_center: bool,
    /// Queued network frames.
    tx: heapless::Deque<Out, Q>,
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the sink's feature modules (descriptions, involve_tc, keys, maintenance, pairing_search) add their \
              methods in their own files"
)]
impl<const N: usize, const Q: usize> Sink<N, Q> {
    /// Drop the Sink Table and all volatile state (leave / factory reset).
    /// The emptied table is reported by [`take_dirty`](Self::take_dirty).
    #[inline]
    pub fn clear(&mut self) {
        self.table.clear();
        self.dup = DuplicateFilter::new(DUPLICATE_TIMEOUT_MS);
        self.commissioning = None;
        self.pending.clear();
        self.first_forwarders.clear();
        self.tx.clear();
        self.commands.clear();
        self.events.clear();
        self.group_changes.clear();
        self.dirty = true;
    }

    /// GPD Commissioning (`gecko_sdk`
    /// `gpCommissioningNotificationCommissioningGpdf`).
    fn commission<P>(&mut self, aes: &mut P, rx: &Received<'_>) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        let Ok(payload) = CommissioningPayload::decode(rx.payload) else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        if self.involve_tc_blocks() {
            #[cfg(feature = "involve-tc")]
            return SinkOutcome::Dropped(SinkDrop::InvolveTc);
            #[cfg(not(feature = "involve-tc"))]
            return SinkOutcome::Dropped(SinkDrop::SecurityPolicy);
        }
        let (level, offered_type, offered, outgoing) =
            payload.security.map_or((SecurityLevel::None, KeyType::NoKey, None, None), |security| {
                (security.level, security.key_type, security.key, security.outgoing_counter)
            });
        let policy = self.config.security_level;
        if policy & security_level_attr::MINIMAL_LEVEL_MASK > u8::from(level)
            || (policy & security_level_attr::PROTECTION_WITH_GP_LINK_KEY != 0
                && offered.is_some_and(|(_, mic)| mic.is_none()))
        {
            return SinkOutcome::Dropped(SinkDrop::SecurityPolicy);
        }
        let received = match offered {
            Some((wrapped_key, Some(mic))) => {
                let wrapped = WrappedKey { key: wrapped_key, mic: mic.to_le_bytes() };
                #[cfg(feature = "key-provisioning")]
                let link_key = *self.gp_link_key();
                #[cfg(not(feature = "key-provisioning"))]
                let link_key = DEFAULT_TC_LINK_KEY;
                let Ok(unwrapped) = security::unwrap_key(aes, &link_key, &rx.gpd, Direction::FromGpd, 0, &wrapped)
                else {
                    return SinkOutcome::Dropped(SinkDrop::AuthFailed);
                };
                Some(unwrapped)
            },
            Some((clear_key, None)) => Some(clear_key),
            None => None,
        };
        let protected = level.is_protected();
        // A protected GPD that sent no key: its out-of-band or stored key;
        // one that asked for a key in a bidirectional commissioning: the
        // shared key (`keys`).
        #[cfg(feature = "key-provisioning")]
        let stored = if received.is_none() && protected { self.stored_key(&rx.gpd, offered_type) } else { received };
        // The reply goes out now (rxAfterTx) or after the Application
        // Description the GPD announced (`descriptions`).
        #[cfg(feature = "key-provisioning")]
        let replies = rx.rx_after_tx
            || (cfg!(feature = "app-description")
                && payload.app_info.as_ref().is_some_and(|info| info.app_description_follows));
        #[cfg(feature = "key-provisioning")]
        let provided = if protected && replies {
            self.key_to_provide(aes, &rx.gpd, offered_type, payload.security_key_request)
        } else {
            None
        };
        #[cfg(feature = "key-provisioning")]
        let (key_type, key) =
            provided.map_or((offered_type, stored), |provided_key| (provided_key.key_type, Some(provided_key.key)));
        #[cfg(not(feature = "key-provisioning"))]
        let (key_type, key) = (offered_type, received);
        if protected && key.is_none() {
            return SinkOutcome::Dropped(SinkDrop::NoKey);
        }
        if rx.rx_after_tx && payload.app_info.as_ref().is_some_and(|info| info.app_description_follows) {
            return SinkOutcome::Dropped(SinkDrop::Unsupported);
        }
        let mut entry = SinkEntry::new(rx.gpd);
        entry.communication_mode = self.config.communication_mode;
        entry.mac_seq_cap = payload.mac_seq_num_capability;
        entry.rx_on_cap = payload.rx_on_capability;
        entry.fixed_location = payload.fixed_location;
        entry.device_id = payload.device_id;
        entry.groupcast_radius = self.config.groupcast_radius.unwrap_or(0);
        if protected {
            entry.security_level = level;
            entry.key_type = key_type;
            entry.key = key;
        }
        // The GPD's outgoing counter, not the commissioning frame's.
        entry.frame_counter = outgoing.filter(|_| protected).unwrap_or(rx.counter);
        if entry.communication_mode == CommunicationMode::CommissionedGroupcast {
            let Some(group) = self.config.commissioned_group else {
                return SinkOutcome::Dropped(SinkDrop::Unsupported);
            };
            entry.groups.push(SinkGroup { group, alias: None }).unwrap_or_else(drop);
        }
        // A provided key is protected with gpLinkKey when the GPD uses key
        // encryption or gpsSecurityLevel requires protected keys; the
        // network key itself never goes on air in clear.
        let params = ReplyParams {
            key_type,
            level,
            pan_id_request: payload.pan_id_request,
            #[cfg(feature = "key-provisioning")]
            provided: provided.map(|provided_key| {
                let encrypt = keys::gpd_key_encryption(rx.payload)
                    || policy & security_level_attr::PROTECTION_WITH_GP_LINK_KEY != 0
                    || provided_key.key_type == KeyType::NwkKey;
                (provided_key.key, encrypt)
            }),
        };
        if !rx.rx_after_tx {
            return self.finish_unidirectional(entry, &payload, rx, params);
        }
        self.send_reply(aes, entry, rx, params)
    }

    /// `gecko_sdk` `gpCommissioningNotificationSuccessGpdf`: Success, or any
    /// other command protected with the new key, completes a bidirectional
    /// commissioning.
    fn complete_pending(&mut self, rx: &Received<'_>) -> SinkOutcome {
        let Some(index) = self.pending_index(&rx.gpd) else {
            return SinkOutcome::Dropped(SinkDrop::NoEntry);
        };
        let Some(pending) = self.pending.get(index) else {
            return SinkOutcome::Dropped(SinkDrop::NoEntry);
        };
        if rx.level != pending.entry.security_level {
            return SinkOutcome::Dropped(SinkDrop::SecurityMismatch);
        }
        if pending.entry.frame_counter > rx.counter {
            return SinkOutcome::Dropped(SinkDrop::Stale);
        }
        let mut entry = self.pending.swap_remove(index).entry;
        entry.frame_counter = rx.counter;
        self.finalize(entry)
    }

    /// Active configuration.
    #[inline]
    #[must_use = "the configuration is only read"]
    pub const fn config(&self) -> &SinkConfig { &self.config }

    /// The counter persistence policy of the configuration.
    const fn counter_policy(&self) -> CounterPolicy {
        CounterPolicy {
            stride:          if self.config.counter_persist_stride == 0 {
                1
            } else {
                self.config.counter_persist_stride
            },
            exact_burst:     self.config.exact_counter_burst,
            exact_refill_ms: self.config.exact_counter_refill_ms,
        }
    }

    /// Encode a queued frame; `None` when it no longer applies (the GPD of
    /// a queued GP Pairing was removed) or does not encode.
    #[inline(never)]
    fn encode(&self, out: &Out) -> Option<SinkTx> {
        let broadcast = DestAddr::Broadcast(BROADCAST_RX_ON_WHEN_IDLE);
        let unicast = |nwk| DestAddr::Unicast { nwk, ieee: None };
        let mut payload = heapless::Vec::<u8, MAX_GP_COMMAND_LEN>::new();
        payload.resize_default(MAX_TX_PAYLOAD).ok()?;
        let (dest, command_id, tsn, len) = match *out {
            #[cfg(feature = "channel-request")]
            Out::ChannelConfiguration { config, temp_master, tx_channel } => {
                let response = Response {
                    command_id:                 cmd::CHANNEL_CONFIGURATION,
                    gpd_id:                     GpdId::SrcId(0),
                    payload:                    &[config],
                    temp_master_short:          temp_master,
                    temp_master_tx_channel:     tx_channel,
                    transmit_on_endpoint_match: false,
                };
                (broadcast, client_cmd::RESPONSE, None, response.encode(&mut payload))
            },
            Out::DeviceAnnce(alias) => {
                let frame = TxFrame::DeviceAnnce { alias };
                let tx = GpTx { dest: broadcast, alias: Some((alias, 0)), radius: 0, frame };
                return Some(SinkTx { tsn: None, tx });
            },
            Out::NotificationResponse { dst, response, tsn } => {
                (unicast(dst), client_cmd::NOTIFICATION_RESPONSE, Some(tsn), response.encode(&mut payload))
            },
            Out::PairingAdd(gpd_id) => {
                (broadcast, client_cmd::PAIRING, None, self.pairing(self.entry(&gpd_id)?).encode(&mut payload))
            },
            Out::PairingRemove { gpd_id, key_type, level, mode } => (
                broadcast,
                client_cmd::PAIRING,
                None,
                removal_pairing(gpd_id, mode, level, key_type).encode(&mut payload),
            ),
            #[cfg(feature = "pairing-search")]
            Out::PairingSearchResponse { dst, frame_counter, gpd_id, key } => {
                let mut pairing = self.pairing(self.entry(&gpd_id)?);
                pairing.frame_counter = pairing.frame_counter.filter(|_| frame_counter);
                pairing.key = pairing.key.filter(|_| key);
                (unicast(dst), client_cmd::PAIRING, None, pairing.encode(&mut payload))
            },
            Out::ProxyCommissioningMode(mode) => {
                (broadcast, client_cmd::PROXY_COMMISSIONING_MODE, None, mode.encode(&mut payload))
            },
            Out::Response { gpd_id, reply, reply_len, temp_master, tx_channel } => {
                let response = Response {
                    command_id: cmd::COMMISSIONING_REPLY,
                    gpd_id,
                    payload: reply.get(..usize::from(reply_len))?,
                    temp_master_short: temp_master,
                    temp_master_tx_channel: tx_channel,
                    transmit_on_endpoint_match: false,
                };
                (broadcast, client_cmd::RESPONSE, None, response.encode(&mut payload))
            },
            Out::SinkTableResponse { dst, request, tsn } => (
                unicast(dst),
                client_cmd::SINK_TABLE_RESPONSE,
                Some(tsn),
                self.sink_table_response(&request, &mut payload),
            ),
        };
        payload.truncate(len.ok()?);
        Some(SinkTx {
            tsn,
            tx: GpTx { dest, alias: None, radius: 0, frame: TxFrame::GpCommand { command_id, payload } },
        })
    }

    /// Enter commissioning mode; `local` arms `gpsCommissioningWindow` even
    /// without "on window expiration" in `gpsCommissioningExitMode`. GP Sink
    /// Commissioning Mode from the network follows the exit mode exactly
    /// (the window is armed with "on window expiration" or no exit
    /// condition at all).
    fn enter(&mut self, now_ms: u32, involve_proxies: bool, local: bool) -> Result<()> {
        if self.involve_tc_blocks() {
            return Err(Error::Unsupported);
        }
        let exit_mode_bits = self.config.exit_mode & EXIT_MODE_BITS;
        let window = (local || exit_mode_bits & exit_mode_attr::ON_WINDOW_EXPIRATION != 0 || exit_mode_bits == 0)
            .then_some(self.config.commissioning_window_s);
        let mode = self.proxy_commissioning_mode(true);
        self.commissioning = Some(CommissioningState {
            deadline_ms: window.map(|window_s| now_ms.wrapping_add(u32::from(window_s).saturating_mul(MS_PER_S))),
            involve_proxies,
            proxies_have_window: mode.window_s.is_some(),
        });
        if involve_proxies {
            self.queue(Out::ProxyCommissioningMode(mode));
        }
        self.event(SinkEvent::CommissioningEntered { involve_proxies, window_s: window });
        Ok(())
    }

    /// Enter sink commissioning mode (local API, e.g. a button), optionally
    /// broadcasting GP Proxy Commissioning Mode (enter) to the proxies.
    ///
    /// A locally opened window always ends after `gpsCommissioningWindow`
    /// (default 180 s), also when `gpsCommissioningExitMode` only asks to
    /// exit on the first pairing: a button press must never leave the sink,
    /// and the proxies it involved, in commissioning mode indefinitely. A
    /// second call restarts the window.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] while `gpsSecurityLevel` asks to involve the
    /// Trust Center.
    #[inline]
    pub fn enter_commissioning(&mut self, now_ms: u32, involve_proxies: bool) -> Result<()> {
        self.enter(now_ms, involve_proxies, true)
    }

    /// Sink Table entries.
    #[inline]
    #[must_use = "the entries are only read"]
    pub fn entries(&self) -> &[SinkEntry] { &self.table }

    /// The Sink Table entry of `gpd`.
    fn entry(&self, gpd: &GpdId) -> Option<&SinkEntry> { self.table.iter().find(|entry| entry.gpd_id.matches(gpd)) }

    /// Queue an application event, dropping the oldest when the queue is
    /// full.
    fn event(&mut self, event: SinkEvent) {
        if self.events.is_full() {
            self.events.pop_front();
            self.stats.events_dropped = self.stats.events_dropped.wrapping_add(1);
        }
        self.events.push_back(event).unwrap_or_else(drop);
    }

    /// Queued application events, oldest first, without taking them (the
    /// newest is the one the last processed frame produced).
    #[inline]
    pub fn events(&self) -> impl Iterator<Item = &SinkEvent> { self.events.iter() }

    /// Leave sink commissioning mode (local API).
    #[inline]
    pub fn exit_commissioning(&mut self) {
        if self.commissioning.is_some() {
            self.leave_commissioning(SinkCommissioningExit::Explicit);
        }
    }

    /// Store a commissioned GPD, join its groups, announce the pairing
    /// (`gecko_sdk` `handleSinkEntryAndPairing`, `sendGpPairingFromSinkEntry`,
    /// `handleClosingCommissioningSessionOnFirstPairing`).
    fn finalize(&mut self, mut entry: SinkEntry) -> SinkOutcome {
        let gpd_id = entry.gpd_id;
        let device_id = entry.device_id;
        let new_groups = entry.group_ids();
        let announce = (entry.communication_mode != CommunicationMode::LightweightUnicast).then(|| entry.alias());
        entry.persisted_counter = entry.frame_counter;
        // A new entry has accepted nothing yet: its counter is exact.
        entry.counter_exact = self.config.exact_counter_burst != 0;
        let stride = self.config.counter_persist_stride.max(1);
        let old_groups = if let Some(old) = self.table.iter_mut().find(|old| old.gpd_id.matches(&gpd_id)) {
            // A repeated commissioning that changes nothing but the counter
            // follows the persistence stride; a lower counter (a reset GPD)
            // is always written.
            let structural = !old.same_except_counter(&entry);
            let counter_due = entry.frame_counter < old.persisted_counter
                || entry.frame_counter.wrapping_sub(old.persisted_counter) >= stride;
            if structural || counter_due {
                self.dirty = true;
            } else {
                entry.persisted_counter = old.persisted_counter;
                entry.counter_exact = old.counter_exact;
            }
            let old_groups = old.group_ids();
            *old = entry;
            old_groups
        } else {
            if self.table.push(entry).is_err() {
                self.event(SinkEvent::CommissioningFailed { gpd_id, reason: SinkDrop::TableFull });
                return SinkOutcome::Dropped(SinkDrop::TableFull);
            }
            self.dirty = true;
            heapless::Vec::new()
        };
        for &group in &new_groups {
            if !old_groups.contains(&group) {
                self.group_changes.push_back(GroupChange::Join(group)).unwrap_or_else(drop);
            }
        }
        for &group in &old_groups {
            if !new_groups.contains(&group) {
                self.release_groups(&[group]);
            }
        }
        self.queue(Out::PairingAdd(gpd_id));
        // A sink that added a pairing announces the alias (except in
        // lightweight unicast).
        if let Some(alias) = announce {
            self.queue(Out::DeviceAnnce(alias));
        }
        self.event(SinkEvent::Commissioned { device_id, gpd_id });
        if self.config.exit_mode & exit_mode_attr::ON_FIRST_PAIRING != 0 {
            self.leave_commissioning(SinkCommissioningExit::FirstPairing);
        }
        SinkOutcome::Commissioned
    }

    /// Index of the Sink Table entry of `gpd`.
    fn find(&self, gpd: &GpdId) -> Option<usize> { self.table.iter().position(|entry| entry.gpd_id.matches(gpd)) }

    /// Whether `src_nwk` was the first proxy to forward (`gpd`, `counter`).
    fn first_forwarder(&mut self, gpd: &GpdId, counter: u32, src_nwk: u16) -> bool {
        if let Some(first) = self
            .first_forwarders
            .iter()
            .find(|&&(forwarded, forwarded_counter, _)| forwarded.matches(gpd) && forwarded_counter == counter)
            .map(|&(_, _, first)| first)
        {
            return first == src_nwk;
        }
        if self.first_forwarders.is_full() {
            self.first_forwarders.pop_front();
        }
        self.first_forwarders.push_back((*gpd, counter, src_nwk)).unwrap_or_else(drop);
        true
    }

    /// Whether [`poll`](Self::poll) has a frame to send now.
    #[inline]
    #[must_use = "the queue state is only read"]
    pub fn has_tx(&self) -> bool { !self.tx.is_empty() }

    /// Add an entry that was commissioned elsewhere (a backup, another
    /// sink, the host's own records).
    ///
    /// Host-managed Sink Table: a network co-processor whose host mirrors,
    /// backs up and restores the table (ZRHP spec 7.11) calls this; it is
    /// kept apart from the commissioning paths and nothing runs unless a
    /// product calls it. The frame counter is taken as the last accepted
    /// one and is persisted exactly. GPEP group membership follows the
    /// entry; with `announce` a GP Pairing (`AddSink`) is broadcast, as
    /// after a commissioning, otherwise nothing is sent (the proxies are
    /// assumed to be paired already).
    ///
    /// # Errors
    ///
    /// [`ImportError::Invalid`] for an entry that cannot be used,
    /// [`ImportError::AlreadyExists`] when the GPD has an entry and
    /// [`ImportError::TableFull`] when the Sink Table is full.
    #[inline]
    pub fn import(&mut self, mut entry: SinkEntry, announce: bool) -> result::Result<(), ImportError> {
        let protected = entry.security_level.is_protected();
        if entry.gpd_id.is_reserved()
            || entry.security_level == SecurityLevel::Reserved
            || (protected && (entry.key.is_none() || entry.key_type == KeyType::NoKey))
            || (entry.communication_mode == CommunicationMode::CommissionedGroupcast && entry.groups.is_empty())
        {
            return Err(ImportError::Invalid);
        }
        if !protected {
            entry.key = None;
            entry.key_type = KeyType::NoKey;
        }
        if self.find(&entry.gpd_id).is_some() {
            return Err(ImportError::AlreadyExists);
        }
        if self.table.is_full() {
            return Err(ImportError::TableFull);
        }
        entry.persisted_counter = entry.frame_counter;
        entry.counter_exact = true;
        let gpd_id = entry.gpd_id;
        for group in entry.group_ids() {
            if !self.table.iter().any(|other| other.group_ids().contains(&group)) {
                self.group_changes.push_back(GroupChange::Join(group)).unwrap_or_else(drop);
            }
        }
        self.table.push(entry).ok().ok_or(ImportError::TableFull)?;
        self.dirty = true;
        if announce {
            self.queue(Out::PairingAdd(gpd_id));
        }
        Ok(())
    }

    /// Whether the sink is in commissioning mode.
    #[inline]
    #[must_use = "the commissioning mode is only read"]
    pub const fn in_commissioning_mode(&self) -> bool { self.commissioning.is_some() }

    /// Whether `gpsSecurityLevel` `InvolveTC` stops GPD commissioning here.
    const fn involve_tc_blocks(&self) -> bool {
        #[cfg(feature = "involve-tc")]
        let trust_center = self.trust_center;
        #[cfg(not(feature = "involve-tc"))]
        let trust_center = false;
        self.config.security_level & security_level_attr::INVOLVE_TC != 0 && !trust_center
    }

    /// Key for a protected GPDF of `gpd`: the Sink Table entry's or a
    /// pending commissioning's, when level and key kind match.
    fn key_for(&self, gpd: &GpdId, level: SecurityLevel, individual: bool) -> Option<AesKey> {
        let matching = |entry: &SinkEntry| {
            entry.key.filter(|_| entry.security_level == level && entry.key_type.is_individual() == individual)
        };
        self.entry(gpd).and_then(matching).or_else(|| matching(self.pending_for(gpd)?))
    }

    /// Leave sink commissioning mode for `reason`, telling the proxies that
    /// need it.
    fn leave_commissioning(&mut self, reason: SinkCommissioningExit) {
        let Some(state) = self.commissioning.take() else {
            return;
        };
        self.pending.clear();
        // Proxies time out on their own when they were given the window.
        if state.involve_proxies && !(reason == SinkCommissioningExit::Timeout && state.proxies_have_window) {
            let mode = self.proxy_commissioning_mode(false);
            self.queue(Out::ProxyCommissioningMode(mode));
        }
        self.event(SinkEvent::CommissioningLeft(reason));
    }

    /// Set the "table changed" flag again (failed persistence).
    #[inline]
    pub const fn mark_dirty(&mut self) { self.dirty = true; }

    /// Create an empty sink.
    #[inline]
    #[must_use = "the sink is only built"]
    pub const fn new(config: SinkConfig) -> Self {
        Self {
            commands: heapless::Deque::new(),
            commissioning: None,
            config,
            direct_bidirectional: false,
            dirty: false,
            dup: DuplicateFilter::new(DUPLICATE_TIMEOUT_MS),
            events: heapless::Deque::new(),
            exact_budget: ExactBudget::new(),
            first_forwarders: heapless::Deque::new(),
            group_changes: heapless::Deque::new(),
            #[cfg(feature = "key-provisioning")]
            keys: keys::KeyStore::new(),
            #[cfg(feature = "channel-request")]
            last_channel_configuration: None,
            operational_channel: 0,
            own_ieee: [0; 8],
            own_nwk: 0xFFFE,
            pan_id: 0xFFFF,
            pending: descriptions::PendingState::new(),
            stats: SinkStats { events_dropped: 0, tx_dropped: 0 },
            table: heapless::Vec::new(),
            #[cfg(feature = "involve-tc")]
            trust_center: false,
            tx: heapless::Deque::new(),
        }
    }

    /// Next timer deadline (commissioning window), if any.
    #[inline]
    #[must_use = "the deadline is only read"]
    pub fn next_deadline(&self) -> Option<u32> {
        self.description_deadline(self.commissioning.and_then(|state| state.deadline_ms))
    }

    /// GP Commissioning Notification from a proxy.
    fn on_commissioning_notification<P>(
        &mut self,
        aes: &mut P,
        notification: &CommissioningNotification<'_>,
        now_ms: u32,
    ) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        if self.commissioning.is_none() {
            return SinkOutcome::Dropped(SinkDrop::NotCommissioning);
        }
        #[cfg(feature = "channel-request")]
        if notification.command_id == cmd::CHANNEL_REQUEST {
            return self.on_tunnelled_channel_request(
                &notification.gpd_id,
                notification.rx_after_tx,
                notification.proxy_info,
                notification.payload,
                notification.frame_counter,
                now_ms,
            );
        }
        if notification.gpd_id.is_reserved() {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        let Some(raw) = notification.payload else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        let clear = if let Some(mic) = notification.security_failed {
            // The proxy had no key: verify (and decrypt) with the key of the
            // pending commissioning, rebuilding the GPDF header as gecko_sdk
            // `processCommNotificationsWithSecurityProcessingFailedFlag`
            // does.
            let Some(pending) = self.pending_for(&notification.gpd_id) else {
                return SinkOutcome::Dropped(SinkDrop::AuthFailed);
            };
            let (Some(key), GpdId::SrcId(src_id)) = (pending.key, notification.gpd_id) else {
                return SinkOutcome::Dropped(SinkDrop::AuthFailed);
            };
            let tunnelled = Tunnelled {
                command_id: notification.command_id,
                frame_counter: notification.frame_counter,
                individual_key: pending.key_type.is_individual(),
                level: notification.security_level,
                mic,
                payload: raw,
                rx_after_tx: notification.rx_after_tx,
                src_id,
            };
            let Ok(opened) = open_tunnelled(aes, &key, &tunnelled) else {
                return SinkOutcome::Dropped(SinkDrop::AuthFailed);
            };
            opened
        } else {
            let mut copied = GpdPayload::new();
            if copied.push(notification.command_id).is_err() || copied.extend_from_slice(raw).is_err() {
                return SinkOutcome::Dropped(SinkDrop::Invalid);
            }
            copied
        };
        let Some((&command_id, payload)) = clear.split_first() else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        if self.dup.check_and_record(&notification.gpd_id, notification.frame_counter, now_ms) {
            return SinkOutcome::Dropped(SinkDrop::Duplicate);
        }
        let temp_master = match notification.proxy_info {
            ProxyInfo::Link { gpp_short, link: _ } | ProxyInfo::Distance { distance: _, gpp_short } => {
                notification.rx_after_tx.then_some(gpp_short)
            },
            ProxyInfo::None => None,
        };
        let rx = Received {
            command_id,
            counter: notification.frame_counter,
            gpd: notification.gpd_id,
            key_type: Some(notification.key_type),
            level: notification.security_level,
            now_ms,
            payload,
            rx_after_tx: notification.rx_after_tx,
            source: Source::Commissioning,
            temp_master,
        };
        self.process(aes, &rx)
    }

    /// Process a GPDF this node received directly (combo device). The GPDF
    /// is authenticated with the Sink Table (or pending commissioning) key
    /// and is never tunnelled to this node.
    #[inline]
    pub fn on_gpdf<P>(&mut self, aes: &mut P, frame: &Gpdf<'_>, now_ms: u32) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        let header = &frame.header;
        if header.to_gpd {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        // Maintenance frames without a SrcID carry only a Channel Request.
        let Some(gpd) = header.gpd_id else {
            #[cfg(feature = "channel-request")]
            return self.on_maintenance_gpdf(frame, now_ms);
            #[cfg(not(feature = "channel-request"))]
            return SinkOutcome::Dropped(SinkDrop::Unsupported);
        };
        if gpd.is_reserved() {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        let protected = header.security_level.is_protected();
        let clear = if protected {
            let Some(key) = self.key_for(&gpd, header.security_level, header.individual_key) else {
                return SinkOutcome::Dropped(SinkDrop::AuthFailed);
            };
            let Ok(opened) = security::open(aes, &key, frame, Direction::FromGpd) else {
                return SinkOutcome::Dropped(SinkDrop::AuthFailed);
            };
            opened
        } else {
            let Ok(copied) = GpdPayload::from_slice(frame.payload) else {
                return SinkOutcome::Dropped(SinkDrop::Invalid);
            };
            copied
        };
        let Some((&command_id, payload)) = clear.split_first() else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        let counter = if protected { header.frame_counter } else { u32::from(frame.mac_seq) };
        if self.dup.check_and_record(&gpd, counter, now_ms) {
            return SinkOutcome::Dropped(SinkDrop::Duplicate);
        }
        let rx = Received {
            command_id,
            counter,
            gpd,
            key_type: None,
            level: header.security_level,
            now_ms,
            payload,
            rx_after_tx: header.rx_after_tx,
            source: Source::Direct,
            temp_master: (header.rx_after_tx && self.direct_bidirectional).then_some(self.own_nwk),
        };
        self.process(aes, &rx)
    }

    /// GP Notification from a proxy.
    fn on_notification<P>(
        &mut self,
        aes: &mut P,
        command: &ServerCommand<'_>,
        notification: &Notification<'_>,
        now_ms: u32,
    ) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        #[cfg(feature = "channel-request")]
        if notification.command_id == cmd::CHANNEL_REQUEST {
            return self.on_tunnelled_channel_request(
                &notification.gpd_id,
                notification.rx_after_tx,
                notification.proxy_info,
                notification.payload,
                notification.frame_counter,
                now_ms,
            );
        }
        if notification.gpd_id.is_reserved() {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        }
        let paired = self.entry(&notification.gpd_id).map(|entry| entry.communication_mode);
        // GP Notification Response to a unicast GP Notification: in full
        // unicast, and with NoPairing when this sink has no pairing, so the
        // proxy drops this sink. FirstToForward is set for the proxy whose
        // copy of the GPDF arrived first.
        let full = paired == Some(CommunicationMode::FullUnicast);
        if command.unicast && (full || paired.is_none()) {
            let first = self.first_forwarder(&notification.gpd_id, notification.frame_counter, command.src_nwk);
            let response = NotificationResponse {
                first_to_forward: full && first,
                frame_counter:    notification.frame_counter,
                gpd_id:           notification.gpd_id,
                no_pairing:       paired.is_none(),
            };
            self.queue(Out::NotificationResponse { dst: command.src_nwk, response, tsn: command.tsn });
        }
        let Some(payload) = notification.payload else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        if self.dup.check_and_record(&notification.gpd_id, notification.frame_counter, now_ms) {
            return SinkOutcome::Dropped(SinkDrop::Duplicate);
        }
        let rx = Received {
            command_id: notification.command_id,
            counter: notification.frame_counter,
            gpd: notification.gpd_id,
            key_type: Some(notification.key_type),
            level: notification.security_level,
            now_ms,
            payload,
            rx_after_tx: notification.rx_after_tx,
            source: Source::Notification,
            temp_master: None,
        };
        self.process(aes, &rx)
    }

    /// Process a Green Power cluster command sent to the GP server
    /// (client → server direction).
    ///
    /// Returns the ZCL status of commands that report one (GP Sink
    /// Commissioning Mode), otherwise `SUCCESS`, together with what the
    /// frame did.
    ///
    /// # Errors
    ///
    /// The decoding errors of the command's payload, and
    /// [`Error::Unsupported`] for the commands this sink does not
    /// implement.
    #[inline]
    pub fn on_server_command<P>(
        &mut self,
        aes: &mut P,
        command: &ServerCommand<'_>,
        now_ms: u32,
    ) -> Result<(u8, Option<SinkOutcome>)>
    where
        P: ForwardAesProvider,
    {
        match command.command_id {
            server_cmd::NOTIFICATION => {
                let notification = Notification::decode(command.payload)?;
                Ok((zcl_status::SUCCESS, Some(self.on_notification(aes, command, &notification, now_ms))))
            },
            server_cmd::COMMISSIONING_NOTIFICATION => {
                let notification = CommissioningNotification::decode(command.payload)?;
                Ok((zcl_status::SUCCESS, Some(self.on_commissioning_notification(aes, &notification, now_ms))))
            },
            server_cmd::SINK_COMMISSIONING_MODE => {
                let mode = SinkCommissioningMode::decode(command.payload)?;
                Ok((self.on_sink_commissioning_mode(mode, now_ms), None))
            },
            server_cmd::SINK_TABLE_REQUEST => {
                let request = SinkTableRequest::decode(command.payload)?;
                // gecko_sdk answers unicast requests only.
                if command.unicast {
                    self.queue(Out::SinkTableResponse { dst: command.src_nwk, request, tsn: command.tsn });
                }
                Ok((zcl_status::SUCCESS, None))
            },
            #[cfg(feature = "pairing-search")]
            server_cmd::PAIRING_SEARCH => self.on_pairing_search(command.src_nwk, command.payload),
            // Proxy → sink commands with nothing for a sink to do (gecko_sdk
            // handles neither) and the configuration commands (no
            // Translation Table).
            _ => Err(Error::Unsupported),
        }
    }

    /// GP Sink Commissioning Mode (`gecko_sdk`
    /// `sli_zigbee_af_green_power_server_gp_sink_commissioning_mode_command_handler`).
    fn on_sink_commissioning_mode(&mut self, mode: SinkCommissioningMode, now_ms: u32) -> u8 {
        if mode.sink_endpoint != ALL_ENDPOINTS && Some(mode.sink_endpoint) != self.config.endpoint {
            return zcl_status::NOT_FOUND;
        }
        let involve_gpm =
            sink_commissioning_options::INVOLVE_GPM_IN_SECURITY | sink_commissioning_options::INVOLVE_GPM_IN_PAIRING;
        if mode.options & involve_gpm != 0 || self.involve_tc_blocks() {
            return zcl_status::UNSUP_COMMAND;
        }
        if mode.options & sink_commissioning_options::ACTION == 0 {
            self.exit_commissioning();
            return zcl_status::SUCCESS;
        }
        if mode.gpm_addr_for_security != NO_GPM || mode.gpm_addr_for_pairing != NO_GPM {
            return zcl_status::INVALID_FIELD;
        }
        let involve_proxies = mode.options & sink_commissioning_options::INVOLVE_PROXIES != 0;
        if self.enter(now_ms, involve_proxies, false).is_err() {
            return zcl_status::UNSUP_COMMAND;
        }
        zcl_status::SUCCESS
    }

    /// An operational GPD command: freshness, counter persistence, then a
    /// translation or an application event.
    fn operational(&mut self, rx: &Received<'_>) -> SinkOutcome {
        let Some(index) = self.find(&rx.gpd) else {
            return SinkOutcome::Dropped(SinkDrop::NoEntry);
        };
        let policy = self.counter_policy();
        let Some(entry) = self.table.get_mut(index) else {
            return SinkOutcome::Dropped(SinkDrop::NoEntry);
        };
        if let Err(reason) = entry.check_operational(rx) {
            return SinkOutcome::Dropped(reason);
        }
        entry.frame_counter = rx.counter;
        if entry.security_level.is_protected()
            && counter::on_accepted(
                &mut entry.persisted_counter,
                &mut entry.counter_exact,
                rx.counter,
                counter::is_event_command(rx.command_id),
                &mut self.exact_budget,
                &policy,
                rx.now_ms,
            )
        {
            self.dirty = true;
        }
        let device_id = entry.device_id;
        if let (Some(endpoint), Some(translation)) =
            (self.config.endpoint, translation::translate(rx.command_id, rx.payload))
        {
            if self.commands.is_full() {
                self.commands.pop_front();
            }
            self.commands.push_back(SinkCommand { endpoint, gpd_id: rx.gpd, translation }).unwrap_or_else(drop);
            return SinkOutcome::Translated;
        }
        let Ok(payload) = heapless::Vec::from_slice(rx.payload) else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        self.event(SinkEvent::GpdCommand { command_id: rx.command_id, device_id, gpd_id: rx.gpd, payload });
        SinkOutcome::PassedThrough
    }

    /// GP Pairing (`AddSink`) for a Sink Table entry (`gecko_sdk`
    /// `sendGpPairingFromSinkEntry`).
    fn pairing(&self, entry: &SinkEntry) -> Pairing {
        let protected = entry.security_level.is_protected();
        let sink = match entry.communication_mode {
            CommunicationMode::DerivedGroupcast => PairingSink::Group(derive_alias(&entry.gpd_id)),
            CommunicationMode::CommissionedGroupcast => {
                PairingSink::Group(entry.groups.first().map_or(NO_ALIAS, |group| group.group))
            },
            CommunicationMode::FullUnicast | CommunicationMode::LightweightUnicast => {
                PairingSink::Unicast { ieee: self.own_ieee, nwk: self.own_nwk }
            },
        };
        let groupcast = matches!(sink, PairingSink::Group(_));
        Pairing {
            add_sink: true,
            assigned_alias: entry.assigned_alias,
            communication_mode: entry.communication_mode,
            device_id: Some(entry.device_id),
            frame_counter: (entry.mac_seq_cap || protected).then_some(entry.frame_counter),
            gpd_fixed: entry.fixed_location,
            gpd_id: entry.gpd_id,
            groupcast_radius: (groupcast && entry.groupcast_radius != 0).then_some(entry.groupcast_radius),
            key: entry.key.filter(|_| protected && entry.key_type != KeyType::NoKey),
            key_type: entry.key_type,
            mac_seq_cap: entry.mac_seq_cap,
            remove_gpd: false,
            security_level: entry.security_level,
            sink,
        }
    }

    /// The Sink Table entry a pending commissioning of `gpd` will store.
    fn pending_for(&self, gpd: &GpdId) -> Option<&SinkEntry> {
        self.pending.iter().map(|pending| &pending.entry).find(|entry| entry.gpd_id.matches(gpd))
    }

    /// Index of the pending commissioning of `gpd`.
    fn pending_index(&self, gpd: &GpdId) -> Option<usize> {
        self.pending.iter().position(|pending| pending.entry.gpd_id.matches(gpd))
    }

    /// Process timers and return the next network frame, if any. Call
    /// repeatedly until it returns `None`.
    #[inline]
    pub fn poll(&mut self, now_ms: u32) -> Option<SinkTx> {
        if let Some(state) = self.description_timers(now_ms).copied()
            && state.deadline_ms.is_some_and(|deadline| due(now_ms, deadline))
        {
            self.leave_commissioning(SinkCommissioningExit::Timeout);
        }
        while let Some(out) = self.tx.pop_front() {
            if let Some(tx) = self.encode(&out) {
                return Some(tx);
            }
        }
        None
    }

    /// Dispatch a received GPD command.
    fn process<P>(&mut self, aes: &mut P, rx: &Received<'_>) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        match rx.command_id {
            cmd::COMMISSIONING => {
                // gecko_sdk drops Commissioning tunnelled in a Notification.
                if rx.source == Source::Notification || self.commissioning.is_none() {
                    return SinkOutcome::Dropped(SinkDrop::NotCommissioning);
                }
                self.commission(aes, rx)
            },
            cmd::DECOMMISSIONING => {
                let Some(entry) = self.entry(&rx.gpd) else {
                    return SinkOutcome::Dropped(SinkDrop::NoEntry);
                };
                if let Err(reason) = entry.check_operational(rx) {
                    return SinkOutcome::Dropped(reason);
                }
                self.remove(&rx.gpd);
                SinkOutcome::Decommissioned
            },
            // A Channel Request comes from SrcID 0 and is answered before
            // this point (`channel-request`); with a real GPD ID it is
            // invalid.
            cmd::CHANNEL_REQUEST | cmd::APPLICATION_DESCRIPTION => self.on_application_description(aes, rx),
            _ if self.commissioning.is_some() && self.completable_index(&rx.gpd).is_some() => self.complete_pending(rx),
            cmd::SUCCESS => SinkOutcome::Dropped(SinkDrop::NoEntry),
            _ => self.operational(rx),
        }
    }

    /// GP Proxy Commissioning Mode for the proxies, entering or leaving.
    const fn proxy_commissioning_mode(&self, enter: bool) -> ProxyCommissioningMode {
        let exit_mode_bits = self.config.exit_mode;
        // gecko_sdk `..._gp_sink_commissioning_mode_command_handler`: only
        // one of the two exit-mode flags is forwarded to the proxies.
        let forwarded = match (
            exit_mode_bits & exit_mode_attr::ON_FIRST_PAIRING != 0,
            exit_mode_bits & exit_mode_attr::ON_PROXY_COMMISSIONING_MODE_EXIT != 0,
        ) {
            (true, false) => exit_mode::ON_FIRST_PAIRING,
            (false, true) => exit_mode::ON_EXPLICIT_EXIT,
            (true, true) | (false, false) => 0,
        };
        let window_s = if enter && exit_mode_bits & exit_mode_attr::ON_WINDOW_EXPIRATION != 0 {
            Some(self.config.commissioning_window_s)
        } else {
            None
        };
        ProxyCommissioningMode { channel: None, enter, exit_mode: forwarded, unicast: false, window_s }
    }

    /// Queue a network frame; whether it fit the queue.
    fn queue(&mut self, out: Out) -> bool {
        let queued = self.tx.push_back(out).is_ok();
        if !queued {
            self.stats.tx_dropped = self.stats.tx_dropped.wrapping_add(1);
        }
        queued
    }

    /// Encode a GP *server* attribute (GP 1.1 A.3.3.2, sink attributes
    /// 0x0000-0x0007 and the cluster revision) into `out` as ZCL data.
    ///
    /// Returns the ZCL data type and the length, or `None` for an
    /// unsupported attribute. Sinks are read with GP Sink Table Request
    /// instead of the Sink Table attribute.
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the attribute does not fit `out`.
    #[inline]
    pub fn read_attribute(&self, id: u16, out: &mut [u8]) -> Result<Option<(u8, usize)>> {
        let mut writer = Writer::new(out);
        let data_type = match id {
            attr::GPS_MAX_SINK_TABLE_ENTRIES => {
                writer.u8(u8::try_from(N).unwrap_or(u8::MAX))?;
                UINT8
            },
            attr::SINK_TABLE => {
                let mut entry_buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
                let mut total = 0_usize;
                for entry in &self.table {
                    total = total.checked_add(entry.encode(&mut entry_buf)?).ok_or(Error::BufferFull)?;
                }
                writer.u16(u16::try_from(total).ok().ok_or(Error::BufferFull)?)?;
                for entry in &self.table {
                    let len = entry.encode(&mut entry_buf)?;
                    writer.bytes(entry_buf.get(..len).ok_or(Error::BufferFull)?)?;
                }
                LONG_OCTET_STRING
            },
            attr::GPS_COMMUNICATION_MODE => {
                writer.u8(u8::from(self.config.communication_mode))?;
                BITMAP8
            },
            attr::GPS_COMMISSIONING_EXIT_MODE => {
                writer.u8(self.config.exit_mode)?;
                BITMAP8
            },
            attr::GPS_COMMISSIONING_WINDOW => {
                writer.u16(self.config.commissioning_window_s)?;
                UINT16
            },
            attr::GPS_SECURITY_LEVEL => {
                writer.u8(self.config.security_level)?;
                BITMAP8
            },
            attr::GPS_FUNCTIONALITY => {
                let proximity_bidirectional = if self.direct_bidirectional { PROXIMITY_BIDIRECTIONAL } else { 0 };
                writer.u24(
                    SINK_FUNCTIONALITY
                        | CONFIGURATION_FUNCTIONALITY
                        | MAINTENANCE_FUNCTIONALITY
                        | proximity_bidirectional,
                )?;
                BITMAP24
            },
            attr::GPS_ACTIVE_FUNCTIONALITY => {
                writer.u24(ACTIVE_FUNCTIONALITY)?;
                BITMAP24
            },
            attr::CLUSTER_REVISION => {
                writer.u16(GP_CLUSTER_REVISION)?;
                UINT16
            },
            #[cfg(feature = "key-provisioning")]
            _ => match self.read_key_attribute(id, &mut writer)? {
                Some(data_type) => data_type,
                None => return Ok(None),
            },
            #[cfg(not(feature = "key-provisioning"))]
            _ => return Ok(None),
        };
        Ok(Some((data_type, writer.len())))
    }

    /// Leave the GPEP groups no Sink Table entry needs any more.
    fn release_groups(&mut self, groups: &[u16]) {
        for &group in groups {
            if !self.table.iter().any(|entry| entry.group_ids().contains(&group)) {
                self.group_changes.push_back(GroupChange::Leave(group)).unwrap_or_else(drop);
            }
        }
    }

    /// Remove a GPD from the Sink Table and broadcast GP Pairing with
    /// `RemoveGPD` (`gecko_sdk` `decommissionGpd`). Returns whether it was
    /// paired.
    #[inline]
    pub fn remove(&mut self, gpd: &GpdId) -> bool {
        let Some(index) = self.find(gpd) else {
            return false;
        };
        let entry = self.table.swap_remove(index);
        self.dup.forget(&entry.gpd_id);
        self.release_groups(&entry.group_ids());
        self.queue(Out::PairingRemove {
            gpd_id:   entry.gpd_id,
            key_type: entry.key_type,
            level:    entry.security_level,
            mode:     entry.communication_mode,
        });
        self.dirty = true;
        self.event(SinkEvent::Decommissioned { gpd_id: entry.gpd_id });
        true
    }

    /// Remove a GPD from the Sink Table without GP Pairing (`RemoveGPD`):
    /// the proxies keep forwarding for it (e.g. another sink takes over).
    /// Reports [`SinkEvent::Decommissioned`] like [`remove`](Self::remove).
    #[inline]
    pub fn remove_quietly(&mut self, gpd: &GpdId) -> bool {
        let Some(index) = self.find(gpd) else {
            return false;
        };
        let entry = self.table.swap_remove(index);
        self.dup.forget(&entry.gpd_id);
        self.release_groups(&entry.group_ids());
        self.dirty = true;
        self.event(SinkEvent::Decommissioned { gpd_id: entry.gpd_id });
        true
    }

    /// GPEP groups required by the Sink Table.
    #[inline]
    pub fn required_groups(&self) -> impl Iterator<Item = u16> + '_ { self.table.iter().flat_map(SinkEntry::group_ids) }

    /// Restore an entry from persistent storage: a protected entry's counter
    /// moves to the highest value accepted before the reboot (the stored
    /// counter when written exactly, otherwise skipped ahead by
    /// `counter_persist_stride - 1`; see [`crate::proxy::Proxy::restore`]).
    ///
    /// # Errors
    ///
    /// [`Error::BufferFull`] when the Sink Table is full.
    #[inline]
    pub fn restore(&mut self, mut entry: SinkEntry) -> Result<()> {
        if entry.security_level.is_protected() {
            entry.frame_counter = self.counter_policy().restore_floor(entry.persisted_counter, entry.counter_exact);
        }
        if let Some(stored) = self.table.iter_mut().find(|stored| stored.gpd_id.matches(&entry.gpd_id)) {
            *stored = entry;
            return Ok(());
        }
        self.table.push(entry).ok().ok_or(Error::BufferFull)
    }

    /// Bidirectional commissioning: GP Response with a Commissioning Reply
    /// through the `TempMaster` of `rx` (`gecko_sdk` `sendCommissioningReply`);
    /// the pairing completes on the GPD's Success.
    fn send_reply<P>(&mut self, aes: &mut P, entry: SinkEntry, rx: &Received<'_>, params: ReplyParams) -> SinkOutcome
    where
        P: ForwardAesProvider,
    {
        #[cfg(not(feature = "key-provisioning"))]
        let _: &mut P = aes;
        let Some(temp_master) = rx.temp_master else {
            return SinkOutcome::Dropped(SinkDrop::NoTempMaster);
        };
        let Some(tx_channel) =
            self.operational_channel.checked_sub(FIRST_CHANNEL).filter(|_| self.operational_channel <= LAST_CHANNEL)
        else {
            return SinkOutcome::Dropped(SinkDrop::NoTempMaster);
        };
        #[cfg(feature = "key-provisioning")]
        let reply_key = match params.provided {
            Some((key, encrypt)) => {
                let Some(protected) = self.reply_key(aes, &rx.gpd, &key, encrypt, entry.frame_counter) else {
                    return SinkOutcome::Dropped(SinkDrop::Invalid);
                };
                Some(protected)
            },
            None => None,
        };
        #[cfg(not(feature = "key-provisioning"))]
        let reply_key = None;
        let reply = CommissioningReply {
            key:            reply_key,
            key_type:       params.key_type,
            pan_id:         params.pan_id_request.then_some(self.pan_id),
            security_level: params.level,
        };
        let mut reply_buf = [0_u8; MAX_REPLY_LEN];
        let Some(reply_len) = reply.encode(&mut reply_buf).ok().and_then(|len| u8::try_from(len).ok()) else {
            return SinkOutcome::Dropped(SinkDrop::Invalid);
        };
        if let Some(index) = self.pending_index(&rx.gpd) {
            self.pending.swap_remove(index);
        }
        if self.pending.is_full() {
            self.pending.remove(0);
        }
        if !self.queue(Out::Response { gpd_id: rx.gpd, reply: reply_buf, reply_len, temp_master, tx_channel }) {
            return SinkOutcome::Dropped(SinkDrop::QueueFull);
        }
        self.pending.push(Pending { entry }).unwrap_or_else(drop);
        SinkOutcome::CommissioningReplySent
    }

    /// Replace the configuration (product policy).
    #[inline]
    pub const fn set_config(&mut self, config: SinkConfig) { self.config = config; }

    /// Declare whether this node's own proxy can act as `TempMaster` for a
    /// GPD it hears directly (bidirectional proxy with timed transmission).
    #[inline]
    pub const fn set_direct_bidirectional(&mut self, capable: bool) { self.direct_bidirectional = capable; }

    /// Choose the local application endpoint for translated commands.
    #[inline]
    pub const fn set_endpoint(&mut self, endpoint: Option<u8>) { self.config.endpoint = endpoint; }

    /// Set the network channel (11..=26), the `TempMaster` channel of GP
    /// Responses.
    #[inline]
    pub const fn set_operational_channel(&mut self, channel: u8) { self.operational_channel = channel; }

    /// Update this node's addresses (after join / rejoin / conflict).
    #[inline]
    pub const fn set_own_address(&mut self, nwk: u16, ieee: IeeeAddress, pan_id: u16) {
        self.own_nwk = nwk;
        self.own_ieee = ieee;
        self.pan_id = pan_id;
    }

    /// GP Sink Table Response payload (`gecko_sdk`
    /// `emberAfGreenPowerClusterGpSinkTableRequestCallback`): status, total,
    /// start index, count, then the entries that fit one frame.
    fn sink_table_response(&self, request: &SinkTableRequest, out: &mut [u8]) -> Result<usize> {
        let (response_status, start, entries): (u8, u8, &[SinkEntry]) = match *request {
            SinkTableRequest::ByGpdId(id) => match self.entry(&id) {
                Some(entry) if !id.is_reserved() => (status::SUCCESS, NO_INDEX, slice::from_ref(entry)),
                _ => (status::NOT_FOUND, NO_INDEX, &[]),
            },
            SinkTableRequest::ByIndex(index) => match self.table.get(usize::from(index)..) {
                Some(rest) if !rest.is_empty() => (status::SUCCESS, index, rest),
                _ => (status::NOT_FOUND, index, &[]),
            },
        };
        let mut writer = Writer::new(out);
        writer.bytes(&[response_status, self.table.len().truncate(), start, 0])?;
        let mut count = 0_u8;
        for entry in entries {
            let mut entry_buf = [0_u8; MAX_SINK_ENTRY_ENCODED_LEN];
            let len = entry.encode(&mut entry_buf)?;
            if writer.len().saturating_add(len) > MAX_TX_PAYLOAD {
                break;
            }
            writer.bytes(entry_buf.get(..len).ok_or(Error::BufferFull)?)?;
            count = count.saturating_add(1);
        }
        let len = writer.len();
        *out.get_mut(SINK_TABLE_COUNT_OFFSET).ok_or(Error::BufferFull)? = count;
        Ok(len)
    }

    /// Diagnostic counters.
    #[inline]
    #[must_use = "the counters are only read"]
    pub const fn stats(&self) -> SinkStats { self.stats }

    /// Next translated command for the application endpoint.
    #[inline]
    pub fn take_command(&mut self) -> Option<SinkCommand> { self.commands.pop_front() }

    /// Returns and clears the "table changed, persist it" flag.
    #[inline]
    pub const fn take_dirty(&mut self) -> bool { mem::replace(&mut self.dirty, false) }

    /// Next application event.
    #[inline]
    pub fn take_event(&mut self) -> Option<SinkEvent> { self.events.pop_front() }

    /// Next GPEP group membership change.
    #[inline]
    pub fn take_group_change(&mut self) -> Option<GroupChange> { self.group_changes.pop_front() }

    /// Write a GP server attribute from ZCL data (`data_type`, `value`).
    ///
    /// Returns the ZCL status. Writable: `gpsCommunicationMode`,
    /// `gpsCommissioningExitMode`, `gpsCommissioningWindow` and
    /// `gpsSecurityLevel` (`gecko_sdk` `green-power.xml`); commissioned
    /// groupcast needs [`SinkConfig::commissioned_group`] and involve-TC is
    /// refused. Written values are volatile: the product configuration
    /// applies after a reboot.
    #[inline]
    pub fn write_attribute(&mut self, id: u16, data_type: u8, value: &[u8]) -> u8 {
        #[cfg(feature = "key-provisioning")]
        if let Some(response_status) = self.write_key_attribute(id, data_type, value) {
            return response_status;
        }
        let expected = match id {
            attr::GPS_COMMUNICATION_MODE | attr::GPS_COMMISSIONING_EXIT_MODE | attr::GPS_SECURITY_LEVEL => BITMAP8,
            attr::GPS_COMMISSIONING_WINDOW => UINT16,
            attr::GPS_MAX_SINK_TABLE_ENTRIES
            | attr::SINK_TABLE
            | attr::GPS_FUNCTIONALITY
            | attr::GPS_ACTIVE_FUNCTIONALITY
            | attr::CLUSTER_REVISION => return zcl_status::READ_ONLY,
            _ => return zcl_status::UNSUPPORTED_ATTRIBUTE,
        };
        if data_type != expected {
            return zcl_status::INVALID_DATA_TYPE;
        }
        match (id, value) {
            (attr::GPS_COMMISSIONING_WINDOW, &[low, high]) => {
                self.config.commissioning_window_s = u16::from_le_bytes([low, high]);
            },
            (attr::GPS_COMMUNICATION_MODE, &[byte]) => {
                let mode = CommunicationMode::from_bits(byte);
                if byte & !COMMUNICATION_MODE_BITS != 0
                    || (mode == CommunicationMode::CommissionedGroupcast && self.config.commissioned_group.is_none())
                {
                    return zcl_status::INVALID_VALUE;
                }
                self.config.communication_mode = mode;
            },
            (attr::GPS_COMMISSIONING_EXIT_MODE, &[byte]) => {
                if byte & !EXIT_MODE_BITS != 0 {
                    return zcl_status::INVALID_VALUE;
                }
                self.config.exit_mode = byte;
            },
            (attr::GPS_SECURITY_LEVEL, &[byte]) => {
                if byte & !WRITABLE_SECURITY_LEVEL_BITS != 0 {
                    return zcl_status::INVALID_VALUE;
                }
                self.config.security_level = byte;
            },
            _ => return zcl_status::INVALID_DATA_TYPE,
        }
        zcl_status::SUCCESS
    }
}

/// Whether `deadline` has passed at `now` (wrapping milliseconds).
const fn due(now: u32, deadline: u32) -> bool { now.wrapping_sub(deadline) < 0x8000_0000 }

/// Verify and decrypt a GPD command a proxy tunnelled with "security
/// processing failed": rebuild the GPDF NWK header (data frame, Extended
/// NWK FC, `SrcID`, counter; `gecko_sdk` `green-power-security.c`
/// `prepareHeader`) and open it like a received GPDF.
fn open_tunnelled<P>(aes: &mut P, key: &AesKey, tunnelled: &Tunnelled<'_>) -> Result<GpdPayload>
where
    P: ForwardAesProvider,
{
    const _: () = assert!(MIC_LEN == 4, "the tunnelled MIC is a 32-bit field");
    if !tunnelled.level.is_protected() {
        return Err(Error::Unsupported);
    }
    let params = GpdfParams {
        frame_type:         FrameType::Data,
        auto_commissioning: false,
        src_id:             Some(tunnelled.src_id),
        security_level:     tunnelled.level,
        individual_key:     tunnelled.individual_key,
        rx_after_tx:        tunnelled.rx_after_tx,
        to_gpd:             false,
        frame_counter:      tunnelled.frame_counter,
    };
    let mut header = [0_u8; 10];
    let header_len = write_header(&mut header, &params)?;
    let mut body = GpdPayload::new();
    body.push(tunnelled.command_id).ok().ok_or(Error::BufferFull)?;
    body.extend_from_slice(tunnelled.payload).ok().ok_or(Error::BufferFull)?;
    let frame = Gpdf {
        header:     GpdfHeader {
            frame_type:         FrameType::Data,
            auto_commissioning: false,
            ext_present:        true,
            app_id:             ApplicationId::SrcId,
            security_level:     tunnelled.level,
            individual_key:     tunnelled.individual_key,
            rx_after_tx:        tunnelled.rx_after_tx,
            to_gpd:             false,
            gpd_id:             Some(GpdId::SrcId(tunnelled.src_id)),
            frame_counter:      tunnelled.frame_counter,
        },
        mac_seq:    0,
        raw_header: header.get(..header_len).ok_or(Error::BufferFull)?,
        payload:    &body,
        mic:        Some(tunnelled.mic.to_le_bytes()),
    };
    security::open(aes, key, &frame, Direction::FromGpd)
}

/// GP Pairing with `RemoveGPD` (`gecko_sdk` `decommissionGpd`): mode, level
/// and key type in the options, no sink fields.
const fn removal_pairing(gpd_id: GpdId, mode: CommunicationMode, level: SecurityLevel, key_type: KeyType) -> Pairing {
    Pairing {
        add_sink: false,
        assigned_alias: None,
        communication_mode: mode,
        device_id: None,
        frame_counter: None,
        gpd_fixed: false,
        gpd_id,
        groupcast_radius: None,
        key: None,
        key_type,
        mac_seq_cap: false,
        remove_gpd: true,
        security_level: level,
        sink: PairingSink::None,
    }
}

#[cfg(test)] mod import_tests;
#[cfg(test)] mod tests;
